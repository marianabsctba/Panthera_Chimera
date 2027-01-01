"""Fila persistente de tarefas dos agentes, com lease, repetição, idempotência e retomada."""
import hashlib
import json
import logging
import threading
import time

import jsonschema

from .db import Banco, agora, js, novo_id
from .seguranca import Auditoria

PROFUNDIDADE_MAX = 8
TENTATIVAS_MAX = 3
TAREFAS_MAX_HORA = 2000
log = logging.getLogger("chimera.fila")


class Parada(Exception):
    """Tarefa interrompida por kill switch ou por limite de tempo."""


class Fila:
    def __init__(self, banco: Banco, auditoria: Auditoria, agentes: dict, servicos):
        self.banco, self.auditoria, self.agentes, self.servicos = banco, auditoria, agentes, servicos
        self._fim = threading.Event()
        self._acorda = threading.Event()
        self._threads: list[threading.Thread] = []

    def enfileirar(self, projeto: str, agente: str, entrada: dict, pai: dict | None = None) -> str | None:
        """Mesmo agente com a mesma entrada não roda de novo: devolve None e corta ciclos improdutivos."""
        contrato = self.agentes[agente].contrato
        jsonschema.validate(entrada, contrato.entrada)
        prof = pai["profundidade"] + 1 if pai else 0
        if prof > PROFUNDIDADE_MAX:
            self.auditoria.registrar("fila", "tarefa.ciclo", {"agente": agente}, projeto)
            return None
        chave = hashlib.sha256(js([agente, entrada]).encode()).hexdigest()
        tid = novo_id()
        with self.banco.tx() as c:
            if self.banco.valor("SELECT count(*) FROM tarefas WHERE projeto=? AND criado>strftime('%Y-%m-%dT%H:%M:%S','now','-1 hour')", projeto) >= TAREFAS_MAX_HORA:
                raise ValueError("Limite de tarefas por hora do projeto atingido.")
            n = c.execute("INSERT OR IGNORE INTO tarefas(id,projeto,agente,entrada,profundidade,pai,idempotencia,criado) VALUES(?,?,?,?,?,?,?,?)",
                          (tid, projeto, agente, js(entrada), prof, pai["id"] if pai else None, chave, agora())).rowcount
        self._acorda.set()
        return tid if n else None

    def recuperar(self):
        """Só na partida: o que estava rodando quando o processo caiu volta para a fila com o checkpoint."""
        self.banco.exec("UPDATE tarefas SET situacao='fila',lease=0 WHERE situacao='rodando'")

    def _pegar(self) -> dict | None:
        t = time.time()
        with self.banco.tx():
            r = self.banco.um(
                "SELECT t.* FROM tarefas t JOIN projetos p ON p.id=t.projeto WHERE p.parado=0 AND ((t.situacao='fila' AND t.disponivel<=?) OR (t.situacao='rodando' AND t.lease<?)) "
                "AND NOT EXISTS(SELECT 1 FROM ajustes WHERE chave='parada_global' AND valor='1') ORDER BY t.criado LIMIT 1", t, t)
            if r:
                limite = self.agentes[r["agente"]].contrato.limite_s
                self.banco.exec("UPDATE tarefas SET situacao='rodando',lease=?,tentativas=tentativas+1,inicio=? WHERE id=?", t + limite + 30, t, r["id"])
                r["tentativas"] += 1
        return r

    def passo(self) -> bool:
        """Executa uma tarefa. Devolve False quando não há nada a fazer."""
        t = self._pegar()
        if not t:
            return False
        ag = self.agentes[t["agente"]]
        inicio = time.monotonic()
        try:
            ctx = ag.contexto(self.servicos, t, inicio)
            saida, eventos = ag.executar(ctx, json.loads(t["entrada"]))
            jsonschema.validate(saida, ag.contrato.saida)
            for destino, _ in eventos:
                if destino not in ag.contrato.publica:
                    raise PermissionError(f"{t['agente']} não pode acionar {destino}")
            # Resultado e próximos passos entram juntos: uma queda no meio não perde nem duplica nada.
            with self.banco.tx():
                if self.banco.exec("UPDATE tarefas SET situacao='feita',saida=?,erro=NULL,duracao=? WHERE id=? AND situacao='rodando' AND tentativas=?",
                                   js(saida), time.monotonic() - inicio, t["id"], t["tentativas"]):
                    for destino, entrada in eventos:
                        self.enfileirar(t["projeto"], destino, entrada, t)
        except Parada as e:
            self.banco.exec("UPDATE tarefas SET situacao='cancelada',erro=?,duracao=? WHERE id=?", str(e), time.monotonic() - inicio, t["id"])
        except Exception as e:  # uma tarefa ruim não pode derrubar o trabalhador
            log.exception("tarefa %s do agente %s falhou", t["id"], t["agente"])
            final = t["tentativas"] >= TENTATIVAS_MAX or isinstance(e, (ValueError, PermissionError, KeyError, jsonschema.ValidationError))
            self.banco.exec("UPDATE tarefas SET situacao=?,erro=?,disponivel=?,duracao=? WHERE id=?", "falhou" if final else "fila",
                            f"{type(e).__name__}: {str(e).splitlines()[0][:200] if str(e) else ''}", time.time() + 2 ** t["tentativas"], time.monotonic() - inicio, t["id"])
        return True

    def drenar(self, maximo: int = 1000) -> int:
        n = 0
        while n < maximo and self.passo():
            n += 1
        return n

    def iniciar(self, trabalhadores: int = 2):
        self.recuperar()
        for i in range(trabalhadores):
            t = threading.Thread(target=self._laco, name=f"chimera-{i}", daemon=True)
            t.start()
            self._threads.append(t)

    def _laco(self):
        while not self._fim.is_set():
            try:
                fez = self.passo()
            except Exception:
                log.exception("falha no trabalhador")
                fez = False
            if not fez:
                self._acorda.wait(1)
                self._acorda.clear()
        self.banco.fechar()

    def encerrar(self):
        self._fim.set()
        self._acorda.set()
        for t in self._threads:
            t.join(5)
