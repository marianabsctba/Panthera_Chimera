"""Monta os serviços uma vez e guarda as operações que a API e os testes compartilham."""
import json
import secrets

from . import provedores, verificacoes
from .achados import Achados
from .adaptadores import Invalido, interpretar
from .agentes import AGENTES
from .config import Config
from .db import Banco, agora, js, novo_id
from .evidencias import Cofre
from .fila import Fila
from .governor import Governor
from .grafo import Grafo
from .guardian import Guardian, _data, ler_portas, normalizar_regra
from .seguranca import Auditoria, Contas, cifrar


class Nucleo:
    def __init__(self, cfg: Config, resolver=None, chamar=None, portas_proprias=(8600, 8601)):
        self.cfg = cfg
        self.banco = Banco(cfg.banco)
        self.auditoria = Auditoria(self.banco, cfg.chave_mestra)
        self.contas = Contas(self.banco, cfg.chave_mestra, self.auditoria)
        self.guardian = Guardian(self.banco, self.auditoria, portas_proprias=portas_proprias, **({"resolver": resolver} if resolver else {}))
        self.cofre = Cofre(self.banco, cfg, self.auditoria)
        self.grafo = Grafo(self.banco)
        self.achados = Achados(self.banco, self.auditoria)
        self.governor = Governor(self.banco, cfg.chave_mestra, **({"chamar": chamar} if chamar else {}))
        self.fila = Fila(self.banco, self.auditoria, AGENTES, self)
        self.codigo_inicial = None if self.banco.valor("SELECT 1 FROM usuarios LIMIT 1") else secrets.token_urlsafe(12)

    # Cadastros
    def criar_projeto(self, cliente: str, nome: str, ator: dict, **extra) -> str:
        pid = novo_id()
        with self.banco.tx():
            self.banco.inserir("projetos", id=pid, cliente=cliente, nome=nome, chave=self.cofre.nova_chave(pid), criado=agora(), **extra)
            self.banco.inserir("membros", projeto=pid, usuario=ator["id"])
            self.auditoria.registrar(ator["login"], "projeto.criado", {"nome": nome}, pid)
        return pid

    def autorizar(self, projeto: str, responsavel: str, referencia: str, inicio: str, fim: str, ator: str, evidencia: str | None = None) -> str:
        if _data(inicio) >= _data(fim):
            raise ValueError("O fim da autorização precisa ser depois do início.")
        aid = novo_id()
        with self.banco.tx():
            self.banco.inserir("autorizacoes", id=aid, projeto=projeto, responsavel=responsavel, referencia=referencia, inicio=_data(inicio).isoformat(), fim=_data(fim).isoformat(),
                               evidencia=evidencia, usuario=ator, criado=agora())
            self.auditoria.registrar(ator, "autorizacao.registrada", {"id": aid, "responsavel": responsavel, "referencia": referencia}, projeto)
        return aid

    def incluir_escopo(self, projeto: str, efeito: str, tipo: str, valor: str, portas: str, ator: str) -> str:
        valor = normalizar_regra(tipo, valor)
        ler_portas(portas)
        eid = novo_id()
        with self.banco.tx():
            self.banco.inserir("escopo", id=eid, projeto=projeto, efeito=efeito, tipo=tipo, valor=valor, portas=portas.replace(" ", ""), criado=agora())
            self.auditoria.registrar(ator, "escopo.incluido", {"efeito": efeito, "tipo": tipo, "valor": valor, "portas": portas}, projeto)
        return eid

    # Evidências
    def importar(self, projeto: str, ferramenta: str, dado: bytes, nome: str, ator: str) -> dict:
        interpretar(ferramenta, dado)  # formato errado é recusado antes de ocupar o cofre
        ev = self.cofre.guardar(projeto, dado, nome, ferramenta, "ferramenta:" + ferramenta, ator, {"ferramenta": ferramenta})
        # A fila é idempotente: reimportar o mesmo arquivo não refaz o trabalho.
        t = self.fila.enfileirar(projeto, "evidence", {"evidencia": ev["id"]})
        return {"evidencia": ev["id"], "repetida": ev["repetida"], "tarefa": t}

    def verificar(self, projeto: str, acao: str, parametros: dict, ator: str, aprovacao: str | None = None, achado: str | None = None,
                 autonomo: bool = False, campanha: str | None = None) -> dict:
        p = verificacoes.validar(acao, parametros)
        self.guardian.consumir(projeto, acao, p, campanha or aprovacao, ator)
        r = verificacoes.VERIFICACOES[acao][0](self.guardian, projeto, p, ator)
        r.update(executado=agora(), acao=acao, parametros=p)
        ev = self.cofre.guardar(projeto, js(r).encode(), f"{acao}.json", "chimera", "verificacao", ator,
                                {"ferramenta": "chimera", "acao": acao, "parametros": p, "achado": achado,
                                 "autonomo": autonomo, "operador": ator if autonomo else None, "campanha": campanha})
        self.fila.enfileirar(projeto, "evidence", {"evidencia": ev["id"]})
        return {"evidencia": ev["id"], "achados": len(r["achados"]), "ativos": len(r["ativos"])}

    def retestar(self, projeto: str, achado: str, ator: str, evidencia: str | None = None, aprovacao: str | None = None) -> dict:
        """Sem evidência informada, repete a verificação nativa que gerou o achado."""
        if not self.banco.valor("SELECT 1 FROM achados WHERE id=? AND projeto=?", achado, projeto):
            raise KeyError("Achado inexistente neste projeto.")
        if not evidencia:
            o = self.origem_nativa(projeto, achado)
            if not o:
                raise ValueError("Importe um resultado novo da mesma ferramenta e escolha essa evidência.")
            evidencia = self.verificar(projeto, o["acao"], o["parametros"], ator, aprovacao, achado)["evidencia"]
        elif self.banco.valor("SELECT 1 FROM evidencias WHERE id=? AND projeto=?", evidencia, projeto) is None:
            raise KeyError("Evidência inexistente neste projeto.")
        return {"evidencia": evidencia, "tarefa": self.fila.enfileirar(projeto, "retest", {"achado": achado, "evidencia": evidencia, "usuario": ator})}

    def origem_nativa(self, projeto: str, achado: str) -> dict | None:
        m = self.banco.valor("SELECT e.meta FROM achado_evidencia ae JOIN evidencias e ON e.id=ae.evidencia WHERE ae.achado=? AND e.projeto=? AND e.tipo='verificacao' ORDER BY e.criado LIMIT 1", achado, projeto)
        if not m:
            return None
        m = json.loads(m)
        return {"acao": m["acao"], "parametros": m["parametros"]}

    # Provedores
    def criar_provedor(self, nome: str, tipo: str, url: str, segredo: str, local: bool, ator: str) -> str:
        url = provedores.validar_url(url, local)
        pid = novo_id()
        with self.banco.tx():
            self.banco.inserir("provedores", id=pid, nome=nome, tipo=tipo, url=url, local=int(local),
                               segredo=cifrar(self.cfg.chave_mestra, segredo.encode(), "provedor:" + pid) if segredo else None)
            self.auditoria.registrar(ator, "provedor.criado", {"nome": nome, "tipo": tipo, "local": local})
        return pid


__all__ = ["Nucleo", "Invalido"]

