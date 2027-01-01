"""Knowledge Graph por projeto. Toda relação tem origem, data, confiança e evidência."""
import json
from collections import deque

from .db import Banco, agora, js, novo_id

TIPOS = {"ativo", "dominio", "ip", "servico", "aplicacao", "api", "identidade", "dependencia", "vulnerabilidade",
         "configuracao", "hipotese", "evidencia", "remediacao"}


class Grafo:
    def __init__(self, banco: Banco):
        self.banco = banco

    def no(self, projeto: str, tipo: str, chave: str, nome: str = "", **props) -> str:
        if tipo not in TIPOS:
            raise ValueError(f"Tipo de nó desconhecido: {tipo}")
        with self.banco.tx():
            n = self.banco.um("SELECT id,props FROM nos WHERE projeto=? AND tipo=? AND chave=?", projeto, tipo, chave)
            if n:
                novo = js({**json.loads(n["props"]), **{k: v for k, v in props.items() if v not in (None, "")}})
                if novo != n["props"]:
                    self.banco.exec("UPDATE nos SET props=?,atualizado=? WHERE id=?", novo, agora(), n["id"])
                return n["id"]
            nid, t = novo_id(), agora()
            self.banco.inserir("nos", id=nid, projeto=projeto, tipo=tipo, chave=chave[:500], nome=(nome or chave)[:300],
                               props=js({k: v for k, v in props.items() if v not in (None, "")}), criado=t, atualizado=t)
            return nid

    def ligar(self, projeto: str, de: str, para: str, relacao: str, origem: str, confianca: float, evidencia: str | None = None):
        with self.banco.tx():
            if self.banco.valor("SELECT count(*) FROM nos WHERE projeto=? AND id IN(?,?)", projeto, de, para) != (1 if de == para else 2):
                raise ValueError("Relação entre projetos diferentes não é permitida.")
            self.banco.exec(
                "INSERT INTO arestas VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(projeto,de,para,relacao,origem) DO UPDATE SET "
                "confianca=max(confianca,excluded.confianca),evidencia=coalesce(excluded.evidencia,evidencia)",
                novo_id(), projeto, de, para, relacao, origem, confianca, evidencia, agora())

    def completo(self, projeto: str, limite: int = 400) -> dict:
        nos = self.banco.todos("SELECT id,tipo,chave,nome,props FROM nos WHERE projeto=? ORDER BY atualizado DESC,rowid LIMIT ?", projeto, limite)
        ids = {n["id"] for n in nos}
        arestas = [a for a in self.banco.todos("SELECT * FROM arestas WHERE projeto=?", projeto) if a["de"] in ids and a["para"] in ids]
        return {"nos": [{**n, "props": json.loads(n["props"])} for n in nos], "arestas": arestas,
                "total_nos": self.banco.valor("SELECT count(*) FROM nos WHERE projeto=?", projeto)}

    def subgrafo(self, projeto: str, sementes: list[str], saltos: int = 2, maximo: int = 40) -> dict:
        """Vizinhança das sementes, pelas relações mais confiáveis primeiro, até o limite de nós."""
        vistos, fila, arestas = {}, deque((s, 0) for s in sementes), {}
        while fila and len(vistos) < maximo:
            nid, d = fila.popleft()
            if nid in vistos:
                continue
            n = self.banco.um("SELECT id,tipo,chave,nome,props FROM nos WHERE projeto=? AND id=?", projeto, nid)
            if not n:
                continue
            vistos[nid] = {**n, "props": json.loads(n["props"])}
            if d == saltos:
                continue
            for a in self.banco.todos("SELECT * FROM arestas WHERE projeto=? AND (de=? OR para=?) ORDER BY confianca DESC,rowid LIMIT ?", projeto, nid, nid, maximo):
                arestas[a["id"]] = a
                fila.append((a["para"] if a["de"] == nid else a["de"], d + 1))
        return {"nos": list(vistos.values()), "arestas": [a for a in arestas.values() if a["de"] in vistos and a["para"] in vistos]}

    @staticmethod
    def compacto(sub: dict) -> str:
        """Forma textual curta do subgrafo, para entrar no contexto do modelo."""
        nomes = {n["id"]: f"{n['tipo']}:{n['chave']}" for n in sub["nos"]}
        linhas = [f"{nomes[a['de']]} -{a['relacao']}({a['confianca']:.1f})-> {nomes[a['para']]}" for a in sub["arestas"]]
        ligados = {i for a in sub["arestas"] for i in (a["de"], a["para"])}
        return "\n".join(sorted(linhas) + sorted(nomes[n["id"]] for n in sub["nos"] if n["id"] not in ligados))
