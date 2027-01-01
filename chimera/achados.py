"""Ciclo de vida dos achados. A IA e as ferramentas sugerem; só uma pessoa valida."""
import hashlib
import json
import re

from .adaptadores import Achado
from .db import Banco, agora, js, novo_id
from .seguranca import Auditoria

PESO = {"critica": 9.5, "alta": 8.0, "media": 5.5, "baixa": 3.0, "info": 0.5}
ORDEM = "CASE severidade WHEN 'critica' THEN 0 WHEN 'alta' THEN 1 WHEN 'media' THEN 2 WHEN 'baixa' THEN 3 ELSE 4 END"
TRANSICOES = {
    "hipotese": {"suspeita", "validado", "falso_positivo"},
    "suspeita": {"validado", "falso_positivo", "hipotese"},
    "validado": {"corrigido", "falso_positivo", "suspeita"},
    "falso_positivo": {"suspeita"},
    "corrigido": {"suspeita"},
}


def ativo_de(a: Achado) -> str:
    return f"{a.alvo}:{a.porta}" if a.porta and not a.alvo.startswith("codigo:") else a.alvo


def impressao(a: Achado) -> str:
    """Mesma CVE no mesmo ativo é um achado só, venha de qual ferramenta vier."""
    if a.cve:
        corpo = [ativo_de(a), a.cve, a.local.split("@")[0] if a.tipo == "dependencia" else ""]
    else:
        # A linha do código muda a cada commit e a query string a cada teste: não entram.
        local = a.local.split("?")[0]
        corpo = [ativo_de(a), a.regra, re.sub(r":\d+$", "", local) if a.alvo.startswith("codigo:") else local]
    return hashlib.sha256(js(corpo).encode()).hexdigest()


class Achados:
    def __init__(self, banco: Banco, auditoria: Auditoria):
        self.banco, self.auditoria = banco, auditoria

    def registrar(self, projeto: str, a: Achado, evidencia: str | None, ferramenta: str, estado: str = "suspeita") -> tuple[str, bool]:
        fp, t = impressao(a), agora()
        with self.banco.tx():
            e = self.banco.um("SELECT * FROM achados WHERE projeto=? AND impressao=?", projeto, fp)
            if e:
                aid, novo = e["id"], False
                fontes = sorted(set(json.loads(e["fontes"])) | {ferramenta})
                sev = min(e["severidade"], a.severidade, key=lambda s: -PESO[s]) if e["estado"] in ("hipotese", "suspeita") else e["severidade"]
                self.banco.exec("UPDATE achados SET fontes=?,severidade=?,cwe=?,cvss=coalesce(cvss,?),remediacao=CASE remediacao WHEN '' THEN ? ELSE remediacao END,atualizado=? WHERE id=?",
                                js(fontes), sev, js(sorted(set(json.loads(e["cwe"])) | set(a.cwe))), a.cvss, a.remediacao, t, aid)
            else:
                aid, novo = novo_id(), True
                self.banco.inserir("achados", id=aid, projeto=projeto, impressao=fp, titulo=a.titulo or a.regra, descricao=a.descricao, severidade=a.severidade, estado=estado,
                                   ativo=ativo_de(a), regra=a.regra, cve=js(a.cve), cwe=js(a.cwe), cvss=a.cvss, prioridade=PESO[a.severidade], fontes=js([ferramenta]),
                                   remediacao=a.remediacao, criado=t, atualizado=t)
            if evidencia:
                self.banco.exec("INSERT OR IGNORE INTO achado_evidencia VALUES(?,?,?)", aid, evidencia, a.trecho or a.local)
        return aid, novo

    def mudar(self, projeto: str, aid: str, estado: str, justificativa: str, usuario: dict):
        with self.banco.tx():
            a = self.banco.um("SELECT * FROM achados WHERE id=? AND projeto=?", aid, projeto)
            if not a:
                raise KeyError("Achado inexistente neste projeto.")
            if estado not in TRANSICOES[a["estado"]]:
                raise ValueError("Mudança de estado não permitida.")
            justificativa = (justificativa or "").strip()
            if len(justificativa) < 10:
                raise ValueError("Escreva a justificativa (mínimo de 10 caracteres).")
            if estado == "corrigido" and self.banco.valor("SELECT resultado FROM retestes WHERE achado=? ORDER BY criado DESC LIMIT 1", aid) != "nao_reproduzido":
                raise ValueError("Para marcar como corrigido, o último reteste precisa não reproduzir o achado.")
            self.banco.exec("UPDATE achados SET estado=?,justificativa=?,validado_por=CASE WHEN ?='validado' THEN ? ELSE validado_por END,atualizado=? WHERE id=?",
                            estado, justificativa, estado, usuario["login"], agora(), aid)
            self.auditoria.registrar(usuario["login"], "achado.estado", {"id": aid, "de": a["estado"], "para": estado, "justificativa": justificativa[:500]}, projeto)


def publico(a: dict) -> dict:
    return {**a, **{k: json.loads(a[k]) for k in ("cve", "cwe", "fontes", "critica")}}
