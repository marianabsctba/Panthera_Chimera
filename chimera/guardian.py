"""Scope Guardian: decide o que pode sair para a rede. Não conhece nem consulta nenhum modelo de IA.

Tudo é negado por padrão. Uma ação só passa com projeto ativo, autorização vigente, janela aberta,
destino no escopo, IP resolvido permitido, limites respeitados e, se for intrusiva, aprovação de uma pessoa.
"""
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .db import Banco, agora, js, novo_id
from .seguranca import Auditoria, pode

# acao -> exige aprovação humana
ACOES = {
    "http.observar": False,
    "http.descobrir": False,
    "http.reflexo": True,
    "rede.portas": True,
    "tool.nuclei": True,
    "proxy.sessao": True,
    "proxy.conexao": False,
}
# Metadados de nuvem e faixas que nunca são alvo legítimo, mesmo que alguém as coloque no escopo.
PROIBIDAS = [ipaddress.ip_network(r) for r in (
    "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "fe80::/10", "ff00::/8", "fd00:ec2::/32")]
_NOME = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
APROVACAO_S = 3600


class Bloqueado(Exception):
    pass


@dataclass
class Decisao:
    permitido: bool
    motivo: str
    ips: list = field(default_factory=list)


def ip_de(texto: str):
    try:
        ip = ipaddress.ip_address(texto.strip("[]"))
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def normalizar_host(texto: str) -> str:
    t = (texto or "").strip().lower().rstrip(".")
    ip = ip_de(t)
    if ip:
        return str(ip)
    try:
        t = t.encode("idna").decode()
    except UnicodeError:
        raise ValueError("Nome de host inválido.") from None
    # 2130706433, 0x7f.1 e 127.1 viram IP em alguns resolvedores: recusados em vez de interpretados.
    if not _NOME.match(t) or re.fullmatch(r"(0x[0-9a-f]+|\d+)", t.rsplit(".", 1)[-1]):
        raise ValueError("Nome de host inválido.")
    return t


def ler_portas(texto: str) -> list[tuple[int, int]]:
    faixas = []
    for parte in filter(None, (p.strip() for p in (texto or "").split(","))):
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", parte)
        if not m:
            raise ValueError(f"Porta inválida: {parte}")
        a, b = int(m[1]), int(m[2] or m[1])
        if not 1 <= a <= b <= 65535:
            raise ValueError(f"Porta inválida: {parte}")
        faixas.append((a, b))
    return faixas


def normalizar_regra(tipo: str, valor: str) -> str:
    if tipo == "cidr":
        rede = ipaddress.ip_network(valor.strip(), strict=False)
        if rede.prefixlen < (8 if rede.version == 4 else 32):
            raise ValueError("Faixa ampla demais para um escopo.")
        return str(rede)
    if tipo == "curinga":
        base = normalizar_host(valor.strip().removeprefix("*."))
        if ip_de(base) or "." not in base:
            raise ValueError("O curinga precisa de um domínio, como *.exemplo.com.")
        return base
    if tipo == "host":
        return normalizar_host(valor)
    raise ValueError("Tipo de escopo desconhecido.")


def _data(texto: str) -> datetime:
    d = datetime.fromisoformat(texto)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def impressao(projeto: str, acao: str, parametros: dict) -> str:
    return hashlib.sha256(js([projeto, acao, parametros]).encode()).hexdigest()


def _resolver(host: str, porta: int) -> list[str]:
    return list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(host, porta, type=socket.SOCK_STREAM)))


class Guardian:
    def __init__(self, banco: Banco, auditoria: Auditoria, resolver=_resolver, portas_proprias=()):
        self.banco, self.auditoria, self.resolver = banco, auditoria, resolver
        self.portas_proprias = set(portas_proprias)

    # Kill switch
    def parado(self, projeto: str) -> str | None:
        if self.banco.ajuste("parada_global", "0") == "1":
            return "parada global acionada"
        v = self.banco.valor("SELECT parado FROM projetos WHERE id=?", projeto)
        if v is None:
            return "projeto inexistente"
        return "parada do projeto acionada" if v else None

    def parar(self, ligado: bool, ator: str, projeto: str | None = None):
        with self.banco.tx():
            if projeto:
                self.banco.exec("UPDATE projetos SET parado=? WHERE id=?", int(ligado), projeto)
            else:
                self.banco.ajustar("parada_global", "1" if ligado else "0")
            if ligado:
                self.banco.exec("DELETE FROM tokens_saida WHERE ? IS NULL OR projeto=?", projeto, projeto)
                self.banco.exec("UPDATE aprovacoes SET situacao='negada' WHERE situacao IN('pendente','aprovada') AND (? IS NULL OR projeto=?)", projeto, projeto)
                self.banco.exec("UPDATE campanhas SET situacao='revogada' WHERE situacao='ativa' AND (? IS NULL OR projeto=?)", projeto, projeto)
            self.auditoria.registrar(ator, "parada.ligada" if ligado else "parada.desligada", {}, projeto)

    # Escopo
    def _regras(self, projeto):
        return self.banco.todos("SELECT * FROM escopo WHERE projeto=?", projeto)

    @staticmethod
    def _casa(regra: dict, host: str, porta: int | None) -> bool:
        ip = ip_de(host)
        if regra["tipo"] == "cidr":
            rede = ipaddress.ip_network(regra["valor"])
            ok = ip is not None and ip.version == rede.version and ip in rede
        elif regra["tipo"] == "curinga":
            ok = ip is None and host.endswith("." + regra["valor"])
        else:
            ok = host == regra["valor"]
        if ok and porta is not None and regra["portas"]:
            ok = any(a <= porta <= b for a, b in ler_portas(regra["portas"]))
        return ok

    def no_escopo(self, projeto: str, host: str, porta: int | None = None, regras=None) -> bool:
        """Só a lista de escopo, sem rede. Serve também para filtrar o que é importado."""
        try:
            host = normalizar_host(host)
        except ValueError:
            return False
        regras = self._regras(projeto) if regras is None else regras
        # A exclusão sem porta vale para tudo; com porta, só para ela.
        if any(r["efeito"] == "excluir" and self._casa(r, host, porta) and not (porta is None and r["portas"]) for r in regras):
            return False
        return any(r["efeito"] == "incluir" and self._casa(r, host, porta) for r in regras)

    def vigencia(self, projeto: str) -> str | None:
        p = self.banco.um("SELECT situacao FROM projetos WHERE id=?", projeto)
        if not p:
            return "projeto inexistente"
        if p["situacao"] != "ativo":
            return "projeto não está ativo"
        t = datetime.now(timezone.utc)
        aut = self.banco.todos("SELECT inicio,fim FROM autorizacoes WHERE projeto=? AND revogada=0", projeto)
        if not any(_data(a["inicio"]) <= t <= _data(a["fim"]) for a in aut):
            return "sem autorização vigente"
        jan = self.banco.todos("SELECT inicio,fim FROM janelas WHERE projeto=?", projeto)
        if jan and not any(_data(j["inicio"]) <= t <= _data(j["fim"]) for j in jan):
            return "fora da janela de avaliação"
        return None

    def _avaliar(self, projeto, acao, host, porta) -> Decisao:
        if acao not in ACOES:
            return Decisao(False, "ação desconhecida")
        motivo = self.parado(projeto) or self.vigencia(projeto)
        if motivo:
            return Decisao(False, motivo)
        try:
            host = normalizar_host(host)
        except ValueError:
            return Decisao(False, "destino inválido")
        if not isinstance(porta, int) or not 1 <= porta <= 65535:
            return Decisao(False, "porta inválida")
        regras = self._regras(projeto)
        if not self.no_escopo(projeto, host, porta, regras):
            return Decisao(False, "destino fora do escopo")
        try:
            ips = [host] if ip_de(host) else self.resolver(host, porta)
        except OSError:
            return Decisao(False, "nome não resolve")
        if not ips:
            return Decisao(False, "nome não resolve")
        for texto in ips:
            ip = ip_de(texto.split("%")[0])
            if ip is None or any(ip.version == r.version and ip in r for r in PROIBIDAS):
                return Decisao(False, "endereço resolvido é proibido")
            if any(r["efeito"] == "excluir" and self._casa(r, str(ip), porta) for r in regras):
                return Decisao(False, "endereço resolvido está excluído do escopo")
            # Nome público que aponta para rede interna (DNS rebinding) só passa com o IP autorizado.
            if not ip.is_global and not any(r["efeito"] == "incluir" and self._casa(r, str(ip), porta) for r in regras):
                return Decisao(False, "nome aponta para endereço interno fora do escopo")
            if ip.is_loopback and porta in self.portas_proprias:
                return Decisao(False, "a própria plataforma não pode ser alvo")
        roe = json.loads(self.banco.valor("SELECT roe FROM projetos WHERE id=?", projeto))
        total = self.banco.valor("SELECT count(*) FROM decisoes WHERE projeto=? AND permitido=1", projeto)
        if total >= int(roe.get("max_conexoes", 5000)):
            return Decisao(False, "limite de conexões do projeto atingido")
        corte = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(timespec="milliseconds")
        recentes = self.banco.valor("SELECT count(*) FROM decisoes WHERE projeto=? AND permitido=1 AND criado>?", projeto, corte)
        if recentes >= int(roe.get("max_por_segundo", 10)):
            return Decisao(False, "limite por segundo atingido")
        return Decisao(True, "autorizado", ips)

    def decidir(self, projeto: str, acao: str, host: str, porta: int, ator: str) -> Decisao:
        """Decide e registra. Quem chama conecta somente nos IPs devolvidos, sem resolver de novo."""
        with self.banco.tx():
            d = self._avaliar(projeto, acao, host, porta)
            self.banco.inserir("decisoes", id=novo_id(), projeto=projeto, acao=acao, destino=f"{host}:{porta}"[:300],
                               permitido=int(d.permitido), motivo=d.motivo, ator=ator, criado=agora())
            if not d.permitido:
                self.auditoria.registrar(ator, "guardian.bloqueio", {"acao": acao, "destino": f"{host}:{porta}"[:300], "motivo": d.motivo}, projeto)
        return d

    # Aprovações
    def pedir(self, projeto: str, acao: str, parametros: dict, justificativa: str, ator: str) -> str:
        if not ACOES.get(acao):
            raise ValueError("Esta ação não usa aprovação.")
        if len(justificativa.strip()) < 10:
            raise ValueError("Explique o motivo do teste (mínimo de 10 caracteres).")
        aid = novo_id()
        with self.banco.tx():
            self.banco.inserir("aprovacoes", id=aid, projeto=projeto, acao=acao, parametros=js(parametros),
                               impressao=impressao(projeto, acao, parametros), justificativa=justificativa.strip(),
                               pedido_por=ator, criado=agora())
            self.auditoria.registrar(ator, "aprovacao.pedida", {"id": aid, "acao": acao, "parametros": parametros}, projeto)
        return aid

    def decidir_aprovacao(self, aprovacao: str, projeto: str, aprovar: bool, usuario: dict):
        if not pode(usuario["papel"], "aprovar"):
            raise Bloqueado("Seu papel não permite aprovar.")
        with self.banco.tx():
            n = self.banco.exec("UPDATE aprovacoes SET situacao=?,decidido_por=?,decidido=?,expira=? WHERE id=? AND projeto=? AND situacao='pendente'",
                                "aprovada" if aprovar else "negada", usuario["login"], agora(), time.time() + APROVACAO_S, aprovacao, projeto)
            if not n:
                raise Bloqueado("Pedido inexistente ou já decidido.")
            self.auditoria.registrar(usuario["login"], "aprovacao.aprovada" if aprovar else "aprovacao.negada", {"id": aprovacao}, projeto)

    def consumir(self, projeto: str, acao: str, parametros: dict, aprovacao: str | None, ator: str):
        """Aceita aprovação exata de uso único ou campanha aprovada e limitada."""
        if acao not in ACOES:
            raise Bloqueado("ação desconhecida")
        if not ACOES[acao]:
            return
        with self.banco.tx():
            n = self.banco.exec("UPDATE aprovacoes SET situacao='usada' WHERE id=? AND projeto=? AND impressao=? AND situacao='aprovada' AND expira>?",
                                aprovacao or "", projeto, impressao(projeto, acao, parametros), time.time())
            campanha = False
            if not n and aprovacao and not (self.parado(projeto) or self.vigencia(projeto)):
                c = self.banco.um("SELECT acoes FROM campanhas WHERE id=? AND projeto=? AND situacao='ativa' AND expira>?", aprovacao, projeto, time.time())
                if c and acao in json.loads(c["acoes"]):
                    campanha = bool(self.banco.exec("UPDATE campanhas SET usadas=usadas+1 WHERE id=? AND projeto=? AND situacao='ativa' AND expira>? AND usadas<limite",
                                                    aprovacao, projeto, time.time()))
            self.auditoria.registrar(ator, "campanha.usada" if campanha else "aprovacao.usada" if n else "guardian.bloqueio",
                                     {"id": aprovacao, "acao": acao, "motivo": "" if n or campanha else "sem autorização válida"}, projeto)
        if not (n or campanha):
            raise Bloqueado("Teste intrusivo sem aprovação válida.")

    def criar_campanha(self, projeto: str, acoes: list[str], minutos: int, limite: int, usuario: dict) -> str:
        if not pode(usuario["papel"], "aprovar"):
            raise Bloqueado("Seu papel não permite aprovar campanhas.")
        if self.parado(projeto) or self.vigencia(projeto):
            raise Bloqueado("Projeto parado ou sem autorização vigente.")
        permitidas = {"http.reflexo", "rede.portas", "tool.nuclei", "proxy.sessao"}
        if not acoes or set(acoes) - permitidas or len(acoes) != len(set(acoes)):
            raise ValueError("Escolha apenas verificações nativas intrusivas.")
        if not 1 <= minutos <= 480 or not 1 <= limite <= 500:
            raise ValueError("A campanha dura de 1 a 480 minutos e permite de 1 a 500 ações.")
        cid = novo_id()
        with self.banco.tx():
            self.banco.inserir("campanhas", id=cid, projeto=projeto, acoes=js(acoes), limite=limite,
                               expira=time.time() + minutos * 60, criada_por=usuario["login"], criado=agora())
            self.auditoria.registrar(usuario["login"], "campanha.criada", {"id": cid, "acoes": acoes, "minutos": minutos, "limite": limite}, projeto)
        return cid

    def revogar_campanha(self, projeto: str, campanha: str, usuario: dict):
        if not pode(usuario["papel"], "aprovar"):
            raise Bloqueado("Seu papel não permite revogar campanhas.")
        with self.banco.tx():
            if not self.banco.exec("UPDATE campanhas SET situacao='revogada' WHERE id=? AND projeto=? AND situacao='ativa'", campanha, projeto):
                raise Bloqueado("Campanha inexistente ou já revogada.")
            self.banco.exec("DELETE FROM tokens_saida WHERE campanha=? AND projeto=?", campanha, projeto)
            self.auditoria.registrar(usuario["login"], "campanha.revogada", {"id": campanha}, projeto)

    # Sessões do proxy de saída
    def emitir_token(self, projeto: str, parametros: dict, aprovacao: str, ator: str) -> dict:
        minutos = int(parametros.get("minutos", 0))
        if not 1 <= minutos <= 480:
            raise ValueError("A sessão do proxy dura de 1 a 480 minutos.")
        motivo = self.parado(projeto) or self.vigencia(projeto)
        if motivo:
            raise Bloqueado(motivo)
        token = secrets.token_urlsafe(32)
        with self.banco.tx():
            self.consumir(projeto, "proxy.sessao", parametros, aprovacao, ator)
            campanha = self.banco.valor("SELECT id FROM campanhas WHERE id=? AND projeto=?", aprovacao, projeto)
            self.banco.inserir("tokens_saida", id=hashlib.sha256(token.encode()).hexdigest(), projeto=projeto, usuario=ator,
                               aprovacao=None if campanha else aprovacao, campanha=campanha, expira=time.time() + minutos * 60)
        return {"usuario": "chimera", "token": token, "minutos": minutos}

    def token_valido(self, token: str) -> dict | None:
        h = hashlib.sha256(token.encode()).hexdigest()
        t = self.banco.um("SELECT * FROM tokens_saida WHERE id=? AND expira>?", h, time.time())
        if not t or not hmac.compare_digest(t["id"], h):
            return None
        if t["campanha"] and not self.banco.valor("SELECT 1 FROM campanhas WHERE id=? AND projeto=? AND situacao='ativa' AND expira>?", t["campanha"], t["projeto"], time.time()):
            return None
        return t
