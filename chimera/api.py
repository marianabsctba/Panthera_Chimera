"""API HTTP. Toda rota declara a permissão exigida, e as de projeto conferem a participação do usuário."""
import json
import os
import shutil
import sqlite3
import subprocess  # nosec B404
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

import psutil
from fastapi import Body, Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__, relatorio
from .achados import ORDEM, publico
from .adaptadores import SEVERIDADES, Achado, Invalido
from .adaptadores.ferramentas import ADAPTADORES, base_cve
from .agentes import AGENTES
from .config import Config, carregar
from .db import agora, js, novo_id
from .evidencias import Violada
from .evidencias import publico as ev_publica
from .guardian import ACOES, Bloqueado, normalizar_host
from .nucleo import Nucleo
from .seguranca import PERMISSOES, Limitador, Negado, pode

WEB = Path(__file__).resolve().parent.parent / "web" / "dist"
Curto = Annotated[str, Field(min_length=1, max_length=200)]
Longo = Annotated[str, Field(max_length=4000)]


class M(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Inicial(M):
    codigo: str
    login: Curto
    nome: Curto
    senha: str = Field(max_length=200)


class Entrada(M):
    login: Curto
    senha: str = Field(max_length=200)
    codigo: str = Field("", max_length=10)


class NovoUsuario(M):
    login: Curto
    nome: Curto
    senha: str = Field(max_length=200)
    papel: Literal["admin", "lider", "pentester", "leitor"]


class NovoCliente(M):
    nome: Curto
    contato: str = Field("", max_length=200)


class NovoProjeto(M):
    cliente: str
    nome: Curto


class Roe(M):
    max_por_segundo: int = Field(10, ge=1, le=200)
    max_conexoes: int = Field(5000, ge=1, le=1_000_000)
    regras: Longo = ""
    contato_emergencia: str = Field("", max_length=200)


class Marca(M):
    empresa: str = Field("", max_length=120)
    cor: str = Field("#b0126f", pattern="^#[0-9a-fA-F]{6}$")
    rodape: str = Field("", max_length=300)


class MudaProjeto(M):
    nome: Curto | None = None
    situacao: Literal["rascunho", "ativo", "encerrado"] | None = None
    ia_externa: bool | None = None
    orcamento_tokens: int | None = Field(None, ge=0, le=1_000_000_000)
    retencao_dias: int | None = Field(None, ge=1, le=3650)
    roe: Roe | None = None
    marca: Marca | None = None


class NovaAutorizacao(M):
    responsavel: Curto
    referencia: Curto
    inicio: str
    fim: str
    evidencia: str | None = None


class NovoEscopo(M):
    efeito: Literal["incluir", "excluir"] = "incluir"
    tipo: Literal["host", "curinga", "cidr"]
    valor: Curto
    portas: str = Field("", max_length=300)


class Janela(M):
    inicio: str
    fim: str


class Parar(M):
    ligado: bool


class Acao(M):
    acao: str
    parametros: dict
    aprovacao: str | None = None


class Pedir(M):
    acao: str
    parametros: dict
    justificativa: Longo


class Decidir(M):
    aprovar: bool


class Campanha(M):
    acoes: list[Literal["http.reflexo", "rede.portas", "tool.nuclei", "proxy.sessao"]]
    minutos: int = 60
    limite: int = 50


class Autonomo(M):
    campanha: str | None = None


class Missao(M):
    objetivo: Longo
    campanha: str | None = None
    limite: int = 50


class Estado(M):
    estado: Literal["hipotese", "suspeita", "validado", "falso_positivo", "corrigido"]
    justificativa: Longo


class NovoAchado(M):
    titulo: Curto
    descricao: Longo
    severidade: Literal["critica", "alta", "media", "baixa", "info"]
    alvo: Curto
    porta: int | None = Field(None, ge=1, le=65535)
    local: str = Field("", max_length=500)
    cwe: list[Annotated[str, Field(pattern=r"^CWE-\d{1,5}$")]] = Field(default_factory=list, max_length=10)
    cve: list[Annotated[str, Field(pattern=r"^CVE-\d{4}-\d{4,7}$")]] = Field(default_factory=list, max_length=10)
    remediacao: str = Field("", max_length=1500)
    evidencia: str | None = None
    estado: Literal["hipotese", "suspeita"] = "suspeita"


class Reteste(M):
    evidencia: str | None = None
    aprovacao: str | None = None


class NovoRelatorio(M):
    tipo: Literal["tecnico", "executivo"]
    idioma: Literal["pt", "en"] = "pt"
    resumo_ia: bool = False


class NovoProvedor(M):
    nome: Curto
    tipo: Literal["ollama", "openai", "anthropic"]
    url: Curto
    segredo: str = Field("", max_length=500)
    local: bool


class NovoModelo(M):
    provedor: str
    modelo: Curto
    nivel: int = Field(ge=1, le=3)
    contexto: int = Field(8192, ge=1024, le=2_000_000)
    preco_entrada: float = Field(0, ge=0)
    preco_saida: float = Field(0, ge=0)


class Ajustes(M):
    exigir_mfa: bool | None = None
    embedding_modelo: str | None = Field(None, max_length=100)
    embedding_provedor: str | None = None


def criar_app(cfg: Config | None = None, nucleo: Nucleo | None = None, trabalhadores: int = 2) -> FastAPI:
    n = nucleo or Nucleo(cfg or carregar())
    b = n.banco
    limite_geral = Limitador(600, 60)

    @asynccontextmanager
    async def vida(_):
        if n.codigo_inicial:
            print(f"\n  Primeiro acesso. Código: {n.codigo_inicial}\n", flush=True)
        if trabalhadores:
            n.cofre.expurgar()
            n.fila.iniciar(trabalhadores)
        yield
        n.fila.encerrar()

    app = FastAPI(title="Panthera Chimera", version=__version__, lifespan=vida, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=os.environ.get("CHIMERA_HOSTS", "localhost,127.0.0.1").split(","))

    @app.middleware("http")
    async def proteger(req: Request, seguir):
        if req.url.path.startswith("/api/"):
            if not limite_geral.permitir(req.client.host if req.client else ""):
                return JSONResponse({"detail": "Muitas requisições."}, 429)
            maximo = n.cfg.limite_upload if "/importar" in req.url.path or req.url.path.endswith("/base-cve") or req.url.path.endswith("/anexar") else 256 * 1024
            if req.method in ("POST", "PATCH", "DELETE"):
                tam = req.headers.get("content-length")
                if req.headers.get("transfer-encoding") or not (tam or "0").isdigit():
                    return JSONResponse({"detail": "Informe o tamanho do envio."}, 411)
                if int(tam or 0) > maximo + 4096:
                    return JSONResponse({"detail": "Arquivo grande demais."}, 413)
        r = await seguir(req)
        r.headers.setdefault("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        if req.url.path.startswith("/api/"):
            r.headers["Cache-Control"] = "no-store"
        if n.cfg.cookie_seguro:
            r.headers["Strict-Transport-Security"] = "max-age=31536000"
        return r

    def trocar(codigo):
        async def f(_, e):
            texto = e.args[0] if e.args and isinstance(e.args[0], str) else "Pedido inválido."
            return JSONResponse({"detail": texto[:1].upper() + texto[1:]}, codigo)
        return f
    for tipo, cod in ((Negado, 401), (Bloqueado, 403), (Invalido, 422), (ValueError, 422), (KeyError, 404), (Violada, 409)):
        app.add_exception_handler(tipo, trocar(cod))

    async def conflito(_, e):
        return JSONResponse({"detail": "Registro repetido ou ligado a outro."}, 409)
    app.add_exception_handler(sqlite3.IntegrityError, conflito)

    async def rede(_, e):
        return JSONResponse({"detail": "O destino não respondeu."}, 502)
    app.add_exception_handler(OSError, rede)

    def usuario(req: Request) -> dict:
        u = n.contas.sessao(req.cookies.get("chimera", ""))
        if not u:
            raise HTTPException(401, "Entre na sua conta.")
        if req.method not in ("GET", "HEAD") and req.headers.get("x-csrf", "") != u["csrf"]:
            raise HTTPException(403, "Sessão sem confirmação. Recarregue a página.")
        return u

    def exigir(permissao: str):
        def f(u: Annotated[dict, Depends(usuario)]) -> dict:
            if b.ajuste("exigir_mfa", "0") == "1" and not u["mfa"]:
                raise HTTPException(403, "Ative o MFA na sua conta para continuar.")
            if not pode(u["papel"], permissao):
                raise HTTPException(403, "Seu papel não permite esta ação.")
            return u
        return Depends(f)

    def no_projeto(permissao: str):
        def f(pid: str, u: Annotated[dict, exigir(permissao)]) -> dict:
            membro = b.valor("SELECT 1 FROM membros WHERE projeto=? AND usuario=?", pid, u["id"])
            if not b.valor("SELECT 1 FROM projetos WHERE id=?", pid) or not (membro or u["papel"] == "admin"):
                raise HTTPException(404, "Projeto inexistente.")  # não revela projeto de outro cliente
            return u
        return Depends(f)

    def meus(u) -> list[str]:
        if u["papel"] == "admin":
            return [p["id"] for p in b.todos("SELECT id FROM projetos")]
        return [p["projeto"] for p in b.todos("SELECT projeto FROM membros WHERE usuario=?", u["id"])]

    Ler, Administrar = exigir("ler"), exigir("administrar")
    PLer, PEscopo = no_projeto("ler"), no_projeto("escopo")

    # Conta
    @app.get("/api/estado")
    def estado():
        return {"versao": __version__, "primeiro_acesso": n.codigo_inicial is not None}

    @app.post("/api/primeiro-acesso")
    def primeiro(d: Inicial, req: Request):
        import hmac
        if not n.codigo_inicial or not n.contas.tentativas.permitir("inicial") or not hmac.compare_digest(d.codigo.encode(), n.codigo_inicial.encode()):
            raise Negado("Código inválido.")
        n.contas.criar(d.login, d.nome, d.senha, "admin")
        n.codigo_inicial = None
        return {"ok": True}

    @app.post("/api/entrar")
    def entrar(d: Entrada, req: Request, resp: Response):
        token, x = n.contas.entrar(d.login, d.senha, d.codigo, req.client.host if req.client else "")
        resp.set_cookie("chimera", token, max_age=8 * 3600, httponly=True, samesite="strict", secure=n.cfg.cookie_seguro, path="/")
        return x

    @app.post("/api/sair")
    def sair(u: Annotated[dict, Depends(usuario)], resp: Response):
        n.contas.sair(u["sessao"])
        resp.delete_cookie("chimera", path="/")
        return {"ok": True}

    @app.get("/api/eu")
    def eu(u: Annotated[dict, Depends(usuario)]):
        return {k: u[k] for k in ("id", "login", "nome", "papel", "mfa", "csrf")} | {"permissoes": sorted(PERMISSOES[u["papel"]]), "exigir_mfa": b.ajuste("exigir_mfa", "0") == "1"}

    @app.post("/api/mfa/iniciar")
    def mfa1(u: Annotated[dict, Depends(usuario)]):
        s = n.contas.iniciar_mfa(u)
        return {"segredo": s, "uri": f"otpauth://totp/Panthera%20Chimera:{u['login']}?secret={s}&issuer=Panthera%20Chimera"}

    @app.post("/api/mfa/confirmar")
    def mfa2(u: Annotated[dict, Depends(usuario)], codigo: Annotated[str, Body(embed=True, max_length=10)]):
        n.contas.confirmar_mfa(u, codigo)
        return {"ok": True}

    @app.get("/api/usuarios")
    def usuarios(u: Annotated[dict, exigir("escopo")]):
        return b.todos("SELECT id,login,nome,papel,mfa,ativo,criado FROM usuarios ORDER BY nome")

    @app.post("/api/usuarios")
    def novo_usuario(d: NovoUsuario, u: Annotated[dict, Administrar]):
        return {"id": n.contas.criar(d.login, d.nome, d.senha, d.papel, u["login"])}

    @app.post("/api/usuarios/{uid}/ativo")
    def ativar(uid: str, ativo: Annotated[bool, Body(embed=True)], u: Annotated[dict, Administrar]):
        if uid == u["id"]:
            raise ValueError("Você não pode desativar a própria conta.")
        with b.tx():
            b.exec("UPDATE usuarios SET ativo=? WHERE id=?", int(ativo), uid)
            b.exec("DELETE FROM sessoes WHERE usuario=?", uid)
            n.auditoria.registrar(u["login"], "usuario.ativo", {"id": uid, "ativo": ativo})
        return {"ok": True}

    # Clientes e projetos
    @app.get("/api/clientes")
    def clientes(u: Annotated[dict, Ler]):
        if u["papel"] == "admin":
            return b.todos("SELECT * FROM clientes ORDER BY nome")
        return b.todos("SELECT DISTINCT c.* FROM clientes c JOIN projetos p ON p.cliente=c.id JOIN membros m ON m.projeto=p.id WHERE m.usuario=? ORDER BY c.nome", u["id"])

    @app.post("/api/clientes")
    def novo_cliente(d: NovoCliente, u: Annotated[dict, exigir("escopo")]):
        cid = novo_id()
        with b.tx():
            b.inserir("clientes", id=cid, nome=d.nome, contato=d.contato, criado=agora())
            n.auditoria.registrar(u["login"], "cliente.criado", {"id": cid})
        return {"id": cid}

    COLUNAS = "p.id,p.cliente,p.nome,p.situacao,p.parado,p.criado,p.ia_externa,p.orcamento_tokens,p.retencao_dias,c.nome cliente_nome"

    @app.get("/api/projetos")
    def projetos(u: Annotated[dict, Ler]):
        ids = set(meus(u))
        saida = []
        for p in b.todos(f"SELECT {COLUNAS} FROM projetos p JOIN clientes c ON c.id=p.cliente ORDER BY p.criado DESC"):  # nosec B608
            if p["id"] in ids:
                p["achados"] = {r["estado"]: r["n"] for r in b.todos("SELECT estado,count(*) n FROM achados WHERE projeto=? GROUP BY estado", p["id"])}
                p["graves"] = b.valor("SELECT count(*) FROM achados WHERE projeto=? AND estado='validado' AND severidade IN('critica','alta')", p["id"])
                p["aprovacoes"] = b.valor("SELECT count(*) FROM aprovacoes WHERE projeto=? AND situacao='pendente'", p["id"])
                p["vigencia"] = n.guardian.vigencia(p["id"])
                saida.append(p)
        return saida

    @app.post("/api/projetos")
    def novo_projeto(d: NovoProjeto, u: Annotated[dict, exigir("escopo")]):
        if not b.valor("SELECT 1 FROM clientes WHERE id=?", d.cliente):
            raise KeyError("Cliente inexistente.")
        return {"id": n.criar_projeto(d.cliente, d.nome, u)}

    @app.get("/api/projetos/{pid}")
    def projeto(pid: str, u: Annotated[dict, PLer]):
        p = b.um(f"SELECT {COLUNAS},p.roe,p.marca FROM projetos p JOIN clientes c ON c.id=p.cliente WHERE p.id=?", pid)  # nosec B608
        p["roe"], p["marca"] = Roe(**json.loads(p["roe"])).model_dump(), Marca(**json.loads(p["marca"])).model_dump()
        p["vigencia"] = n.guardian.parado(pid) or n.guardian.vigencia(pid)
        p["autorizacoes"] = b.todos("SELECT * FROM autorizacoes WHERE projeto=? ORDER BY criado DESC", pid)
        p["escopo"] = b.todos("SELECT * FROM escopo WHERE projeto=? ORDER BY efeito DESC,valor", pid)
        p["janelas"] = b.todos("SELECT * FROM janelas WHERE projeto=? ORDER BY inicio", pid)
        p["membros"] = b.todos("SELECT u.id,u.nome,u.papel FROM membros m JOIN usuarios u ON u.id=m.usuario WHERE m.projeto=?", pid)
        p["tokens_usados"] = n.governor.gasto(pid)
        return p

    @app.patch("/api/projetos/{pid}")
    def mudar_projeto(pid: str, d: MudaProjeto, u: Annotated[dict, PEscopo]):
        v = d.model_dump(exclude_none=True)
        for k in ("roe", "marca"):
            if k in v:
                v[k] = js(v[k])
        if "ia_externa" in v:
            v["ia_externa"] = int(v["ia_externa"])
        with b.tx():
            for k, x in v.items():  # nomes vêm do modelo MudaProjeto, que recusa campo desconhecido
                b.exec(f"UPDATE projetos SET {k}=? WHERE id=?", x, pid)  # nosec B608
            n.auditoria.registrar(u["login"], "projeto.alterado", v, pid)
        return {"ok": True}

    @app.post("/api/projetos/{pid}/membros/{uid}")
    def por_membro(pid: str, uid: str, dentro: Annotated[bool, Body(embed=True)], u: Annotated[dict, PEscopo]):
        with b.tx():
            b.exec("INSERT OR IGNORE INTO membros VALUES(?,?)" if dentro else "DELETE FROM membros WHERE projeto=? AND usuario=?", pid, uid)
            n.auditoria.registrar(u["login"], "membro.alterado", {"usuario": uid, "dentro": dentro}, pid)
        return {"ok": True}

    @app.post("/api/projetos/{pid}/autorizacoes")
    def nova_aut(pid: str, d: NovaAutorizacao, u: Annotated[dict, PEscopo]):
        if d.evidencia and not b.valor("SELECT 1 FROM evidencias WHERE id=? AND projeto=?", d.evidencia, pid):
            raise KeyError("Evidência inexistente neste projeto.")
        return {"id": n.autorizar(pid, d.responsavel, d.referencia, d.inicio, d.fim, u["login"], d.evidencia)}

    @app.delete("/api/projetos/{pid}/autorizacoes/{aid}")
    def revogar(pid: str, aid: str, u: Annotated[dict, PEscopo]):
        with b.tx():
            b.exec("UPDATE autorizacoes SET revogada=1 WHERE id=? AND projeto=?", aid, pid)
            n.auditoria.registrar(u["login"], "autorizacao.revogada", {"id": aid}, pid)
        return {"ok": True}

    @app.post("/api/projetos/{pid}/escopo")
    def novo_escopo(pid: str, d: NovoEscopo, u: Annotated[dict, PEscopo]):
        return {"id": n.incluir_escopo(pid, d.efeito, d.tipo, d.valor, d.portas, u["login"])}

    @app.delete("/api/projetos/{pid}/escopo/{eid}")
    def tirar_escopo(pid: str, eid: str, u: Annotated[dict, PEscopo]):
        with b.tx():
            e = b.um("SELECT efeito,tipo,valor FROM escopo WHERE id=? AND projeto=?", eid, pid)
            b.exec("DELETE FROM escopo WHERE id=? AND projeto=?", eid, pid)
            n.auditoria.registrar(u["login"], "escopo.removido", e or {}, pid)
        return {"ok": True}

    @app.post("/api/projetos/{pid}/janelas")
    def nova_janela(pid: str, d: Janela, u: Annotated[dict, PEscopo]):
        from .guardian import _data
        if _data(d.inicio) >= _data(d.fim):
            raise ValueError("O fim da janela precisa ser depois do início.")
        with b.tx():
            b.inserir("janelas", id=novo_id(), projeto=pid, inicio=_data(d.inicio).isoformat(), fim=_data(d.fim).isoformat())
            n.auditoria.registrar(u["login"], "janela.incluida", d.model_dump(), pid)
        return {"ok": True}

    @app.delete("/api/projetos/{pid}/janelas/{jid}")
    def tirar_janela(pid: str, jid: str, u: Annotated[dict, PEscopo]):
        with b.tx():
            b.exec("DELETE FROM janelas WHERE id=? AND projeto=?", jid, pid)
            n.auditoria.registrar(u["login"], "janela.removida", {"id": jid}, pid)
        return {"ok": True}

    @app.post("/api/projetos/{pid}/parar")
    def parar(pid: str, d: Parar, u: Annotated[dict, no_projeto("parar")]):
        n.guardian.parar(d.ligado, u["login"], pid)
        return {"ok": True}

    @app.get("/api/parada")
    def parada(u: Annotated[dict, Ler]):
        return {"ligado": b.ajuste("parada_global", "0") == "1"}

    @app.post("/api/parada")
    def parar_tudo(d: Parar, u: Annotated[dict, exigir("parar")]):
        if not d.ligado and not pode(u["papel"], "administrar"):
            raise HTTPException(403, "Só o administrador religa a plataforma.")
        n.guardian.parar(d.ligado, u["login"])
        return {"ok": True}

    # Execução e aprovações
    @app.post("/api/projetos/{pid}/executar")
    def executar(pid: str, d: Acao, u: Annotated[dict, no_projeto("executar")]):
        if d.acao == "proxy.sessao":
            if set(d.parametros) != {"minutos", "ferramenta"}:
                raise ValueError("Informe a ferramenta e os minutos.")
            return n.guardian.emitir_token(pid, d.parametros, d.aprovacao or "", u["login"])
        return n.verificar(pid, d.acao, d.parametros, u["login"], d.aprovacao)

    @app.get("/api/projetos/{pid}/aprovacoes")
    def aprovacoes(pid: str, u: Annotated[dict, PLer]):
        return [{**a, "parametros": json.loads(a["parametros"])} for a in b.todos("SELECT * FROM aprovacoes WHERE projeto=? ORDER BY criado DESC LIMIT 200", pid)]

    @app.post("/api/projetos/{pid}/aprovacoes")
    def pedir(pid: str, d: Pedir, u: Annotated[dict, no_projeto("executar")]):
        from .verificacoes import VERIFICACOES, validar
        if d.acao not in VERIFICACOES and d.acao != "proxy.sessao":
            raise ValueError("Esta ação não admite pedido individual.")
        if d.acao in VERIFICACOES:
            validar(d.acao, d.parametros)
        return {"id": n.guardian.pedir(pid, d.acao, d.parametros, d.justificativa, u["login"])}

    @app.post("/api/projetos/{pid}/aprovacoes/{aid}")
    def decidir(pid: str, aid: str, d: Decidir, u: Annotated[dict, no_projeto("aprovar")]):
        n.guardian.decidir_aprovacao(aid, pid, d.aprovar, u)
        return {"ok": True}

    @app.get("/api/projetos/{pid}/campanhas")
    def campanhas(pid: str, u: Annotated[dict, PLer]):
        return [{**c, "acoes": json.loads(c["acoes"])} for c in b.todos(
            "SELECT * FROM campanhas WHERE projeto=? ORDER BY criado DESC LIMIT 100", pid)]

    @app.post("/api/projetos/{pid}/campanhas")
    def criar_campanha(pid: str, d: Campanha, u: Annotated[dict, no_projeto("aprovar")]):
        return {"id": n.guardian.criar_campanha(pid, d.acoes, d.minutos, d.limite, u)}

    @app.post("/api/projetos/{pid}/campanhas/{cid}/revogar")
    def revogar_campanha(pid: str, cid: str, u: Annotated[dict, no_projeto("aprovar")]):
        n.guardian.revogar_campanha(pid, cid, u)
        return {"ok": True}

    @app.get("/api/projetos/{pid}/decisoes")
    def decisoes(pid: str, u: Annotated[dict, PLer]):
        return b.todos("SELECT * FROM decisoes WHERE projeto=? ORDER BY criado DESC LIMIT 300", pid)

    # Evidências
    async def receber(arquivo: UploadFile) -> bytes:
        dado = await arquivo.read(n.cfg.limite_upload + 1)
        if not dado or len(dado) > n.cfg.limite_upload:
            raise ValueError("Arquivo vazio ou grande demais.")
        return dado

    @app.post("/api/projetos/{pid}/importar")
    async def importar(pid: str, u: Annotated[dict, no_projeto("importar")], ferramenta: Annotated[str, Form()], arquivo: Annotated[UploadFile, File()]):
        from starlette.concurrency import run_in_threadpool
        dado = await receber(arquivo)
        return await run_in_threadpool(n.importar, pid, ferramenta, dado, arquivo.filename or ferramenta, u["login"])

    @app.post("/api/projetos/{pid}/anexar")
    async def anexar(pid: str, u: Annotated[dict, no_projeto("importar")], arquivo: Annotated[UploadFile, File()], serie: Annotated[str | None, Form()] = None):
        from starlette.concurrency import run_in_threadpool
        dado = await receber(arquivo)
        e = await run_in_threadpool(lambda: n.cofre.guardar(pid, dado, arquivo.filename or "anexo", "pentester", "anexo", u["login"], {"ferramenta": "anexo"}, serie))
        return {"id": e["id"], "sha256": e["sha256"], "versao": e["versao"]}

    @app.get("/api/projetos/{pid}/evidencias")
    def evidencias(pid: str, u: Annotated[dict, PLer]):
        return [ev_publica(e) for e in b.todos("SELECT * FROM evidencias WHERE projeto=? ORDER BY criado DESC LIMIT 500", pid)]

    @app.post("/api/projetos/{pid}/evidencias/verificar")
    def verificar(pid: str, u: Annotated[dict, PLer]):
        return n.cofre.verificar(pid)

    @app.get("/api/projetos/{pid}/evidencias/{eid}")
    def ver_ev(pid: str, eid: str, u: Annotated[dict, PLer]):
        from .conteudo import limpar
        e, dado = n.cofre.ler(pid, eid)
        return {**ev_publica(e), "integra": True, "texto": limpar(dado[:200_000].decode("utf-8", "replace")), "cortado": len(dado) > 200_000,
                "achados": b.todos("SELECT a.id,a.titulo,a.severidade,a.estado FROM achado_evidencia ae JOIN achados a ON a.id=ae.achado WHERE ae.evidencia=? LIMIT 100", eid)}

    @app.get("/api/projetos/{pid}/evidencias/{eid}/arquivo")
    def baixar(pid: str, eid: str, u: Annotated[dict, PLer]):
        from urllib.parse import quote
        e, dado = n.cofre.ler(pid, eid)
        n.auditoria.registrar(u["login"], "evidencia.baixada", {"id": eid}, pid)
        # Sempre como anexo e em sandbox: o conteúdo veio de fora e não pode rodar nesta origem.
        return Response(dado, media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(e['nome'])}", "Content-Security-Policy": "sandbox"})

    # Achados
    @app.get("/api/projetos/{pid}/achados")
    def achados(pid: str, u: Annotated[dict, PLer], estado: str = "", severidade: str = ""):
        sql, v = "SELECT * FROM achados WHERE projeto=?", [pid]
        if estado:
            sql, v = sql + " AND estado=?", v + [estado]
        if severidade in SEVERIDADES:
            sql, v = sql + " AND severidade=?", v + [severidade]
        return [publico(a) for a in b.todos(sql + f" ORDER BY prioridade DESC,{ORDEM},titulo LIMIT 1000", *v)]

    @app.post("/api/projetos/{pid}/achados")
    def novo_achado(pid: str, d: NovoAchado, u: Annotated[dict, no_projeto("validar")]):
        alvo = d.alvo if d.alvo.startswith("codigo:") else normalizar_host(d.alvo)
        if not alvo.startswith("codigo:") and not n.guardian.no_escopo(pid, alvo, d.porta):
            raise Bloqueado("O ativo está fora do escopo.")
        if d.evidencia and not b.valor("SELECT 1 FROM evidencias WHERE id=? AND projeto=?", d.evidencia, pid):
            raise KeyError("Evidência inexistente neste projeto.")
        a = Achado("manual:" + d.titulo.lower(), d.titulo, d.severidade, alvo, d.local, d.porta, d.descricao, sorted(d.cve), sorted(d.cwe), None, d.remediacao)
        aid, novo = n.achados.registrar(pid, a, d.evidencia, "pentester", d.estado)
        n.auditoria.registrar(u["login"], "achado.criado", {"id": aid, "novo": novo}, pid)
        return {"id": aid, "novo": novo}

    def do_projeto(pid, aid):
        a = b.um("SELECT * FROM achados WHERE id=? AND projeto=?", aid, pid)
        if not a:
            raise KeyError("Achado inexistente neste projeto.")
        return a

    @app.get("/api/projetos/{pid}/achados/{aid}")
    def achado(pid: str, aid: str, u: Annotated[dict, PLer]):
        a = publico(do_projeto(pid, aid))
        a["evidencias"] = b.todos("SELECT e.id,e.nome,e.sha256,e.origem,e.criado,ae.trecho FROM achado_evidencia ae JOIN evidencias e ON e.id=ae.evidencia WHERE ae.achado=? ORDER BY e.criado DESC LIMIT 50", aid)
        a["retestes"] = b.todos("SELECT * FROM retestes WHERE achado=? ORDER BY criado DESC", aid)
        a["origem_nativa"] = n.origem_nativa(pid, aid)
        return a

    @app.post("/api/projetos/{pid}/achados/{aid}/estado")
    def mudar_estado(pid: str, aid: str, d: Estado, u: Annotated[dict, no_projeto("validar")]):
        n.achados.mudar(pid, aid, d.estado, d.justificativa, u)
        return {"ok": True}

    @app.post("/api/projetos/{pid}/achados/{aid}/evidencias/{eid}")
    def ligar_ev(pid: str, aid: str, eid: str, u: Annotated[dict, no_projeto("validar")]):
        do_projeto(pid, aid)
        if not b.valor("SELECT 1 FROM evidencias WHERE id=? AND projeto=?", eid, pid):
            raise KeyError("Evidência inexistente neste projeto.")
        with b.tx():
            b.exec("INSERT OR IGNORE INTO achado_evidencia VALUES(?,?,'')", aid, eid)
            n.auditoria.registrar(u["login"], "achado.evidencia", {"achado": aid, "evidencia": eid}, pid)
        return {"ok": True}

    @app.post("/api/projetos/{pid}/achados/{aid}/reteste")
    def reteste(pid: str, aid: str, d: Reteste, u: Annotated[dict, no_projeto("executar")]):
        return n.retestar(pid, aid, u["login"], d.evidencia, d.aprovacao)

    @app.get("/api/projetos/{pid}/retestes")
    def retestes(pid: str, u: Annotated[dict, PLer]):
        return b.todos("SELECT r.*,a.titulo,a.ativo,a.estado FROM retestes r JOIN achados a ON a.id=r.achado WHERE r.projeto=? ORDER BY r.criado DESC LIMIT 300", pid)

    # Conhecimento, agentes, relatórios
    @app.get("/api/projetos/{pid}/grafo")
    def grafo(pid: str, u: Annotated[dict, PLer], centro: str = ""):
        return n.grafo.subgrafo(pid, [centro], 2, 80) if centro else n.grafo.completo(pid)

    @app.get("/api/projetos/{pid}/ativos")
    def ativos(pid: str, u: Annotated[dict, PLer]):
        return [{**x, "props": json.loads(x["props"])} for x in b.todos(
            "SELECT n.id,n.tipo,n.chave,n.nome,n.props,n.criado,n.atualizado,(SELECT group_concat(DISTINCT origem) FROM arestas a WHERE a.de=n.id OR a.para=n.id) fontes "
            "FROM nos n WHERE n.projeto=? AND n.tipo IN('ip','dominio','servico','aplicacao','api','dependencia') ORDER BY n.tipo,n.chave LIMIT 2000", pid)]

    @app.get("/api/projetos/{pid}/tarefas")
    def tarefas(pid: str, u: Annotated[dict, PLer]):
        return [{**t, "saida": json.loads(t["saida"]) if t["saida"] else None} for t in b.todos(
            "SELECT id,agente,situacao,tentativas,erro,duracao,criado,saida FROM tarefas WHERE projeto=? ORDER BY criado DESC LIMIT 200", pid)]

    @app.get("/api/agentes")
    def agentes(u: Annotated[dict, Ler]):
        return [{"nome": c.nome, "descricao": c.descricao, "permissoes": sorted(c.permissoes), "publica": sorted(c.publica), "orcamento": c.orcamento, "limite_s": c.limite_s,
                 "nivel": c.nivel, "concluido": c.concluido} for c in (a.contrato for a in AGENTES.values())]

    @app.post("/api/projetos/{pid}/planejar")
    def planejar(pid: str, u: Annotated[dict, no_projeto("executar")]):
        rev = b.valor("SELECT count(*)||':'||coalesce(max(atualizado),'') FROM nos WHERE projeto=?", pid) + ":" + str(b.valor("SELECT count(*) FROM escopo WHERE projeto=?", pid))
        return {"tarefa": n.fila.enfileirar(pid, "planner", {"revisao": rev})}

    @app.post("/api/projetos/{pid}/autonomo")
    def autonomo(pid: str, d: Autonomo, u: Annotated[dict, no_projeto("executar")]):
        """Planeja e executa observações web permitidas sobre serviços já descobertos."""
        rev = b.valor("SELECT count(*)||':'||coalesce(max(atualizado),'') FROM nos WHERE projeto=?", pid) + ":" + str(b.valor("SELECT count(*) FROM escopo WHERE projeto=?", pid))
        return {"tarefa": n.fila.enfileirar(pid, "planner", {"revisao": rev, "autonomo": True, "usuario": u["login"],
                                                       **({"campanha": d.campanha} if d.campanha else {})})}

    @app.get("/api/projetos/{pid}/missoes")
    def missoes(pid: str, u: Annotated[dict, PLer]):
        return b.todos("SELECT * FROM missoes WHERE projeto=? ORDER BY criado DESC LIMIT 100", pid)

    @app.post("/api/projetos/{pid}/missoes")
    def iniciar_missao(pid: str, d: Missao, u: Annotated[dict, no_projeto("executar")]):
        return n.iniciar_missao(pid, d.objetivo, d.campanha, d.limite, u["login"])

    @app.post("/api/projetos/{pid}/missoes/{mid}/parar")
    def parar_missao(pid: str, mid: str, u: Annotated[dict, no_projeto("executar")]):
        n.parar_missao(pid, mid, u["login"])
        return {"ok": True}

    @app.get("/api/projetos/{pid}/relatorios")
    def relatorios(pid: str, u: Annotated[dict, PLer]):
        return b.todos("SELECT * FROM relatorios WHERE projeto=? ORDER BY criado DESC", pid)

    @app.post("/api/projetos/{pid}/relatorios")
    def novo_relatorio(pid: str, d: NovoRelatorio, u: Annotated[dict, no_projeto("relatar")]):
        return {"tarefa": n.fila.enfileirar(pid, "report", {**d.model_dump(), "usuario": u["login"], "pedido": novo_id()})}

    @app.get("/api/projetos/{pid}/sarif")
    def sarif(pid: str, u: Annotated[dict, PLer]):
        return JSONResponse(relatorio.sarif(b, pid), headers={"Content-Disposition": "attachment; filename=chimera.sarif"})

    @app.get("/api/projetos/{pid}/historico")
    def historico(pid: str, u: Annotated[dict, PLer]):
        return [{**a, "detalhe": json.loads(a["detalhe"])} for a in b.todos("SELECT n,ator,evento,detalhe,criado FROM auditoria WHERE projeto=? ORDER BY n DESC LIMIT 300", pid)]

    # Administração
    @app.get("/api/auditoria/verificar")
    def verificar_aud(u: Annotated[dict, Administrar]):
        return n.auditoria.verificar()

    @app.get("/api/provedores")
    def ver_provedores(u: Annotated[dict, Administrar]):
        return {"provedores": b.todos("SELECT id,nome,tipo,url,local,ativo,segredo IS NOT NULL tem_segredo FROM provedores"), "modelos": b.todos("SELECT * FROM modelos ORDER BY nivel"),
                "embedding": json.loads(b.ajuste("embedding", "{}")), "exigir_mfa": b.ajuste("exigir_mfa", "0") == "1"}

    @app.post("/api/provedores")
    def novo_provedor(d: NovoProvedor, u: Annotated[dict, Administrar]):
        return {"id": n.criar_provedor(d.nome, d.tipo, d.url, d.segredo, d.local, u["login"])}

    @app.delete("/api/provedores/{vid}")
    def tirar_provedor(vid: str, u: Annotated[dict, Administrar]):
        with b.tx():
            b.exec("DELETE FROM provedores WHERE id=?", vid)
            n.auditoria.registrar(u["login"], "provedor.removido", {"id": vid})
        return {"ok": True}

    @app.post("/api/modelos")
    def novo_modelo(d: NovoModelo, u: Annotated[dict, Administrar]):
        mid = novo_id()
        with b.tx():
            b.inserir("modelos", id=mid, **d.model_dump())
            n.auditoria.registrar(u["login"], "modelo.criado", {"modelo": d.modelo, "nivel": d.nivel})
        return {"id": mid}

    @app.delete("/api/modelos/{mid}")
    def tirar_modelo(mid: str, u: Annotated[dict, Administrar]):
        with b.tx():
            b.exec("DELETE FROM modelos WHERE id=?", mid)
            n.auditoria.registrar(u["login"], "modelo.removido", {"id": mid})
        return {"ok": True}

    @app.post("/api/ajustes")
    def ajustes(d: Ajustes, u: Annotated[dict, Administrar]):
        with b.tx():
            if d.exigir_mfa is not None:
                if d.exigir_mfa and not u["mfa"]:
                    raise ValueError("Ative o MFA na sua conta antes de exigir dos outros.")
                b.ajustar("exigir_mfa", str(int(d.exigir_mfa)))
            if d.embedding_provedor is not None:
                v = b.um("SELECT url FROM provedores WHERE id=? AND tipo='ollama' AND local=1", d.embedding_provedor)
                # O texto do embedding não passa pela redação: por isso só modelo local.
                b.ajustar("embedding", js({"url": v["url"], "modelo": d.embedding_modelo} if v and d.embedding_modelo else {}))
            n.auditoria.registrar(u["login"], "ajustes.alterados", d.model_dump(exclude_none=True))
        return {"ok": True}

    @app.post("/api/base-cve")
    async def importar_cve(u: Annotated[dict, Administrar], arquivo: Annotated[UploadFile, File()]):
        itens = base_cve(await receber(arquivo))
        with b.tx() as c:
            c.executemany("INSERT INTO base_cve VALUES(:id,:descricao,:cvss,:cwe,:explorada) ON CONFLICT(id) DO UPDATE SET descricao=excluded.descricao,cvss=coalesce(excluded.cvss,cvss),"
                          "cwe=CASE excluded.cwe WHEN '[]' THEN cwe ELSE excluded.cwe END,explorada=max(explorada,excluded.explorada)", [{**i, "cwe": js(i["cwe"])} for i in itens])
            n.auditoria.registrar(u["login"], "base_cve.importada", {"itens": len(itens)})
        return {"itens": len(itens), "total": b.valor("SELECT count(*) FROM base_cve")}

    @app.get("/api/eficiencia")
    def eficiencia(u: Annotated[dict, Ler], projeto: str = ""):
        ids = meus(u)
        return n.governor.painel([projeto] if projeto in ids else ids)

    @app.get("/api/recursos")
    def recursos(u: Annotated[dict, Ler]):
        return _recursos()

    @app.get("/metrics")
    def metricas(req: Request):
        # Sem token configurado a rota não existe: as métricas mostram volume de trabalho.
        import hmac
        token = os.environ.get("CHIMERA_TOKEN_METRICAS", "")
        if not token or not hmac.compare_digest(req.headers.get("authorization", "").encode(), f"Bearer {token}".encode()):
            raise HTTPException(404)
        o = []
        for nome, sql in (("tarefas", "SELECT situacao r,count(*) v FROM tarefas GROUP BY 1"), ("chamadas_ia", "SELECT resultado r,count(*) v FROM chamadas GROUP BY 1"),
                          ("decisoes", "SELECT CASE permitido WHEN 1 THEN 'permitida' ELSE 'bloqueada' END r,count(*) v FROM decisoes GROUP BY 1")):
            o.append(f"# TYPE chimera_{nome} gauge")
            o += [f'chimera_{nome}{{tipo="{x["r"]}"}} {x["v"]}' for x in b.todos(sql)]
        o += ["# TYPE chimera_tokens gauge", f"chimera_tokens {b.valor('SELECT coalesce(sum(entrada+saida),0) FROM chamadas')}"]
        return Response("\n".join(o) + "\n", media_type="text/plain; version=0.0.4")

    @app.get("/api/opcoes")
    def opcoes(u: Annotated[dict, Ler]):
        return {"ferramentas": sorted(ADAPTADORES), "acoes": {k: v for k, v in ACOES.items() if k != "tool.nuclei"}}

    @app.api_route("/api/{resto:path}", methods=["GET", "POST", "PATCH", "DELETE"])
    def nada(resto: str):
        raise HTTPException(404, "Rota inexistente.")

    @app.get("/{caminho:path}")
    def web(caminho: str):
        alvo = (WEB / caminho).resolve()
        if caminho and alvo.is_relative_to(WEB) and alvo.is_file():
            return FileResponse(alvo, headers={"Cache-Control": "public, max-age=31536000, immutable"} if caminho.startswith("assets/") else {})
        if not (WEB / "index.html").exists():
            return Response("Interface não compilada. Rode: cd web && npm ci && npm run build", media_type="text/plain; charset=utf-8", status_code=503)
        return FileResponse(WEB / "index.html", headers={"Cache-Control": "no-cache"})

    app.state.nucleo = n
    return app


_gpu = {"t": 0.0, "v": None}


def _recursos() -> dict:
    m = psutil.virtual_memory()
    exe = shutil.which("nvidia-smi")
    if exe and time.monotonic() - _gpu["t"] > 5:
        try:
            s = subprocess.run([exe, "--query-gpu=name,memory.used,memory.total,utilization.gpu", "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=5, check=True).stdout  # nosec B603
            nome, usada, total, uso = [x.strip() for x in s.splitlines()[0].split(",")]
            _gpu["v"] = {"nome": nome, "vram_usada_mb": int(usada), "vram_total_mb": int(total), "uso": int(uso)}
        except (OSError, subprocess.SubprocessError, ValueError, IndexError):
            _gpu["v"] = None
        _gpu["t"] = time.monotonic()
    p = psutil.Process()
    return {"cpu": psutil.cpu_percent(0.1), "ram_usada_mb": m.used // 2**20, "ram_total_mb": m.total // 2**20, "processo_mb": p.memory_info().rss // 2**20, "gpu": _gpu["v"]}

