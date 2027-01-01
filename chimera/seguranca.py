"""Senhas, sessões, MFA, papéis, cifra e auditoria encadeada."""
import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from collections import defaultdict, deque

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .db import Banco, agora, js, novo_id

PERMISSOES = {
    "leitor": {"ler"},
    "pentester": {"ler", "importar", "executar", "validar", "relatar"},
    "lider": {"ler", "importar", "executar", "validar", "relatar", "aprovar", "escopo", "parar"},
    "admin": {"ler", "importar", "executar", "validar", "relatar", "aprovar", "escopo", "parar", "administrar"},
}
SESSAO_S = 8 * 3600
_ph = PasswordHasher()
_FALSO = _ph.hash("conta-inexistente")


class Negado(Exception):
    pass


def pode(papel: str, permissao: str) -> bool:
    return permissao in PERMISSOES.get(papel, set())


def cifrar(chave: bytes, dado: bytes, contexto: str) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(chave).encrypt(nonce, dado, contexto.encode())


def decifrar(chave: bytes, dado: bytes, contexto: str) -> bytes:
    return AESGCM(chave).decrypt(dado[:12], dado[12:], contexto.encode())


def totp(segredo: bytes, passo: int) -> str:
    h = hmac.new(segredo, struct.pack(">Q", passo), hashlib.sha1).digest()  # RFC 6238 usa SHA-1
    i = h[-1] & 15
    return f"{(struct.unpack('>I', h[i:i + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


class Limitador:
    """Janela deslizante em memória."""

    def __init__(self, maximo: int, janela: float):
        self.maximo, self.janela = maximo, janela
        self._eventos: dict[str, deque] = defaultdict(deque)
        self._trava = threading.Lock()

    def permitir(self, chave: str) -> bool:
        t = time.monotonic()
        with self._trava:
            if len(self._eventos) > 10_000:
                for k in [k for k, v in self._eventos.items() if not v or v[-1] < t - self.janela]:
                    del self._eventos[k]
            fila = self._eventos[chave]
            while fila and fila[0] < t - self.janela:
                fila.popleft()
            if len(fila) >= self.maximo:
                return False
            fila.append(t)
            return True


class Auditoria:
    """Cada registro leva o hash do anterior. Alterar ou apagar um quebra a corrente."""

    def __init__(self, banco: Banco, chave: bytes):
        self.banco = banco
        self.chave = hmac.new(chave, b"auditoria", hashlib.sha256).digest()

    def _hash(self, anterior, projeto, ator, evento, detalhe, criado):
        corpo = js([anterior, projeto, ator, evento, detalhe, criado]).encode()
        return hmac.new(self.chave, corpo, hashlib.sha256).hexdigest()

    def registrar(self, ator: str, evento: str, detalhe=None, projeto: str | None = None):
        with self.banco.tx():
            anterior = self.banco.valor("SELECT hash FROM auditoria ORDER BY n DESC LIMIT 1") or "0" * 64
            d, criado = js(detalhe or {}), agora()
            self.banco.inserir("auditoria", projeto=projeto, ator=ator, evento=evento, detalhe=d, criado=criado,
                               anterior=anterior, hash=self._hash(anterior, projeto, ator, evento, d, criado))

    def verificar(self) -> dict:
        anterior, total = "0" * 64, 0
        for r in self.banco.con.execute("SELECT * FROM auditoria ORDER BY n"):
            esperado = self._hash(anterior, r["projeto"], r["ator"], r["evento"], r["detalhe"], r["criado"])
            if r["anterior"] != anterior or not hmac.compare_digest(esperado, r["hash"]):
                return {"integra": False, "registros": total, "quebra": r["n"]}
            anterior, total = r["hash"], total + 1
        # O sqlite_sequence denuncia registros cortados do fim da corrente.
        seq = self.banco.valor("SELECT seq FROM sqlite_sequence WHERE name='auditoria'") or 0
        return {"integra": seq == total, "registros": total, "quebra": None if seq == total else total + 1}


class Contas:
    def __init__(self, banco: Banco, chave: bytes, auditoria: Auditoria):
        self.banco, self.chave, self.auditoria = banco, chave, auditoria
        self.tentativas = Limitador(8, 300)

    def criar(self, login: str, nome: str, senha: str, papel: str, ator="sistema") -> str:
        if len(senha) < 12:
            raise ValueError("A senha precisa ter pelo menos 12 caracteres.")
        if papel not in PERMISSOES:
            raise ValueError("Papel desconhecido.")
        uid = novo_id()
        with self.banco.tx():
            self.banco.inserir("usuarios", id=uid, login=login.strip().lower(), nome=nome.strip(), senha=_ph.hash(senha),
                               papel=papel, criado=agora())
            self.auditoria.registrar(ator, "usuario.criado", {"login": login, "papel": papel})
        return uid

    def entrar(self, login: str, senha: str, codigo: str = "", origem: str = "") -> tuple[str, dict]:
        login = login.strip().lower()
        if not self.tentativas.permitir("o:" + origem) or not self.tentativas.permitir("l:" + login):
            raise Negado("Muitas tentativas. Espere alguns minutos.")
        u = self.banco.um("SELECT * FROM usuarios WHERE login=? AND ativo=1", login)
        try:
            _ph.verify(u["senha"] if u else _FALSO, senha)
            certo = u is not None
        except (Argon2Error, InvalidHashError):
            certo = False
        if not certo:
            self.auditoria.registrar(login[:80], "login.negado", {"origem": origem})
            raise Negado("Login ou senha incorretos.")
        if u["mfa"] and not self._conferir_totp(u, codigo):
            self.auditoria.registrar(login, "mfa.negado", {"origem": origem})
            raise Negado("Código de verificação necessário ou inválido.")
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        with self.banco.tx():
            self.banco.exec("DELETE FROM sessoes WHERE expira<?", time.time())
            self.banco.inserir("sessoes", id=hashlib.sha256(token.encode()).hexdigest(), usuario=u["id"], csrf=csrf,
                               mfa_ok=u["mfa"], expira=time.time() + SESSAO_S, criado=agora())
            self.auditoria.registrar(login, "login.ok", {"origem": origem})
        return token, {"csrf": csrf}

    def sessao(self, token: str) -> dict | None:
        if not token:
            return None
        return self.banco.um(
            "SELECT u.id,u.login,u.nome,u.papel,u.mfa,s.csrf,s.id sessao FROM sessoes s JOIN usuarios u ON u.id=s.usuario "
            "WHERE s.id=? AND s.expira>? AND u.ativo=1", hashlib.sha256(token.encode()).hexdigest(), time.time())

    def sair(self, sessao: str):
        self.banco.exec("DELETE FROM sessoes WHERE id=?", sessao)

    def iniciar_mfa(self, usuario: dict) -> str:
        if usuario["mfa"]:
            raise Negado("O MFA já está ativo nesta conta.")
        segredo = secrets.token_bytes(20)
        self.banco.exec("UPDATE usuarios SET totp=? WHERE id=?", cifrar(self.chave, segredo, "totp:" + usuario["id"]), usuario["id"])
        return base64.b32encode(segredo).decode()

    def confirmar_mfa(self, usuario: dict, codigo: str):
        u = self.banco.um("SELECT * FROM usuarios WHERE id=?", usuario["id"])
        if not self.tentativas.permitir("m:" + u["id"]) or not u["totp"] or not self._conferir_totp(u, codigo):
            raise Negado("Código inválido.")
        with self.banco.tx():
            self.banco.exec("UPDATE usuarios SET mfa=1 WHERE id=?", u["id"])
            self.banco.exec("DELETE FROM sessoes WHERE usuario=? AND id<>?", u["id"], usuario["sessao"])
            self.banco.exec("UPDATE sessoes SET mfa_ok=1 WHERE id=?", usuario["sessao"])
            self.auditoria.registrar(u["login"], "mfa.ativado")

    def _conferir_totp(self, u: dict, codigo: str) -> bool:
        segredo = decifrar(self.chave, u["totp"], "totp:" + u["id"])
        atual = int(time.time() // 30)
        for passo in (atual - 1, atual, atual + 1):
            if hmac.compare_digest(totp(segredo, passo), (codigo or "").strip()):
                # Atualização condicional: o mesmo código não serve duas vezes, nem em paralelo.
                return self.banco.exec("UPDATE usuarios SET totp_passo=? WHERE id=? AND totp_passo<?", passo, u["id"], passo) == 1
        return False
