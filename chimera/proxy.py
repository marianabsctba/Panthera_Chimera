"""Proxy de saída. Única rota de rede dos containers de ferramentas.

Cada conexão é decidida pelo Guardian e vai para o IP já validado. O kill switch derruba túneis abertos.
Execute com: python -m chimera.proxy
"""
import asyncio
import base64
import os
from urllib.parse import urlsplit

from .config import carregar
from .db import Banco
from .guardian import Guardian
from .seguranca import Auditoria

MAX_CABECALHO = 32 * 1024
OCIOSO_S = 60


class Proxy:
    def __init__(self, guardian: Guardian, intervalo: float = 0.5, maximo: int = 200):
        self.g, self.intervalo = guardian, intervalo
        self.vagas = asyncio.Semaphore(maximo)

    async def iniciar(self, host: str, porta: int):
        return await asyncio.start_server(self.atender, host, porta, limit=MAX_CABECALHO)

    async def _erro(self, w, codigo: int, texto: str):
        corpo = texto.encode()
        extra = b'Proxy-Authenticate: Basic realm="chimera"\r\n' if codigo == 407 else b""
        w.write(f"HTTP/1.1 {codigo} Bloqueado\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(corpo)}\r\nConnection: close\r\n".encode() + extra + b"\r\n" + corpo)
        await w.drain()

    async def atender(self, r, w):
        try:
            async with self.vagas:
                await self._atender(r, w)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, UnicodeError, ValueError):
            pass
        finally:
            w.close()

    async def _atender(self, r, w):
        bruto = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 15)
        linhas = bruto.decode("latin-1").split("\r\n")
        metodo, alvo, _ = linhas[0].split(" ", 2)
        cabecalhos = [l.split(":", 1) for l in linhas[1:] if ":" in l]
        credencial = next((v.strip() for k, v in cabecalhos if k.strip().lower() == "proxy-authorization"), "")
        token = None
        if credencial.lower().startswith("basic "):
            token = base64.b64decode(credencial[6:]).decode().partition(":")[2]
        t = self.g.token_valido(token) if token else None
        if not t:
            return await self._erro(w, 407, "Sessão de proxy ausente ou vencida.")
        if metodo == "CONNECT":
            partes = urlsplit("//" + alvo)
            host, porta, primeiro = partes.hostname or "", partes.port or 443, b""
        else:
            partes = urlsplit(alvo)
            if partes.scheme != "http":
                return await self._erro(w, 400, "Use CONNECT para HTTPS.")
            host, porta = partes.hostname or "", partes.port or 80
            caminho = (partes.path or "/") + (f"?{partes.query}" if partes.query else "")
            # Host sai do destino autorizado, nunca do cabeçalho recebido. Uma requisição por conexão.
            fora = {"proxy-authorization", "proxy-connection", "connection", "host"}
            mantidos = [f"{k}:{v}" for k, v in cabecalhos if k.strip().lower() not in fora]
            primeiro = "\r\n".join([f"{metodo} {caminho} HTTP/1.1", f"Host: {partes.netloc.rpartition('@')[2]}", "Connection: close", *mantidos, "", ""]).encode("latin-1")
        d = self.g.decidir(t["projeto"], "proxy.conexao", host, porta, t["usuario"])
        if not d.permitido:
            return await self._erro(w, 403, f"Scope Guardian: {d.motivo}.")
        try:
            r2, w2 = await asyncio.wait_for(asyncio.open_connection(d.ips[0], porta), 10)
        except (OSError, asyncio.TimeoutError):
            return await self._erro(w, 502, "Destino não respondeu.")
        try:
            if metodo == "CONNECT":
                w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await w.drain()
                subida = self._copiar(r, w2)
            else:
                w2.write(primeiro)
                await w2.drain()
                tamanho = next((int(v) for k, v in cabecalhos if k.strip().lower() == "content-length"), 0)
                if any(k.strip().lower() == "transfer-encoding" for k, _ in cabecalhos):
                    return await self._erro(w, 411, "Informe Content-Length.")
                subida = self._copiar(r, w2, tamanho)
            await self._tunel(t, token, subida, self._copiar(r2, w), metodo == "CONNECT")
        finally:
            w2.close()

    async def _copiar(self, origem, destino, limite: int | None = None):
        while limite is None or limite > 0:
            bloco = await asyncio.wait_for(origem.read(65536 if limite is None else min(65536, limite)), OCIOSO_S)
            if not bloco:
                return
            if limite is not None:
                limite -= len(bloco)
            destino.write(bloco)
            await destino.drain()

    async def _tunel(self, t, token, subida, descida, conectar):
        s, d = asyncio.ensure_future(subida), asyncio.ensure_future(descida)
        try:
            while not d.done() and not (conectar and s.done()):
                await asyncio.wait({d} if s.done() else {s, d}, timeout=self.intervalo, return_when=asyncio.FIRST_COMPLETED)
                if self.g.parado(t["projeto"]) or self.g.vigencia(t["projeto"]) or not self.g.token_valido(token):
                    break
        finally:
            for x in (s, d):
                x.cancel()
            await asyncio.gather(s, d, return_exceptions=True)


async def _principal():
    cfg = carregar()
    banco = Banco(cfg.banco)
    proxy = Proxy(Guardian(banco, Auditoria(banco, cfg.chave_mestra), portas_proprias={8600, 8601}))
    servidor = await proxy.iniciar(os.environ.get("CHIMERA_PROXY_HOST", "127.0.0.1"), int(os.environ.get("CHIMERA_PROXY_PORTA", "8601")))
    async with servidor:
        await servidor.serve_forever()


if __name__ == "__main__":
    asyncio.run(_principal())
