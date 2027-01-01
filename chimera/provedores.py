"""Clientes de inferência: Ollama, APIs compatíveis com OpenAI e Anthropic."""
import ipaddress
import json
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx


class ErroProvedor(Exception):
    pass


@dataclass
class Resposta:
    texto: str
    entrada: int
    saida: int


def validar_url(url: str, local: bool, resolver=socket.getaddrinfo) -> str:
    """Local precisa ser rede interna; remoto precisa ser HTTPS público. Metadados de nuvem nunca passam."""
    u = urlsplit(url.strip())
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.query or u.fragment:
        raise ValueError("Endereço de provedor inválido.")
    try:
        ips = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in resolver(u.hostname, u.port or 443, type=socket.SOCK_STREAM)}
    except OSError:
        raise ValueError("O endereço do provedor não resolve.") from None
    for ip in ips:
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError("Endereço de provedor proibido.")
        if local and ip.is_global:
            raise ValueError("Um provedor local precisa estar na rede interna.")
        if not local and (not ip.is_global or u.scheme != "https"):
            raise ValueError("Um provedor remoto precisa usar HTTPS em endereço público.")
    return url.strip().rstrip("/")


def _post(url, corpo, cabecalhos, limite):
    try:
        r = httpx.post(url, json=corpo, headers=cabecalhos, timeout=httpx.Timeout(limite, connect=5), follow_redirects=False, trust_env=False)
    except httpx.HTTPError as e:
        raise ErroProvedor(type(e).__name__) from None
    if r.status_code != 200:
        # O corpo do erro pode repetir o prompt: só o código vai para o registro.
        raise ErroProvedor(f"HTTP {r.status_code}")
    try:
        return r.json()
    except ValueError:
        raise ErroProvedor("resposta não é JSON") from None


def chamar(tipo: str, url: str, segredo: str, modelo: str, sistema: str, usuario: str, esquema: dict, contexto: int, max_saida: int, limite: float) -> Resposta:
    try:
        if tipo == "ollama":
            d = _post(url + "/api/chat", {
                "model": modelo, "stream": False, "format": esquema, "keep_alive": "10m",
                "options": {"temperature": 0, "seed": 7, "num_ctx": contexto, "num_predict": max_saida},
                "messages": [{"role": "system", "content": sistema}, {"role": "user", "content": usuario}]}, {}, limite)
            return Resposta(d["message"]["content"], int(d.get("prompt_eval_count") or 0), int(d.get("eval_count") or 0))
        if tipo == "openai":
            d = _post(url + "/chat/completions", {
                "model": modelo, "max_tokens": max_saida,
                "response_format": {"type": "json_schema", "json_schema": {"name": "saida", "schema": esquema, "strict": True}},
                "messages": [{"role": "system", "content": sistema}, {"role": "user", "content": usuario}]},
                {"Authorization": "Bearer " + segredo} if segredo else {}, limite)
            return Resposta(d["choices"][0]["message"]["content"] or "", int(d["usage"]["prompt_tokens"]), int(d["usage"]["completion_tokens"]))
        if tipo == "anthropic":
            d = _post(url + "/v1/messages", {
                "model": modelo, "max_tokens": max_saida,
                "system": sistema + "\nResponda só com um objeto JSON que siga este esquema: " + json.dumps(esquema, ensure_ascii=False),
                "messages": [{"role": "user", "content": usuario}]},
                {"x-api-key": segredo, "anthropic-version": "2023-06-01"}, limite)
            texto = "".join(b.get("text", "") for b in d["content"] if b.get("type") == "text").strip()
            if texto.startswith("```"):
                texto = texto.split("\n", 1)[-1].rsplit("```", 1)[0]
            return Resposta(texto, int(d["usage"]["input_tokens"]), int(d["usage"]["output_tokens"]))
    except (KeyError, IndexError, TypeError, AttributeError):
        raise ErroProvedor("resposta em formato inesperado") from None
    raise ErroProvedor("tipo de provedor desconhecido")


def vetor_ollama(url: str, modelo: str, texto: str) -> list[float]:
    try:
        return _post(url + "/api/embed", {"model": modelo, "input": texto[:6000]}, {}, 20)["embeddings"][0]
    except (KeyError, IndexError, TypeError):
        raise ErroProvedor("embedding em formato inesperado") from None
