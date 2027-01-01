"""Verificações nativas. Poucas, previsíveis e sempre atrás do Guardian. Nenhuma explora falha."""
import re
import secrets
import socket
import ssl
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.client import HTTPException, HTTPResponse
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit

from .guardian import Bloqueado, Guardian, ler_portas

CORPO_MAX = 256 * 1024


def _conectar(g: Guardian, projeto: str, acao: str, host: str, porta: int, ator: str) -> socket.socket:
    for _ in range(30):
        d = g.decidir(projeto, acao, host, porta, ator)
        if d.permitido:
            return socket.create_connection((d.ips[0], porta), timeout=8)
        if d.motivo != "limite por segundo atingido":
            raise Bloqueado(d.motivo)
        time.sleep(0.25)
    raise Bloqueado(d.motivo)


def requisitar(g: Guardian, projeto: str, acao: str, url: str, ator: str) -> dict:
    """GET único no IP que o Guardian validou. Redirecionamento é registrado, nunca seguido."""
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username:
        raise ValueError("Informe uma URL http ou https completa.")
    porta = u.port or (443 if u.scheme == "https" else 80)
    tls = {}
    s = _conectar(g, projeto, acao, u.hostname, porta, ator)
    try:
        if u.scheme == "https":
            try:
                s = ssl.create_default_context().wrap_socket(s, server_hostname=u.hostname)
                tls = {"valido": True}
            except ssl.SSLCertVerificationError as e:
                # Certificado ruim é um resultado da avaliação: registra e observa sem confiar.
                s.close()
                tls = {"valido": False, "erro": e.verify_message}
                s = _conectar(g, projeto, acao, u.hostname, porta, ator)
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # nosec B501
                s = ctx.wrap_socket(s, server_hostname=u.hostname)
            tls["versao"] = s.version()
            cert = s.getpeercert()
            if cert:
                fim = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
                tls["dias"] = (fim - datetime.now(timezone.utc)).days
        caminho = quote(u.path or "/", safe="/%:@!$&'()*+,;=~-._") + (f"?{u.query}" if u.query else "")
        if re.search(r"[\s\x00-\x1f]", caminho):
            raise ValueError("URL inválida.")
        alvo = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
        s.sendall(f"GET {caminho} HTTP/1.1\r\nHost: {alvo}{'' if u.port is None else f':{porta}'}\r\nUser-Agent: PantheraChimera\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode("ascii"))
        r = HTTPResponse(s, method="GET")
        r.begin()
        corpo, limite = b"", time.monotonic() + 15
        while len(corpo) < CORPO_MAX and time.monotonic() < limite:
            if g.parado(projeto):
                raise Bloqueado("parada acionada")
            bloco = r.read1(16384)
            if not bloco:
                break
            corpo += bloco
        return {"url": url, "status": r.status, "cabecalhos": [[k, v[:1000]] for k, v in r.getheaders()], "corpo": corpo[:CORPO_MAX].decode("utf-8", "replace"), "tls": tls}
    except HTTPException:
        raise OSError("resposta HTTP inválida") from None
    finally:
        s.close()


def _achado(regra, titulo, sev, url, descricao, cwe, remediacao, trecho=""):
    u = urlsplit(url)
    return {"regra": "chimera:" + regra, "titulo": titulo, "severidade": sev, "alvo": u.hostname, "local": url, "porta": u.port or (443 if u.scheme == "https" else 80),
            "descricao": descricao, "cwe": [cwe], "remediacao": remediacao, "trecho": trecho, "tipo": "configuracao"}


def observar(g, projeto, p, ator) -> dict:
    r = requisitar(g, projeto, "http.observar", p["url"], ator)
    url, h = p["url"], {}
    for k, v in r["cabecalhos"]:
        h.setdefault(k.lower(), []).append(v)
    a = []
    html = "html" in " ".join(h.get("content-type", []))
    csp = " ".join(h.get("content-security-policy", []))
    if html and not csp:
        a.append(_achado("sem-csp", "Página sem Content-Security-Policy", "baixa", url, "A resposta não traz política de conteúdo, o que facilita o impacto de um XSS.", "CWE-693", "Definir uma Content-Security-Policy restritiva."))
    if html and not h.get("x-frame-options") and "frame-ancestors" not in csp:
        a.append(_achado("sem-protecao-frame", "Página pode ser embutida em outro site", "baixa", url, "Não há X-Frame-Options nem frame-ancestors.", "CWE-1021", "Definir frame-ancestors na CSP."))
    if url.startswith("https:") and not h.get("strict-transport-security"):
        a.append(_achado("sem-hsts", "HTTPS sem HSTS", "baixa", url, "O navegador pode ser levado a usar HTTP.", "CWE-319", "Enviar Strict-Transport-Security."))
    if url.startswith("http:") and not (300 <= r["status"] < 400 and h.get("location", [""])[0].startswith("https:")):
        a.append(_achado("http-sem-redirecionar", "Conteúdo servido em HTTP", "media", url, "O servidor responde em HTTP sem levar para HTTPS.", "CWE-319", "Redirecionar todo o tráfego para HTTPS."))
    for c in h.get("set-cookie", []):
        nome, attrs = c.split("=", 1)[0], c.lower()
        faltam = [x for x in ("httponly", "samesite") if x not in attrs] + (["secure"] if "secure" not in attrs else [])
        if faltam and re.search(r"sess|auth|token|sid", nome, re.I):
            a.append(_achado("cookie:" + nome[:60], f"Cookie de sessão {nome[:60]} sem {', '.join(faltam)}", "media", url, "O cookie de sessão não usa todas as proteções do navegador.", "CWE-1004", "Marcar o cookie como Secure, HttpOnly e SameSite.", nome))
    servidor = " ".join(h.get("server", []) + h.get("x-powered-by", []))
    if re.search(r"\d+\.\d+", servidor):
        a.append(_achado("versao-exposta", "Versão do servidor exposta", "info", url, "Os cabeçalhos informam a versão do software.", "CWE-200", "Remover a versão dos cabeçalhos.", servidor))
    t = r["tls"]
    if t and (not t["valido"] or t.get("dias", 99) < 0):
        a.append(_achado("certificado-invalido", "Certificado TLS inválido", "media", url, t.get("erro", "Certificado vencido."), "CWE-295", "Instalar um certificado válido para este nome."))
    if t.get("versao") in ("TLSv1", "TLSv1.1", "SSLv3"):
        a.append(_achado("tls-antigo", "Versão antiga de TLS", "media", url, t["versao"], "CWE-327", "Aceitar somente TLS 1.2 e 1.3."))
    u = urlsplit(url)
    return {"ativos": [{"host": u.hostname, "porta": u.port or (443 if u.scheme == "https" else 80), "protocolo": "tcp", "servico": u.scheme, "url": url, "produto": servidor[:100]}], "achados": a,
            "resposta": {**r, "corpo": r["corpo"][:4000]}}


def reflexo(g, projeto, p, ator) -> dict:
    """Envia um marcador inofensivo e confere se volta sem tratamento no HTML. Não executa script."""
    u = urlsplit(p["url"])
    nome = p["parametro"]
    if not re.fullmatch(r"[\w.\[\]-]{1,60}", nome):
        raise ValueError("Nome de parâmetro inválido.")
    canario = "chm" + secrets.token_hex(5)
    marcador = canario + "\"'<i>"
    q = [(k, v) for k, v in parse_qsl(u.query, keep_blank_values=True) if k != nome] + [(nome, marcador)]
    r = requisitar(g, projeto, "http.reflexo", u._replace(query=urlencode(q)).geturl(), ator)
    # Controle: a mesma página sem o marcador não pode conter o texto. Sem isso o eco poderia ser coincidência.
    base = requisitar(g, projeto, "http.reflexo", p["url"], ator)
    html = any(k.lower() == "content-type" and "html" in v for k, v in r["cabecalhos"])
    if canario in base["corpo"]:
        raise ValueError("O controle já contém o marcador: a resposta não serve de prova.")
    i = r["corpo"].find(canario + "\"'<i>")
    a = []
    if html and i >= 0:
        x = _achado("reflexo:" + nome, f"Parâmetro {nome} volta sem tratamento no HTML", "alta", p["url"], "Os caracteres de marcação voltam intactos na página. É indício forte de XSS refletido e precisa de validação manual.", "CWE-79",
                    "Codificar a saída conforme o contexto HTML e validar a entrada.", r["corpo"][max(0, i - 60):i + 60])
        x["tipo"] = "vulnerabilidade"
        a.append(x)
    return {"ativos": [], "achados": a, "resposta": {**r, "corpo": r["corpo"][:4000]}, "controle": {"url": p["url"], "status": base["status"], "corpo": base["corpo"][:2000]}, "refletido": bool(a)}


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for nome, valor in attrs:
                if nome == "href" and valor:
                    self.links.append(valor)


def descobrir(g, projeto, p, ator) -> dict:
    """Lê uma página e devolve até 20 rotas do mesmo host, sem seguir links nesta chamada."""
    r = requisitar(g, projeto, "http.descobrir", p["url"], ator)
    origem = urlsplit(p["url"])
    parser = _Links()
    if any(k.lower() == "content-type" and "html" in v.lower() for k, v in r["cabecalhos"]):
        parser.feed(r["corpo"])
    links = []
    for href in parser.links[:200]:
        try:
            u = urlsplit(urljoin(p["url"], href))._replace(fragment="")
            if u.scheme not in ("http", "https") or u.username or u.hostname != origem.hostname:
                continue
            porta = u.port or (443 if u.scheme == "https" else 80)
            if not g.no_escopo(projeto, u.hostname, porta):
                continue
            # Os valores da query podem ser dados sensíveis. Só os nomes interessam ao planejador.
            query = urlencode([(k, "") for k, _ in parse_qsl(u.query, keep_blank_values=True)[:5]])
            url = u._replace(query=query).geturl()
            if len(url) <= 2000 and url not in links and url != p["url"]:
                links.append(url)
            if len(links) >= 20:
                break
        except ValueError:
            continue
    ativos = [{"host": urlsplit(url).hostname, "porta": urlsplit(url).port or (443 if url.startswith("https:") else 80),
               "protocolo": "tcp", "servico": urlsplit(url).scheme, "url": url} for url in links]
    return {"ativos": ativos, "achados": [], "links": links,
            "resposta": {"url": p["url"], "status": r["status"], "cabecalhos": r["cabecalhos"], "corpo": r["corpo"][:2000]}}


def portas(g, projeto, p, ator) -> dict:
    lista = [n for a, b in ler_portas(p["portas"]) for n in range(a, b + 1)]
    if not 1 <= len(lista) <= 100:
        raise ValueError("Informe de 1 a 100 portas.")
    ativos, fechadas = [], []
    for n in lista:
        try:
            _conectar(g, projeto, "rede.portas", p["host"], n, ator).close()
            ativos.append({"host": p["host"], "porta": n, "protocolo": "tcp"})
        except OSError:
            fechadas.append(n)
    return {"ativos": ativos, "achados": [], "sem_resposta": fechadas}


VERIFICACOES = {"http.observar": (observar, {"url"}), "http.descobrir": (descobrir, {"url"}),
                "http.reflexo": (reflexo, {"url", "parametro"}), "rede.portas": (portas, {"host", "portas"})}


def validar(acao: str, p: dict) -> dict:
    if acao not in VERIFICACOES or set(p) != VERIFICACOES[acao][1] or not all(isinstance(v, str) and 0 < len(v) <= 2000 for v in p.values()):
        raise ValueError("Parâmetros inválidos para esta verificação.")
    return p
