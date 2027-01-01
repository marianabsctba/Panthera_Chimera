"""Aplicação vulnerável de propósito, só em loopback, para validar as verificações."""
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Lab(BaseHTTPRequestHandler):
    corrigido = False
    pedidos: list = []

    def do_GET(self):
        type(self).pedidos.append(self.path)
        u = urlsplit(self.path)
        if u.path == "/sair":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/")
            self.end_headers()
            return
        q = parse_qs(u.query).get("q", [""])[0]
        corpo = f"<html><body>Busca: {escape(q) if self.corrigido else q}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Set-Cookie", "sessionid=abc; Path=/")
        if self.corrigido:
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(corpo)

    def log_message(self, *a):
        pass


def subir():
    classe = type("LabIsolado", (Lab,), {"corrigido": False, "pedidos": []})
    s = ThreadingHTTPServer(("127.0.0.1", 0), classe)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, classe
