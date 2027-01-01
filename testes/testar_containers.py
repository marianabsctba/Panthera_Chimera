"""Prova, em containers de verdade, que uma ferramenta só alcança o que o Scope Guardian libera.
Precisa de Linux com Docker e da imagem construída. Cria um ambiente próprio e apaga tudo no fim.
Uso: python3 testes/testar_containers.py"""
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

RAIZ, NOME, PORTA = Path(__file__).resolve().parent.parent, "chimera-teste", "18600"
NUCLEI = "projectdiscovery/nuclei:v3.4.10"
AMB = {**os.environ, "CHIMERA_PORTA": PORTA}
falhas = 0


def sh(*a, **k):
    return subprocess.run(a, cwd=RAIZ, env={**AMB, **k}, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)


def compose(*a, **k):
    return sh("docker", "compose", "-p", NOME, *a, **k)


def confere(nome, ok, visto=""):
    global falhas
    falhas += not ok
    print(("ok     " if ok else "FALHOU ") + nome, "" if ok else f"(visto: {visto})", flush=True)


class Api:
    def __init__(self):
        self.abrir = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())).open
        self.csrf = ""

    def __call__(self, metodo, rota, corpo=None):
        r = urllib.request.Request(f"http://127.0.0.1:{PORTA}/api{rota}", json.dumps(corpo or {}).encode() if metodo != "GET" else None, {"content-type": "application/json", "x-csrf": self.csrf}, method=metodo)
        try:
            return json.load(self.abrir(r, timeout=20))
        except urllib.error.HTTPError as e:
            sys.exit(f"{metodo} {rota}: {e.code} {e.read().decode()[:300]}")


def curl(*a, token=""):
    r = compose("--profile", "ferramentas", "run", "--rm", "--no-deps", "-T", "ferramenta", "-s", "-m", "6", "-o", "/dev/null", "-w", "%{http_code} %{http_connect} %{exitcode}", *a, CHIMERA_TOKEN=token)
    return r.stdout.strip() or r.stderr.strip()[-200:]


def nuclei(api, p, dentro, fora):
    """O Nuclei real, com um modelo simples, encontra o alvo do escopo e não chega ao outro."""
    param = {"ferramenta": "nuclei", "minutos": 10}
    a = api("POST", p + "/aprovacoes", {"acao": "proxy.sessao", "parametros": param, "justificativa": "prova com nuclei"})["id"]
    api("POST", f"{p}/aprovacoes/{a}", {"aprovar": True})
    token = api("POST", p + "/executar", {"acao": "proxy.sessao", "parametros": param, "aprovacao": a})["token"]
    with tempfile.TemporaryDirectory() as pasta:
        Path(pasta).chmod(0o755)
        (Path(pasta) / "painel.yaml").write_text("id: painel-exposto\ninfo: {name: Interface exposta, author: teste, severity: low}\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/dist/index.html']\n    matchers: [{type: word, words: ['<div id=\"raiz\">']}]\n")
        (Path(pasta) / "alvos.txt").write_text(dentro + "\n" + fora + "\n")
        r = compose("--profile", "ferramentas", "run", "--rm", "--no-deps", "-T", "ferramenta", "-l", "/entrada/alvos.txt", "-t", "/entrada/painel.yaml", "-p", f"http://chimera:{token}@proxy:8601", "-jsonl", "-silent", "-duc", "-ni", "-no-stdin", "-timeout", "5", "-retries", "0",
                    FERRAMENTA=NUCLEI, CHIMERA_TOKEN=token, CHIMERA_ENTRADA=pasta)
    achou = [json.loads(x)["matched-at"] for x in r.stdout.splitlines() if x.startswith("{")]
    confere("o Nuclei real acha o alvo do escopo e não alcança o outro", achou == [dentro + "dist/index.html"], f"{achou} {r.stderr[-300:]}")


def main():
    r = compose("up", "-d", "app", "proxy")
    if r.returncode:
        sys.exit(r.stderr[-800:])
    codigo = re.search(r"Código: (\S+)", compose("logs", "app").stdout)[1]
    for alvo in ("dentro", "fora"):
        sh("docker", "run", "-d", "--rm", "--name", f"{NOME}-{alvo}", "--network", f"{NOME}_saida", "-w", "/app/web", "panthera-chimera", "python", "-m", "http.server", "8080")
    ip = {x: sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"{NOME}-{x}").stdout.strip() for x in ("dentro", "fora")}
    api, senha = Api(), os.urandom(12).hex()
    api("POST", "/primeiro-acesso", {"codigo": codigo, "login": "teste", "nome": "Teste", "senha": senha})
    api("POST", "/entrar", {"login": "teste", "senha": senha, "codigo": ""})
    api.csrf = api("GET", "/eu")["csrf"]
    cliente = api("POST", "/clientes", {"nome": "Laboratório"})["id"]
    p = "/projetos/" + api("POST", "/projetos", {"cliente": cliente, "nome": "Rede"})["id"]
    agora = datetime.now(timezone.utc)
    api("POST", p + "/autorizacoes", {"referencia": "laboratório", "responsavel": "Teste", "inicio": (agora - timedelta(hours=1)).isoformat(), "fim": (agora + timedelta(hours=1)).isoformat()})
    api("POST", p + "/escopo", {"efeito": "incluir", "tipo": "host", "valor": ip["dentro"], "portas": "8080"})
    api("PATCH", p, {"situacao": "ativo"})
    param = {"ferramenta": "curl", "minutos": 10}
    a = api("POST", p + "/aprovacoes", {"acao": "proxy.sessao", "parametros": param, "justificativa": "prova de isolamento"})["id"]
    api("POST", f"{p}/aprovacoes/{a}", {"aprovar": True})
    token = api("POST", p + "/executar", {"acao": "proxy.sessao", "parametros": param, "aprovacao": a})["token"]

    dentro, fora, direto = f"http://{ip['dentro']}:8080/", f"http://{ip['fora']}:8080/", ("--noproxy", "*")
    x = curl(dentro, token=token); confere("alvo do escopo responde pelo proxy", x.startswith("200"), x)
    x = curl(fora, token=token); confere("alvo fora do escopo é barrado no proxy", x.startswith("403"), x)
    x = curl(dentro); confere("sem token o proxy recusa", x.startswith("407"), x)
    x = curl(*direto, dentro); confere("sem passar pelo proxy, nem o alvo do escopo é alcançado", x.startswith("000"), x)
    x = curl(*direto, "http://1.1.1.1/"); confere("sem passar pelo proxy, a internet não é alcançada", x.startswith("000"), x)
    x = curl("https://example.com/", token=token); confere("internet fora do escopo é barrada no proxy", "403" in x, x)
    x = curl(*direto, "http://app:8600/"); confere("a ferramenta não enxerga a interface", x.startswith("000"), x)
    r = sh("docker", "run", "--rm", "--network", f"{NOME}_isolada", "panthera-chimera", "python", "-c", "import socket;socket.setdefaulttimeout(5);print(socket.gethostbyname('example.com'))")
    confere("nome externo não resolve na rede isolada (sem fuga por DNS)", r.returncode != 0, r.stdout)
    porta_host = subprocess.Popen([sys.executable, "-m", "http.server", "18999", "--bind", "0.0.0.0"], cwd=RAIZ / "web" / "public", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        gws = {g for rede in (f"{NOME}_isolada", f"{NOME}_saida", "bridge") if (g := sh("docker", "network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}}{{end}}", rede).stdout.strip())}
        x = [curl(*direto, f"http://{g}:18999/") for g in sorted(gws)]
        confere("a ferramenta não alcança serviços da máquina hospedeira", len(x) >= 2 and all(i.startswith("000") for i in x), x)
    finally:
        porta_host.kill()
    api("POST", "/parada", {"ligado": True})
    x = curl(dentro, token=token); confere("com a parada geral, o alvo do escopo também é barrado", not x.startswith("200"), x)
    api("POST", "/parada", {"ligado": False})
    nuclei(api, p, dentro, fora)
    d = api("GET", p + "/decisoes")
    confere("as decisões ficaram registradas", any(i["permitido"] for i in d) and any(not i["permitido"] for i in d))


if __name__ == "__main__":
    try:
        main()
    finally:
        sh("docker", "rm", "-f", f"{NOME}-dentro", f"{NOME}-fora")
        compose("--profile", "ferramentas", "down", "-v")
    sys.exit(bool(falhas))
