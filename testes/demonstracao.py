"""Sobe a plataforma com um projeto de demonstração contra o laboratório local. Não usa dado inventado:
os achados vêm das verificações reais e dos arquivos de exemplo importados. Uso: python testes/demonstracao.py"""
import os
import sys
import tempfile
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import uvicorn  # noqa: E402
from conftest import preparar  # noqa: E402
from laboratorio import subir  # noqa: E402
from test_fluxo import API, NMAP, nuc  # noqa: E402

from chimera.api import criar_app  # noqa: E402
from chimera.config import Config  # noqa: E402
from chimera.db import novo_id  # noqa: E402
from chimera.nucleo import Nucleo  # noqa: E402

LOGIN, SENHA = "demo", "demonstracao-local"  # conta descartável: a pasta de dados é temporária

if __name__ == "__main__":
    lab, _ = subir()
    porta = lab.server_address[1]
    n = Nucleo(Config(Path(tempfile.mkdtemp(prefix="chimera-demo-")), os.urandom(32)))
    uid = n.contas.criar(LOGIN, "Demonstração", SENHA, "admin")
    n.codigo_inicial = None
    admin = n.banco.um("SELECT * FROM usuarios WHERE id=?", uid)
    pid = preparar(n, admin, "Loja virtual", (("incluir", "curinga", "*.exemplo.com", ""), ("incluir", "host", "127.0.0.1", str(porta)), ("excluir", "host", "pagamento.exemplo.com", "")))
    try:
        v = n.criar_provedor("Ollama", "ollama", "http://127.0.0.1:11434", "", True, LOGIN)
        n.banco.inserir("modelos", id=novo_id(), provedor=v, modelo=os.environ.get("MODELO", "qwen2.5:3b"), nivel=2, contexto=8192)
    except ValueError as e:
        print("Sem IA:", e)
    n.importar(pid, "nmap", NMAP, "nmap-borda.xml", LOGIN)
    n.importar(pid, "openapi", API.encode(), "api-loja.json", LOGIN)
    n.importar(pid, "nuclei", "\n".join((nuc(cve="CVE-2021-23017"), nuc(id="painel-aberto", nome="Painel administrativo exposto", sev="critical", em="https://app.exemplo.com/admin"))).encode(), "nuclei.jsonl", LOGIN)
    n.verificar(pid, "http.observar", {"url": f"http://127.0.0.1:{porta}/"}, LOGIN)
    n.guardian.decidir(pid, "http.observar", "pagamento.exemplo.com", 443, LOGIN)
    n.guardian.pedir(pid, "http.reflexo", {"url": f"http://127.0.0.1:{porta}/", "parametro": "q"}, "Conferir se a busca trata a entrada", LOGIN)
    print(f"http://127.0.0.1:8600  projeto {pid}", flush=True)
    uvicorn.run(criar_app(nucleo=n), host="127.0.0.1", port=8600, log_level="warning", server_header=False)
