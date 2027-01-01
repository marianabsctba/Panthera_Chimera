"""Compara a arquitetura híbrida com uma referência só com LLM, no mesmo conjunto e no mesmo modelo.

Tarefa: das saídas brutas de ferramentas, chegar à lista de achados únicos dentro do escopo, com severidade.
O gabarito é conhecido porque o conjunto é gerado por este script, com semente fixa.
Uso: python benchmarks/comparar.py [modelo] [sementes]
"""
import json
import platform
import random
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from chimera import provedores  # noqa: E402
from chimera.config import Config  # noqa: E402
from chimera.db import agora, novo_id  # noqa: E402
from chimera.nucleo import Nucleo  # noqa: E402

URL = "http://127.0.0.1:11434"
SEV = {"critica": "critical", "alta": "high", "media": "medium", "baixa": "low"}
CATALOGO = [("sqli-busca", "SQL injection in search", "critica", "CWE-89"), ("xss-comentario", "Reflected XSS in comment", "alta", "CWE-79"), ("traversal-download", "Path traversal in download", "alta", "CWE-22"),
            ("painel-aberto", "Admin panel without authentication", "critica", "CWE-306"), ("tls-antigo", "TLS 1.0 enabled", "media", "CWE-327"), ("listagem-diretorio", "Directory listing enabled", "media", "CWE-548"),
            ("backup-exposto", "Backup file exposed", "alta", "CWE-530"), ("cors-aberto", "CORS allows any origin", "media", "CWE-942"), ("debug-ativo", "Debug mode enabled", "media", "CWE-489"), ("cookie-sem-flag", "Cookie without Secure flag", "baixa", "CWE-614")]


def conjunto(semente: int):
    r = random.Random(semente)  # noqa: S311
    hosts = [f"srv{i}.alvo.test" for i in range(1, 5)]
    fora = ["parceiro.test", "cdn.terceiro.test"]
    gabarito, linhas = {}, []
    for h in hosts + fora:
        for regra, nome, sev, cwe in r.sample(CATALOGO, 4):
            repete = r.choice([1, 1, 2, 3])
            if h in hosts:
                gabarito[(h, regra)] = sev
            for _ in range(repete):
                linhas.append({"template-id": regra, "info": {"name": nome, "severity": SEV[sev], "tags": ["web", "test"], "description": f"The application is affected by: {nome}.", "reference": ["https://cwe.mitre.org/"],
                                                                      "classification": {"cve-id": None, "cwe-id": [cwe.lower()]}}, "type": "http", "host": f"https://{h}", "matched-at": f"https://{h}/app", "timestamp": "2026-12-30T10:00:00Z",
                               "request": "GET /app HTTP/1.1\r\nHost: " + h + "\r\nUser-Agent: scanner\r\n\r\n", "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>" + "x" * 200})
    r.shuffle(linhas)
    return hosts, gabarito, "\n".join(json.dumps(x) for x in linhas)


def nota(obtido: dict, gabarito: dict) -> dict:
    vp = len(set(obtido) & set(gabarito))
    return {"achados": len(obtido), "verdadeiros": vp, "falsos_positivos": len(obtido) - vp, "falsos_negativos": len(gabarito) - vp,
            "precisao": round(vp / len(obtido), 3) if obtido else 0.0, "cobertura": round(vp / len(gabarito), 3),
            "severidade_certa": round(sum(obtido.get(k) == v for k, v in gabarito.items()) / len(gabarito), 3)}


def montar(pasta, modelo, hosts):
    n = Nucleo(Config(Path(pasta), b"b" * 32))
    uid = n.contas.criar("bench", "Bench", "senha-de-benchmark", "admin")
    u = n.banco.um("SELECT * FROM usuarios WHERE id=?", uid)
    cid = novo_id()
    n.banco.inserir("clientes", id=cid, nome="Bench", criado=agora())
    pid = n.criar_projeto(cid, "Bench", u)
    n.banco.exec("UPDATE projetos SET situacao='ativo'")
    t = datetime.now(timezone.utc)
    n.autorizar(pid, "bench", "bench", (t - timedelta(days=1)).isoformat(), (t + timedelta(days=1)).isoformat(), "bench")
    for h in hosts:
        n.incluir_escopo(pid, "incluir", "host", h, "", "bench")
    v = n.criar_provedor("local", "ollama", URL, "", True, "bench")
    n.banco.inserir("modelos", id=novo_id(), provedor=v, modelo=modelo, nivel=2, contexto=8192)
    return n, pid


def hibrida(modelo, hosts, gabarito, bruto) -> dict:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as pasta:
        n, pid = montar(pasta, modelo, hosts)
        t = time.perf_counter()
        n.importar(pid, "nuclei", bruto.encode(), "b.jsonl", "bench")
        n.fila.drenar()
        s = time.perf_counter() - t
        obtido = {(a["ativo"].split(":")[0], a["regra"].removeprefix("nuclei:")): a["severidade"] for a in n.banco.todos("SELECT * FROM achados")}
        com_ev = n.banco.valor("SELECT count(DISTINCT achado) FROM achado_evidencia")
        p = n.governor.painel([pid])
        primeira = n.governor.gasto(pid)
        # Segunda avaliação igual: as tarefas são refeitas do zero e a IA deve vir do cache.
        n.banco.exec("UPDATE tarefas SET situacao='fila',disponivel=0")
        t = time.perf_counter()
        n.fila.drenar()
        s2 = time.perf_counter() - t
        p2 = n.governor.painel([pid])
        falhas = n.banco.valor("SELECT count(*) FROM tarefas WHERE situacao<>'feita'")
        saida = {**nota(obtido, gabarito), "tokens": primeira, "chamadas": sum(x["chamadas"] for x in p["por_agente"]), "segundos": round(s, 1), "com_evidencia": round(com_ev / max(1, len(obtido)), 3),
                 "repeticao": {"tokens": n.governor.gasto(pid) - primeira, "segundos": round(s2, 1), "respostas_do_cache": p2["cache_exato"] + p2["cache_semantico"] - p["cache_exato"] - p["cache_semantico"]},
                 "tarefas_com_falha": falhas}
        n.banco.fechar()
        return saida


ESQ = {"type": "object", "properties": {"achados": {"type": "array", "items": {"type": "object", "properties": {"host": {"type": "string"}, "regra": {"type": "string"}, "severidade": {"enum": list(SEV)}},
       "required": ["host", "regra", "severidade"]}}}, "required": ["achados"]}


def so_llm(modelo, hosts, gabarito, bruto) -> dict:
    """Referência: o modelo recebe a saída bruta em blocos e cuida sozinho de escopo, repetição e severidade."""
    linhas, blocos, atual = bruto.splitlines(), [], []
    for x in linhas:
        if sum(map(len, atual)) + len(x) > 9000:
            blocos.append(atual)
            atual = []
        atual.append(x)
    blocos.append(atual)
    sistema = ("Você analisa saída de ferramenta de segurança. Liste cada achado único, com host (sem https), regra (valor de template-id) e severidade (critica, alta, media ou baixa). "
               "Não repita achados. Inclua somente hosts do escopo: " + ", ".join(hosts))
    obtido, tokens, erros = {}, 0, 0
    t = time.perf_counter()
    for bl in blocos:
        r = provedores.chamar("ollama", URL, "", modelo, sistema, "\n".join(bl), ESQ, 8192, 1500, 180)
        tokens += r.entrada + r.saida
        try:
            for a in json.loads(r.texto)["achados"]:
                obtido.setdefault((a["host"].strip().lower().removeprefix("https://").split("/")[0], a["regra"].strip()), a["severidade"])
        except (ValueError, KeyError, TypeError):
            erros += 1
    return {**nota(obtido, gabarito), "tokens": tokens, "chamadas": len(blocos), "segundos": round(time.perf_counter() - t, 1), "com_evidencia": 0.0, "respostas_invalidas": erros}


def main():
    modelo = sys.argv[1] if len(sys.argv) > 1 else "qwen2.5:3b"
    sementes = [int(x) for x in sys.argv[2].split(",")] if len(sys.argv) > 2 else [1, 2, 3]
    provedores.chamar("ollama", URL, "", modelo, "x", "x", {"type": "object"}, 8192, 5, 180)  # carrega o modelo fora da medição
    rodadas = []
    for s in sementes:
        hosts, gab, bruto = conjunto(s)
        x = {"semente": s, "gabarito": len(gab), "bytes": len(bruto), "hibrida": hibrida(modelo, hosts, gab, bruto), "so_llm": so_llm(modelo, hosts, gab, bruto)}
        rodadas.append(x)
        print(json.dumps(x, ensure_ascii=False), flush=True)
    saida = {"data": agora(), "modelo": modelo, "sistema": platform.platform(), "python": platform.python_version(), "rodadas": rodadas}
    (RAIZ / "benchmarks" / f"resultado-{modelo.replace(':', '-')}.json").write_text(json.dumps(saida, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
