import json
import re
import sqlite3

import pytest
from conftest import por_modelo, preparar

from chimera.adaptadores import Achado, Invalido, interpretar
from chimera.adaptadores.ferramentas import base_cve
from chimera.evidencias import Violada
from chimera.guardian import Bloqueado

NMAP = b"""<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="93.184.216.34" addrtype="ipv4"/><hostnames><hostname name="app.exemplo.com" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.18.0"/></port><port protocol="tcp" portid="81"><state state="closed"/></port></ports></host>
<host><status state="up"/><address addr="8.8.8.8" addrtype="ipv4"/><ports><port protocol="tcp" portid="53"><state state="open"/></port></ports></host></nmaprun>"""


def nuc(**k):
    return json.dumps({"template-id": k.get("id", "CVE-2021-23017"), "info": {"name": k.get("nome", "nginx resolver"), "severity": k.get("sev", "high"), "classification": {"cve-id": [k["cve"]] if k.get("cve") else None, "cwe-id": ["cwe-79"]}},
                       "host": "https://app.exemplo.com", "matched-at": k.get("em", "https://app.exemplo.com/")})


def imp(n, pid, f, dado, nome="x"):
    r = n.importar(pid, f, dado if isinstance(dado, bytes) else dado.encode(), nome, "mari")
    n.fila.drenar()
    assert not n.banco.todos("SELECT agente,erro FROM tarefas WHERE situacao<>'feita'")
    return r


def test_nmap_ao_grafo_com_procedencia(n, pid):
    imp(n, pid, "nmap", NMAP)
    g = n.grafo.completo(pid)
    assert {x["tipo"] for x in g["nos"]} == {"dominio", "servico", "dependencia", "evidencia"}
    assert not any("8.8.8.8" in x["chave"] for x in g["nos"])
    assert all(a["evidencia"] and a["origem"] == "nmap" and 0 < a["confianca"] <= 1 and a["criado"] for a in g["arestas"])


def test_correlacao_prioridade_e_reimportacao(n, pid):
    n.banco.inserir("base_cve", id="CVE-2021-23017", descricao="d", cvss=7.7, cwe='["CWE-193"]', explorada=1)
    l = nuc(cve="CVE-2021-23017")
    imp(n, pid, "nuclei", l)
    assert imp(n, pid, "nuclei", l)["repetida"]
    imp(n, pid, "nuclei", nuc(cve="CVE-2021-23017", em="https://app.exemplo.com/outro"))
    a = n.banco.todos("SELECT * FROM achados")
    assert len(a) == 1 and a[0]["prioridade"] == 9.7 and a[0]["estado"] == "suspeita" and a[0]["remediacao"]
    assert n.banco.valor("SELECT count(*) FROM achado_evidencia") == 2


def test_fora_do_escopo_e_contado_e_descartado(n, pid):
    imp(n, pid, "nuclei", nuc(em="https://fora.com/"))
    assert n.banco.valor("SELECT count(*) FROM achados") == 0
    assert json.loads(n.banco.valor("SELECT saida FROM tarefas WHERE agente='evidence'"))["fora_do_escopo"] == 1


def test_validacao_so_por_pessoa(n, pid, admin):
    imp(n, pid, "nuclei", nuc())
    aid = n.banco.valor("SELECT id FROM achados")
    with pytest.raises(sqlite3.IntegrityError):
        n.banco.exec("UPDATE achados SET estado='validado' WHERE id=?", aid)
    with pytest.raises(sqlite3.IntegrityError):
        n.achados.registrar(pid, Achado("r", "t", "alta", "app.exemplo.com"), None, "x", "validado")
    with pytest.raises(ValueError):
        n.achados.mudar(pid, aid, "validado", "curto", admin)
    with pytest.raises(ValueError):
        n.achados.mudar(pid, aid, "corrigido", "justificativa longa", admin)
    n.achados.mudar(pid, aid, "validado", "reproduzido manualmente", admin)
    with pytest.raises(ValueError, match="reteste"):
        n.achados.mudar(pid, aid, "corrigido", "justificativa longa", admin)


def test_ferramentas():
    t = json.dumps({"ArtifactName": "a", "Results": [{"Target": "go.mod", "Vulnerabilities": [{"VulnerabilityID": "CVE-2024-1234", "PkgName": "p", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "CRITICAL", "CVSS": {"nvd": {"V3Score": 9.8}}}]}]})
    r = interpretar("trivy", t.encode()).achados[0]
    assert (r.severidade, r.cvss, r.cve) == ("critica", 9.8, ["CVE-2024-1234"])
    g = interpretar("gitleaks", json.dumps([{"RuleID": "aws", "File": "a.py", "StartLine": 3, "Secret": "SEGREDO-REAL", "Match": "k=SEGREDO-REAL"}]).encode())
    assert "SEGREDO-REAL" not in str(g)
    s = interpretar("semgrep", json.dumps({"results": [{"check_id": "x.sql-injection", "path": "a.py", "start": {"line": 1}, "extra": {"severity": "ERROR", "message": "m", "metadata": {"cwe": ["CWE-89: SQL"]}}}]}).encode())
    assert s.achados[0].cwe == ["CWE-89"]
    z = interpretar("zap", json.dumps({"site": [{"@name": "https://app.exemplo.com", "alerts": [{"pluginid": "1", "alert": "CSP Header Not Set", "riskcode": "2", "cweid": "693", "desc": "<p>d</p>", "instances": [{"uri": "u", "method": "GET"}]}]}]}).encode())
    assert z.achados[0].tipo == "configuracao" and z.achados[0].descricao == "d"
    x = interpretar("testssl", json.dumps([{"id": "TLS1", "ip": "app.exemplo.com/93.184.216.34", "port": "443", "severity": "LOW", "finding": "offered"}]).encode())
    assert x.achados[0].severidade == "baixa" and x.ativos[0].host == "app.exemplo.com"
    k = interpretar("tshark", json.dumps([{"_source": {"layers": {"ip": {"ip.dst": "10.0.0.1"}, "tcp": {"tcp.dstport": "80"}, "http": {"http.authorization": "Basic abc"}}}}]).encode())
    assert k.achados[0].cwe == ["CWE-319"] and "abc" not in str(k)


def test_entrada_maliciosa():
    bomba = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><nmaprun><host>&a;</host></nmaprun>'
    for f, d in (("nmap", bomba), ("nmap", b"<x/>"), ("zap", b"{}"), ("zap", b"[" * 100000), ("nuclei", b"{}"), ("trivy", b"{}"), ("openapi", b"{}"), ("nada", b"x"), ("chimera", b"{}")):
        with pytest.raises(Invalido):
            interpretar(f, d)


API = json.dumps({"openapi": "3.0.0", "servers": [{"url": "https://app.exemplo.com/v1"}], "security": [{"b": []}],
                  "paths": {"/pedidos/{id}": {"get": {}, "delete": {}}, "/publico": {"post": {"security": []}}, "/cupom": {"post": {}}}})


def test_openapi_gera_hipoteses_e_ia_nao_inventa_rota(n, pid, modelo):
    por_modelo(n, nivel=2)
    modelo.resposta = {"hipoteses": [{"titulo": "Cupom repetido", "rota": "POST /cupom", "motivo": "m", "verificacao": "v"}, {"titulo": "Inventada", "rota": "/admin/secreto", "motivo": "m", "verificacao": "v"}]}
    r = n.importar(pid, "openapi", API.encode(), "api.json", "mari")
    assert r["tarefa"]
    n.fila.drenar()
    t = {a["titulo"]: a["estado"] for a in n.banco.todos("SELECT * FROM achados")}
    assert t["Cupom repetido"] == "hipotese" and not any("Inventada" in x for x in t)
    assert t["Conferir autorização por objeto em /pedidos/{id}"] == "hipotese"
    assert any("/publico" in x and e == "suspeita" for x, e in t.items())


def test_ia_nao_muda_estado_nem_severidade(n, pid, modelo):
    por_modelo(n, nivel=2)
    modelo.resposta = lambda u: {"duvidas": [{"achado": u.split("[")[2].split("]")[0], "duvida": "trecho não prova"}], "estado": "falso_positivo"}
    imp(n, pid, "nuclei", nuc())
    a = n.banco.um("SELECT * FROM achados")
    assert (a["estado"], a["severidade"]) == ("suspeita", "alta") and "IA:" not in a["critica"]  # campo extra derruba a resposta


def test_critic_usa_referencia_valida(n, pid, modelo):
    por_modelo(n, nivel=2)

    def resp(u):
        cod = re.search(r"\[(A\d+)\]", u)[1]
        return {"duvidas": [{"achado": cod, "duvida": "trecho não prova"}, {"achado": "deadbeef", "duvida": "inventado"}]}
    modelo.resposta = resp
    imp(n, pid, "nuclei", nuc())
    assert "IA: trecho não prova" in n.banco.valor("SELECT critica FROM achados") and "inventado" not in n.banco.valor("SELECT critica FROM achados")


def test_lab_observar_reflexo_e_reteste(n, pid, admin, lab):
    porta, classe = lab
    n.incluir_escopo(pid, "incluir", "host", "127.0.0.1", str(porta), "t")
    url = f"http://127.0.0.1:{porta}/"
    n.verificar(pid, "http.observar", {"url": url}, "mari")
    n.fila.drenar()
    regras = {a["regra"] for a in n.banco.todos("SELECT regra FROM achados")}
    assert {"chimera:sem-csp", "chimera:cookie:sessionid", "chimera:http-sem-redirecionar"} <= regras
    p = {"url": url, "parametro": "q"}
    antes = len(classe.pedidos)
    with pytest.raises(Bloqueado):
        n.verificar(pid, "http.reflexo", p, "mari")
    assert len(classe.pedidos) == antes  # sem aprovação, nenhum pacote sai

    def aprovado():
        a = n.guardian.pedir(pid, "http.reflexo", p, "validar a busca", "mari")
        n.guardian.decidir_aprovacao(a, pid, True, admin)
        return a
    n.verificar(pid, "http.reflexo", p, "mari", aprovado())
    n.fila.drenar()
    x = n.banco.um("SELECT * FROM achados WHERE regra='chimera:reflexo:q'")
    assert x["severidade"] == "alta" and x["estado"] == "suspeita"
    n.achados.mudar(pid, x["id"], "validado", "marcador voltou intacto", admin)
    n.retestar(pid, x["id"], "mari", aprovacao=aprovado())
    n.fila.drenar()
    assert n.banco.valor("SELECT resultado FROM retestes ORDER BY criado DESC") == "persiste"
    classe.corrigido = True
    n.retestar(pid, x["id"], "mari", aprovacao=aprovado())
    n.fila.drenar()
    assert n.banco.valor("SELECT resultado FROM retestes ORDER BY criado DESC") == "nao_reproduzido"
    n.achados.mudar(pid, x["id"], "corrigido", "correção conferida no reteste", admin)


def test_redirecionamento_nao_e_seguido(n, pid, lab):
    n.incluir_escopo(pid, "incluir", "host", "127.0.0.1", str(lab[0]), "t")
    r = n.verificar(pid, "http.observar", {"url": f"http://127.0.0.1:{lab[0]}/sair"}, "mari")
    _, dado = n.cofre.ler(pid, r["evidencia"])
    assert json.loads(dado)["resposta"]["status"] == 302
    assert n.banco.valor("SELECT count(*) FROM decisoes") == 1


def test_portas(n, pid, admin, lab):
    n.incluir_escopo(pid, "incluir", "host", "127.0.0.1", "", "t")
    p = {"host": "127.0.0.1", "portas": str(lab[0])}
    a = n.guardian.pedir(pid, "rede.portas", p, "mapear serviços", "mari")
    n.guardian.decidir_aprovacao(a, pid, True, admin)
    assert n.verificar(pid, "rede.portas", p, "mari", a)["ativos"] == 1


def test_retomada_apos_queda(n, pid):
    linhas = "\n".join(nuc(id=f"t-{i}", nome=f"n{i}", em=f"https://app.exemplo.com/{i}") for i in range(450))
    n.importar(pid, "nuclei", linhas.encode(), "x", "mari")
    original, contagem = n.achados.registrar, [0]

    def cair(*a, **k):
        contagem[0] += 1
        if contagem[0] == 300:
            raise KeyboardInterrupt
        return original(*a, **k)
    n.achados.registrar = cair
    with pytest.raises(KeyboardInterrupt):
        n.fila.passo()
    n.achados.registrar = original
    assert json.loads(n.banco.valor("SELECT checkpoint FROM tarefas"))["feito"] == 200
    n.fila.recuperar()
    contagem[0] = 0
    n.achados.registrar = lambda *a, **k: (contagem.__setitem__(0, contagem[0] + 1), original(*a, **k))[1]
    n.fila.drenar()
    assert contagem[0] == 250 and n.banco.valor("SELECT count(*) FROM achados") == 450


def test_fila_idempotente_parada_e_erro(n, pid):
    r = n.importar(pid, "nmap", NMAP, "x", "mari")
    assert n.fila.enfileirar(pid, "evidence", {"evidencia": r["evidencia"]}) is None
    n.guardian.parar(True, "t", pid)
    assert n.fila.drenar() == 0
    n.guardian.parar(False, "t", pid)
    n.cofre._arquivo(r["evidencia"]).write_bytes(b"x" * 64)
    n.fila.drenar()
    assert n.banco.valor("SELECT situacao FROM tarefas") == "fila"  # será repetida com espera


def test_agente_sem_permissao(n, pid):
    from chimera.agentes import AGENTES
    c = AGENTES["report"].contexto(n, {"id": "x", "projeto": pid, "checkpoint": None}, 1e18)
    with pytest.raises(PermissionError):
        _ = c.achados
    with pytest.raises(PermissionError):
        AGENTES["analysis"].contexto(n, {"id": "x", "projeto": pid, "checkpoint": None}, 1e18).anotar("a", "estado", "validado")


def test_cofre(n, pid, admin):
    e = n.cofre.guardar(pid, b"conteudo secreto", "a.txt", "o", "anexo", "mari")
    arq = n.cofre._arquivo(e["id"])
    assert b"secreto" not in arq.read_bytes() and n.cofre.ler(pid, e["id"])[1] == b"conteudo secreto"
    assert n.cofre.guardar(pid, b"v2", "a.txt", "o", "anexo", "mari", serie=e["serie"])["versao"] == 2
    outro = preparar(n, admin, "Outro")
    with pytest.raises(KeyError):
        n.cofre.ler(outro, e["id"])
    with pytest.raises(KeyError):
        n.cofre.guardar(outro, b"v3", "a", "o", "anexo", "mari", serie=e["serie"])
    b = bytearray(arq.read_bytes())
    b[-1] ^= 1
    arq.write_bytes(b)
    with pytest.raises(Violada):
        n.cofre.ler(pid, e["id"])
    assert n.cofre.verificar(pid)["violadas"] == [e["id"]]


def test_retencao(n, pid):
    e = n.cofre.guardar(pid, b"x", "a", "o", "anexo", "mari")
    n.banco.exec("UPDATE evidencias SET criado='2020-01-01T00:00:00+00:00'")
    assert n.cofre.expurgar() == 0
    n.banco.exec("UPDATE projetos SET situacao='encerrado'")
    assert n.cofre.expurgar() == 1 and n.banco.valor("SELECT sha256 FROM evidencias") == e["sha256"]


def test_grafo_isolado_e_subgrafo(n, pid, admin):
    outro = preparar(n, admin, "Outro")
    a, b = n.grafo.no(pid, "ip", "1.1.1.1"), n.grafo.no(outro, "ip", "1.1.1.1")
    with pytest.raises(ValueError):
        n.grafo.ligar(pid, a, b, "x", "t", 1.0)
    ult = a
    for i in range(10):
        x = n.grafo.no(pid, "servico", f"s{i}")
        n.grafo.ligar(pid, ult, x, "expoe", "t", 0.9)
        ult = x
    s = n.grafo.subgrafo(pid, [a], 2)
    assert len(s["nos"]) == 3 and "expoe" in n.grafo.compacto(s)
    assert n.grafo.subgrafo(outro, [a], 2)["nos"] == []


def test_relatorio_escapa_e_separa(n, pid, admin):
    for i, titulo in enumerate(("<script>alert(1)</script>", "Só suspeita")):
        n.achados.registrar(pid, Achado(f"r{i}", titulo, "alta", "app.exemplo.com"), None, "x")
    aid = n.banco.valor("SELECT id FROM achados WHERE regra='r0'")
    n.achados.mudar(pid, aid, "validado", "reproduzido manualmente", admin)
    n.fila.enfileirar(pid, "report", {"tipo": "tecnico", "idioma": "pt", "usuario": "mari", "pedido": "a" * 32, "resumo_ia": False})
    n.fila.drenar()
    _, d = n.cofre.ler(pid, n.banco.valor("SELECT evidencia FROM relatorios"))
    t = d.decode()
    assert "<script>" not in t and "&lt;script&gt;" in t
    assert t.index("Achados validados") < t.index("ainda não confirmados") < t.index("Só suspeita")


def test_base_cve():
    k = base_cve(json.dumps({"catalogVersion": "1", "vulnerabilities": [{"cveID": "CVE-2024-1", "shortDescription": "d"}]}).encode())
    assert k[0]["explorada"] == 1
    with pytest.raises(Invalido):
        base_cve(b'{"a":1}')


def test_codigo_do_achado_nao_depende_da_posicao(n, pid, modelo):
    """O cache semântico reaproveita respostas que citam o código: ele não pode passar para outro achado quando a lista muda."""
    por_modelo(n, nivel=2)
    vistos = []
    modelo.resposta = lambda u: vistos.append(dict(re.findall(r"\[(A\d+)\] \w+ \w+ \S+ (Primeiro|Segundo)", u))) or {"duvidas": []}
    imp(n, pid, "nuclei", nuc(id="um", nome="Primeiro", sev="high"))
    imp(n, pid, "nuclei", nuc(id="dois", nome="Segundo", sev="critical"))
    por_titulo = [{t: c for c, t in v.items()} for v in vistos if v]
    assert len(por_titulo) >= 2 and len({v["Primeiro"] for v in por_titulo if "Primeiro" in v}) == 1
    assert por_titulo[-1]["Primeiro"] != por_titulo[-1].get("Segundo")
