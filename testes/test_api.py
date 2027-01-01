import io
import time

import pytest
from fastapi.testclient import TestClient

from chimera.api import criar_app
from chimera.seguranca import totp

SENHA = "senha-bem-longa-1"


class C:
    def __init__(self, app, login, codigo=""):
        self.c = TestClient(app, base_url="http://localhost")
        self.r = self.c.post("/api/entrar", json={"login": login, "senha": SENHA, "codigo": codigo})
        self.h = {"x-csrf": self.r.json().get("csrf", "")}

    def __call__(self, metodo, rota, corpo=None, **k):
        return self.c.request(metodo, "/api" + rota, json=corpo, headers=self.h, **k)


@pytest.fixture
def app(n):
    return criar_app(nucleo=n, trabalhadores=0)


@pytest.fixture
def adm(app, admin):
    return C(app, "mari")


def novo(adm, app, login, papel):
    uid = adm("POST", "/usuarios", {"login": login, "nome": login, "senha": SENHA, "papel": papel}).json()["id"]
    return uid, C(app, login)


def test_primeiro_acesso_uma_vez(n, app):
    c = TestClient(app, base_url="http://localhost")
    d = {"codigo": "errado", "login": "a", "nome": "A", "senha": SENHA}
    assert c.post("/api/primeiro-acesso", json=d).status_code == 401
    d["codigo"] = n.codigo_inicial
    assert c.post("/api/primeiro-acesso", json=d).status_code == 200
    assert c.post("/api/primeiro-acesso", json=d).status_code == 401


def test_sem_sessao_nada_abre(app, adm, pid):
    c = TestClient(app, base_url="http://localhost")
    abertas = {"/api/estado", "/api/entrar", "/api/primeiro-acesso", "/api/{resto:path}"}
    testadas = 0
    for r in app.routes:
        if getattr(r, "path", "").startswith("/api/") and r.path not in abertas:
            for m in r.methods - {"HEAD"}:
                url = r.path.replace("{pid}", pid)
                resp = c.request(m, url, json={} if m != "GET" else None)
                assert resp.status_code == 401, (m, r.path, resp.status_code)
                testadas += 1
    assert testadas > 50


def test_isolamento_entre_projetos(app, adm, pid):
    _, p = novo(adm, app, "bia", "pentester")
    assert p("GET", "/projetos").json() == []
    for r in app.routes:
        if "{pid}" in getattr(r, "path", "") and "GET" in r.methods:
            url = r.path.removeprefix("/api").replace("{pid}", pid).replace("{eid}", "x").replace("{aid}", "x")
            assert p("GET", url).status_code == 404, url
    assert p("GET", f"/eficiencia?projeto={pid}").json()["por_agente"] == []


def test_campanha_criada_uma_vez_e_usada_pelo_autonomo(app, adm, pid):
    r = adm("POST", f"/projetos/{pid}/campanhas", {"acoes": ["rede.portas", "http.reflexo"], "minutos": 30, "limite": 10})
    assert r.status_code == 200
    cid = r.json()["id"]
    assert adm("GET", f"/projetos/{pid}/campanhas").json()[0]["id"] == cid
    r = adm("POST", f"/projetos/{pid}/autonomo", {"campanha": cid})
    assert r.status_code == 200 and r.json()["tarefa"]
    assert adm("POST", f"/projetos/{pid}/campanhas/{cid}/revogar").status_code == 200
    assert adm("GET", f"/projetos/{pid}/campanhas").json()[0]["situacao"] == "revogada"


def test_missao_com_objetivo_e_parada(app, adm, pid):
    r = adm("POST", f"/projetos/{pid}/missoes", {"objetivo": "Mapear a superfície web autorizada", "limite": 8})
    assert r.status_code == 200
    mid = r.json()["id"]
    assert adm("GET", f"/projetos/{pid}/missoes").json()[0]["objetivo"] == "Mapear a superfície web autorizada"
    assert adm("POST", f"/projetos/{pid}/missoes/{mid}/parar").status_code == 200
    assert adm("GET", f"/projetos/{pid}/missoes").json()[0]["estado"] == "parada"


def test_papeis_e_csrf(app, adm, pid):
    uid, p = novo(adm, app, "bia", "pentester")
    assert adm("POST", f"/projetos/{pid}/membros/{uid}", {"dentro": True}).status_code == 200
    assert p("GET", f"/projetos/{pid}").status_code == 200
    assert p("POST", f"/projetos/{pid}/escopo", {"tipo": "host", "valor": "fora.com"}).status_code == 403
    assert p("GET", "/provedores").status_code == 403
    a = p("POST", f"/projetos/{pid}/aprovacoes", {"acao": "http.reflexo", "parametros": {"url": "https://app.exemplo.com/", "parametro": "q"}, "justificativa": "validar a busca"}).json()["id"]
    assert p("POST", f"/projetos/{pid}/aprovacoes/{a}", {"aprovar": True}).status_code == 403
    p.h = {}
    assert p("POST", f"/projetos/{pid}/planejar").status_code == 403
    assert adm("PATCH", f"/projetos/{pid}", {"chave": "x"}).status_code == 422


def test_mfa_completo(app, n, adm):
    import base64
    s = base64.b32decode(adm("POST", "/mfa/iniciar").json()["segredo"])
    passo = int(time.time() // 30)
    assert adm("POST", "/mfa/confirmar", {"codigo": "000000"}).status_code == 401
    assert adm("POST", "/mfa/confirmar", {"codigo": totp(s, passo)}).status_code == 200
    assert C(app, "mari").r.status_code == 401
    assert C(app, "mari", totp(s, passo)).r.status_code == 401  # código já usado
    assert C(app, "mari", totp(s, passo + 1)).r.status_code == 200


def test_exigir_mfa(app, n, adm, pid):
    assert adm("POST", "/ajustes", {"exigir_mfa": True}).status_code == 422
    n.banco.ajustar("exigir_mfa", "1")
    assert adm("GET", "/projetos").status_code == 403


def test_forca_bruta(app, admin):
    c = TestClient(app, base_url="http://localhost")
    rs = [c.post("/api/entrar", json={"login": "mari", "senha": "x"}).json()["detail"] for _ in range(10)]
    assert "Muitas" in rs[-1]
    assert C(app, "mari").r.status_code == 401


def test_host_e_cabecalhos(app, adm):
    assert TestClient(app, base_url="http://mal.com").get("/api/estado").status_code == 400
    r = adm("GET", "/eu")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"] and r.headers["cache-control"] == "no-store"
    assert adm.c.get("/..%2f..%2fchimera/config.py").text.find("Configuração") == -1


def test_importar_e_baixar(app, n, adm, pid):
    from test_fluxo import NMAP
    r = adm("POST", f"/projetos/{pid}/importar", data={"ferramenta": "nmap"}, files={"arquivo": ("a.xml", io.BytesIO(NMAP))})
    assert r.status_code == 200, r.text
    assert adm("POST", f"/projetos/{pid}/importar", data={"ferramenta": "chimera"}, files={"arquivo": ("a", b"{}")}).status_code == 422
    n.fila.drenar()
    assert len(adm("GET", f"/projetos/{pid}/ativos").json()) == 3
    d = adm("GET", f"/projetos/{pid}/evidencias/{r.json()['evidencia']}/arquivo")
    assert d.content == NMAP and d.headers["content-security-policy"] == "sandbox" and "attachment" in d.headers["content-disposition"]
    assert adm("GET", f"/projetos/{pid}/sarif").json()["version"] == "2.1.0"
    assert adm("POST", f"/projetos/{pid}/executar", {"acao": "http.observar", "parametros": {"url": "https://fora.com/"}}).status_code == 403


def test_religar_global_so_admin(app, adm):
    _, l = novo(adm, app, "lia", "lider")
    assert l("POST", "/parada", {"ligado": True}).status_code == 200
    assert l("POST", "/parada", {"ligado": False}).status_code == 403
    assert adm("POST", "/parada", {"ligado": False}).status_code == 200


def test_auditoria_detecta_adulteracao(n, adm):
    assert adm("GET", "/auditoria/verificar").json()["integra"]
    with pytest.raises(Exception, match="imutavel"):
        n.banco.exec("UPDATE auditoria SET ator='x' WHERE n=1")
    n.banco.exec("DROP TRIGGER auditoria_sem_update")
    n.banco.exec("UPDATE auditoria SET ator='x' WHERE n=1")
    assert adm("GET", "/auditoria/verificar").json() == {"integra": False, "registros": 0, "quebra": 1}


def test_auditoria_detecta_corte_no_fim(n, adm):
    n.banco.exec("DROP TRIGGER auditoria_sem_delete")
    n.banco.exec("DELETE FROM auditoria WHERE n=(SELECT max(n) FROM auditoria)")
    assert not n.auditoria.verificar()["integra"]


def test_segredo_do_provedor_nao_sai(n, adm):
    n.banco.exec("DELETE FROM provedores")
    r = adm("POST", "/provedores", {"nome": "l", "tipo": "ollama", "url": "http://127.0.0.1:11434", "segredo": "chave-secreta", "local": True})
    assert r.status_code == 200
    assert "chave-secreta" not in adm("GET", "/provedores").text and b"chave-secreta" not in n.banco.valor("SELECT segredo FROM provedores")
