import asyncio
import base64
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from conftest import preparar

from chimera.guardian import Bloqueado, normalizar_host, normalizar_regra
from chimera.proxy import Proxy


def motivo(n, pid, host, porta=443, acao="http.observar"):
    d = n.guardian.decidir(pid, acao, host, porta, "t")
    return "ok" if d.permitido else d.motivo


def test_permite_no_escopo_e_devolve_ip_fixo(n, pid):
    d = n.guardian.decidir(pid, "http.observar", "APP.exemplo.com.", 443, "t")
    assert d.permitido and d.ips == ["93.184.216.34"]


@pytest.mark.parametrize("host,trecho", [
    ("fora.com", "fora do escopo"), ("exemplo.com", "fora do escopo"), ("app.exemplo.com.fora.com", "fora do escopo"), ("xexemplo.com", "fora do escopo"),
    ("interno.exemplo.com", "interno"), ("misto.exemplo.com", "interno"), ("mapeado.exemplo.com", "interno"), ("meta.exemplo.com", "proibido"),
    ("nao-existe.exemplo.com", "não resolve"), ("2130706433", "inválido"), ("0x7f.1", "inválido"), ("127.1", "inválido"), ("a b.exemplo.com", "inválido"), ("", "inválido"),
    ("app.exemplo.com@fora.com", "inválido"), ("app.exemplo.com/..", "inválido"), ("app.exemplo.com\r\nx", "inválido")])
def test_bloqueios(n, pid, host, trecho):
    assert trecho in motivo(n, pid, host)
    assert n.banco.valor("SELECT count(*) FROM decisoes WHERE permitido=0") == 1


def test_exclusao_vence_inclusao_e_portas(n, pid):
    n.incluir_escopo(pid, "excluir", "host", "app.exemplo.com", "22", "t")
    assert motivo(n, pid, "app.exemplo.com", 22) != "ok"
    assert motivo(n, pid, "app.exemplo.com", 443) == "ok"
    n.incluir_escopo(pid, "excluir", "cidr", "93.184.216.0/24", "", "t")
    assert "excluído" in motivo(n, pid, "app.exemplo.com", 443)


def test_interno_passa_so_com_ip_autorizado(n, pid):
    n.incluir_escopo(pid, "incluir", "cidr", "10.0.0.0/28", "", "t")
    assert motivo(n, pid, "interno.exemplo.com") == "ok"


def test_metadados_nunca_passam(n, pid):
    n.incluir_escopo(pid, "incluir", "cidr", "169.254.0.0/16", "", "t")
    assert motivo(n, pid, "169.254.169.254", 80) != "ok"


def test_propria_plataforma(n, pid):
    n.incluir_escopo(pid, "incluir", "host", "127.0.0.1", "", "t")
    assert "própria" in motivo(n, pid, "127.0.0.1", 8600)


def test_vigencia(n, pid):
    b = n.banco
    t = datetime.now(timezone.utc)
    b.inserir("janelas", id="j", projeto=pid, inicio=(t + timedelta(hours=1)).isoformat(), fim=(t + timedelta(hours=2)).isoformat())
    assert "janela" in motivo(n, pid, "app.exemplo.com")
    b.exec("DELETE FROM janelas")
    b.exec("UPDATE autorizacoes SET revogada=1")
    assert "autorização" in motivo(n, pid, "app.exemplo.com")
    b.exec("UPDATE autorizacoes SET revogada=0,fim=?", (t - timedelta(hours=1)).isoformat())
    assert "autorização" in motivo(n, pid, "app.exemplo.com")
    b.exec("UPDATE projetos SET situacao='encerrado'")
    assert "ativo" in motivo(n, pid, "app.exemplo.com")


def test_parada_global_e_de_projeto(n, admin, pid):
    outro = preparar(n, admin, "Outro")
    n.guardian.parar(True, "t", pid)
    assert "parada" in motivo(n, pid, "app.exemplo.com") and motivo(n, outro, "app.exemplo.com") == "ok"
    n.guardian.parar(True, "t")
    assert "parada" in motivo(n, outro, "app.exemplo.com")
    n.guardian.parar(False, "t")
    assert motivo(n, outro, "app.exemplo.com") == "ok" and "parada" in motivo(n, pid, "app.exemplo.com")


def test_limites(n, pid):
    n.banco.exec("UPDATE projetos SET roe='{\"max_por_segundo\":2,\"max_conexoes\":3}'")
    assert [motivo(n, pid, "app.exemplo.com") for _ in range(3)][-1] == "limite por segundo atingido"
    time.sleep(1.05)
    assert motivo(n, pid, "app.exemplo.com") == "ok"
    assert "conexões" in motivo(n, pid, "app.exemplo.com")


def test_acao_desconhecida(n, pid):
    assert "desconhecida" in motivo(n, pid, "app.exemplo.com", acao="shell")


def test_regras_invalidas():
    for t, v in (("cidr", "0.0.0.0/0"), ("curinga", "*.com"), ("host", "a..b"), ("xx", "a")):
        with pytest.raises(ValueError):
            normalizar_regra(t, v)
    assert normalizar_host("ação.com").encode().decode("idna") == "ação.com"


P = {"url": "https://app.exemplo.com/", "parametro": "q"}


def aprovar(n, pid, admin, acao="http.reflexo", p=P):
    a = n.guardian.pedir(pid, acao, p, "validar busca do site", "mari")
    n.guardian.decidir_aprovacao(a, pid, True, admin)
    return a


def test_aprovacao_exata_unica_e_com_prazo(n, pid, admin):
    g = n.guardian
    with pytest.raises(Bloqueado):
        g.consumir(pid, "http.reflexo", P, None, "t")
    a = aprovar(n, pid, admin)
    with pytest.raises(Bloqueado):
        g.consumir(pid, "http.reflexo", {**P, "parametro": "outro"}, a, "t")
    g.consumir(pid, "http.reflexo", P, a, "t")
    with pytest.raises(Bloqueado):
        g.consumir(pid, "http.reflexo", P, a, "t")
    a = aprovar(n, pid, admin)
    n.banco.exec("UPDATE aprovacoes SET expira=1 WHERE id=?", a)
    with pytest.raises(Bloqueado):
        g.consumir(pid, "http.reflexo", P, a, "t")


def test_aprovacao_nao_serve_em_outro_projeto_nem_duas_vezes_em_paralelo(n, pid, admin):
    outro = preparar(n, admin, "Outro")
    a = aprovar(n, pid, admin)
    with pytest.raises(Bloqueado):
        n.guardian.consumir(outro, "http.reflexo", P, a, "t")

    def tentar(_):
        try:
            n.guardian.consumir(pid, "http.reflexo", P, a, "t")
            return 1
        except Bloqueado:
            return 0
        finally:
            n.banco.fechar()
    with ThreadPoolExecutor(6) as ex:
        assert sum(ex.map(tentar, range(6))) == 1


def test_pentester_nao_aprova(n, pid, admin):
    a = n.guardian.pedir(pid, "http.reflexo", P, "validar busca do site", "p")
    with pytest.raises(Bloqueado):
        n.guardian.decidir_aprovacao(a, pid, True, {"login": "p", "papel": "pentester"})


def test_parada_cancela_aprovacao(n, pid, admin):
    a = aprovar(n, pid, admin)
    n.guardian.parar(True, "t", pid)
    n.guardian.parar(False, "t", pid)
    with pytest.raises(Bloqueado):
        n.guardian.consumir(pid, "http.reflexo", P, a, "t")


# Proxy de saída
def sessao(n, pid, admin):
    p = {"minutos": 5, "ferramenta": "zap"}
    return n.guardian.emitir_token(pid, p, aprovar(n, pid, admin, "proxy.sessao", p), "mari")["token"]


async def pedir(porta, linha, token=None, extra=""):
    r, w = await asyncio.open_connection("127.0.0.1", porta)
    cred = f"Proxy-Authorization: Basic {base64.b64encode(f'chimera:{token}'.encode()).decode()}\r\n" if token else ""
    w.write(f"{linha}\r\n{cred}{extra}\r\n".encode())
    dado = await asyncio.wait_for(r.read(), 10)
    w.close()
    return dado.decode("utf-8", "replace")


def test_proxy_autoriza_bloqueia_e_troca_host(n, pid, admin, lab):
    porta_lab, classe = lab
    n.incluir_escopo(pid, "incluir", "host", "127.0.0.1", str(porta_lab), "t")
    token = sessao(n, pid, admin)

    async def roda():
        s = await Proxy(n.guardian).iniciar("127.0.0.1", 0)
        p = s.sockets[0].getsockname()[1]
        async with s:
            assert " 407 " in await pedir(p, f"GET http://127.0.0.1:{porta_lab}/ HTTP/1.1")
            assert " 407 " in await pedir(p, f"GET http://127.0.0.1:{porta_lab}/ HTTP/1.1", "falso")
            assert "Busca" in await pedir(p, f"GET http://127.0.0.1:{porta_lab}/?q=oi HTTP/1.1", token, "Host: fora.com\r\n")
            assert "fora do escopo" in await pedir(p, "GET http://fora.com/ HTTP/1.1", token)
            assert "fora do escopo" in await pedir(p, "CONNECT fora.com:443 HTTP/1.1", token)
            assert " 403 " in await pedir(p, "CONNECT 169.254.169.254:80 HTTP/1.1", token)
    asyncio.run(roda())
    assert classe.pedidos == ["/?q=oi"]


def test_parada_derruba_tunel_aberto(n, pid, admin):
    async def roda():
        async def mudo(r, w):
            try:
                await r.read()
            finally:
                w.close()
        alvo = await asyncio.start_server(mudo, "127.0.0.1", 0)
        pa = alvo.sockets[0].getsockname()[1]
        n.incluir_escopo(pid, "incluir", "host", "127.0.0.1", str(pa), "t")
        token = sessao(n, pid, admin)
        s = await Proxy(n.guardian, 0.05).iniciar("127.0.0.1", 0)
        r, w = await asyncio.open_connection("127.0.0.1", s.sockets[0].getsockname()[1])
        w.write(f"CONNECT 127.0.0.1:{pa} HTTP/1.1\r\nProxy-Authorization: Basic {base64.b64encode(f'c:{token}'.encode()).decode()}\r\n\r\n".encode())
        assert b"200" in await r.readuntil(b"\r\n\r\n")
        n.guardian.parar(True, "t", pid)
        assert await asyncio.wait_for(r.read(), 3) == b""
        w.close()
        s.close()
        alvo.close()
    asyncio.run(roda())
