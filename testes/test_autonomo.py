import sqlite3

import pytest

from conftest import preparar
from chimera import verificacoes
from chimera.db import Banco
from chimera.guardian import Bloqueado


def test_planejador_autonomo_agenda_somente_observacao(n, modelo, monkeypatch):
    admin = n.contas.criar("operador", "Operador", "senha-bem-longa-1", "admin")
    usuario = n.banco.um("SELECT * FROM usuarios WHERE id=?", admin)
    pid = preparar(n, usuario)
    n.grafo.no(pid, "servico", "app.exemplo.com:443", servico="https")
    n.grafo.no(pid, "servico", "app.exemplo.com:22", servico="ssh")
    chamadas = []

    def observar(projeto, acao, parametros, ator, autonomo=False, campanha=None, missao=None):
        chamadas.append((projeto, acao, parametros, ator))
        return {"evidencia": "a" * 32, "achados": 0, "ativos": 1}

    monkeypatch.setattr(n, "verificar", observar)
    n.fila.enfileirar(pid, "planner", {"revisao": "1", "autonomo": True, "usuario": "operador"})
    assert n.fila.drenar() == 2
    assert chamadas == [(pid, "http.observar", {"url": "https://app.exemplo.com:443/"}, "operador")]
    assert n.banco.valor("SELECT count(*) FROM tarefas WHERE projeto=? AND agente='sonda'", pid) == 1


def test_planejador_normal_nao_dispara_sonda(n, admin):
    pid = preparar(n, admin)
    n.grafo.no(pid, "servico", "app.exemplo.com:80", servico="http")
    n.fila.enfileirar(pid, "planner", {"revisao": "1"})
    n.fila.drenar()
    assert n.banco.valor("SELECT count(*) FROM tarefas WHERE projeto=? AND agente='sonda'", pid) == 0


def test_ciclo_autonomo_guarda_evidencia_e_para_sem_novidade(n, admin, monkeypatch):
    pid = preparar(n, admin)
    n.grafo.no(pid, "servico", "app.exemplo.com:80", servico="http")
    chamadas = []

    def observar(guardian, projeto, parametros, ator):
        chamadas.append(parametros["url"])
        return {"ativos": [{"host": "app.exemplo.com", "porta": 80, "protocolo": "tcp", "servico": "http", "url": parametros["url"]}],
                "achados": [], "resposta": {"status": 200}}

    monkeypatch.setitem(verificacoes.VERIFICACOES, "http.observar", (observar, {"url"}))
    n.fila.enfileirar(pid, "planner", {"revisao": "inicio", "autonomo": True, "usuario": admin["login"]})
    assert 3 <= n.fila.drenar() < 30
    assert chamadas == ["http://app.exemplo.com:80/"]
    assert n.banco.valor("SELECT count(*) FROM evidencias WHERE projeto=? AND tipo='verificacao'", pid) == 1
    assert n.banco.valor("SELECT count(*) FROM tarefas WHERE projeto=? AND agente='planner'", pid) == 2


def test_campanha_limita_acoes_e_pode_ser_revogada(n, admin):
    pid = preparar(n, admin)
    campanha = n.guardian.criar_campanha(pid, ["rede.portas"], 30, 2, admin)
    p = {"host": "app.exemplo.com", "portas": "80"}
    n.guardian.consumir(pid, "rede.portas", p, campanha, "mari")
    n.guardian.consumir(pid, "rede.portas", p, campanha, "mari")
    with pytest.raises(Bloqueado):
        n.guardian.consumir(pid, "rede.portas", p, campanha, "mari")
    with pytest.raises(Bloqueado):
        n.guardian.consumir(pid, "http.reflexo", {"url": "http://app.exemplo.com/", "parametro": "q"}, campanha, "mari")
    n.guardian.revogar_campanha(pid, campanha, admin)
    assert n.banco.valor("SELECT situacao FROM campanhas WHERE id=?", campanha) == "revogada"


def test_campanha_ativa_descobre_portas_sem_pedir_cada_acao(n, admin, monkeypatch):
    pid = preparar(n, admin, escopo=(("incluir", "host", "app.exemplo.com", "80,443"),))
    campanha = n.guardian.criar_campanha(pid, ["rede.portas"], 30, 3, admin)
    chamadas = []

    def verificar(projeto, acao, parametros, ator, autonomo=False, campanha=None, missao=None):
        chamadas.append((acao, parametros, campanha))
        return {"evidencia": "a" * 32, "achados": 0, "ativos": 0}

    monkeypatch.setattr(n, "verificar", verificar)
    n.fila.enfileirar(pid, "planner", {"revisao": "inicio", "autonomo": True, "usuario": "mari", "campanha": campanha})
    n.fila.drenar()
    assert ("rede.portas", {"host": "app.exemplo.com", "portas": "80,443"}, campanha) in chamadas
    assert all(x[0] != "http.reflexo" for x in chamadas)


def test_banco_v1_migra_campanhas_e_missoes(n):
    n.banco.fechar()
    with sqlite3.connect(n.cfg.banco) as c:
        c.execute("DROP TABLE campanhas")
        c.execute("DROP TABLE missoes")
        c.execute("PRAGMA user_version=1")
    atualizado = Banco(n.cfg.banco)
    assert atualizado.valor("SELECT count(*) FROM campanhas") == 0
    assert atualizado.valor("SELECT count(*) FROM missoes") == 0
    assert atualizado.valor("PRAGMA user_version") == 3
    atualizado.fechar()


def test_banco_v2_migra_missoes(n):
    n.banco.fechar()
    with sqlite3.connect(n.cfg.banco) as c:
        c.execute("DROP TABLE missoes")
        c.execute("PRAGMA user_version=2")
    atualizado = Banco(n.cfg.banco)
    assert atualizado.valor("SELECT count(*) FROM missoes") == 0
    assert atualizado.valor("PRAGMA user_version") == 3
    atualizado.fechar()


def test_missao_persegue_objetivo_e_encerra_no_plato(n, admin, monkeypatch):
    pid = preparar(n, admin)
    n.grafo.no(pid, "servico", "app.exemplo.com:80", servico="http")

    def observar(guardian, projeto, parametros, ator):
        return {"ativos": [{"host": "app.exemplo.com", "porta": 80, "protocolo": "tcp", "servico": "http", "url": parametros["url"]}],
                "achados": [], "resposta": {"status": 200}}

    monkeypatch.setitem(verificacoes.VERIFICACOES, "http.observar", (observar, {"url"}))
    monkeypatch.setitem(verificacoes.VERIFICACOES, "http.descobrir", (lambda *args: {"ativos": [], "achados": [], "links": []}, {"url"}))
    mid = n.iniciar_missao(pid, "Examinar a exposição web do serviço", None, 5, admin["login"])["id"]
    assert 3 <= n.fila.drenar() < 30
    m = n.banco.um("SELECT estado,usadas FROM missoes WHERE id=?", mid)
    assert m == {"estado": "concluida", "usadas": 2}
    assert n.banco.valor("SELECT count(*) FROM evidencias WHERE projeto=? AND json_extract(meta,'$.missao')=?", pid, mid) == 2


def test_missao_encerra_apos_falha_de_conexao(n, admin, monkeypatch):
    pid = preparar(n, admin)
    n.grafo.no(pid, "servico", "app.exemplo.com:80", servico="http")

    def indisponivel(*args):
        raise OSError("serviço indisponível")

    monkeypatch.setitem(verificacoes.VERIFICACOES, "http.observar", (indisponivel, {"url"}))
    mid = n.iniciar_missao(pid, "Examinar a exposição web do serviço", None, 5, admin["login"])["id"]
    n.fila.drenar()
    assert n.banco.valor("SELECT estado FROM missoes WHERE id=?", mid) == "concluida"
    assert n.banco.valor("SELECT saida FROM tarefas WHERE projeto=? AND agente='sonda'", pid).find("serviço indisponível") >= 0


def test_missao_parada_nao_executa(n, admin):
    pid = preparar(n, admin)
    n.grafo.no(pid, "servico", "app.exemplo.com:80", servico="http")
    mid = n.iniciar_missao(pid, "Examinar a exposição web do serviço", None, 5, admin["login"])["id"]
    n.parar_missao(pid, mid, admin["login"])
    n.fila.drenar()
    assert n.banco.valor("SELECT count(*) FROM tarefas WHERE projeto=? AND agente='sonda'", pid) == 0


def test_descoberta_web_mantem_host_e_remove_valores_da_query(n, admin, monkeypatch):
    pid = preparar(n, admin)

    def resposta(*args):
        return {"url": "http://app.exemplo.com/", "status": 200, "cabecalhos": [["Content-Type", "text/html"]],
                "corpo": '<a href="/busca?q=segredo&id=42">Busca</a><a href="https://fora.com/">Fora</a><a href="javascript:alert(1)">JS</a>'}

    monkeypatch.setattr(verificacoes, "requisitar", resposta)
    r = verificacoes.descobrir(n.guardian, pid, {"url": "http://app.exemplo.com/"}, "mari")
    assert r["links"] == ["http://app.exemplo.com/busca?q=&id="]
    assert len(r["ativos"]) == 1

