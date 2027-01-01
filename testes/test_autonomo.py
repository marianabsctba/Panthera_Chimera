from conftest import preparar
from chimera import verificacoes


def test_planejador_autonomo_agenda_somente_observacao(n, modelo, monkeypatch):
    admin = n.contas.criar("operador", "Operador", "senha-bem-longa-1", "admin")
    usuario = n.banco.um("SELECT * FROM usuarios WHERE id=?", admin)
    pid = preparar(n, usuario)
    n.grafo.no(pid, "servico", "app.exemplo.com:443", servico="https")
    n.grafo.no(pid, "servico", "app.exemplo.com:22", servico="ssh")
    chamadas = []

    def observar(projeto, acao, parametros, ator, autonomo=False):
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

