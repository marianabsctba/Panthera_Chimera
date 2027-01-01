import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from chimera.config import Config  # noqa: E402
from chimera.nucleo import Nucleo  # noqa: E402
from chimera.provedores import Resposta  # noqa: E402
from laboratorio import subir  # noqa: E402

DNS = {"app.exemplo.com": ["93.184.216.34"], "interno.exemplo.com": ["10.0.0.5"], "meta.exemplo.com": ["169.254.169.254"],
       "misto.exemplo.com": ["93.184.216.34", "127.0.0.1"], "fora.com": ["93.184.216.35"], "mapeado.exemplo.com": ["::ffff:10.0.0.5"]}


def resolver(host, porta):
    if host not in DNS:
        raise OSError
    return DNS[host]


class ModeloFalso:
    """Dublê do provedor. Existe só nos testes: guarda o que recebeu e devolve o que foi combinado."""

    def __init__(self):
        self.chamadas, self.resposta, self.erro = [], {"ok": "sim"}, None

    def __call__(self, tipo, url, segredo, modelo, sistema, usuario, esquema, contexto, max_saida, limite):
        self.chamadas.append({"modelo": modelo, "sistema": sistema, "usuario": usuario, "segredo": segredo})
        if self.erro:
            raise self.erro
        r = self.resposta(usuario) if callable(self.resposta) else self.resposta
        return Resposta(r if isinstance(r, str) else json.dumps(r), 100, 20)


@pytest.fixture
def modelo():
    return ModeloFalso()


@pytest.fixture
def n(tmp_path, modelo):
    x = Nucleo(Config(tmp_path, b"k" * 32), resolver=resolver, chamar=modelo)
    yield x
    x.banco.fechar()


@pytest.fixture
def admin(n):
    uid = n.contas.criar("mari", "Mari", "senha-bem-longa-1", "admin")
    return n.banco.um("SELECT * FROM usuarios WHERE id=?", uid)


def preparar(n, admin, nome="Projeto", escopo=(("incluir", "curinga", "*.exemplo.com", ""),)):
    from chimera.db import agora, novo_id
    cid = novo_id()
    n.banco.inserir("clientes", id=cid, nome="Cliente " + nome, criado=agora())
    pid = n.criar_projeto(cid, nome, admin)
    n.banco.exec("UPDATE projetos SET situacao='ativo',roe='{\"max_por_segundo\":200}' WHERE id=?", pid)
    t = datetime.now(timezone.utc)
    n.autorizar(pid, "Diretora", "CT-1", (t - timedelta(days=1)).isoformat(), (t + timedelta(days=5)).isoformat(), "mari")
    for e in escopo:
        n.incluir_escopo(pid, *e, "mari")
    return pid


@pytest.fixture
def pid(n, admin):
    return preparar(n, admin)


@pytest.fixture
def lab():
    s, classe = subir()
    yield s.server_address[1], classe
    s.shutdown()
    s.server_close()


def por_modelo(n, local=True, nivel=1, nome="m1", preco=0.0):
    from chimera.db import novo_id
    from chimera.seguranca import cifrar
    v, m = novo_id(), novo_id()
    n.banco.inserir("provedores", id=v, nome="prov" + v[:6], tipo="openai", url="https://x", local=int(local), segredo=cifrar(b"k" * 32, b"chave-do-provedor", "provedor:" + v))
    n.banco.inserir("modelos", id=m, provedor=v, modelo=nome, nivel=nivel, contexto=8192, preco_entrada=preco, preco_saida=preco)
    return m
