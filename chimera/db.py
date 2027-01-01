"""Persistência em SQLite (WAL). Uma conexão por thread, escrita serializada pelo próprio banco."""
import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ESQUEMA = """
CREATE TABLE usuarios(id TEXT PRIMARY KEY, login TEXT UNIQUE NOT NULL, nome TEXT NOT NULL, senha TEXT NOT NULL,
  papel TEXT NOT NULL CHECK(papel IN('admin','lider','pentester','leitor')), totp BLOB, mfa INTEGER NOT NULL DEFAULT 0,
  totp_passo INTEGER NOT NULL DEFAULT 0, ativo INTEGER NOT NULL DEFAULT 1, criado TEXT NOT NULL);
CREATE TABLE sessoes(id TEXT PRIMARY KEY, usuario TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, mfa_ok INTEGER NOT NULL, expira REAL NOT NULL, criado TEXT NOT NULL);
CREATE TABLE clientes(id TEXT PRIMARY KEY, nome TEXT NOT NULL, contato TEXT NOT NULL DEFAULT '', criado TEXT NOT NULL);
CREATE TABLE projetos(id TEXT PRIMARY KEY, cliente TEXT NOT NULL REFERENCES clientes(id), nome TEXT NOT NULL,
  situacao TEXT NOT NULL DEFAULT 'rascunho' CHECK(situacao IN('rascunho','ativo','encerrado')), roe TEXT NOT NULL DEFAULT '{}',
  parado INTEGER NOT NULL DEFAULT 0, chave BLOB NOT NULL, retencao_dias INTEGER NOT NULL DEFAULT 365,
  ia_externa INTEGER NOT NULL DEFAULT 0, orcamento_tokens INTEGER NOT NULL DEFAULT 200000,
  marca TEXT NOT NULL DEFAULT '{}', criado TEXT NOT NULL);
CREATE TABLE membros(projeto TEXT NOT NULL REFERENCES projetos(id), usuario TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  PRIMARY KEY(projeto,usuario));
CREATE TABLE autorizacoes(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), responsavel TEXT NOT NULL,
  referencia TEXT NOT NULL, inicio TEXT NOT NULL, fim TEXT NOT NULL, evidencia TEXT, revogada INTEGER NOT NULL DEFAULT 0,
  usuario TEXT NOT NULL, criado TEXT NOT NULL);
CREATE TABLE escopo(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), efeito TEXT NOT NULL CHECK(efeito IN('incluir','excluir')),
  tipo TEXT NOT NULL CHECK(tipo IN('host','curinga','cidr')), valor TEXT NOT NULL, portas TEXT NOT NULL DEFAULT '',
  criado TEXT NOT NULL, UNIQUE(projeto,efeito,tipo,valor));
CREATE TABLE janelas(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), inicio TEXT NOT NULL, fim TEXT NOT NULL);
CREATE TABLE decisoes(id TEXT PRIMARY KEY, projeto TEXT NOT NULL, acao TEXT NOT NULL, destino TEXT NOT NULL,
  permitido INTEGER NOT NULL, motivo TEXT NOT NULL, ator TEXT NOT NULL, criado TEXT NOT NULL);
CREATE INDEX decisoes_projeto ON decisoes(projeto,criado);
CREATE TABLE aprovacoes(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), acao TEXT NOT NULL, parametros TEXT NOT NULL,
  impressao TEXT NOT NULL, justificativa TEXT NOT NULL, situacao TEXT NOT NULL DEFAULT 'pendente'
  CHECK(situacao IN('pendente','aprovada','negada','usada')), pedido_por TEXT NOT NULL, decidido_por TEXT, expira REAL,
  criado TEXT NOT NULL, decidido TEXT);
CREATE TABLE campanhas(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), acoes TEXT NOT NULL,
  limite INTEGER NOT NULL, usadas INTEGER NOT NULL DEFAULT 0, expira REAL NOT NULL,
  situacao TEXT NOT NULL DEFAULT 'ativa' CHECK(situacao IN('ativa','revogada')),
  criada_por TEXT NOT NULL, criado TEXT NOT NULL);
CREATE TABLE missoes(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), objetivo TEXT NOT NULL,
  campanha TEXT REFERENCES campanhas(id), usuario TEXT NOT NULL, estado TEXT NOT NULL DEFAULT 'ativa'
  CHECK(estado IN('ativa','concluida','parada')), limite INTEGER NOT NULL, usadas INTEGER NOT NULL DEFAULT 0,
  criado TEXT NOT NULL, atualizado TEXT NOT NULL);
CREATE INDEX missoes_projeto ON missoes(projeto,criado);
CREATE TABLE auditoria(n INTEGER PRIMARY KEY AUTOINCREMENT, projeto TEXT, ator TEXT NOT NULL, evento TEXT NOT NULL,
  detalhe TEXT NOT NULL, criado TEXT NOT NULL, anterior TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX auditoria_projeto ON auditoria(projeto,n);
CREATE TRIGGER auditoria_sem_update BEFORE UPDATE ON auditoria BEGIN SELECT RAISE(ABORT,'auditoria imutavel'); END;
CREATE TRIGGER auditoria_sem_delete BEFORE DELETE ON auditoria BEGIN SELECT RAISE(ABORT,'auditoria imutavel'); END;
CREATE TABLE evidencias(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), serie TEXT NOT NULL, versao INTEGER NOT NULL,
  nome TEXT NOT NULL, origem TEXT NOT NULL, tipo TEXT NOT NULL, sha256 TEXT NOT NULL, tamanho INTEGER NOT NULL,
  meta TEXT NOT NULL DEFAULT '{}', usuario TEXT NOT NULL, criado TEXT NOT NULL, expurgada TEXT, UNIQUE(serie,versao));
CREATE INDEX evidencias_hash ON evidencias(projeto,sha256);
CREATE TABLE nos(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), tipo TEXT NOT NULL, chave TEXT NOT NULL,
  nome TEXT NOT NULL, props TEXT NOT NULL DEFAULT '{}', criado TEXT NOT NULL, atualizado TEXT NOT NULL, UNIQUE(projeto,tipo,chave));
CREATE TABLE arestas(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), de TEXT NOT NULL REFERENCES nos(id),
  para TEXT NOT NULL REFERENCES nos(id), relacao TEXT NOT NULL, origem TEXT NOT NULL, confianca REAL NOT NULL CHECK(confianca BETWEEN 0 AND 1),
  evidencia TEXT REFERENCES evidencias(id), criado TEXT NOT NULL, UNIQUE(projeto,de,para,relacao,origem));
CREATE INDEX arestas_de ON arestas(projeto,de);
CREATE INDEX arestas_para ON arestas(projeto,para);
CREATE TABLE achados(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), impressao TEXT NOT NULL, titulo TEXT NOT NULL,
  descricao TEXT NOT NULL, severidade TEXT NOT NULL CHECK(severidade IN('critica','alta','media','baixa','info')),
  estado TEXT NOT NULL DEFAULT 'suspeita' CHECK(estado IN('hipotese','suspeita','validado','falso_positivo','corrigido')),
  ativo TEXT NOT NULL, regra TEXT NOT NULL, cve TEXT NOT NULL DEFAULT '[]', cwe TEXT NOT NULL DEFAULT '[]', cvss REAL,
  prioridade REAL NOT NULL DEFAULT 0, fontes TEXT NOT NULL DEFAULT '[]', remediacao TEXT NOT NULL DEFAULT '', critica TEXT NOT NULL DEFAULT '[]',
  validado_por TEXT, justificativa TEXT, criado TEXT NOT NULL, atualizado TEXT NOT NULL, UNIQUE(projeto,impressao));
CREATE TABLE achado_evidencia(achado TEXT NOT NULL REFERENCES achados(id) ON DELETE CASCADE, evidencia TEXT NOT NULL REFERENCES evidencias(id),
  trecho TEXT NOT NULL DEFAULT '', PRIMARY KEY(achado,evidencia));
CREATE TRIGGER validado_exige_pessoa BEFORE UPDATE OF estado ON achados WHEN NEW.estado='validado' AND
  (NEW.validado_por IS NULL OR length(coalesce(NEW.justificativa,''))<10)
  BEGIN SELECT RAISE(ABORT,'validacao exige pentester e justificativa'); END;
CREATE TRIGGER validado_nao_nasce BEFORE INSERT ON achados WHEN NEW.estado IN('validado','corrigido')
  BEGIN SELECT RAISE(ABORT,'achado nao nasce validado'); END;
CREATE TABLE retestes(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), achado TEXT NOT NULL REFERENCES achados(id),
  evidencia TEXT REFERENCES evidencias(id), resultado TEXT NOT NULL CHECK(resultado IN('persiste','nao_reproduzido','inconclusivo')),
  detalhe TEXT NOT NULL, usuario TEXT NOT NULL, criado TEXT NOT NULL);
CREATE TABLE tarefas(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), agente TEXT NOT NULL, entrada TEXT NOT NULL,
  saida TEXT, checkpoint TEXT, situacao TEXT NOT NULL DEFAULT 'fila' CHECK(situacao IN('fila','rodando','feita','falhou','cancelada')),
  tentativas INTEGER NOT NULL DEFAULT 0, profundidade INTEGER NOT NULL DEFAULT 0, pai TEXT, idempotencia TEXT NOT NULL,
  lease REAL NOT NULL DEFAULT 0, disponivel REAL NOT NULL DEFAULT 0, erro TEXT, inicio REAL, duracao REAL, criado TEXT NOT NULL,
  UNIQUE(projeto,idempotencia));
CREATE INDEX tarefas_fila ON tarefas(situacao,disponivel);
CREATE TABLE provedores(id TEXT PRIMARY KEY, nome TEXT UNIQUE NOT NULL, tipo TEXT NOT NULL CHECK(tipo IN('ollama','openai','anthropic')),
  url TEXT NOT NULL, segredo BLOB, local INTEGER NOT NULL, ativo INTEGER NOT NULL DEFAULT 1);
CREATE TABLE modelos(id TEXT PRIMARY KEY, provedor TEXT NOT NULL REFERENCES provedores(id) ON DELETE CASCADE, modelo TEXT NOT NULL,
  nivel INTEGER NOT NULL CHECK(nivel BETWEEN 1 AND 3), contexto INTEGER NOT NULL, preco_entrada REAL NOT NULL DEFAULT 0,
  preco_saida REAL NOT NULL DEFAULT 0, ativo INTEGER NOT NULL DEFAULT 1, UNIQUE(provedor,modelo));
CREATE TABLE chamadas(id TEXT PRIMARY KEY, projeto TEXT NOT NULL, agente TEXT NOT NULL, tarefa TEXT, modelo TEXT NOT NULL DEFAULT '',
  local INTEGER NOT NULL DEFAULT 1, resultado TEXT NOT NULL, estimado INTEGER NOT NULL DEFAULT 0, entrada INTEGER NOT NULL DEFAULT 0,
  saida INTEGER NOT NULL DEFAULT 0, custo REAL NOT NULL DEFAULT 0, latencia REAL NOT NULL DEFAULT 0, criado TEXT NOT NULL);
CREATE INDEX chamadas_projeto ON chamadas(projeto,agente);
CREATE TABLE cache_ia(id TEXT PRIMARY KEY, projeto TEXT NOT NULL, agente TEXT NOT NULL, contrato TEXT NOT NULL, fatos TEXT NOT NULL,
  vetor BLOB, resposta BLOB NOT NULL, criado TEXT NOT NULL);
CREATE INDEX cache_ia_busca ON cache_ia(projeto,agente,contrato,fatos);
CREATE TABLE base_cve(id TEXT PRIMARY KEY, descricao TEXT NOT NULL, cvss REAL, cwe TEXT NOT NULL DEFAULT '[]', explorada INTEGER NOT NULL DEFAULT 0);
CREATE TABLE relatorios(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), tipo TEXT NOT NULL, idioma TEXT NOT NULL,
  sha256 TEXT NOT NULL, evidencia TEXT NOT NULL REFERENCES evidencias(id), usuario TEXT NOT NULL, criado TEXT NOT NULL);
CREATE TABLE tokens_saida(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), usuario TEXT NOT NULL,
  aprovacao TEXT REFERENCES aprovacoes(id), campanha TEXT REFERENCES campanhas(id), expira REAL NOT NULL);
CREATE TABLE ajustes(chave TEXT PRIMARY KEY, valor TEXT NOT NULL);
"""
VERSAO = 4


def agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def novo_id() -> str:
    return uuid.uuid4().hex


def js(valor) -> str:
    return json.dumps(valor, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class Banco:
    def __init__(self, caminho: Path):
        self.caminho = str(caminho)
        self._local = threading.local()
        with self.tx() as c:
            versao = c.execute("PRAGMA user_version").fetchone()[0]
            if versao == 0:
                for comando in _comandos(ESQUEMA):
                    c.execute(comando)
                c.execute(f"PRAGMA user_version={VERSAO}")
            elif versao == 1:
                c.execute("CREATE TABLE campanhas(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), acoes TEXT NOT NULL, limite INTEGER NOT NULL, usadas INTEGER NOT NULL DEFAULT 0, expira REAL NOT NULL, situacao TEXT NOT NULL DEFAULT 'ativa' CHECK(situacao IN('ativa','revogada')), criada_por TEXT NOT NULL, criado TEXT NOT NULL)")
                c.execute("CREATE TABLE missoes(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), objetivo TEXT NOT NULL, campanha TEXT REFERENCES campanhas(id), usuario TEXT NOT NULL, estado TEXT NOT NULL DEFAULT 'ativa' CHECK(estado IN('ativa','concluida','parada')), limite INTEGER NOT NULL, usadas INTEGER NOT NULL DEFAULT 0, criado TEXT NOT NULL, atualizado TEXT NOT NULL)")
                c.execute("CREATE INDEX missoes_projeto ON missoes(projeto,criado)")
                self._migrar_tokens(c)
                c.execute(f"PRAGMA user_version={VERSAO}")
            elif versao == 2:
                c.execute("CREATE TABLE missoes(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), objetivo TEXT NOT NULL, campanha TEXT REFERENCES campanhas(id), usuario TEXT NOT NULL, estado TEXT NOT NULL DEFAULT 'ativa' CHECK(estado IN('ativa','concluida','parada')), limite INTEGER NOT NULL, usadas INTEGER NOT NULL DEFAULT 0, criado TEXT NOT NULL, atualizado TEXT NOT NULL)")
                c.execute("CREATE INDEX missoes_projeto ON missoes(projeto,criado)")
                self._migrar_tokens(c)
                c.execute(f"PRAGMA user_version={VERSAO}")
            elif versao == 3:
                self._migrar_tokens(c)
                c.execute(f"PRAGMA user_version={VERSAO}")
            elif versao != VERSAO:
                raise RuntimeError(f"Banco na versão {versao}, programa espera {VERSAO}.")

    @staticmethod
    def _migrar_tokens(c):
        c.execute("CREATE TABLE tokens_saida_novo(id TEXT PRIMARY KEY, projeto TEXT NOT NULL REFERENCES projetos(id), usuario TEXT NOT NULL, aprovacao TEXT REFERENCES aprovacoes(id), campanha TEXT REFERENCES campanhas(id), expira REAL NOT NULL)")
        c.execute("INSERT INTO tokens_saida_novo(id,projeto,usuario,aprovacao,expira) SELECT id,projeto,usuario,aprovacao,expira FROM tokens_saida")
        c.execute("DROP TABLE tokens_saida")
        c.execute("ALTER TABLE tokens_saida_novo RENAME TO tokens_saida")

    @property
    def con(self) -> sqlite3.Connection:
        c = getattr(self._local, "con", None)
        if c is None:
            c = sqlite3.connect(self.caminho, timeout=20, isolation_level=None)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA foreign_keys=ON")
            self._local.con = c
        return c

    def fechar(self):
        c = getattr(self._local, "con", None)
        if c is not None:
            c.close()
            self._local.con = None

    @contextmanager
    def tx(self):
        """Transação de escrita. Aninhada, aproveita a de fora."""
        c = self.con
        if c.in_transaction:
            yield c
            return
        c.execute("BEGIN IMMEDIATE")
        try:
            yield c
        except BaseException:
            c.execute("ROLLBACK")
            raise
        c.execute("COMMIT")

    def um(self, sql, *p):
        r = self.con.execute(sql, p).fetchone()
        return dict(r) if r else None

    def todos(self, sql, *p):
        return [dict(r) for r in self.con.execute(sql, p).fetchall()]

    def valor(self, sql, *p):
        r = self.con.execute(sql, p).fetchone()
        return r[0] if r else None

    def exec(self, sql, *p) -> int:
        return self.con.execute(sql, p).rowcount

    def inserir(self, tabela: str, **campos):
        # Os nomes de tabela e coluna vêm sempre do código, nunca de entrada externa.
        nomes = ",".join(campos)
        marcas = ",".join("?" * len(campos))
        self.con.execute(f"INSERT INTO {tabela}({nomes}) VALUES({marcas})", tuple(campos.values()))  # nosec B608

    def ajuste(self, chave: str, padrao: str = "") -> str:
        v = self.valor("SELECT valor FROM ajustes WHERE chave=?", chave)
        return padrao if v is None else v

    def ajustar(self, chave: str, valor: str):
        self.exec("INSERT INTO ajustes VALUES(?,?) ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor", chave, valor)


def _comandos(texto: str):
    atual = ""
    for linha in texto.splitlines():
        atual += linha + "\n"
        if sqlite3.complete_statement(atual):
            yield atual
            atual = ""
