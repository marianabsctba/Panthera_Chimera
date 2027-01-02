"""Agentes especializados. Não conversam: recebem entrada com esquema, devolvem saída com esquema e publicam eventos.

Cada um resolve por código o que dá. O modelo entra só onde há texto ou raciocínio aberto, sempre opcional,
e nunca muda estado, severidade ou escopo.
"""
import hashlib
import json
import re
import time
from dataclasses import dataclass

from . import adaptadores, verificacoes
from .achados import ORDEM, PESO, Achados, ativo_de, publico
from .adaptadores import Achado, Ativo, Invalido
from .db import agora, js, novo_id
from .fila import Parada
from .governor import Pedido, SemIA
from .guardian import Bloqueado, ip_de

ID = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
TEXTO = {"type": "string", "maxLength": 1200}


def obj(**props):
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


def lista(item, maximo=20):
    return {"type": "array", "items": item, "maxItems": maximo}


LIVRE = {"type": "object"}
EVIDENCIA = obj(evidencia=ID)
REVISAO = obj(revisao={"type": "string", "maxLength": 64})


@dataclass(frozen=True)
class Contrato:
    nome: str
    descricao: str
    permissoes: frozenset
    publica: frozenset
    entrada: dict
    saida: dict
    concluido: str
    orcamento: int = 0
    limite_s: int = 120
    nivel: int = 0


class Contexto:
    """Tudo que um agente alcança. Cada acesso confere a permissão do contrato, o prazo e o kill switch."""

    def __init__(self, servicos, contrato: Contrato, tarefa: dict, inicio: float):
        self._s, self.contrato, self.tarefa, self._inicio = servicos, contrato, tarefa, inicio
        self.projeto = tarefa["projeto"]

    def conferir(self):
        motivo = self._s.guardian.parado(self.projeto)
        if motivo:
            raise Parada(motivo)
        if time.monotonic() - self._inicio > self.contrato.limite_s:
            raise Parada("limite de tempo do agente")

    def _exigir(self, permissao):
        if permissao not in self.contrato.permissoes:
            raise PermissionError(f"{self.contrato.nome} não tem a permissão {permissao}")
        self.conferir()

    @property
    def banco(self):
        self._exigir("ler")
        return self._s.banco

    @property
    def grafo(self):
        self._exigir("grafo")
        return self._s.grafo

    @property
    def achados(self) -> Achados:
        self._exigir("achados")
        return self._s.achados

    @property
    def cofre(self):
        self._exigir("evidencia")
        return self._s.cofre

    @property
    def guardian(self):
        self._exigir("ler")
        return self._s.guardian

    def anotar(self, aid: str, campo: str, valor):
        self._exigir("anotar")
        if campo not in ("remediacao", "critica", "prioridade", "cvss", "cwe"):
            raise PermissionError("Campo não pode ser alterado por agente.")
        self._s.banco.exec(f"UPDATE achados SET {campo}=? WHERE id=? AND projeto=?", valor, aid, self.projeto)  # nosec B608

    def checkpoint(self, dado=None):
        if dado is None:
            return json.loads(self.tarefa["checkpoint"] or "{}")
        self.tarefa["checkpoint"] = js(dado)
        self._s.banco.exec("UPDATE tarefas SET checkpoint=? WHERE id=?", self.tarefa["checkpoint"], self.tarefa["id"])
        return dado

    def ia(self, instrucao, fatos, esquema, nivel=None, max_saida=600) -> dict | None:
        """Devolve None quando não há modelo, orçamento ou resposta válida. O agente segue com o que já calculou."""
        self._exigir("ia")
        idioma = self._s.banco.ajuste("idioma_ia", "português do Brasil")
        try:
            return self._s.governor.executar(Pedido(self.projeto, self.contrato.nome, instrucao + f" Escreva em {idioma}, em frases curtas.", fatos, esquema,
                                                    nivel or self.contrato.nivel, max_saida, orcamento_agente=self.contrato.orcamento, tarefa=self.tarefa["id"]))
        except SemIA as e:
            self.sem_ia = str(e)
            return None

    def por_regra(self):
        self._s.governor.evitada(self.projeto, self.contrato.nome, self.tarefa["id"])

    def auditar(self, evento, detalhes, ator):
        self._exigir("auditar")
        self._s.auditoria.registrar(ator, evento, detalhes, self.projeto)

    def verificar(self, acao, parametros, ator, campanha=None, missao=None):
        self._exigir("verificar")
        self._reservar_missao(missao)
        return self._s.verificar(self.projeto, acao, parametros, ator, autonomo=True, campanha=campanha, missao=missao)

    def ferramenta_nuclei(self, url, campanha, ator, missao=None, confirmacao=None):
        self._exigir("ferramenta")
        self._reservar_missao(missao)
        return self._s.executar_nuclei(self.projeto, url, campanha, ator, missao, confirmacao)

    def _reservar_missao(self, missao):
        if missao:
            with self._s.banco.tx():
                if not self._s.banco.exec("UPDATE missoes SET usadas=usadas+1,atualizado=? WHERE id=? AND projeto=? AND estado='ativa' AND usadas<limite",
                                          agora(), missao, self.projeto):
                    raise Parada("Missão parada ou limite de ações atingido.")


class Agente:
    def __init__(self, contrato: Contrato, funcao):
        self.contrato, self.funcao = contrato, funcao

    def contexto(self, servicos, tarefa, inicio):
        return Contexto(servicos, self.contrato, tarefa, inicio)

    def executar(self, ctx, entrada):
        ctx.conferir()
        return self.funcao(ctx, entrada)


AGENTES: dict[str, Agente] = {}


def agente(nome, descricao, permissoes, publica, entrada, saida, concluido, **extra):
    def registrar(f):
        AGENTES[nome] = Agente(Contrato(nome, descricao, frozenset(permissoes), frozenset(publica), entrada, saida, concluido, **extra), f)
        return f
    return registrar


def _interpretar(ctx, eid):
    e, dado = ctx.cofre.ler(ctx.projeto, eid)
    ferramenta = json.loads(e["meta"])["ferramenta"]
    if ferramenta == "chimera":
        d = json.loads(dado)
        return e, ferramenta, adaptadores.Resultado([Ativo(**a) for a in d["ativos"]], [Achado(**a) for a in d["achados"]])
    return e, ferramenta, adaptadores.interpretar(ferramenta, dado)


def _codigos(ctx, achados: list) -> dict[str, str]:
    """Código curto e fixo de cada achado. Modelo pequeno copia "A12" sem errar, o que não ocorre com identificador aleatório,
    e o código não pode ser a posição na lista: o cache semântico ligaria a resposta ao achado errado."""
    numeros = {x["id"]: f"A{x['rowid']}" for x in ctx.banco.todos("SELECT rowid,id FROM achados WHERE projeto=?", ctx.projeto)}
    return {a["id"]: numeros[a["id"]] for a in achados}


def _linha(a: dict, codigo: str) -> str:
    return f"[{codigo}] {a['severidade']} {a['estado']} {a['ativo']} {a['titulo']} {' '.join(json.loads(a['cve']))} {' '.join(json.loads(a['cwe']))}"


def _revisao(ctx) -> str:
    """Resumo do estado dos achados. Sem mudança, o valor repete e a fila não roda o agente de novo."""
    import hashlib
    linhas = ctx.banco.todos("SELECT id,estado,severidade,fontes FROM achados WHERE projeto=? ORDER BY id", ctx.projeto)
    return hashlib.sha256(js(linhas).encode()).hexdigest()


@agente("evidence", "Normaliza a saída das ferramentas e liga cada achado à evidência.", {"ler", "evidencia", "achados"}, {"asset", "confirm_nuclei"}, EVIDENCIA,
        obj(achados={"type": "integer"}, novos={"type": "integer"}, fora_do_escopo={"type": "integer"}), "Todo item do arquivo foi registrado ou contado como fora do escopo.")
def _evidence(ctx, e):
    ev, ferramenta, r = _interpretar(ctx, e["evidencia"])
    feito = ctx.checkpoint().get("feito", 0)
    novos = ctx.checkpoint().get("novos", 0)
    fora = 0
    regras = ctx.guardian._regras(ctx.projeto)
    for i, a in enumerate(r.achados):
        if not a.alvo.startswith("codigo:") and not ctx.guardian.no_escopo(ctx.projeto, a.alvo, a.porta, regras):
            fora += 1
            continue
        if i < feito:
            continue
        novos += ctx.achados.registrar(ctx.projeto, a, e["evidencia"], ferramenta)[1]
        if i % 200 == 199:
            ctx.checkpoint({"feito": i + 1, "novos": novos})
    ctx.por_regra()
    eventos = [("asset", e)]
    meta = json.loads(ev["meta"])
    if ferramenta == "nuclei" and meta.get("missao") and not meta.get("confirmacao"):
        ids = [a["achado"] for a in ctx.banco.todos("SELECT achado FROM achado_evidencia WHERE evidencia=? LIMIT 20", ev["id"])]
        if ids and ctx.banco.valor("SELECT 1 FROM missoes WHERE id=? AND projeto=? AND estado='ativa' AND usadas<limite", meta["missao"], ctx.projeto):
            eventos.append(("confirm_nuclei", {"origem": ev["id"], "achados": ids, "url": meta["url"],
                                              "usuario": meta["operador"], "campanha": meta["campanha"], "missao": meta["missao"]}))
    return {"achados": len(r.achados) - fora, "novos": novos, "fora_do_escopo": fora}, eventos


@agente("asset", "Organiza o inventário e a superfície autorizada no grafo.", {"ler", "evidencia", "grafo"}, {"analysis", "planner"}, EVIDENCIA,
        obj(ativos={"type": "integer"}, fora_do_escopo={"type": "integer"}), "Todo ativo em escopo virou nó com origem e evidência.")
def _asset(ctx, e):
    ev, ferramenta, r = _interpretar(ctx, e["evidencia"])
    g, p, n, fora = ctx.grafo, ctx.projeto, 0, 0
    regras = ctx.guardian._regras(p)
    nev = g.no(p, "evidencia", ev["id"], ev["nome"], sha256=ev["sha256"])
    with ctx.banco.tx():
        for a in r.ativos:
            if not ctx.guardian.no_escopo(p, a.host, a.porta, regras):
                fora += 1
                continue
            n += 1
            host = g.no(p, "ip" if ip_de(a.host) else "dominio", a.host)
            g.ligar(p, host, nev, "visto_em", ferramenta, 1.0, ev["id"])
            if not a.porta:
                continue
            s = g.no(p, "servico", f"{a.host}:{a.porta}", f"{a.servico or 'serviço'} {a.host}:{a.porta}", porta=a.porta, protocolo=a.protocolo, servico=a.servico, produto=a.produto, versao=a.versao)
            g.ligar(p, host, s, "expoe", ferramenta, 0.95, ev["id"])
            if a.produto:
                d = g.no(p, "dependencia", f"{a.produto} {a.versao}".strip())
                g.ligar(p, s, d, "usa", ferramenta, 0.8 if a.versao else 0.5, ev["id"])
            if a.url:
                w = g.no(p, "api" if a.rotas else "aplicacao", a.url, rotas=a.rotas[:500])
                g.ligar(p, s, w, "publica", ferramenta, 0.95, ev["id"])
    ctx.por_regra()
    eventos = [("analysis", e)]
    meta = json.loads(ev["meta"])
    if meta.get("autonomo") and meta.get("operador"):
        eventos.append(("planner", {"revisao": ev["id"], "autonomo": True, "usuario": meta["operador"],
                                    **({"campanha": meta["campanha"]} if meta.get("campanha") else {}),
                                    **({"missao": meta["missao"]} if meta.get("missao") else {})}))
    return {"ativos": n, "fora_do_escopo": fora}, eventos


@agente("analysis", "Correlaciona fontes, consulta a base local de CVE e calcula a prioridade.", {"ler", "grafo", "anotar"}, {"webapi", "threat", "critic", "remediation"}, EVIDENCIA,
        obj(analisados={"type": "integer"}, com_varias_fontes={"type": "integer"}, explorados={"type": "integer"}), "Todo achado da evidência tem prioridade e está no grafo.")
def _analysis(ctx, e):
    g, p = ctx.grafo, ctx.projeto
    ids = ctx.banco.todos("SELECT a.*,ae.evidencia FROM achados a JOIN achado_evidencia ae ON ae.achado=a.id WHERE a.projeto=? AND ae.evidencia=?", p, e["evidencia"])
    varias = explorados = 0
    for a in ids:
        cve, cwe, fontes = json.loads(a["cve"]), set(json.loads(a["cwe"])), json.loads(a["fontes"])
        base = [b for b in (ctx.banco.um("SELECT * FROM base_cve WHERE id=?", c) for c in cve) if b]
        cvss = a["cvss"] or max((b["cvss"] for b in base if b["cvss"]), default=None)
        for b in base:
            cwe |= set(json.loads(b["cwe"]))
        ativa = any(b["explorada"] for b in base)
        nota = cvss if cvss is not None else PESO[a["severidade"]]
        # Exploração conhecida pesa mais que qualquer outra coisa; duas ferramentas concordando aumentam a confiança.
        nota = min(10.0, nota + (2.0 if ativa else 0) + (0.5 if len(fontes) > 1 else 0))
        varias += len(fontes) > 1
        explorados += ativa
        with ctx.banco.tx():
            ctx.anotar(a["id"], "prioridade", round(nota, 1))
            ctx.anotar(a["id"], "cvss", cvss)
            ctx.anotar(a["id"], "cwe", js(sorted(cwe)))
            host = a["ativo"]
            if host.startswith("codigo:"):
                alvo = g.no(p, "aplicacao", host)
            else:
                nome = host.rsplit(":", 1)[0] if re.search(r":\d+$", host) and not ip_de(host) else host
                alvo = g.no(p, "servico", host) if nome != host else g.no(p, "ip" if ip_de(host) else "dominio", host)
            tipo = "hipotese" if a["estado"] == "hipotese" else "configuracao" if cwe & {"CWE-693", "CWE-1021", "CWE-200", "CWE-1004", "CWE-16"} else "vulnerabilidade"
            v = g.no(p, tipo, a["id"], a["titulo"], severidade=a["severidade"])
            g.ligar(p, alvo, v, "tem", ",".join(fontes)[:100], min(0.95, 0.6 + 0.15 * len(fontes)), a["evidencia"])
    ctx.por_regra()
    rev = {"revisao": _revisao(ctx)}
    return {"analisados": len(ids), "com_varias_fontes": varias, "explorados": explorados}, [("webapi", e), ("threat", rev), ("critic", rev), ("remediation", rev)]


HIPOTESES_IA = obj(hipoteses=lista(obj(titulo={"type": "string", "maxLength": 160}, rota={"type": "string", "maxLength": 200}, motivo=TEXTO, verificacao=TEXTO), 6))


@agente("webapi", "Examina rotas de aplicações e APIs e levanta hipóteses de autorização e lógica.", {"ler", "achados", "ia"}, set(), EVIDENCIA,
        obj(rotas={"type": "integer"}, hipoteses={"type": "integer"}, ia={"type": "boolean"}), "Cada rota com identificador recebeu uma hipótese de autorização por objeto.", orcamento=40_000, nivel=2)
def _webapi(ctx, e):
    apis = ctx.banco.todos("SELECT n.* FROM nos n JOIN arestas a ON a.para=n.id WHERE n.projeto=? AND n.tipo='api' AND a.evidencia=?", ctx.projeto, e["evidencia"])
    rotas = [(n["chave"], r) for n in apis for r in json.loads(n["props"]).get("rotas", [])]
    if not rotas:
        return {"rotas": 0, "hipoteses": 0, "ia": False}, []
    from urllib.parse import urlsplit
    total = 0
    grupos: dict = {}
    for base, r in rotas:
        if re.search(r"\{[^}]*(id|uuid|codigo|number|numero|slug)[^}]*\}", r["caminho"], re.I):
            grupos.setdefault((base, r["caminho"]), []).append(r["metodo"])
    for (base, caminho), metodos in grupos.items():
        u = urlsplit(base)
        a = Achado("webapi:bola:" + caminho, f"Conferir autorização por objeto em {caminho}", "media", u.hostname, base + caminho, u.port or (443 if u.scheme == "https" else 80),
                   f"A rota recebe um identificador ({', '.join(sorted(metodos))}). Confira se um usuário acessa o objeto de outro.", cwe=["CWE-639"],
                   remediacao="Verificar no servidor se o usuário tem acesso ao objeto pedido, em toda operação.")
        total += ctx.achados.registrar(ctx.projeto, a, e["evidencia"], "webapi", "hipotese")[1]
    ctx.por_regra()
    conhecidas = {r["caminho"] for _, r in rotas}
    resp = ctx.ia("Você analisa a lista de rotas de uma API em uma avaliação autorizada. Aponte hipóteses de falha de lógica de negócio que um pentester deva conferir manualmente. "
                  "Não repita autorização por identificador, que já foi coberta. Use somente rotas da lista. Se não houver nada relevante, devolva a lista vazia.",
                  [f"{r['metodo']} {r['caminho']} {'com' if r['autenticada'] else 'sem'} autenticação" for _, r in rotas], HIPOTESES_IA, max_saida=900)
    for h in (resp or {"hipoteses": []})["hipoteses"]:
        caminho = h["rota"].split(" ", 1)[-1] if " " in h["rota"] else h["rota"]
        if caminho not in conhecidas:  # rota inventada pelo modelo é descartada
            continue
        base = next(b for b, r in rotas if r["caminho"] == caminho)
        u = urlsplit(base)
        a = Achado("webapi:ia:" + h["titulo"].lower()[:80], h["titulo"], "info", u.hostname, base + caminho, u.port or (443 if u.scheme == "https" else 80),
                   f"Hipótese levantada por IA. {h['motivo']} Como conferir: {h['verificacao']}")
        total += ctx.achados.registrar(ctx.projeto, a, e["evidencia"], "webapi-ia", "hipotese")[1]
    return {"rotas": len(rotas), "hipoteses": total, "ia": resp is not None}, []


STRIDE = {"CWE-287": "S", "CWE-306": "S", "CWE-295": "S", "CWE-79": "T", "CWE-89": "T", "CWE-78": "T", "CWE-502": "T", "CWE-778": "R", "CWE-200": "I", "CWE-319": "I", "CWE-327": "I",
          "CWE-798": "S", "CWE-400": "D", "CWE-770": "D", "CWE-639": "E", "CWE-269": "E", "CWE-862": "E", "CWE-863": "E", "CWE-22": "I", "CWE-918": "I", "CWE-787": "E"}
NARRATIVA = obj(caminhos=lista(obj(titulo={"type": "string", "maxLength": 160}, achados=lista({"type": "string", "maxLength": 40}, 6), descricao=TEXTO, condicao=TEXTO), 4))


@agente("threat", "Classifica ameaças em STRIDE e monta caminhos potenciais a partir do grafo.", {"ler", "grafo", "ia"}, set(), REVISAO,
        obj(stride=LIVRE, caminhos={"type": "array"}, narrativas={"type": "array"}, ia={"type": "boolean"}), "Todo achado relevante foi classificado e os ativos com riscos combinados foram listados.",
        orcamento=40_000, nivel=3)
def _threat(ctx, _):
    ativos = ctx.banco.todos(f"SELECT * FROM achados WHERE projeto=? AND estado IN('hipotese','suspeita','validado') ORDER BY prioridade DESC,{ORDEM},rowid LIMIT 300", ctx.projeto)  # nosec B608
    stride, por_host = {}, {}
    for a in ativos:
        for c in json.loads(a["cwe"]):
            if c in STRIDE:
                stride.setdefault(STRIDE[c], []).append(a["id"])
        if a["severidade"] != "info":
            por_host.setdefault(a["ativo"] if a["ativo"].startswith("codigo:") else re.sub(r":\d+$", "", a["ativo"]), []).append(a)
    caminhos = [{"ativo": h, "achados": [a["id"] for a in v[:8]], "risco": v[0]["prioridade"], "confirmado": all(a["estado"] == "validado" for a in v[:8])}
                for h, v in por_host.items() if len(v) > 1]
    caminhos.sort(key=lambda c: -c["risco"])
    ctx.por_regra()
    narrativas, resp = [], None
    relevantes = [a for a in ativos if a["severidade"] in ("critica", "alta", "media")][:20]
    # Um achado isolado não forma caminho: nesse caso o modelo não é chamado.
    if len(relevantes) > 1:
        sementes = [n["id"] for n in ctx.banco.todos(f"SELECT id FROM nos WHERE projeto=? AND chave IN({','.join('?' * len(relevantes))})", ctx.projeto, *[a["id"] for a in relevantes])]  # nosec B608
        nomes = _codigos(ctx, relevantes)
        sub = ctx.grafo.compacto(ctx.grafo.subgrafo(ctx.projeto, sementes, 1, 50))
        for k, v in nomes.items():
            sub = sub.replace(k, v)
        sub = [x for x in sub.splitlines() if "evidencia:" not in x]
        resp = ctx.ia("Você faz modelagem de ameaças em uma avaliação autorizada. Descreva caminhos potenciais que combinem dois ou mais achados da lista, em nível de risco, sem comandos nem código de exploração. "
                      "Em achados, use só os códigos entre colchetes. Em condicao, diga o que ainda precisa ser validado.", [_linha(a, nomes[a["id"]]) for a in relevantes] + sub, NARRATIVA, max_saida=1000)
        validos = {v: k for k, v in nomes.items()}
        for c in (resp or {"caminhos": []})["caminhos"]:
            refs = [validos[x.strip("[] ")] for x in c["achados"] if x.strip("[] ") in validos]
            if len(set(refs)) > 1:  # referência inventada derruba o caminho
                narrativas.append({**c, "achados": sorted(set(refs))})
    return {"stride": stride, "caminhos": caminhos[:30], "narrativas": narrativas, "ia": resp is not None}, []


CRITICA_IA = obj(duvidas=lista(obj(achado={"type": "string", "maxLength": 40}, duvida={"type": "string", "maxLength": 400}), 10))


@agente("critic", "Revisa os achados de forma independente e aponta inconsistências.", {"ler", "evidencia", "anotar", "ia"}, set(), REVISAO,
        obj(revisados={"type": "integer"}, com_ressalva={"type": "integer"}, ia={"type": "boolean"}), "Todo achado aberto passou pelas regras de consistência.", orcamento=30_000, nivel=2)
def _critic(ctx, _):
    com, notas = 0, {}
    linhas = ctx.banco.todos("SELECT * FROM achados WHERE projeto=? AND estado IN('hipotese','suspeita','validado') ORDER BY prioridade DESC,rowid", ctx.projeto)
    integras: dict[str, bool] = {}
    for a in linhas:
        n = []
        evs = ctx.banco.todos("SELECT evidencia,trecho FROM achado_evidencia WHERE achado=?", a["id"])
        if not evs:
            n.append("Não há evidência ligada a este achado.")
        for e in evs:
            if e["evidencia"] not in integras:
                integras[e["evidencia"]] = ctx.cofre.integra(ctx.projeto, e["evidencia"])
            if not integras[e["evidencia"]]:
                n.append("A evidência está ausente ou foi alterada.")
        if a["cvss"] is not None:
            esperado = "critica" if a["cvss"] >= 9 else "alta" if a["cvss"] >= 7 else "media" if a["cvss"] >= 4 else "baixa"
            if abs(list(PESO).index(esperado) - list(PESO).index(a["severidade"])) > 1:
                n.append(f"A severidade {a['severidade']} não combina com o CVSS {a['cvss']}.")
        if a["estado"] != "validado" and a["severidade"] in ("critica", "alta") and len(json.loads(a["fontes"])) == 1:
            n.append("Só uma ferramenta apontou. Confirme por outro meio antes de validar.")
        if a["estado"] != "validado" and json.loads(a["cve"]) and not any(len(e["trecho"]) > 20 for e in evs):
            n.append("Parece detecção por versão. Confira se a correção já foi aplicada sem mudar a versão.")
        if not a["ativo"].startswith("codigo:"):
            host, _, porta = a["ativo"].rpartition(":") if re.search(r":\d+$", a["ativo"]) else (a["ativo"], "", "")
            if not ctx.guardian.no_escopo(ctx.projeto, host, int(porta) if porta else None):
                n.append("O ativo não está mais no escopo.")
        notas[a["id"]] = n
    ctx.por_regra()
    duvidosos = [a for a in linhas if a["estado"] == "suspeita" and a["severidade"] in ("critica", "alta")][:15]
    resp = None
    if duvidosos:
        fatos, codigos = [], _codigos(ctx, duvidosos)
        for a in duvidosos:
            t = ctx.banco.valor("SELECT trecho FROM achado_evidencia WHERE achado=? ORDER BY length(trecho) DESC,trecho LIMIT 1", a["id"]) or "sem trecho"
            fatos.append(f"{_linha(a, codigos[a['id']])} | evidência: {t[:300]}")
        resp = ctx.ia("Você revisa achados de segurança com ceticismo. Aponte somente quando a evidência não sustenta o título ou quando há explicação provável de falso positivo. "
                      "Em achado, use o código entre colchetes. Se a evidência sustenta, não inclua o achado.", fatos, CRITICA_IA)
        curtos = {v: k for k, v in codigos.items()}
        for d in (resp or {"duvidas": []})["duvidas"]:
            if (k := curtos.get(d["achado"].strip("[] "))):
                notas[k].append("IA: " + d["duvida"])
    with ctx.banco.tx():
        for k, n in notas.items():
            ctx.anotar(k, "critica", js(n))
            com += bool(n)
    return {"revisados": len(linhas), "com_ressalva": com, "ia": resp is not None}, []


CORRECAO = {
    "CWE-79": "Codificar a saída conforme o contexto, validar a entrada e aplicar Content-Security-Policy.",
    "CWE-89": "Usar consultas parametrizadas em todo acesso ao banco e reduzir os privilégios da conta da aplicação.",
    "CWE-78": "Não montar comandos com entrada do usuário. Usar chamadas sem shell e lista de valores permitidos.",
    "CWE-22": "Resolver o caminho final e aceitar somente arquivos dentro do diretório previsto.",
    "CWE-918": "Aceitar somente destinos de uma lista permitida e bloquear endereços internos depois da resolução do nome.",
    "CWE-502": "Não desserializar dados não confiáveis. Usar um formato simples, como JSON, com esquema validado.",
    "CWE-287": "Exigir autenticação em todas as rotas protegidas e adotar MFA.",
    "CWE-306": "Exigir autenticação e autorização nesta função.",
    "CWE-352": "Exigir token anti-CSRF e usar cookies SameSite.",
    "CWE-319": "Usar somente protocolos cifrados e desativar a versão em texto claro.",
    "CWE-327": "Aceitar somente algoritmos e protocolos atuais, como TLS 1.2 e 1.3.",
    "CWE-798": "Revogar o segredo, gerar outro e guardar em um cofre de segredos.",
    "CWE-639": "Verificar no servidor se o usuário tem acesso ao objeto pedido.",
    "CWE-862": "Aplicar verificação de autorização no servidor em toda operação.",
    "CWE-863": "Corrigir a regra de autorização e cobrir com testes de acesso entre perfis.",
    "CWE-434": "Validar o tipo real do arquivo, renomear e guardar fora da área executável.",
    "CWE-611": "Desativar entidades externas no leitor de XML.",
    "CWE-770": "Definir limites de tamanho e de taxa por usuário e por origem.",
}
REMEDIACAO_IA = obj(itens=lista(obj(achado={"type": "string", "maxLength": 40}, recomendacao={"type": "string", "maxLength": 600}), 10))


@agente("remediation", "Recomenda a correção, primeiro pela base de regras e depois por IA.", {"ler", "anotar", "grafo", "ia"}, set(), REVISAO,
        obj(por_regra={"type": "integer"}, por_ia={"type": "integer"}, pendentes={"type": "integer"}), "Todo achado relevante tem recomendação ou consta como pendente.", orcamento=30_000, nivel=1)
def _remediation(ctx, _):
    faltam = ctx.banco.todos("SELECT * FROM achados WHERE projeto=? AND remediacao='' AND severidade<>'info' AND estado IN('hipotese','suspeita','validado') ORDER BY prioridade DESC,rowid LIMIT 500", ctx.projeto)
    regra, resto = 0, []
    for a in faltam:
        cwe = next((c for c in json.loads(a["cwe"]) if c in CORRECAO), None)
        if cwe:
            ctx.anotar(a["id"], "remediacao", CORRECAO[cwe])
            regra += 1
        else:
            resto.append(a)
    ctx.por_regra()
    por_ia, codigos = 0, _codigos(ctx, resto)
    for i in range(0, min(len(resto), 30), 10):
        lote = {codigos[a["id"]]: a for a in resto[i:i + 10]}
        resp = ctx.ia("Você recomenda correções para achados de uma avaliação autorizada. Para cada achado, escreva uma recomendação prática e específica. Não cite número de versão que não esteja nos dados. "
                      "Em achado, use o código entre colchetes.", [f"{_linha(a, k)} | {a['descricao'][:300]}" for k, a in lote.items()], REMEDIACAO_IA, max_saida=1200)
        if resp is None:
            break
        for x in resp["itens"]:
            if (a := lote.pop(x["achado"].strip("[] "), None)) and x["recomendacao"].strip():
                ctx.anotar(a["id"], "remediacao", "Sugestão de IA, revisar: " + x["recomendacao"].strip())
                por_ia += 1
    with ctx.banco.tx():
        for a in ctx.banco.todos("SELECT id,remediacao FROM achados WHERE projeto=? AND estado='validado' AND remediacao<>''", ctx.projeto):
            v = ctx.banco.valor("SELECT id FROM nos WHERE projeto=? AND chave=? AND tipo IN('vulnerabilidade','configuracao','hipotese')", ctx.projeto, a["id"])
            if v:
                ctx.grafo.ligar(ctx.projeto, v, ctx.grafo.no(ctx.projeto, "remediacao", a["remediacao"]), "corrigida_por", "remediation", 0.8)
    return {"por_regra": regra, "por_ia": por_ia, "pendentes": len(faltam) - regra - por_ia}, []


PLANO_IA = obj(hipoteses=lista(obj(ativo={"type": "string", "maxLength": 200}, hipotese=TEXTO), 6))
ESCOLHA_IA = obj(prioridades=lista({"type": "string", "pattern": "^C[1-9][0-9]?$"}, 20))


PLANEJAR = {"type": "object", "properties": {"revisao": {"type": "string", "maxLength": 64},
            "autonomo": {"type": "boolean"}, "usuario": {"type": "string", "maxLength": 100},
            "campanha": ID, "missao": ID},
            "required": ["revisao"], "additionalProperties": False}
SONDA = {"type": "object", "properties": {"acao": {"enum": ["http.observar", "http.descobrir", "http.reflexo", "rede.portas"]},
         "parametros": {"type": "object"}, "usuario": {"type": "string", "maxLength": 100}, "campanha": ID, "missao": ID},
         "required": ["acao", "parametros", "usuario"], "additionalProperties": False}
SONDA_SAIDA = {"type": "object", "properties": {"evidencia": {"anyOf": [ID, {"type": "null"}]},
               "achados": {"type": "integer"}, "ativos": {"type": "integer"}, "erro": {"type": "string", "maxLength": 200}},
               "required": ["evidencia", "achados", "ativos"], "additionalProperties": False}
NUCLEI_ENTRADA = {"type": "object", "properties": {"acao": {"const": "tool.nuclei"},
                  "parametros": obj(url={"type": "string", "maxLength": 2000}), "usuario": {"type": "string"},
                  "campanha": ID, "missao": ID},
                  "required": ["acao", "parametros", "usuario", "campanha", "missao"], "additionalProperties": False}
NUCLEI_SAIDA = {"type": "object", "properties": {"evidencia": {"anyOf": [ID, {"type": "null"}]},
                "achados": {"type": "integer"}, "repetida": {"type": "boolean"}, "erro": {"type": "string", "maxLength": 300}},
                "required": ["evidencia", "achados"], "additionalProperties": False}
CONFIRM_NUCLEI = obj(origem=ID, achados=lista(ID, 20), url={"type": "string", "maxLength": 2000},
                     usuario={"type": "string"}, campanha=ID, missao=ID)
CONFIRM_SAIDA = {"type": "object", "properties": {"evidencia": {"anyOf": [ID, {"type": "null"}]},
                "retestes": {"type": "integer"}, "erro": {"type": "string", "maxLength": 300}},
                "required": ["evidencia", "retestes"], "additionalProperties": False}


@agente("planner", "Mede a cobertura por ativo e propõe os próximos testes.", {"ler", "ia", "auditar"}, {"sonda", "nuclei"}, PLANEJAR,
        obj(passos={"type": "array"}, hipoteses={"type": "array"}, cobertura=LIVRE, ia={"type": "boolean"}), "Cada ativo autorizado tem a cobertura medida e os testes que faltam.", orcamento=20_000, nivel=2)
def _planner(ctx, pedido):
    b, p = ctx.banco, ctx.projeto
    missao = None
    if pedido.get("missao"):
        missao = b.um("SELECT * FROM missoes WHERE id=? AND projeto=?", pedido["missao"], p)
        if not missao or missao["estado"] != "ativa":
            return {"passos": [], "hipoteses": [], "cobertura": {"servicos": 0, "cobertos": 0}, "ia": False}, []
        pedido = {**pedido, "usuario": missao["usuario"], "campanha": missao["campanha"]}
    feitos: dict[str, set] = {}
    for r in b.todos("SELECT n.chave,a.origem FROM arestas a JOIN nos n ON n.id=a.de WHERE a.projeto=? AND n.tipo IN('ip','dominio','servico')", p):
        feitos.setdefault(r["chave"], set()).update(r["origem"].split(","))
    servicos = b.todos("SELECT * FROM nos WHERE projeto=? AND tipo='servico'", p)
    passos = []
    vistos = {s["chave"].rsplit(":", 1)[0] for s in servicos}
    for r in b.todos("SELECT * FROM escopo WHERE projeto=? AND efeito='incluir' AND tipo='host'", p):
        if r["valor"] not in vistos:
            passos.append({"ativo": r["valor"], "falta": "Descobrir serviços", "ferramenta": "nmap", "intrusivo": True})
    for s in servicos:
        host, porta = s["chave"].rsplit(":", 1)
        props, f = json.loads(s["props"]), feitos.get(s["chave"], set()) | feitos.get(host, set())
        web = "http" in props.get("servico", "") or props.get("servico") == "api" or porta in ("80", "443", "8080", "8443")
        if web and "chimera" not in f:
            passos.append({"ativo": s["chave"], "falta": "Observar cabeçalhos e TLS", "ferramenta": "http.observar", "intrusivo": False})
        if web and not f & {"zap", "nuclei"}:
            passos.append({"ativo": s["chave"], "falta": "Varredura da aplicação", "ferramenta": "zap ou nuclei, pelo proxy de saída", "intrusivo": True})
        if (porta in ("443", "8443") or "ssl" in props.get("servico", "") or props.get("servico") == "https") and "testssl" not in f:
            passos.append({"ativo": s["chave"], "falta": "Avaliar TLS em detalhe", "ferramenta": "testssl", "intrusivo": True})
    ctx.por_regra()
    conhecidos = {s["chave"] for s in servicos}
    resp = None
    if servicos:
        resp = ctx.ia("Você planeja uma avaliação de segurança autorizada. A partir dos serviços, levante hipóteses de risco que valham investigação. Em ativo, copie exatamente um dos ativos da lista. Não escreva comandos.",
                      [f"{s['chave']} {' '.join(str(json.loads(s['props']).get(k, '')) for k in ('servico', 'produto', 'versao'))}" for s in servicos[:60]], PLANO_IA)
    hip = [h for h in (resp or {"hipoteses": []})["hipoteses"] if h["ativo"] in conhecidos]
    cobertos = len(conhecidos - {x["ativo"] for x in passos})
    eventos = []
    if pedido.get("autonomo"):
        if not pedido.get("usuario"):
            raise ValueError("A execução autônoma precisa identificar o operador.")
        urls = []
        # Apenas hosts explícitos podem iniciar sem inventário importado.
        for r in b.todos("SELECT valor FROM escopo WHERE projeto=? AND efeito='incluir' AND tipo='host' ORDER BY valor LIMIT 20", p):
            urls.extend((f"http://{r['valor']}:80/", f"https://{r['valor']}:443/"))
        for s in servicos:
            props = json.loads(s["props"])
            host, porta = s["chave"].rsplit(":", 1)
            servico = str(props.get("servico", "")).lower()
            if servico not in ("http", "https") and porta not in ("80", "443", "8080", "8443"):
                continue
            esquema = "https" if servico == "https" or porta in ("443", "8443") else "http"
            urls.append(f"{esquema}://{host}:{porta}/")
        rotas = []
        if missao:
            from urllib.parse import urlsplit
            for r in b.todos("SELECT chave FROM nos WHERE projeto=? AND tipo IN('aplicacao','api') ORDER BY atualizado DESC LIMIT 40", p):
                u = urlsplit(r["chave"])
                if u.scheme in ("http", "https") and u.hostname:
                    rotas.append(r["chave"])
                    urls.append(r["chave"])
        for url in dict.fromkeys(urls):
            # Uma observação por URL. A fila deduplica o mesmo trabalho entre sessões.
            eventos.append(("sonda", {"acao": "http.observar", "parametros": {"url": url}, "usuario": pedido["usuario"],
                                      **({"missao": missao["id"]} if missao else {})}))
            if len(eventos) >= 40:
                break
        for url in dict.fromkeys(rotas):
            eventos.append(("sonda", {"acao": "http.descobrir", "parametros": {"url": url}, "usuario": pedido["usuario"],
                                      "missao": missao["id"]}))
            if len(eventos) >= 80:
                break
        campanha = pedido.get("campanha")
        c = b.um("SELECT acoes FROM campanhas WHERE id=? AND projeto=? AND situacao='ativa' AND expira>? AND usadas<limite",
                 campanha or "", p, time.time())
        permitidas = set(json.loads(c["acoes"])) if c else set()
        if "rede.portas" in permitidas:
            for r in b.todos("SELECT valor FROM escopo WHERE projeto=? AND efeito='incluir' AND tipo='host' ORDER BY valor LIMIT 20", p):
                portas = [str(n) for n in (21, 22, 80, 443, 8080, 8443) if ctx.guardian.no_escopo(p, r["valor"], n)]
                if portas:
                    eventos.append(("sonda", {"acao": "rede.portas", "parametros": {"host": r["valor"], "portas": ",".join(portas)},
                                               "usuario": pedido["usuario"], "campanha": campanha,
                                               **({"missao": missao["id"]} if missao else {})}))
                if len(eventos) >= 60:
                    break
        if "http.reflexo" in permitidas:
            from urllib.parse import parse_qsl, urlsplit
            for r in b.todos("SELECT chave FROM nos WHERE projeto=? AND tipo IN('aplicacao','api') ORDER BY atualizado DESC LIMIT 40", p):
                url = r["chave"]
                u = urlsplit(url)
                if u.scheme not in ("http", "https") or not u.hostname:
                    continue
                for nome, _ in parse_qsl(u.query, keep_blank_values=True)[:2]:
                    eventos.append(("sonda", {"acao": "http.reflexo", "parametros": {"url": url, "parametro": nome},
                                               "usuario": pedido["usuario"], "campanha": campanha,
                                               **({"missao": missao["id"]} if missao else {})}))
                if len(eventos) >= 80:
                    break
        if missao and {"tool.nuclei", "proxy.sessao"} <= permitidas:
            for url in dict.fromkeys(urls):
                if len([e for e in eventos if e[0] == "nuclei"]) >= 10:
                    break
                if url.endswith("/"):
                    eventos.append(("nuclei", {"acao": "tool.nuclei", "parametros": {"url": url}, "usuario": pedido["usuario"],
                                              "campanha": campanha, "missao": missao["id"]}))
    if missao:
        novos = []
        for destino, entrada in eventos:
            chave = hashlib.sha256(js([destino, entrada]).encode()).hexdigest()
            if not b.valor("SELECT 1 FROM tarefas WHERE projeto=? AND idempotencia=?", p, chave):
                novos.append((destino, entrada))
        eventos = novos[:max(0, missao["limite"] - missao["usadas"])]
        if len(eventos) > 1:
            codigos = {f"C{i}": evento for i, evento in enumerate(eventos, 1)}
            fatos = [f"Objetivo: {missao['objetivo']}"] + [f"{codigo}: {evento[1]['acao']} {js(evento[1]['parametros'])}" for codigo, evento in codigos.items()]
            escolha = ctx.ia("Ordene somente os códigos das verificações que melhor atendem ao objetivo. Não invente ações, parâmetros ou destinos.",
                             fatos, ESCOLHA_IA, max_saida=200)
            if escolha:
                ordem = list(dict.fromkeys(c for c in escolha["prioridades"] if c in codigos))
                eventos = [codigos[c] for c in ordem] + [e for c, e in codigos.items() if c not in ordem]
        pendentes = b.valor("SELECT count(*) FROM tarefas WHERE projeto=? AND agente IN('sonda','nuclei','confirm_nuclei') AND situacao IN('fila','rodando') AND entrada LIKE ?",
                           p, f'%"missao":"{missao["id"]}"%')
        pendentes += b.valor("SELECT count(*) FROM tarefas t JOIN evidencias e ON e.id=json_extract(t.entrada,'$.evidencia') "
                             "WHERE t.projeto=? AND t.agente IN('evidence','asset') AND t.situacao IN('fila','rodando') "
                             "AND json_extract(e.meta,'$.missao')=?", p, missao["id"])
        if not eventos and not pendentes:
            with b.tx():
                b.exec("UPDATE missoes SET estado='concluida',atualizado=? WHERE id=? AND estado='ativa'", agora(), missao["id"])
                ctx.auditar("missao.concluida", {"id": missao["id"], "acoes": missao["usadas"]}, missao["usuario"])
    return {"passos": passos[:200], "hipoteses": hip, "cobertura": {"servicos": len(conhecidos), "cobertos": cobertos}, "ia": resp is not None}, eventos


@agente("sonda", "Executa uma verificação conhecida e guarda a resposta como evidência.", {"ler", "verificar"}, {"planner"}, SONDA,
        SONDA_SAIDA,
        "A observação foi registrada no cofre; o Guardian conferiu cada conexão.", limite_s=90)
def _sonda(ctx, entrada):
    ctx.conferir()
    try:
        resultado = ctx.verificar(entrada["acao"], entrada["parametros"], entrada["usuario"], entrada.get("campanha"), entrada.get("missao"))
    except (Bloqueado, OSError, ValueError) as exc:
        if not entrada.get("missao"):
            raise
        proximo = {"revisao": ctx.tarefa["id"], "autonomo": True, "usuario": entrada["usuario"], "missao": entrada["missao"],
                   **({"campanha": entrada["campanha"]} if entrada.get("campanha") else {})}
        return {"evidencia": None, "achados": 0, "ativos": 0, "erro": str(exc).splitlines()[0][:200]}, [("planner", proximo)]
    return {"evidencia": resultado["evidencia"], "achados": resultado["achados"], "ativos": resultado["ativos"]}, []


@agente("nuclei", "Executa templates HTTP no container isolado e importa JSONL.", {"ler", "ferramenta"}, {"planner"},
        NUCLEI_ENTRADA, NUCLEI_SAIDA, "A saída foi importada como evidência ou a falha foi registrada.", limite_s=180)
def _nuclei(ctx, entrada):
    try:
        resultado = ctx.ferramenta_nuclei(entrada["parametros"]["url"], entrada["campanha"], entrada["usuario"], entrada["missao"])
    except (Bloqueado, OSError, ValueError, RuntimeError, Invalido) as exc:
        proximo = {"revisao": ctx.tarefa["id"], "autonomo": True, "usuario": entrada["usuario"],
                   "campanha": entrada["campanha"], "missao": entrada["missao"]}
        return {"evidencia": None, "achados": 0, "erro": str(exc).splitlines()[0][:300]}, [("planner", proximo)]
    if resultado.get("repetida"):
        proximo = {"revisao": ctx.tarefa["id"], "autonomo": True, "usuario": entrada["usuario"],
                   "campanha": entrada["campanha"], "missao": entrada["missao"]}
        return resultado, [("planner", proximo)]
    return resultado, []


@agente("confirm_nuclei", "Repete o exame para registrar se os achados reaparecem.", {"ler", "ferramenta"}, {"retest", "planner"},
        CONFIRM_NUCLEI, CONFIRM_SAIDA, "Uma segunda evidência e retestes foram registrados.", limite_s=180)
def _confirm_nuclei(ctx, entrada):
    try:
        resultado = ctx.ferramenta_nuclei(entrada["url"], entrada["campanha"], entrada["usuario"], entrada["missao"], entrada["origem"])
    except (Parada, Bloqueado, OSError, ValueError, RuntimeError, Invalido) as exc:
        proximo = {"revisao": ctx.tarefa["id"], "autonomo": True, "usuario": entrada["usuario"],
                   "campanha": entrada["campanha"], "missao": entrada["missao"]}
        return {"evidencia": None, "retestes": 0, "erro": str(exc).splitlines()[0][:300]}, [("planner", proximo)]
    eventos = [("retest", {"achado": aid, "evidencia": resultado["evidencia"], "usuario": entrada["usuario"]}) for aid in entrada["achados"]]
    eventos.append(("planner", {"revisao": ctx.tarefa["id"], "autonomo": True, "usuario": entrada["usuario"],
                                "campanha": entrada["campanha"], "missao": entrada["missao"]}))
    return {"evidencia": resultado["evidencia"], "retestes": len(entrada["achados"])}, eventos


RESUMO_IA = obj(resumo={"type": "string", "maxLength": 1500})


@agente("report", "Monta o relatório técnico ou executivo e guarda no cofre.", {"ler", "evidencia", "ia"}, set(),
        obj(tipo={"enum": ["tecnico", "executivo"]}, idioma={"enum": ["pt", "en"]}, usuario={"type": "string"}, pedido=ID, resumo_ia={"type": "boolean"}),
        obj(relatorio=ID, ia={"type": "boolean"}), "O relatório está no cofre com o hash registrado.", orcamento=20_000, nivel=2)
def _report(ctx, e):
    from .relatorio import html
    resumo = None
    validados = ctx.banco.todos(f"SELECT * FROM achados WHERE projeto=? AND estado='validado' ORDER BY prioridade DESC,{ORDEM}", ctx.projeto)  # nosec B608
    if e["resumo_ia"] and validados:
        resp = ctx.ia("Escreva o resumo executivo de uma avaliação de segurança para a diretoria, em até três parágrafos, sem jargão. Fale só dos achados da lista e não cite quantidades."
                      + (" Write in English." if e["idioma"] == "en" else ""), [f"{a['severidade']} {a['ativo']} {a['titulo']}" for a in validados[:30]], RESUMO_IA, max_saida=700)
        resumo = resp and resp["resumo"]
    dado = html(ctx.banco, ctx.projeto, e["tipo"], e["idioma"], resumo).encode()
    ev = ctx.cofre.guardar(ctx.projeto, dado, f"relatorio-{e['tipo']}-{e['idioma']}.html", "report", "relatorio", e["usuario"], {"ferramenta": "report"})
    rid = novo_id()
    ctx.banco.inserir("relatorios", id=rid, projeto=ctx.projeto, tipo=e["tipo"], idioma=e["idioma"], sha256=ev["sha256"], evidencia=ev["id"], usuario=e["usuario"], criado=agora())
    return {"relatorio": rid, "ia": resumo is not None}, []


@agente("retest", "Compara um achado com evidência mais nova e diz se ele persiste.", {"ler", "evidencia"}, set(), obj(achado=ID, evidencia=ID, usuario={"type": "string"}),
        obj(resultado={"enum": ["persiste", "nao_reproduzido", "inconclusivo"]}, detalhe={"type": "string"}), "O resultado foi registrado com a evidência comparada.")
def _retest(ctx, e):
    from .achados import impressao
    a = ctx.banco.um("SELECT * FROM achados WHERE id=? AND projeto=?", e["achado"], ctx.projeto)
    if not a:
        raise KeyError("Achado inexistente neste projeto.")
    ev, ferramenta, r = _interpretar(ctx, e["evidencia"])
    original = ctx.banco.valor("SELECT max(e.rowid) FROM achado_evidencia ae JOIN evidencias e ON e.id=ae.evidencia WHERE ae.achado=? AND e.id<>?", a["id"], ev["id"]) or 0
    nova_posicao = ctx.banco.valor("SELECT rowid FROM evidencias WHERE id=?", ev["id"])
    if any(impressao(x) == a["impressao"] for x in r.achados):
        res, det = "persiste", "O mesmo achado aparece na evidência nova."
    elif ferramenta not in json.loads(a["fontes"]):
        res, det = "inconclusivo", "A evidência nova veio de outra ferramenta."
    elif nova_posicao <= original:
        res, det = "inconclusivo", "A evidência escolhida não é mais nova que a original."
    elif ferramenta == "chimera" and json.loads(ev["meta"]).get("achado") == a["id"]:
        res, det = "nao_reproduzido", "A mesma verificação foi repetida e o achado não apareceu."
    elif ferramenta == "nuclei" and json.loads(ev["meta"]).get("confirmacao"):
        from urllib.parse import urlsplit
        u = urlsplit(json.loads(ev["meta"]).get("url") or "")
        ativo = f"{u.hostname}:{u.port or (443 if u.scheme == 'https' else 80)}" if u.hostname else ""
        if ativo == a["ativo"]:
            res, det = "nao_reproduzido", "O Nuclei examinou o mesmo alvo novamente e não encontrou este achado."
        else:
            res, det = "inconclusivo", "A segunda execução examinou outro alvo."
    elif any(f"{x.host}:{x.porta}" == a["ativo"] or x.host == a["ativo"] for x in r.ativos) or any(ativo_de(x) == a["ativo"] for x in r.achados):
        res, det = "nao_reproduzido", "O ativo foi examinado pela mesma ferramenta e o achado não apareceu."
    else:
        res, det = "inconclusivo", "A evidência nova não mostra que o ativo foi examinado."
    with ctx.banco.tx():
        ctx.banco.inserir("retestes", id=novo_id(), projeto=ctx.projeto, achado=a["id"], evidencia=ev["id"], resultado=res, detalhe=det, usuario=e["usuario"], criado=agora())
    return {"resultado": res, "detalhe": det}, []


__all__ = ["AGENTES", "Bloqueado", "publico", "verificacoes"]

