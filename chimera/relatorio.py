"""Relatórios em HTML pronto para imprimir, com a marca do cliente, e exportação SARIF 2.1.0."""
import json
import re
from html import escape as h

from . import __version__
from .achados import ORDEM
from .db import Banco, agora

T = {
    "pt": {"tecnico": "Relatório técnico", "executivo": "Relatório executivo", "resumo": "Resumo", "escopo": "Escopo autorizado", "aut": "Autorização", "validados": "Achados validados", "abertos": "Em análise, ainda não confirmados",
           "corr": "Corrigidos", "ativo": "Ativo", "sev": "Severidade", "evid": "Evidências", "rem": "Correção", "val": "Validado por", "just": "Justificativa", "nenhum": "Nenhum.", "prio": "Prioridade", "estado": "Estado", "achado": "Achado",
           "incluir": "Incluído", "excluir": "Excluído", "ret": "Retestes", "gerado": "Gerado em", "ia": "Texto gerado por IA a partir dos achados validados. Revise antes de entregar.", "limite": "Os itens abaixo são suspeitas ou hipóteses. Não devem ser tratados como vulnerabilidades confirmadas.",
           "frase": "A avaliação tem {v} achados validados, {c} corrigidos e {a} em análise.", "critica": "Crítica", "alta": "Alta", "media": "Média", "baixa": "Baixa", "info": "Informativa", "hipotese": "Hipótese", "suspeita": "Suspeita",
           "persiste": "Persiste", "nao_reproduzido": "Não reproduzido", "inconclusivo": "Inconclusivo"},
    "en": {"tecnico": "Technical report", "executivo": "Executive report", "resumo": "Summary", "escopo": "Authorized scope", "aut": "Authorization", "validados": "Validated findings", "abertos": "Under review, not confirmed",
           "corr": "Fixed", "ativo": "Asset", "sev": "Severity", "evid": "Evidence", "rem": "Remediation", "val": "Validated by", "just": "Rationale", "nenhum": "None.", "prio": "Priority", "estado": "State", "achado": "Finding",
           "incluir": "Included", "excluir": "Excluded", "ret": "Retests", "gerado": "Generated at", "ia": "AI-generated from the validated findings. Review before delivery.", "limite": "The items below are suspicions or hypotheses. They are not confirmed vulnerabilities.",
           "frase": "The assessment has {v} validated findings, {c} fixed and {a} under review.", "critica": "Critical", "alta": "High", "media": "Medium", "baixa": "Low", "info": "Informational", "hipotese": "Hypothesis", "suspeita": "Suspicion",
           "persiste": "Persists", "nao_reproduzido": "Not reproduced", "inconclusivo": "Inconclusive"},
}


def html(b: Banco, projeto: str, tipo: str, idioma: str, resumo: str | None) -> str:
    t = T[idioma]
    p = b.um("SELECT p.*,c.nome cliente_nome FROM projetos p JOIN clientes c ON c.id=p.cliente WHERE p.id=?", projeto)
    marca = json.loads(p["marca"])
    cor = marca.get("cor", "")
    cor = cor if re.fullmatch(r"#[0-9a-fA-F]{6}", cor) else "#b0126f"
    todos = b.todos(f"SELECT * FROM achados WHERE projeto=? ORDER BY prioridade DESC,{ORDEM}", projeto)  # nosec B608
    val = [a for a in todos if a["estado"] == "validado"]
    cor_ = [a for a in todos if a["estado"] == "corrigido"]
    ab = [a for a in todos if a["estado"] in ("suspeita", "hipotese")]
    o = [f"<!doctype html><html lang='{'pt-BR' if idioma == 'pt' else 'en'}'><head><meta charset='utf-8'><title>{h(t[tipo])} - {h(p['nome'])}</title><style>",
         "body{font:15px/1.55 system-ui,sans-serif;color:#1b1b1f;max-width:900px;margin:40px auto;padding:0 24px}h1{margin:0;font-size:30px}"
         f"h2{{border-bottom:2px solid {cor};padding-bottom:4px;margin-top:38px}}h3{{margin:0 0 6px}}table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:6px 8px;border-bottom:1px solid #ddd;vertical-align:top}}"
         f"header{{border-left:8px solid {cor};padding-left:18px}}section.a{{border:1px solid #ddd;border-radius:6px;padding:16px;margin:16px 0;break-inside:avoid}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f5f7;padding:10px;font-size:12px}}"
         "code{overflow-wrap:anywhere;font-size:12px}.n{color:#666;font-size:13px}</style></head><body>",
         f"<header><p>{h(marca.get('empresa', '') or 'Panthera Chimera')}</p><h1>{h(t[tipo])}</h1><p>{h(p['cliente_nome'])} - {h(p['nome'])}</p><p class='n'>{t['gerado']} {agora()[:16].replace('T', ' ')} UTC</p></header>",
         f"<h2>{t['resumo']}</h2><p>{t['frase'].format(v=len(val), c=len(cor_), a=len(ab))}</p>"]
    if resumo:
        o += [f"<p>{h(x)}</p>" for x in resumo.split("\n") if x.strip()] + [f"<p class='n'>{t['ia']}</p>"]
    o.append("<table><tr>" + "".join(f"<th>{t[s]}</th>" for s in ("critica", "alta", "media", "baixa", "info")) + "</tr><tr>" + "".join(f"<td>{sum(a['severidade'] == s for a in val)}</td>" for s in ("critica", "alta", "media", "baixa", "info")) + "</tr></table>")
    o.append(f"<h2>{t['aut']}</h2><table>" + "".join(f"<tr><td>{h(a['referencia'])}</td><td>{h(a['responsavel'])}</td><td>{h(a['inicio'][:16])} - {h(a['fim'][:16])}</td></tr>" for a in b.todos("SELECT * FROM autorizacoes WHERE projeto=? AND revogada=0", projeto)) + "</table>")
    o.append(f"<h2>{t['escopo']}</h2><table>" + "".join(f"<tr><td>{t[e['efeito']]}</td><td>{'*.' if e['tipo'] == 'curinga' else ''}{h(e['valor'])}</td><td>{h(e['portas'])}</td></tr>" for e in b.todos("SELECT * FROM escopo WHERE projeto=? ORDER BY efeito DESC,valor", projeto)) + "</table>")
    o.append(f"<h2>{t['validados']}</h2>")
    for a in val:
        o.append(f"<section class='a'><h3>{h(a['titulo'])}</h3><p class='n'>{t['sev']}: {t[a['severidade']]} | {t['prio']}: {a['prioridade']} | {t['ativo']}: {h(a['ativo'])} {h(' '.join(json.loads(a['cve']) + json.loads(a['cwe'])))}</p>")
        o.append(f"<p>{h(a['descricao'])}</p><p><b>{t['rem']}:</b> {h(a['remediacao'] or '-')}</p>")
        if tipo == "tecnico":
            o.append(f"<p class='n'>{t['val']}: {h(a['validado_por'] or '')}. {t['just']}: {h(a['justificativa'] or '')}</p><p><b>{t['evid']}</b></p>")
            for e in b.todos("SELECT e.*,ae.trecho FROM achado_evidencia ae JOIN evidencias e ON e.id=ae.evidencia WHERE ae.achado=?", a["id"]):
                o.append(f"<p class='n'>{h(e['nome'])} - {h(e['criado'][:19])} UTC<br><code>sha256 {e['sha256']}</code></p>" + (f"<pre>{h(e['trecho'])}</pre>" if e["trecho"] else ""))
        o.append("</section>")
    if not val:
        o.append(f"<p>{t['nenhum']}</p>")
    if cor_:
        o.append(f"<h2>{t['corr']}</h2><ul>" + "".join(f"<li>{h(a['titulo'])} ({h(a['ativo'])})</li>" for a in cor_) + "</ul>")
    if tipo == "tecnico":
        ret = b.todos("SELECT r.*,a.titulo FROM retestes r JOIN achados a ON a.id=r.achado WHERE r.projeto=? ORDER BY r.criado", projeto)
        if ret:
            o.append(f"<h2>{t['ret']}</h2><table>" + "".join(f"<tr><td>{h(r['criado'][:16])}</td><td>{h(r['titulo'])}</td><td>{t[r['resultado']]}</td></tr>" for r in ret) + "</table>")
        if ab:
            o.append(f"<h2>{t['abertos']}</h2><p>{t['limite']}</p><table><tr><th>{t['estado']}</th><th>{t['sev']}</th><th>{t['achado']}</th><th>{t['ativo']}</th></tr>"
                     + "".join(f"<tr><td>{t[a['estado']]}</td><td>{t[a['severidade']]}</td><td>{h(a['titulo'])}</td><td>{h(a['ativo'])}</td></tr>" for a in ab) + "</table>")
    if marca.get("rodape"):
        o.append(f"<p class='n'>{h(marca['rodape'])}</p>")
    return "".join(o) + "</body></html>"


def sarif(b: Banco, projeto: str) -> dict:
    nivel = {"critica": "error", "alta": "error", "media": "warning", "baixa": "note", "info": "note"}
    regras, res = {}, []
    for a in b.todos("SELECT * FROM achados WHERE projeto=? AND estado<>'falso_positivo'", projeto):
        regras.setdefault(a["regra"], {"id": a["regra"], "shortDescription": {"text": a["titulo"]}})
        res.append({"ruleId": a["regra"], "level": nivel[a["severidade"]], "message": {"text": a["descricao"] or a["titulo"]}, "partialFingerprints": {"chimera/v1": a["impressao"]},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": a["ativo"].removeprefix("codigo:") if a["ativo"].startswith("codigo:") else "net://" + a["ativo"]}}}],
                    "properties": {"estado": a["estado"], "prioridade": a["prioridade"], "cve": json.loads(a["cve"]), "cwe": json.loads(a["cwe"])}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Panthera Chimera", "version": __version__, "rules": list(regras.values())}}, "results": res}]}
