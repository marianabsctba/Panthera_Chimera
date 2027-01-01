import re
from urllib.parse import urlsplit

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from . import Achado, Ativo, Invalido, Resultado, cves, cwes, ler_json, linhas_json, severidade


def _sem_html(t):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", str(t or ""))).strip()


def _alvo(texto: str) -> tuple[str, int | None]:
    u = urlsplit(texto if "://" in texto else "//" + texto)
    return (u.hostname or "").lower(), u.port or {"http": 80, "https": 443}.get(u.scheme)


def nmap(dado):
    try:
        raiz = fromstring(dado)
    except (ParseError, DefusedXmlException):
        raise Invalido("O XML do Nmap é inválido.") from None
    if raiz.tag != "nmaprun":
        raise Invalido("O XML não é do Nmap.")
    r = Resultado()
    for h in raiz.iter("host"):
        est = h.find("status")
        if est is not None and est.get("state") != "up":
            continue
        ip = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        # O nome pedido na linha de comando vale mais que o PTR, que é de quem controla o DNS reverso.
        nome = next((n.get("name") for n in h.iter("hostname") if n.get("type") == "user"), None)
        host = (nome or ip or "").lower()
        if not host:
            continue
        r.ativos.append(Ativo(host))
        for p in h.iter("port"):
            if p.find("state") is None or p.find("state").get("state") != "open":
                continue
            s = p.find("service")
            g = (lambda k: s.get(k, "") if s is not None else "")
            porta = int(p.get("portid"))
            r.ativos.append(Ativo(host, porta, p.get("protocol", "tcp"), g("name"), g("product"), g("version")))
            for sc in p.findall("script"):
                saida = sc.get("output", "")
                if "VULNERABLE" in saida and "NOT VULNERABLE" not in saida:
                    r.achados.append(Achado("nmap:" + sc.get("id", ""), sc.get("id", ""), "alta", host, f"{host}:{porta}", porta, saida, cves(saida), trecho=saida))
    return r


def nuclei(dado):
    r = Resultado()
    for i in linhas_json(dado):
        info = i["info"]
        host, porta = _alvo(i.get("matched-at") or i["host"])
        c = info.get("classification") or {}
        r.ativos.append(Ativo(host, porta, "tcp"))
        r.achados.append(Achado("nuclei:" + i["template-id"], info["name"], severidade(info.get("severity")), host, i.get("matched-at", ""), porta,
                                info.get("description", ""), cves(c.get("cve-id"), i["template-id"]), cwes(c.get("cwe-id")), c.get("cvss-score"),
                                info.get("remediation", ""), "\n".join(i.get("extracted-results") or []) or i.get("matcher-name", "")))
    return r


def zap(dado):
    r = Resultado()
    risco = {"3": "alta", "2": "media", "1": "baixa", "0": "info"}
    for s in ler_json(dado)["site"]:
        host, porta = _alvo(s["@name"])
        r.ativos.append(Ativo(host, porta, "tcp", url=s["@name"]))
        for a in s.get("alerts", []):
            inst = a.get("instances") or [{}]
            cwe = ["CWE-" + str(a["cweid"])] if str(a.get("cweid", "-1")).isdigit() and int(a["cweid"]) > 0 else []
            r.achados.append(Achado("zap:" + str(a.get("alertRef") or a["pluginid"]), a.get("alert") or a["name"], risco.get(str(a["riskcode"]), "info"), host,
                                    inst[0].get("uri", ""), porta, _sem_html(a.get("desc")), cves(a.get("reference")), cwe, None, _sem_html(a.get("solution")),
                                    "\n".join(filter(None, (f"{x.get('method', '')} {x.get('uri', '')} {x.get('param', '')} {x.get('evidence', '')}".strip() for x in inst[:5]))),
                                    tipo="configuracao" if "header" in (a.get("alert") or "").lower() else "vulnerabilidade"))
    return r


def semgrep(dado):
    r = Resultado()
    for i in ler_json(dado)["results"]:
        e, m = i["extra"], i["extra"].get("metadata", {})
        r.achados.append(Achado("semgrep:" + i["check_id"], i["check_id"].rsplit(".", 1)[-1].replace("-", " "), severidade(e.get("severity")), "codigo:" + i["path"],
                                f"{i['path']}:{i['start']['line']}", None, e.get("message", ""), cves(m.get("cve")), cwes(m.get("cwe")), remediacao=e.get("fix", ""),
                                trecho=e.get("lines", "")))
    return r


def trivy(dado):
    r = Resultado()
    d = ler_json(dado)
    if "ArtifactName" not in d:
        raise Invalido("O JSON não é do Trivy.")
    for res in d.get("Results") or []:
        alvo = "codigo:" + res["Target"]
        for v in res.get("Vulnerabilities") or []:
            notas = [n.get("V3Score") for n in (v.get("CVSS") or {}).values() if n.get("V3Score")]
            fixa = v.get("FixedVersion", "")
            r.achados.append(Achado("trivy:" + v["VulnerabilityID"], f"{v['PkgName']}: {v.get('Title') or v['VulnerabilityID']}", severidade(v.get("Severity")), alvo,
                                    f"{v['PkgName']}@{v.get('InstalledVersion', '')}", None, v.get("Description", ""), cves(v["VulnerabilityID"]), cwes(*(v.get("CweIDs") or [])),
                                    max(notas) if notas else None, f"Atualizar {v['PkgName']} para {fixa}." if fixa else "", tipo="dependencia"))
        for m in res.get("Misconfigurations") or []:
            r.achados.append(Achado("trivy:" + m["ID"], m["Title"], severidade(m.get("Severity")), alvo, res["Target"], None, m.get("Description", ""),
                                    remediacao=m.get("Resolution", ""), trecho=m.get("Message", ""), tipo="configuracao"))
    return r


def gitleaks(dado):
    r = Resultado()
    for i in ler_json(dado):
        # O segredo em si nunca entra no banco: fica só no arquivo cifrado do cofre.
        r.achados.append(Achado("gitleaks:" + i["RuleID"], i.get("Description") or i["RuleID"], "alta", "codigo:" + i["File"], f"{i['File']}:{i.get('StartLine', 0)}",
                                descricao=f"Segredo encontrado no commit {str(i.get('Commit', ''))[:12] or 'sem commit'}.", cwe=["CWE-798"],
                                remediacao="Revogar o segredo, gerar outro e guardar fora do código."))
    return r


def testssl(dado):
    r = Resultado()
    d = ler_json(dado)
    if isinstance(d, dict):
        d = [x for s in d["scanResult"] for v in s.values() if isinstance(v, list) for x in v if isinstance(x, dict) and "id" in x]
    for i in d:
        nome = str(i.get("ip", "")).split("/")[0]
        host, porta = nome.lower(), int(i.get("port") or 443)
        if not host:
            continue
        if not r.ativos:
            r.ativos.append(Ativo(host, porta, "tcp", "https"))
        s = severidade(i["severity"])
        if s != "info":
            r.achados.append(Achado("testssl:" + i["id"], "TLS: " + i["id"], s, host, f"{host}:{porta}", porta, i.get("finding", ""), cves(i.get("cve")), cwes(i.get("cwe")),
                                    trecho=i.get("finding", ""), tipo="configuracao"))
    return r


def openapi(dado):
    d = ler_json(dado)
    if "paths" not in d or not ("openapi" in d or "swagger" in d):
        raise Invalido("O JSON não é OpenAPI nem Swagger.")
    bases = [s["url"] for s in d.get("servers", [])] or ([f"https://{d['host']}{d.get('basePath', '')}"] if d.get("host") else [])
    bases = [b for b in bases if "://" in b]
    if not bases:
        raise Invalido("A especificação não informa o servidor. Inclua servers com a URL completa.")
    r = Resultado()
    geral = bool(d.get("security"))
    rotas = []
    for caminho, ops in d["paths"].items():
        for metodo, op in ops.items():
            if metodo not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            protegida = bool(op["security"]) and {} not in op["security"] if "security" in op else geral
            rotas.append({"metodo": metodo.upper(), "caminho": caminho, "autenticada": protegida})
    for b in bases:
        host, porta = _alvo(b)
        r.ativos.append(Ativo(host, porta, "tcp", "api", url=b, rotas=rotas))
        for x in rotas:
            if not x["autenticada"] and x["metodo"] != "GET":
                r.achados.append(Achado(f"openapi:sem-autenticacao:{x['metodo']} {x['caminho']}", f"Operação de escrita sem autenticação declarada: {x['metodo']} {x['caminho']}", "media", host,
                                        b + x["caminho"], porta, "A especificação não exige autenticação nesta operação. Precisa ser conferido na aplicação.", cwe=["CWE-306"],
                                        remediacao="Exigir autenticação e autorização nesta operação e declarar isso na especificação."))
        if b.startswith("http://"):
            r.achados.append(Achado("openapi:http", "API publicada sem HTTPS", "media", host, b, porta, "O servidor declarado usa HTTP.", cwe=["CWE-319"], remediacao="Publicar somente em HTTPS.", tipo="configuracao"))
    return r


def tshark(dado):
    """Saída de tshark -T json. Registra só conversas e credenciais em claro, nunca o conteúdo."""
    r, vistos, claros = Resultado(), set(), set()
    for q in ler_json(dado):
        c = q["_source"]["layers"]
        ip = c.get("ip") or c.get("ipv6") or {}
        destino = ip.get("ip.dst") or ip.get("ipv6.dst")
        tcp = c.get("tcp")
        if not destino or not tcp:
            continue
        porta = int(tcp["tcp.dstport"])
        if tcp.get("tcp.flags_tree", {}).get("tcp.flags.syn") in ("1", "True") and tcp["tcp.flags_tree"].get("tcp.flags.ack") in ("0", "False"):
            vistos.add((destino, porta))
        if "http.authorization" in str(c.get("http", "")) or "ftp.request.command\": \"PASS" in str(c.get("ftp", "")).replace("'", '"'):
            claros.add((destino, porta))
    r.ativos += [Ativo(h, p, "tcp") for h, p in sorted(vistos | claros)]
    r.achados += [Achado("tshark:credencial-em-claro", "Credencial trafega sem cifra", "alta", h, f"{h}:{p}", p, "A captura mostra credencial enviada em protocolo sem cifra.",
                         cwe=["CWE-319"], remediacao="Usar somente a versão cifrada do protocolo.") for h, p in sorted(claros)]
    return r


ADAPTADORES = {"nmap": nmap, "nuclei": nuclei, "zap": zap, "semgrep": semgrep, "trivy": trivy, "gitleaks": gitleaks,
               "testssl": testssl, "openapi": openapi, "tshark": tshark}


def base_cve(dado: bytes) -> list[dict]:
    """Base local a partir do JSON da NVD 2.0 ou do catálogo KEV da CISA."""
    d = ler_json(dado)
    try:
        if "catalogVersion" in d:
            return [{"id": v["cveID"], "descricao": v.get("shortDescription", ""), "cvss": None, "cwe": cwes(*(v.get("cwes") or [])), "explorada": 1} for v in d["vulnerabilities"]]
        saida = []
        for v in d["vulnerabilities"]:
            c = v["cve"]
            notas = [m["cvssData"]["baseScore"] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30") for m in c.get("metrics", {}).get(k, [])]
            saida.append({"id": c["id"], "descricao": next((x["value"] for x in c["descriptions"] if x["lang"] == "en"), ""), "cvss": notas[0] if notas else None,
                          "cwe": cwes(*(x["value"] for w in c.get("weaknesses", []) for x in w["description"])), "explorada": int("cisaExploitAdd" in c)})
        return saida
    except (KeyError, TypeError):
        raise Invalido("Use o JSON da NVD 2.0 ou o catálogo KEV.") from None
