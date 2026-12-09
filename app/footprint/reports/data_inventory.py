"""Dados obtidos no footprinting: o inventário do que a análise descobriu, tal como foi encontrado.

Vai no relatório detalhado "Configurações corretas e dados obtidos". Não avalia nada (isso está nos outros
relatórios): lista os dados, por uma ordem que segue o reconhecimento, do mais geral para o mais específico:
  1. Domínios e nomes (domínio, subdomínios, servidores de nomes e de correio, nomes de IP inverso)
  2. Endereços IP e rede (IPs, blocos, organização, ASN, país)
  3. Registo do domínio (WHOIS: registrar, datas, titular)
  4. Pessoas e contactos (e-mails, telefones, nomes, autores de documentos, utilizadores)
  5. Tecnologias (servidor, linguagem, CMS e versão, plugins, bibliotecas)
  6. Serviços e portas (varrimento próprio e o que o Shodan já sabia)
  7. Ficheiros, documentos e URLs
  8. Informação sobre a organização (informação competitiva)
Cada secção só aparece se houver dados; nada é cortado.
"""
from __future__ import annotations

from typing import Any

Block = dict[str, Any]


def _uniq(items: list[Any]) -> list[Any]:
    out: list[Any] = []
    for i in items:
        if i and i not in out:
            out.append(i)
    return out


def _as_list(v: Any) -> list[str]:
    if not v:
        return []
    return [str(x) for x in v] if isinstance(v, (list, tuple, set)) else [str(v)]


def _clean(name: str) -> str:
    return str(name).strip().rstrip(".").lower()


def _domains(t: dict[str, Any]) -> list[list[str]]:
    """[nome, tipo, onde foi encontrado]"""
    dns = t.get("dns") or {}
    urls = t.get("urls") or {}
    http = t.get("http") or {}
    rows: dict[str, list[str]] = {}

    def add(name: str, kind: str, source: str) -> None:
        name = _clean(name)
        if not name or " " in name:
            return
        if name in rows:
            if source not in rows[name][2]:
                rows[name][2] += f"; {source}"
            return
        rows[name] = [name, kind, source]

    add(dns.get("domain") or t.get("host") or "", "Domínio analisado", "alvo indicado")
    if t.get("host") and _clean(t["host"]) != _clean(dns.get("domain") or ""):
        add(t["host"], "Nome do site", "alvo indicado")
    final = http.get("final_url") or ""
    if "://" in final:
        add(final.split("://", 1)[1].split("/")[0].split(":")[0], "Nome final do site", "redirecionamento HTTP")
    for sub in dns.get("ct_subdomains") or []:
        add(sub, "Subdomínio", "certificados TLS (crt.sh)")
    for sub in urls.get("subdomains") or []:
        add(sub, "Subdomínio", "ligações do site")
    for ns in dns.get("nameservers") or []:
        add(ns if isinstance(ns, str) else ns.get("name", ""), "Servidor de nomes (NS)", "DNS")
    for mx in dns.get("mail_servers") or []:
        name = mx if isinstance(mx, str) else (mx.get("host") or mx.get("name") or "")
        add(name.split()[-1] if name else "", "Servidor de correio (MX)", "DNS")
    for recs in (dns.get("records") or {}).values():
        for ns in recs.get("NS", []):
            add(ns, "Servidor de nomes (NS)", "DNS")
        for mx in recs.get("MX", []):
            add(str(mx).split()[-1] if mx else "", "Servidor de correio (MX)", "DNS")
        for cname in recs.get("CNAME", []):
            add(cname, "Alias (CNAME)", "DNS")
    for ip, names in (dns.get("ptr") or {}).items():
        for n in names:
            add(n, f"Nome do IP {ip} (PTR)", "DNS inverso")
    return list(rows.values())


def _ip_rows(t: dict[str, Any]) -> list[list[str]]:
    dns = t.get("dns") or {}
    http = t.get("http") or {}
    rede = {e.get("ip"): e for e in (t.get("rede") or {}).get("ips", []) if isinstance(e, dict)}
    found: dict[str, list[str]] = {}
    for name, recs in (dns.get("records") or {}).items():
        for rtype in ("A", "AAAA"):
            for ip in recs.get(rtype, []):
                found.setdefault(ip, []).append(f"DNS {rtype} de {name}")
    for ip in http.get("server_ips") or []:
        found.setdefault(ip, []).append("servidor do site (HTTP)")
    for ip in rede:
        found.setdefault(ip, []).append("dono do IP (RDAP)")
    for h in ((t.get("ports") or {}).get("hosts") or []):
        found.setdefault(h.get("ip"), []).append("análise de IP")
    rows = []
    for ip, sources in found.items():
        if not ip:
            continue
        r = rede.get(ip) or {}
        ptr = ", ".join(_clean(n) for n in _as_list(r.get("ptr") or (dns.get("ptr") or {}).get(ip))) or "-"
        cidr = ", ".join(_as_list(r.get("cidr")))
        net = " ".join(x for x in (r.get("range") or "", f"({cidr})" if cidr else "") if x) or "-"
        owner = " · ".join(str(x) for x in (r.get("netname"), r.get("org")) if x) or "-"
        asn = r.get("asn") or r.get("as") or "-"
        if isinstance(asn, dict):
            asn = " ".join(str(v) for v in asn.values() if v)
        country = r.get("country") or "-"
        rows.append([ip, ptr, net, owner, str(asn), str(country), "; ".join(_uniq(sources))])
    return rows


def _whois_rows(t: dict[str, Any]) -> list[list[str]]:
    w = t.get("whois") or {}
    if not w or w.get("error"):
        return []
    rows = []
    for label, key in (("Registrar", "registrar"), ("Criado em", "created"), ("Atualizado em", "updated"),
                       ("Expira em", "expires"), ("Estado", "status")):
        v = w.get(key)
        if v:
            rows.append([label, ", ".join(v) if isinstance(v, list) else str(v)])
    if w.get("nameservers"):
        rows.append(["Servidores de nomes", ", ".join(w["nameservers"])])
    for label, key in (("Titular", "registrant"), ("Contacto administrativo", "admin"), ("Contacto técnico", "tech")):
        c = w.get(key)
        if isinstance(c, dict) and any(c.values()):
            rows.append([label, " · ".join(str(v) for v in c.values() if v)])
    if w.get("privacy"):
        rows.append(["Proteção de privacidade", "sim (os dados do titular estão ocultos)"])
    if w.get("source"):
        rows.append(["Fonte", str(w["source"]) + (f" ({w['server']})" if w.get("server") else "")])
    return rows


def _people(t: dict[str, Any]) -> tuple[list[list[str]], list[list[str]], list[list[str]], list[str], list[str]]:
    src = t.get("source") or {}
    crawl = t.get("crawler") or {}
    whois = t.get("whois") or {}
    rede = (t.get("rede") or {}).get("ips", [])
    act = (t.get("active") or {}).get("files") or {}
    emails: dict[str, list[str]] = {}

    def add_email(addr: str, where: str) -> None:
        addr = (addr or "").strip().lower().removeprefix("mailto:")
        if "@" in addr:
            emails.setdefault(addr, [])
            if where not in emails[addr]:
                emails[addr].append(where)

    for e in src.get("emails") or []:
        add_email(e.get("email") if isinstance(e, dict) else e, "página inicial" + (f" ({e.get('source')})" if isinstance(e, dict) and e.get("source") else ""))
    for e in crawl.get("emails") or []:
        if isinstance(e, dict):
            pages = e.get("found_on") or e.get("pages") or []
            add_email(e.get("email", ""), "crawler" + (f": {pages[0] if isinstance(pages, list) and pages else pages}" if pages else ""))
        else:
            add_email(e, "crawler")
    for e in whois.get("emails") or []:
        add_email(e, "WHOIS")
    for e in rede:
        if isinstance(e, dict) and e.get("abuse_email"):
            add_email(e["abuse_email"], f"contacto de abuso do IP {e.get('ip')} (RDAP)")
    for name, f in act.items():
        for c in (f or {}).get("contacts") or []:
            add_email(c, name)
    email_rows = [[a, "; ".join(w)] for a, w in sorted(emails.items())]

    phones: dict[str, list[str]] = {}
    for p in src.get("phones") or []:
        phones.setdefault(str(p), []).append("página inicial")
    for p in crawl.get("phones") or []:
        phones.setdefault(str(p), [])
        if "crawler" not in phones[str(p)]:
            phones[str(p)].append("crawler")
    phone_rows = [[p, "; ".join(w)] for p, w in sorted(phones.items())]

    names: dict[str, list[str]] = {}
    for n in src.get("names") or []:
        key = n.get("name") if isinstance(n, dict) else n
        names.setdefault(key, []).append("página inicial" + (f" ({n.get('source')})" if isinstance(n, dict) and n.get("source") else ""))
    for n in crawl.get("names") or []:
        key = n.get("name") if isinstance(n, dict) else n
        names.setdefault(key, []).append(f"crawler: {n.get('found_on')}" if isinstance(n, dict) and n.get("found_on") else "crawler")
    for label in ("registrant", "admin", "tech"):
        c = whois.get(label)
        if isinstance(c, dict) and c.get("name"):
            names.setdefault(c["name"], []).append("WHOIS")
    name_rows = [[n, "; ".join(_uniq(w))] for n, w in sorted(names.items()) if n]
    authors = list(crawl.get("document_authors") or [])
    users = list(crawl.get("users_in_paths") or [])
    return email_rows, phone_rows, name_rows, authors, users


def _tech_rows(t: dict[str, Any]) -> list[list[str]]:
    techs = (t.get("tech") or {}).get("technologies") or []
    order = ["Sistema operativo", "Servidor web", "Software do servidor", "CDN / Proxy / Cache", "Plataforma de scripting",
             "Linguagem", "Framework", "CMS / E-commerce", "CMS", "Plugin", "Plugins / módulos", "Base de dados (inferida)"]
    rank = {c: i for i, c in enumerate(order)}
    rows = []
    for x in sorted(techs, key=lambda x: (rank.get(x.get("category"), 50), x.get("category") or "", x.get("name") or "")):
        ev = x.get("evidence") or []
        rows.append([x.get("name") or "-", x.get("category") or "-", x.get("version") or "não exposta",
                     f"{x.get('confidence', '-')}%", ev[0] if ev else "-"])
    return rows


def _service_rows(t: dict[str, Any]) -> tuple[list[list[str]], list[list[str]]]:
    own = []
    for h in ((t.get("ports") or {}).get("hosts") or []):
        for p in h.get("ports", []):
            if p.get("state") == "open":
                own.append([h["ip"], f"{p['port']}/{p.get('protocol', 'tcp')}", p.get("service") or "-",
                            " ".join(x for x in (p.get("product"), p.get("version")) if x) or "-"])
    shodan = []
    for h in ((t.get("motores") or {}).get("internetdb") or []):
        if h.get("error") or h.get("not_found"):
            continue
        shodan.append([h.get("ip", "-"), ", ".join(map(str, h.get("ports", []))) or "-",
                       ", ".join(h.get("cpes", [])) or "-", ", ".join(h.get("hostnames", [])) or "-"])
    return own, shodan


def build_data_blocks(t: dict[str, Any]) -> list[Block]:
    from .builder import H, L, P, T

    b: list[Block] = [H("Dados obtidos"),
                      P("Tudo o que o footprinting descobriu sobre o alvo, tal como foi encontrado, do mais geral (nomes e "
                        "endereços) para o mais específico (pessoas, tecnologias, serviços e ficheiros). A avaliação do "
                        "risco está no relatório de possíveis falhas.")]
    n = 0

    def section(title: str) -> None:
        nonlocal n
        n += 1
        b.append(H(f"{n}. {title}", 3))

    domains = _domains(t)
    if domains:
        section("Domínios e nomes")
        b.append(T(["Nome", "Tipo", "Onde foi encontrado"], domains))
    ips = _ip_rows(t)
    if ips:
        section("Endereços IP e rede")
        b.append(T(["IP", "Nome (PTR)", "Bloco de endereços", "Rede · organização", "ASN", "País", "Onde foi encontrado"], ips))
        ranges = (t.get("rede") or {}).get("ranges") or []
        if ranges:
            b.append(P("Blocos de endereços: " + ", ".join(ranges) + "."))
    whois = _whois_rows(t)
    if whois:
        section("Registo do domínio (WHOIS)")
        b.append(T(["Campo", "Valor"], whois))
    emails, phones, names, authors, users = _people(t)
    if emails or phones or names or authors or users:
        section("Pessoas e contactos")
        if emails:
            b.append(T(["E-mail", "Onde foi encontrado"], emails))
        if phones:
            b.append(T(["Telefone", "Onde foi encontrado"], phones))
        if names:
            b.append(T(["Nome de pessoa", "Onde foi encontrado"], names))
        if authors:
            b.append(P("Autores e editores nos metadados dos documentos: " + ", ".join(authors) + "."))
        if users:
            b.append(P("Nomes de utilizador em caminhos de ficheiros (metadados): " + ", ".join(users) + "."))
    techs = _tech_rows(t)
    if techs:
        section("Tecnologias")
        b.append(T(["Tecnologia", "Categoria", "Versão", "Confiança", "Evidência"], techs))
        os_inf = (t.get("tech") or {}).get("os_inference")
        if os_inf:
            b.append(P(f"Sistema operativo provável do servidor: {os_inf if isinstance(os_inf, str) else os_inf.get('name', os_inf)}."))
    own, shodan = _service_rows(t)
    if own or shodan:
        section("Serviços e portas")
        if own:
            b.append(T(["IP", "Porta", "Serviço", "Produto / versão"], own))
        if shodan:
            b.append(P("O que o Shodan já tinha recolhido (sem contactar o alvo):"))
            b.append(T(["IP", "Portas", "Produtos (CPE)", "Nomes"], shodan))
    crawl = t.get("crawler") or {}
    urls = t.get("urls") or {}
    docs = [d for d in crawl.get("documents") or [] if isinstance(d, dict)]
    if docs or urls.get("sensitive_files") or urls.get("endpoints") or urls.get("interesting_parameters") \
            or crawl.get("document_software"):
        section("Ficheiros, documentos e URLs")
        if crawl.get("pages_crawled"):
            b.append(P(f"Páginas visitadas pelo crawler: {crawl['pages_crawled']}; URLs internos: "
                       f"{urls.get('internal_url_count', '-')}."))
        if docs:
            b.append(T(["Documento", "Metadados"],
                       [[d.get("url", "-"), "; ".join(f"{k}: {v}" for k, v in (d.get("metadata") or {}).items() if v) or "-"]
                        for d in docs]))
        if crawl.get("document_software"):
            b.append(P("Software que gerou os documentos: " + ", ".join(crawl["document_software"]) + "."))
        if urls.get("sensitive_files"):
            b.append(L(["Ficheiro sensível: " + u for u in urls["sensitive_files"]]))
        if urls.get("interesting_parameters"):
            b.append(P("Parâmetros interessantes nos URLs: " + ", ".join(urls["interesting_parameters"]) + "."))
        ext = urls.get("external_domains") or []
        if ext:
            b.append(P("Domínios externos referenciados: " + ", ".join(
                f"{e['domain']} ({e['references']})" if isinstance(e, dict) else str(e) for e in ext) + "."))
    endpoints_detail = urls.get("endpoints_detail") or []
    forms = urls.get("forms") or []
    rest = t.get("rest_api") or {}
    if endpoints_detail or forms or rest.get("routes"):
        section("Endpoints, formulários e API")
        if endpoints_detail:
            b.append(P("Endpoints chamados pelo código da página indicada e das subpáginas (o método é o que dá para "
                       "inferir do código):"))
            b.append(T(["Endpoint", "Método", "Origem", "Visto em"],
                       [[e.get("url", "-"), e.get("method") or "-", e.get("kind") or "-",
                         ", ".join(e.get("seen_on", [])) or "-"] for e in endpoints_detail]))
        if forms:
            b.append(P("Formulários HTML (o action é o endpoint que recebe a submissão; os campos são os parâmetros):"))
            b.append(T(["Formulário (action)", "Método", "Campos", "Página"],
                       [[f.get("action", "-"), f.get("method") or "-",
                         ", ".join(x["name"] + (f" ({x['type']})" if x.get("type") else "")
                                   for x in f.get("fields", [])) or "-",
                         f.get("page", "-")] for f in forms]))
        if rest.get("routes"):
            b.append(P(f"API REST do WordPress ({rest.get('source', '/wp-json/')}). Namespaces: "
                       + (", ".join(rest.get("namespaces", [])) or "-") + "."))
            b.append(T(["Rota", "Métodos", "Observação"],
                       [[r.get("route", "-"), ", ".join(r.get("methods", [])) or "-", r.get("note") or "-"]
                        for r in rest["routes"]]))
    comp = (t.get("competitiva") or {}).get("table") or {}
    if any(comp.values()):
        section("Informação sobre a organização")
        b.append(T(["Pergunta", "O que foi encontrado"], [[k, "; ".join(v)] for k, v in comp.items() if v]))
    if n == 0:
        b.append(P("Esta análise não recolheu dados (nenhum módulo de recolha correu)."))
    return b
