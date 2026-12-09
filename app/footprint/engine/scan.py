"""Orquestrador: executa o fluxo de procura sobre um ou mais alvos e resume a exposição."""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Callable

from .. import __version__, cmdlog
from ..config import ScanConfig
from .active_checks import active_checks, fetch_error_pages
from .competitive import analyze_competitive
from .crawler import crawl
from .dns_analysis import analyze_dns, reverse_lookup
from .http_analysis import analyze_http
from .net import TargetGuard, host_of, make_client, normalize_target, registered_domain
from .network_info import analyze_network
from .search_engines import analyze_search_engines
from .whois_lookup import is_ip, lookup_domain
from .http_analysis import HEADER_RISK
from .port_scan import PortScanError, mode_label, risky_findings, scan_ips
from .provenance import enrich_finding, ip_origins

_SESSION_COOKIE = ("sess", "sid", "auth", "token", "jwt", "login", "remember", "csrf", "xsrf")
from .source_analysis import analyze_source
from .tech_detect import detect_technologies, enrich_with_error_pages, enrich_with_files, enrich_with_probes
from .tech_fetch import fetch_cms_probes, fetch_script_files, render_probe
from .urls_files import analyze_urls, extract_links, osint_links
from .rest_api import enumerate_rest

Progress = Callable[[str], None]
SEVERITY_WEIGHT = {"alta": 15, "media": 6, "baixa": 2}


def _strip_private(obj: Any) -> Any:
    if isinstance(obj, dict):
        # As chaves nem sempre são texto (ex.: contagens por prioridade de CVE {1: 0, 2: 3}).
        return {k: _strip_private(v) for k, v in obj.items() if not (isinstance(k, str) and k.startswith("_"))}
    if isinstance(obj, list):
        return [_strip_private(v) for v in obj]
    return obj


def summarize(result: dict[str, Any], extra_ips: list[str] | tuple[str, ...] = ()) -> dict[str, Any]:
    """Junta os achados de todos os módulos numa lista única, com gravidade e recomendação.

    Cada achado leva também o tipo ("kind") e o contexto (IP, porta, cabeçalho, CVE...), e no fim é completado com a
    explicação, a ferramenta, o comando usado e a origem dos dados (engine/provenance.py), para o relatório detalhado.
    """
    findings: list[dict[str, Any]] = []

    def add(sev: str, area: str, text: str, fix: str = "", kind: str | None = None, **ctx: Any) -> None:
        f = {"severity": sev, "area": area, "text": text, "fix": fix}
        if kind:
            f["kind"] = kind
        f.update({k: v for k, v in ctx.items() if v is not None})
        findings.append(f)

    http = result.get("http") or {}
    src = result.get("source") or {}
    # Contexto que muda o peso de alguns achados: o site tem login ou cookies de sessão?
    has_login = any(any(x.get("type") == "password" for x in f.get("fields", [])) for f in src.get("forms", []))
    session_cookies = [c for c in src.get("cookies", []) if any(k in c["name"].lower() for k in _SESSION_COOKIE)]
    sensitive = has_login or bool(session_cookies)
    if http and not http.get("error"):
        if not http.get("is_https"):
            add("alta", "HTTP", "O site não usa HTTPS.", "Ativar HTTPS e redirecionar todo o tráfego HTTP.", "https")
        for h in http.get("leaking_headers", []):
            if h["name"].lower() in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                                     "x-generator", "x-backend-server", "x-debug-token", "x-debug-token-link"):
                # Revelar a versão não é uma falha por si: facilita procurar CVE. O risco real (se houver) aparece
                # nos achados de vulnerabilidades dessa versão.
                add("baixa", "HTTP", f"O cabeçalho {h['name']} revela: {h['value'][:80]} (ajuda um atacante a saber "
                    "que software e versão procurar).",
                    "Remover ou tornar genérico este cabeçalho na configuração do servidor.", "header_leak", header=h["name"])
        for s in http.get("security_headers", []):
            if s["status"] not in ("em falta", "fraco"):
                continue
            sev = s["severity"] if s["status"] == "em falta" else "baixa"
            if s["status"] == "em falta" and sensitive and s["header"] in ("strict-transport-security", "x-frame-options"):
                sev = "media"   # com login/sessão, interceção e clickjacking passam a ter algo a roubar
            if s["status"] == "em falta" and has_login and s["header"] == "content-security-policy":
                sev = "media"
            why = HEADER_RISK.get(s["header"], "")
            add(sev, "Cabeçalhos de segurança",
                f"{s['header']}: {s['status']}." + (f" O que está em causa: {why}." if why else "")
                + (" (Gravidade subida: o site tem login/cookies de sessão.)" if sev != s["severity"] and s["status"] == "em falta" else ""),
                s["note"], "sec_header", header=s["header"], status=s["status"])

    tech = result.get("tech") or {}
    for t in tech.get("versions_exposed", []):
        if t["category"] in ("Servidor web", "Linguagem", "CMS", "Framework", "Sistema operativo", "Componente", "Plugin"):
            add("baixa", "Tecnologias", f"Versão exposta: {t['name']} {t['version']} ({t['category']}).",
                "Esconder a versão e manter o componente atualizado (o risco real depende de haver CVE nessa versão).",
                "tech_version", name=t["name"], version=t["version"])

    for c in src.get("comments", []):
        for a in c["alerts"]:
            if a["type"] != "Nota de desenvolvimento":
                add(a["severity"], "Código-fonte", f"Comentário HTML com {a['type'].lower()}: {c['text'][:90]}",
                    "Remover comentários do HTML em produção.", "html_comment")
    for f in src.get("forms", []):
        for issue in f["issues"]:
            if "palavra-passe" in issue:
                add("alta", "Código-fonte", f"Formulário {f['action']}: {issue}.", "Enviar credenciais só por POST sobre HTTPS.", "form_password",
                    action=f["action"])
    for c in src.get("cookies", []):
        if c["issues"]:
            is_session = c in session_cookies and any(i in c["issues"] for i in ("sem Secure", "sem HttpOnly"))
            add("media" if is_session else "baixa", "Cookies",
                f"Cookie {c['name']}: {', '.join(c['issues'])}." + (" Parece um cookie de sessão: sem Secure pode ser "
                "intercetado e sem HttpOnly pode ser lido por um script injetado." if is_session else ""),
                "Definir Secure, HttpOnly e SameSite.", "cookie", cookie=c["name"])
    if src.get("scripts", {}).get("third_party_without_sri"):
        add("baixa", "Código-fonte", f"{src['scripts']['third_party_without_sri']} scripts de terceiros sem SRI.",
            "Adicionar o atributo integrity aos scripts externos.", "sri")
    if src.get("scripts", {}).get("source_maps"):
        add("media", "Código-fonte", "Source maps publicados: expõe o código-fonte original.", "Não publicar ficheiros .map.", "source_maps")

    crawler = result.get("crawler") or {}
    emails = {e["email"] for e in src.get("emails", [])} | {e["email"] for e in crawler.get("emails", [])}
    if emails:
        add("media" if len(emails) > 5 else "baixa", "Dados pessoais",
            f"{len(emails)} endereços de e-mail expostos (alvos de phishing).",
            "Usar formulários de contacto ou endereços genéricos.", "emails", count=len(emails))
    if crawler.get("document_authors") or crawler.get("users_in_paths"):
        n = len(crawler.get("document_authors", [])) + len(crawler.get("users_in_paths", []))
        add("media", "Metadados", f"Os documentos publicados revelam {n} nomes de autores ou utilizadores.",
            "Limpar os metadados dos documentos antes de os publicar.", "doc_authors", count=n)
    if crawler.get("document_software"):
        add("baixa", "Metadados", "Os documentos revelam o software interno: " +
            ", ".join(crawler["document_software"][:4]) + ".", "Limpar os metadados antes de publicar.", "doc_software")

    urls = result.get("urls") or {}
    if urls.get("sensitive_files"):
        add("alta", "Ficheiros", f"{len(urls['sensitive_files'])} ficheiros sensíveis ligados no site (backups, configuração, source maps).",
            "Retirar estes ficheiros do servidor web.", "sensitive_files", count=len(urls["sensitive_files"]))
    if urls.get("interesting_parameters"):
        add("baixa", "URLs", "Parâmetros a rever: " + ", ".join(urls["interesting_parameters"][:10]) + ".",
            "Validar estes parâmetros no servidor.", "url_params")

    dns_r = result.get("dns") or {}
    for f in dns_r.get("findings", []):
        add(f["severity"], "DNS", f["text"], "", f.get("kind"))
    for key, label in (("spf", "SPF"), ("dmarc", "DMARC")):
        ev = dns_r.get(key)
        if ev and ev["status"] in ("em falta", "fraco", "invalido"):
            # Sem SPF/DMARC é mais fácil enviar e-mails falsos em nome do domínio (phishing): risco médio.
            add("media" if ev["status"] in ("em falta", "invalido") else "baixa", "E-mail",
                f"{label} {ev['status']}. {ev['note']} (Facilita enviar e-mails falsos em nome do domínio.)",
                f"Publicar um registo {label} restritivo.", key, status=ev["status"])
    if len(dns_r.get("ct_subdomains", [])) > 0:
        add("baixa", "DNS", f"{len(dns_r['ct_subdomains'])} subdomínios visiveis nos registos públicos de certificados.",
            "Rever se todos devem estar públicos; considerar certificados wildcard para nomes internos.", "ct_subdomains",
            count=len(dns_r["ct_subdomains"]))

    for f in (result.get("active") or {}).get("findings", []):
        add(f["severity"], "Verificação ativa", f["text"], "", f.get("kind"))
    for f in (result.get("whois") or {}).get("findings", []):
        add(f["severity"], "WHOIS", f["text"],
            "Usar o serviço de privacidade WHOIS do registrar e contactos genéricos (ex.: dominios@)."
            if "contacto" in f["text"] else "Renovar o domínio e ativar a renovação automática.", f.get("kind"))
    for f in (result.get("rede") or {}).get("findings", []):
        add(f["severity"], "Rede", f["text"], "Incluir o fornecedor no inventário de ativos e no plano de resposta a incidentes.", f.get("kind"))
    for f in (result.get("motores") or {}).get("findings", []):
        add(f["severity"], "Motores de pesquisa", f["text"],
            "Fechar ao exterior os serviços que não precisam de estar públicos e atualizar as versões com CVE.",
            f.get("kind"), ip=f.get("ip"))

    ports = result.get("ports") or {}
    open_ports = {(h["ip"], p["port"], p["protocol"]): p for h in ports.get("hosts", []) for p in h.get("ports", [])}
    for pf in risky_findings(ports):
        p = open_ports.get((pf["ip"], pf["port"], pf["protocol"]), {})
        add(pf["severity"], "Portas", pf["text"],
            "Restringir o acesso a esta porta (firewall/VPN/segmentação de rede) ou desativar o serviço se não for necessário.",
            "port", ip=pf["ip"], port=pf["port"], protocol=pf["protocol"], service=p.get("service"),
            product=p.get("product"), version=p.get("version"))
    for note in ports.get("diff", []):
        add("media" if "ficou aberta" in note else "baixa", "Portas", note,
            "Confirmar se esta alteração foi intencional; se não, corrigir e voltar a analisar.", "port_diff",
            ip=note.split(":", 1)[0])
    for w in ports.get("warnings", []):
        if "intermediário" in w or "CDN" in w.upper():
            add("baixa", "Portas", w, "", "port_cdn")

    # CVE dos serviços (vulners + EPSS/KEV/NVD): os mais fáceis/prováveis de explorar primeiro.
    vulns = (ports.get("vulns") or {}).get("vulns", [])
    shown = [v for v in vulns if v["priority"] <= 3][:12]
    for rank, v in enumerate(shown):
        extra = []
        if v.get("epss"):
            extra.append(f"EPSS {v['epss']['epss']:.1%}")
        if v.get("cvss") is not None:
            extra.append(f"CVSS {v['cvss']:g}")
        extra.append(f"exploração {v['ease']}")
        if v.get("kev"):
            extra.append("CISA KEV")
        if v.get("exploit_public"):
            extra.append("exploit público")
        findings.append({"severity": v["severity"], "area": "Vulnerabilidades", "rank": rank,
                         "text": f"{v['priority_label']}: {v['cve']} em {', '.join(v['affected'][:2])} "
                                 f"({'; '.join(extra)}). {v['links']['nvd']}",
                         "fix": v["mitigation"], "kind": "cve", "cve": v["cve"], "affected": v["affected"][:3],
                         "priority": v.get("priority")})
    rest = [v for v in vulns if v not in shown]
    if rest:
        add("baixa", "Vulnerabilidades", f"Mais {len(rest)} CVE candidatos de prioridade menor (ver relatório).",
            "Planear a atualização destes componentes no ciclo normal de patches.", "cve_rest", count=len(rest))
    for svc in (ports.get("vulns") or {}).get("exploit_services", []):
        add("alta", "Vulnerabilidades",
            f"{svc['ip']}:{svc['port']} {svc['product'] or svc['service'] or ''}: {svc['exploits_total']} exploits "
            f"públicos conhecidos para esta versão (ex.: {svc['exploits'][0]['url']}).",
            "Atualizar este serviço com prioridade e restringir o acesso até lá; ver ligações no relatório.",
            "exploit_service", ip=svc["ip"], port=svc["port"], count=svc["exploits_total"])

    order = {"alta": 0, "media": 1, "baixa": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f.get("rank", 99)))
    origins = ip_origins(result, extra_ips)
    for f in findings:
        enrich_finding(f, result, extra_ips, origins)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in order}
    score = min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in findings))
    level = "alta" if score >= 60 else "media" if score >= 25 else "baixa"
    return {"exposure_score": score, "exposure_level": level, "counts": counts, "findings": findings}


def _log_recon(result: dict[str, Any]) -> None:
    """Guarda o output do WHOIS, da rede e dos motores de pesquisa em command-output (evidência para o relatório)."""
    host = result["host"]
    w = result.get("whois") or {}
    if w and not w.get("skipped"):
        cmdlog.write("whois", (w.get("source") or "whois").split()[0].lower(), w.get("domain", host),
                     f"{w.get('source')} {w.get('server')}" if w.get("server") else None,
                     w.get("raw") or w.get("error") or "",
                     {"Campos interpretados": cmdlog.as_text({k: w.get(k) for k in ("registrar", "created", "updated", "expires",
                                                                                   "status", "nameservers", "registrant",
                                                                                   "admin", "tech", "privacy")})},
                     description=f"WHOIS do domínio {w.get('domain')}: titular, contactos, registrar, servidores de nomes e "
                                 "datas de criação/expiração. Usa o RDAP quando o TLD o tem e o WHOIS clássico (porta 43) "
                                 "nos outros casos (ex.: .pt no whois.dns.pt).")
    n = result.get("rede") or {}
    if n.get("ips"):
        cmdlog.write("network", "rdap_ripestat", host, "rdap.org/ip/<ip> + stat.ripe.net prefix-overview",
                     cmdlog.as_text(n.get("ips")), {"Network ranges": "\n".join(n.get("ranges", [])),
                                                    "ASN": cmdlog.as_text(n.get("asns"))},
                     description=f"Network footprinting de {host}: para cada IP, o dono do bloco (inetnum/netname), o "
                                 "intervalo de endereços, o país, a RIR, o ASN que o anuncia e o nome do DNS inverso (PTR).")
    m = result.get("motores") or {}
    if m.get("internetdb"):
        cmdlog.write("osint", "shodan_internetdb", host, "https://internetdb.shodan.io/<ip>",
                     cmdlog.as_text(m.get("internetdb")), {"Ligações": "\n".join(f"{k}: {v}" for k, v in m.get("links", {}).items())},
                     description=f"Motores de pesquisa para {host}: o que o Shodan (InternetDB, sem chave) já sabe de cada IP "
                                 "(portas, serviços, CVE), sem a ferramenta contactar o alvo.")
    c = result.get("competitiva") or {}
    if c and not c.get("skipped"):
        cmdlog.write("osint", "wikidata_wayback", host, "query.wikidata.org (P856 = site oficial) + web.archive.org/cdx",
                     cmdlog.as_text({"wikidata": c.get("wikidata"), "wayback": c.get("wayback")}),
                     {"Quando / como / quem / onde": cmdlog.as_text(c.get("table"))},
                     description=f"Informação competitiva de {host}: dados da organização na Wikidata e histórico do site "
                                 "na Wayback Machine.")


def _collect_target_ips(http_data: dict[str, Any] | None, dns_data: dict[str, Any] | None,
                        tech_data: dict[str, Any] | None, options: Any) -> tuple[list[str], list[str]]:
    """Os IPs a analisar (http + DNS A/AAAA + extras do utilizador, menos as exclusões) e avisos relevantes."""
    ips: list[str] = []
    for ip in (http_data or {}).get("server_ips") or []:
        if ip not in ips:
            ips.append(ip)
    for recs in ((dns_data or {}).get("records") or {}).values():
        for rtype in ("A", "AAAA"):
            for ip in recs.get(rtype, []):
                if ip not in ips:
                    ips.append(ip)
    for ip in options.extra_ips:
        if ip not in ips:
            ips.append(ip)
    ips = [ip for ip in ips if ip not in options.exclude_ips]
    notes: list[str] = []
    if tech_data and any("intermediário" in w for w in tech_data.get("warnings", [])):
        notes.append("A deteção de tecnologias indica um CDN/proxy à frente do site: o IP analisado pode ser "
                     "o do CDN e não o do servidor de origem.")
    return ips, notes


# Marcador de etapa terminada: "dns: concluído" fecha o módulo dns e "concluído" sozinho fecha o alvo. O gestor de
# tarefas (pipeline.JobManager) usa-o para calcular a percentagem e a lista de etapas que a interface mostra.
STEP_DONE = "concluído"


async def scan_target(target: str, config: ScanConfig, progress: Progress | None = None) -> dict[str, Any]:
    say = progress or (lambda _m: None)
    url = normalize_target(target)
    started = time.time()
    result: dict[str, Any] = {
        "target": target, "url": url, "host": host_of(url),
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "modules_run": [], "errors": {}, "tool_version": __version__,
    }
    mods = set(config.modules)
    host = result["host"]
    # O modo do fluxo vale também para os pedidos ao site: no conservador vão espaçados (ver net.TargetGuard).
    guard = TargetGuard(host if is_ip(host) else registered_domain(host),
                        pace=config.port_scan.mode != "rajada")
    result["http_pacing"] = guard.pace

    def blocked() -> bool:
        """Diz se o site deixou de responder; da primeira vez, avisa e regista-o no resultado."""
        if guard.blocked_at and "blocked" not in result:
            msg = (f"O site deixou de responder às {guard.blocked_at}, a meio da análise ({guard.blocked_reason}). "
                   "É provável que uma firewall/WAF tenha bloqueado o seu IP: os passos seguintes que tocam no site "
                   "foram interrompidos e os resultados podem estar incompletos.")
            result["blocked"] = {"at": guard.blocked_at, "reason": guard.blocked_reason, "message": msg}
            result["errors"]["bloqueio"] = msg
            say(f"aviso: o site deixou de responder às {guard.blocked_at}; passos que tocam no site interrompidos")
        return bool(guard.blocked_at)

    async with make_client(config.timeout, guard=guard) as client:
        # O pedido inicial e sempre necessario: os módulos seguintes analisam esta resposta.
        say("http: a pedir a página inicial")
        http = await analyze_http(client, url)
        response = http.pop("_response", None)
        say(f"http: {STEP_DONE}")
        if "http" in mods:
            result["http"] = http
            result["modules_run"].append("http")
        if response is None:
            result["errors"]["http"] = http.get("error") or "sem resposta"
        final_url = http.get("final_url", url)
        html = ""
        if response is not None and "html" in response.headers.get("content-type", ""):
            html = response.text

        async def run(name: str, coro) -> None:
            try:
                say(f"{name}: em curso")
                result[name] = await coro
                result["modules_run"].append(name)
            except Exception as exc:  # um módulo falhado não deita abaixo a análise
                result["errors"][name] = f"{type(exc).__name__}: {exc}"
            say(f"{name}: {STEP_DONE}")

        async def sync(fn, *a):
            return fn(*a)

        tasks = []
        if response is not None:
            if "tech" in mods:
                async def detect() -> dict[str, Any]:
                    # Com "renderizar JavaScript" (e Playwright instalado) vê-se o DOM final e as variáveis JS da página.
                    rendered = await render_probe(final_url, config.timeout) if config.render_js else None
                    return detect_technologies(response, html, rendered)
                tasks.append(run("tech", detect()))
            if "source" in mods and html:
                tasks.append(run("source", sync(analyze_source, response, html)))
            if "active" in mods:
                tasks.append(run("active", active_checks(client, final_url, config.attack_probes)))
            if "crawler" in mods:
                tasks.append(run("crawler", crawl(client, final_url, config.crawl_depth, config.crawl_max_pages,
                                                  config.render_js, timeout=config.timeout, progress=say)))
        if "dns" in mods:
            tasks.append(run("dns", analyze_dns(result["host"], client)))
        domain = result["host"] if is_ip(result["host"]) else registered_domain(result["host"])
        if "whois" in mods or "competitiva" in mods:
            tasks.append(run("whois", lookup_domain(domain, client)))
        await asyncio.gather(*tasks)

        # Informação competitiva: usa o titular do WHOIS quando a Wikidata não conhece a organização.
        if "competitiva" in mods:
            if is_ip(domain) or "." not in domain:
                result["competitiva"] = {"skipped": "O alvo é um endereço IP ou um nome local: sem informação "
                                                    "competitiva a procurar."}
                result["modules_run"].append("competitiva")
                say(f"competitiva: {STEP_DONE}")
            else:
                await run("competitiva", analyze_competitive(domain, client, result.get("whois")))
        if "whois" not in mods:                 # só foi pedido para a informação competitiva
            result.pop("whois", None)
            if "whois" in result["modules_run"]:
                result["modules_run"].remove("whois")

        # Rede (dono do IP, ASN, network range) e motores de pesquisa (Shodan): sobre os IPs do site e do DNS.
        if "rede" in mods or "motores" in mods:
            ips, _notes = _collect_target_ips(http, result.get("dns"), None, config.port_scan)
            ptr = dict((result.get("dns") or {}).get("ptr") or {})
            missing = [ip for ip in ips if ip not in ptr]
            if missing:
                try:
                    ptr.update(await reverse_lookup(missing))
                except Exception:   # o PTR é um extra: sem ele a análise de rede continua
                    pass
            if "rede" in mods:
                await run("rede", analyze_network(ips, client, ptr))
            if "motores" in mods:
                await run("motores", analyze_search_engines(result["host"], domain, ips, client))

        # As páginas de erro (URL aleatório, .php, .aspx, .jsp) completam a deteção de tecnologias.
        if result.get("tech") and response is not None and not blocked():
            # Página de erro de um caminho aleatório (um pedido, footprinting passivo); as variantes .php/.aspx/.jsp
            # só com as sondas de atacante. Testado: tirá-la não evitava bloqueios de IP.
            try:
                pages = (result.get("active") or {}).get("_error_pages")
                if pages is None:
                    say("tech: a sondar a página de erro")
                    pages = await fetch_error_pages(client, final_url, extensions=config.attack_probes)
                result["tech"] = enrich_with_error_pages(result["tech"], pages)
            except Exception as exc:
                result["errors"]["tech_error_pages"] = f"{type(exc).__name__}: {exc}"
            # Ficheiros JS/CSS que a página carrega: os banners ("jQuery v3.6.0") dão a versão exata.
            try:
                say("tech: a ler versões nos ficheiros JS/CSS")
                ctx = result["tech"].get("_ctx", {})
                files = await fetch_script_files(client, final_url, ctx.get("assets", []))
                result["tech"] = enrich_with_files(result["tech"], files)
            except Exception as exc:
                result["errors"]["tech_files"] = f"{type(exc).__name__}: {exc}"
            # Sondas de atacante: ficheiros públicos do CMS detetado (feed, readme, wp-json, CHANGELOG…).
            if "active" in mods and config.attack_probes:
                try:
                    say("tech: a confirmar versão do CMS")
                    probes = await fetch_cms_probes(client, final_url, result["tech"])
                    if probes:
                        result["tech"] = enrich_with_probes(result["tech"], probes)
                except Exception as exc:
                    result["errors"]["tech_cms_probes"] = f"{type(exc).__name__}: {exc}"

        if "urls" in mods and response is not None:
            crawler = result.get("crawler") or {}
            all_urls = list(crawler.get("_all_urls", [])) or (extract_links(html, final_url) if html else [])
            # Páginas com o respetivo URL (página indicada + subpáginas), para atribuir cada endpoint/formulário à sua página.
            pages = crawler.get("_pages_html") or [{"url": final_url, "html": h}
                                                   for h in (crawler.get("_html_pages") or ([html] if html else []))]
            try:
                result["urls"] = analyze_urls(all_urls, final_url, pages)
                result["urls"]["osint_links"] = osint_links(result["host"])
                result["modules_run"].append("urls")
            except Exception as exc:
                result["errors"]["urls"] = f"{type(exc).__name__}: {exc}"
            say(f"urls: {STEP_DONE}")

        # API REST do WordPress: o /wp-json/ é público e lista os namespaces e rotas (core e plugins). Só é pedido
        # quando há sinais de WordPress, para não acrescentar um pedido a sites que não o usam.
        if response is not None and not blocked():
            crawler = result.get("crawler") or {}
            urls_seen = list(crawler.get("_all_urls", [])) or (extract_links(html, final_url) if html else [])
            tech_names = " ".join((t.get("name") or "").lower() for t in (result.get("tech") or {}).get("technologies", []))
            # Sinais de WordPress em qualquer lado: tecnologias, página inicial, links, endpoints já recolhidos
            # (ex. /wp-json/...) ou o HTML de qualquer subpágina. Olhar só a página inicial deixava passar sites
            # cujo /wp-json aparece apenas nas subpáginas.
            endpoints_seen = (result.get("urls") or {}).get("endpoints", [])
            pages_html = crawler.get("_pages_html", [])
            if ("wordpress" in tech_names
                    or "wp-json" in (html or "") or "wp-content" in (html or "")
                    or any("wp-json" in u or "wp-content" in u for u in urls_seen)
                    or any("wp-json" in e or "wp-content" in e for e in endpoints_seen)
                    or any("wp-json" in (p.get("html") or "") or "wp-content" in (p.get("html") or "")
                           for p in pages_html)):
                try:
                    say("rest: a enumerar a API REST (/wp-json/)")
                    rest = await enumerate_rest(client, final_url)
                    if rest.get("available"):
                        result["rest_api"] = rest
                        result["modules_run"].append("rest_api")
                except Exception as exc:
                    result["errors"]["rest_api"] = f"{type(exc).__name__}: {exc}"
                say(f"rest: {STEP_DONE}")

        # Análise de IP: varrimento de portas aos IPs encontrados por http/DNS. Mais intrusivo do que o
        # resto da análise, por isso só corre quando o fluxo o pede explicitamente (config.port_scan.enabled).
        if result.get("dns"):
            d = result["dns"]
            cmdlog.write("dns", "dnspython", result["host"], f"consultas DNS a {result['host']} (A, AAAA, MX, NS, TXT, SOA, CAA, CNAME, AXFR)",
                         "\n".join(f"{name} {rtype} {v}" for name, recs in (d.get("records") or {}).items()
                                   for rtype, values in recs.items() for v in values),
                         {"Transferência de zona (AXFR)": cmdlog.as_text(d.get("zone_transfer", [])),
                          "SPF / DMARC": cmdlog.as_text({"spf": d.get("spf"), "dmarc": d.get("dmarc")}),
                          "Subdomínios em Certificate Transparency": "\n".join(d.get("ct_subdomains", []))},
                         description=f"Consultas DNS ao domínio {result['host']}: pediu os registos A, AAAA, MX, NS, TXT, SOA, "
                                     "CAA e CNAME, avaliou o SPF e o DMARC, testou a transferência de zona (AXFR) em cada "
                                     "servidor de nomes e procurou subdomínios nos certificados públicos (crt.sh).")
        _log_recon(result)
        if "ports" in mods and config.port_scan.enabled and blocked():
            # O IP de onde se analisa já está bloqueado: varrer portas só prolongava o bloqueio.
            result["errors"]["ports"] = (f"Não foi feito: o site deixou de responder às {guard.blocked_at} (provável "
                                         "bloqueio do IP), por isso o varrimento de portas não foi iniciado.")
            say(f"ports: {STEP_DONE}")
        elif "ports" in mods and config.port_scan.enabled:
            ips, ip_notes = _collect_target_ips(http, result.get("dns"), result.get("tech"), config.port_scan)
            cmdlog.write("ip-discovery", "footprint", result["host"], None,
                         "IPs identificados para analisar: " + (", ".join(ips) or "nenhum")
                         + "\nDo pedido HTTP: " + (", ".join((http or {}).get("server_ips") or []) or "-")
                         + "\nDo DNS (A/AAAA): " + (", ".join(ip for recs in ((result.get("dns") or {}).get("records") or {}).values()
                                                             for t in ("A", "AAAA") for ip in recs.get(t, [])) or "-")
                         + "\nIPs extra do fluxo: " + (", ".join(config.port_scan.extra_ips) or "-")
                         + "\nExcluídos: " + (", ".join(config.port_scan.exclude_ips) or "-"),
                         {"Notas": "\n".join(ip_notes)},
                         description=f"Descoberta dos IPs de {result['host']} a analisar: juntou o IP que respondeu ao pedido "
                                     "HTTP e os registos DNS A/AAAA, mais os IPs extra do fluxo, e retirou os excluídos. "
                                     "Estes IPs seguem automaticamente para o varrimento de portas.")
            if not ips:
                result["errors"]["ports"] = ("Sem IPs para analisar (http e DNS não resolveram nenhum, e não há "
                                             "IPs extra configurados no fluxo).")
            else:
                try:
                    say(f"ports: a analisar portas em {', '.join(ips)} (modo {mode_label(config.port_scan.mode)})")
                    result["ports"] = await scan_ips(ips, config.port_scan, progress=say)
                    result["ports"]["warnings"] = ip_notes + result["ports"].get("warnings", [])
                    result["modules_run"].append("ports")
                except PortScanError as exc:
                    result["errors"]["ports"] = str(exc)
                except Exception as exc:
                    result["errors"]["ports"] = f"{type(exc).__name__}: {exc}"
            say(f"ports: {STEP_DONE}")

    blocked()
    result = _strip_private(result)
    result["summary"] = summarize(result, config.port_scan.extra_ips)
    result["duration_seconds"] = round(time.time() - started, 1)
    result["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return result


async def run_scan(config: ScanConfig, progress: Callable[[str, str], None] | None = None) -> dict[str, Any]:
    """Analisa todos os alvos em paralelo (limitado) e devolve o resultado agregado."""
    sem = asyncio.Semaphore(4)
    started = datetime.now(timezone.utc)

    async def one(target: str) -> dict[str, Any]:
        try:
            return await _one(target)
        finally:
            if progress:
                progress(target, STEP_DONE)

    async def _one(target: str) -> dict[str, Any]:
        async with sem:
            cb = (lambda m, t=target: progress(t, m)) if progress else None
            try:
                return await scan_target(target, config, cb)
            except Exception as exc:
                return {"target": target, "url": target, "host": target, "modules_run": [],
                        "errors": {"scan": f"{type(exc).__name__}: {exc}"},
                        "summary": {"exposure_score": 0, "exposure_level": "baixa",
                                    "counts": {"alta": 0, "media": 0, "baixa": 0}, "findings": []}}

    targets = await asyncio.gather(*(one(t) for t in config.targets))
    return {
        "scan_id": started.strftime("%Y%m%d-%H%M%S"),
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "config": config.to_dict(),
        "tool_version": __version__,
        "targets": list(targets),
    }
