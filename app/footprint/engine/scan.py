"""Orquestrador: executa o fluxo de procura sobre um ou mais alvos e resume a exposição."""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Callable

from .. import __version__
from ..config import ScanConfig
from .active_checks import active_checks, fetch_error_pages
from .crawler import crawl
from .dns_analysis import analyze_dns
from .http_analysis import analyze_http
from .net import host_of, make_client, normalize_target
from .port_scan import PortScanError, risky_findings, scan_ips
from .source_analysis import analyze_source
from .tech_detect import detect_technologies, enrich_with_error_pages, enrich_with_files, enrich_with_probes
from .tech_fetch import fetch_cms_probes, fetch_script_files, render_probe
from .urls_files import analyze_urls, extract_links, osint_links

Progress = Callable[[str], None]
SEVERITY_WEIGHT = {"alta": 15, "media": 6, "baixa": 2}


def _strip_private(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_private(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [_strip_private(v) for v in obj]
    return obj


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    """Junta os achados de todos os módulos numa lista única, com gravidade e recomendação."""
    findings: list[dict[str, str]] = []
    add = lambda sev, area, text, fix="": findings.append({"severity": sev, "area": area, "text": text, "fix": fix})

    http = result.get("http") or {}
    if http and not http.get("error"):
        if not http.get("is_https"):
            add("alta", "HTTP", "O site não usa HTTPS.", "Ativar HTTPS e redirecionar todo o tráfego HTTP.")
        for h in http.get("leaking_headers", []):
            if h["name"].lower() in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                                     "x-generator", "x-backend-server", "x-debug-token", "x-debug-token-link"):
                has_version = any(c.isdigit() for c in h["value"])
                add("media" if has_version else "baixa", "HTTP",
                    f"O cabeçalho {h['name']} revela: {h['value'][:80]}",
                    "Remover ou tornar genérico este cabeçalho na configuração do servidor.")
        for s in http.get("security_headers", []):
            if s["status"] in ("em falta", "fraco"):
                add(s["severity"] if s["status"] == "em falta" else "baixa", "Cabeçalhos de segurança",
                    f"{s['header']}: {s['status']}.", s["note"])

    tech = result.get("tech") or {}
    for t in tech.get("versions_exposed", []):
        if t["category"] in ("Servidor web", "Linguagem", "CMS", "Framework", "Sistema operativo", "Componente", "Plugin"):
            add("media", "Tecnologias", f"Versão exposta: {t['name']} {t['version']} ({t['category']}).",
                "Esconder a versão e manter o componente atualizado.")

    src = result.get("source") or {}
    for c in src.get("comments", []):
        for a in c["alerts"]:
            if a["severity"] != "baixa":
                add(a["severity"], "Código-fonte", f"Comentário HTML com {a["type"].lower()}: {c['text'][:90]}",
                    "Remover comentários do HTML em produção.")
    for f in src.get("forms", []):
        for issue in f["issues"]:
            if "palavra-passe" in issue:
                add("alta", "Código-fonte", f"Formulário {f['action']}: {issue}.", "Enviar credenciais só por POST sobre HTTPS.")
    for c in src.get("cookies", []):
        if c["issues"]:
            add("baixa", "Cookies", f"Cookie {c['name']}: {', '.join(c['issues'])}.", "Definir Secure, HttpOnly e SameSite.")
    if src.get("scripts", {}).get("third_party_without_sri"):
        add("baixa", "Código-fonte", f"{src['scripts']['third_party_without_sri']} scripts de terceiros sem SRI.",
            "Adicionar o atributo integrity aos scripts externos.")
    if src.get("scripts", {}).get("source_maps"):
        add("media", "Código-fonte", "Source maps publicados: expõe o código-fonte original.", "Não publicar ficheiros .map.")

    crawler = result.get("crawler") or {}
    emails = {e["email"] for e in src.get("emails", [])} | {e["email"] for e in crawler.get("emails", [])}
    if emails:
        add("media" if len(emails) > 5 else "baixa", "Dados pessoais",
            f"{len(emails)} endereços de e-mail expostos (alvos de phishing).",
            "Usar formulários de contacto ou endereços genéricos.")
    if crawler.get("document_authors") or crawler.get("users_in_paths"):
        n = len(crawler.get("document_authors", [])) + len(crawler.get("users_in_paths", []))
        add("media", "Metadados", f"Os documentos publicados revelam {n} nomes de autores ou utilizadores.",
            "Limpar os metadados dos documentos antes de os publicar.")
    if crawler.get("document_software"):
        add("baixa", "Metadados", "Os documentos revelam o software interno: " +
            ", ".join(crawler["document_software"][:4]) + ".", "Limpar os metadados antes de publicar.")

    urls = result.get("urls") or {}
    if urls.get("sensitive_files"):
        add("alta", "Ficheiros", f"{len(urls['sensitive_files'])} ficheiros sensíveis ligados no site (backups, configuração, source maps).",
            "Retirar estes ficheiros do servidor web.")
    if urls.get("interesting_parameters"):
        add("baixa", "URLs", "Parâmetros a rever: " + ", ".join(urls["interesting_parameters"][:10]) + ".",
            "Validar estes parâmetros no servidor.")

    dns_r = result.get("dns") or {}
    for f in dns_r.get("findings", []):
        add(f["severity"], "DNS", f["text"])
    for key, label in (("spf", "SPF"), ("dmarc", "DMARC")):
        ev = dns_r.get(key)
        if ev and ev["status"] in ("em falta", "fraco", "invalido"):
            add("alta" if ev["status"] == "em falta" else "media", "E-mail", f"{label} {ev['status']}. {ev['note']}",
                f"Publicar um registo {label} restritivo.")
    if len(dns_r.get("ct_subdomains", [])) > 0:
        add("baixa", "DNS", f"{len(dns_r['ct_subdomains'])} subdomínios visiveis nos registos públicos de certificados.",
            "Rever se todos devem estar públicos; considerar certificados wildcard para nomes internos.")

    for f in (result.get("active") or {}).get("findings", []):
        add(f["severity"], "Verificação ativa", f["text"])

    ports = result.get("ports") or {}
    for pf in risky_findings(ports):
        add(pf["severity"], "Portas", pf["text"],
            "Restringir o acesso a esta porta (firewall/VPN/segmentação de rede) ou desativar o serviço se não for necessário.")
    for note in ports.get("diff", []):
        add("media" if "ficou aberta" in note else "baixa", "Portas", note,
            "Confirmar se esta alteração foi intencional; se não, corrigir e voltar a analisar.")
    for w in ports.get("warnings", []):
        if "intermediário" in w or "CDN" in w.upper():
            add("baixa", "Portas", w)

    order = {"alta": 0, "media": 1, "baixa": 2}
    findings.sort(key=lambda f: order[f["severity"]])
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in order}
    score = min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in findings))
    level = "alta" if score >= 60 else "media" if score >= 25 else "baixa"
    return {"exposure_score": score, "exposure_level": level, "counts": counts, "findings": findings}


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

    async with make_client(config.timeout) as client:
        # O pedido inicial e sempre necessario: os módulos seguintes analisam esta resposta.
        say("http: a pedir a página inicial")
        http = await analyze_http(client, url)
        response = http.pop("_response", None)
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
                tasks.append(run("active", active_checks(client, final_url)))
            if "crawler" in mods:
                tasks.append(run("crawler", crawl(client, final_url, config.crawl_depth, config.crawl_max_pages,
                                                  config.render_js, timeout=config.timeout, progress=say)))
        if "dns" in mods:
            tasks.append(run("dns", analyze_dns(result["host"], client)))
        await asyncio.gather(*tasks)

        # As páginas de erro (URL aleatório, .php, .aspx, .jsp) completam a deteção de tecnologias.
        if result.get("tech") and response is not None:
            try:
                pages = (result.get("active") or {}).get("_error_pages")
                if pages is None:
                    say("tech: a sondar páginas de erro")
                    pages = await fetch_error_pages(client, final_url)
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
            # Com a verificação ativa: ficheiros públicos do CMS detetado (feed, readme, wp-json, CHANGELOG…).
            if "active" in mods:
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
            pages = crawler.get("_html_pages") or ([html] if html else [])
            try:
                result["urls"] = analyze_urls(all_urls, final_url, pages)
                result["urls"]["osint_links"] = osint_links(result["host"])
                result["modules_run"].append("urls")
            except Exception as exc:
                result["errors"]["urls"] = f"{type(exc).__name__}: {exc}"

        # Análise de IP: varrimento de portas aos IPs encontrados por http/DNS. Mais intrusivo do que o
        # resto da análise, por isso só corre quando o fluxo o pede explicitamente (config.port_scan.enabled).
        if "ports" in mods and config.port_scan.enabled:
            ips, ip_notes = _collect_target_ips(http, result.get("dns"), result.get("tech"), config.port_scan)
            if not ips:
                result["errors"]["ports"] = ("Sem IPs para analisar (http e DNS não resolveram nenhum, e não há "
                                             "IPs extra configurados no fluxo).")
            else:
                try:
                    say(f"ports: a analisar portas em {', '.join(ips)} (modo {config.port_scan.mode})")
                    result["ports"] = await scan_ips(ips, config.port_scan, progress=say)
                    result["ports"]["warnings"] = ip_notes + result["ports"].get("warnings", [])
                    result["modules_run"].append("ports")
                except PortScanError as exc:
                    result["errors"]["ports"] = str(exc)
                except Exception as exc:
                    result["errors"]["ports"] = f"{type(exc).__name__}: {exc}"

    result = _strip_private(result)
    result["summary"] = summarize(result)
    result["duration_seconds"] = round(time.time() - started, 1)
    result["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return result


async def run_scan(config: ScanConfig, progress: Callable[[str, str], None] | None = None) -> dict[str, Any]:
    """Analisa todos os alvos em paralelo (limitado) e devolve o resultado agregado."""
    sem = asyncio.Semaphore(4)
    started = datetime.now(timezone.utc)

    async def one(target: str) -> dict[str, Any]:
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
