"""Verificação ativa: ficheiros bem conhecidos e assinatura da página de erro."""
from __future__ import annotations

import asyncio
import re
import uuid
from typing import Any
from urllib.parse import urlparse

import httpx

WELL_KNOWN = ["robots.txt", "sitemap.xml", "humans.txt", "security.txt", ".well-known/security.txt"]
ERROR_SIGNATURES = [
    (r"apache/?([\d.]+)?.*server at", "Apache"), (r"<center>nginx/?([\d.]+)?</center>", "nginx"),
    (r"microsoft-iis/?([\d.]+)?|iis \d", "Microsoft IIS"), (r"apache tomcat/?([\d.]+)?", "Apache Tomcat"),
    (r"whitelabel error page", "Spring Boot"), (r"django|page not found <span>\(404\)", "Django (DEBUG ativo)"),
    (r"laravel|symfony\\component", "Laravel/Symfony"), (r"werkzeug|the requested url was not found on the server\.", "Flask/Werkzeug"),
    (r"cannot get /", "Express"), (r"openresty", "OpenResty"), (r"litespeed", "LiteSpeed"),
    (r"wp-content|wordpress", "WordPress"),
]


async def _get(client: httpx.AsyncClient, url: str) -> httpx.Response | None:
    try:
        return await client.get(url, follow_redirects=True)
    except httpx.HTTPError:
        return None


PROBE_EXTENSIONS = ("php", "aspx", "jsp")


async def fetch_error_pages(client: httpx.AsyncClient, base_url: str,
                            extensions: bool = True) -> dict[str, httpx.Response | None]:
    """Pede um URL aleatório que não existe: a página de erro costuma revelar o servidor e o motor. Com
    extensions=True pede também as variantes .php/.aspx/.jsp (sondas de atacante: só no fluxo de simulação)."""
    p = urlparse(base_url)
    root = f"{p.scheme}://{p.netloc}"
    token = uuid.uuid4().hex
    exts = PROBE_EXTENSIONS if extensions else ()
    keys = ["generic", *exts]
    urls = [f"{root}/{token}-nao-existe"] + [f"{root}/{token}-nao-existe.{e}" for e in exts]
    return dict(zip(keys, await asyncio.gather(*(_get(client, u) for u in urls))))


async def active_checks(client: httpx.AsyncClient, base_url: str, probes: bool = False) -> dict[str, Any]:
    """Ficheiros públicos (robots, sitemap, humans, security.txt) e a página de erro de um caminho aleatório, que
    revela o servidor/motor (footprinting passivo, um pedido). Com probes=True (fluxo de simulação de atacante) pede
    também as variantes .php/.aspx/.jsp: é o padrão de um scanner, que muitos sites com WAF/fail2ban banem."""
    p = urlparse(base_url)
    root = f"{p.scheme}://{p.netloc}"
    *responses, error_pages = await asyncio.gather(*(_get(client, f"{root}/{f}") for f in WELL_KNOWN),
                                                   fetch_error_pages(client, base_url, extensions=probes))
    responses.append(error_pages.get("generic"))
    files: dict[str, Any] = {}
    for name, r in zip(WELL_KNOWN, responses):
        ok = bool(r is not None and r.status_code == 200 and
                  ("html" not in r.headers.get("content-type", "") or name.endswith(".xml")))
        entry: dict[str, Any] = {"found": ok, "status": r.status_code if r is not None else None}
        if ok:
            text = r.text
            entry["size"] = len(text)
            entry["excerpt"] = text[:1500]
            if name == "robots.txt":
                dis = re.findall(r"(?im)^\s*disallow:\s*(\S+)", text)
                entry["disallowed_paths"] = sorted(set(dis))[:80]
                entry["sitemaps"] = re.findall(r"(?im)^\s*sitemap:\s*(\S+)", text)
                # O robots.txt e público: caminhos 'escondidos' aqui ficam a vista de todos.
                entry["sensitive_paths"] = [d for d in entry["disallowed_paths"] if re.search(
                    r"admin|login|backup|private|intern|config|staging|dev|test|api|\.git|wp-admin|phpmyadmin", d, re.I)]
            elif name == "sitemap.xml":
                entry["url_count"] = len(re.findall(r"<loc>", text))
            elif name.endswith("security.txt"):
                entry["contacts"] = re.findall(r"(?im)^\s*contact:\s*(\S+)", text)
                entry["expires"] = (re.findall(r"(?im)^\s*expires:\s*(\S+)", text) or [None])[0]
        files[name] = entry

    not_found = responses[-1]
    error_page: dict[str, Any] = {"status": None, "signature": None}
    if not_found is not None:
        body = not_found.text[:5000]
        error_page = {"status": not_found.status_code, "server_header": not_found.headers.get("server"),
                      "signature": None, "version": None, "excerpt": re.sub(r"\s+", " ", body)[:300]}
        for pattern, label in ERROR_SIGNATURES:
            m = re.search(pattern, body, re.I)
            if m:
                error_page["signature"] = label
                error_page["version"] = m.group(1) if m.groups() and m.group(1) else None
                break
        if not_found.status_code == 200:
            error_page["note"] = "O servidor responde 200 a páginas inexistentes (soft 404)."

    has_security = files["security.txt"]["found"] or files[".well-known/security.txt"]["found"]
    findings = []
    if not has_security:
        findings.append({"severity": "baixa", "kind": "security_txt", "text": "Sem security.txt: quem encontra uma falha não sabe a quem a reportar."})
    if files["robots.txt"].get("sensitive_paths"):
        findings.append({"severity": "baixa", "kind": "robots", "text": "O robots.txt lista caminhos sensíveis (dá pistas a quem procura): " +
                         ", ".join(files["robots.txt"]["sensitive_paths"][:8])})
    if error_page.get("version"):
        findings.append({"severity": "baixa", "kind": "error_page", "text": f"A página de erro revela {error_page['signature']} {error_page['version']}."})
    return {"files": files, "error_page": error_page, "has_security_txt": has_security, "findings": findings,
            "attack_probes": probes, "_error_pages": error_pages}
