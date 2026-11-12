"""URLs e ficheiros: diretorias, parâmetros, ficheiros por extensao, endpoints e domínios."""
from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import urljoin, urlparse, parse_qsl

from bs4 import BeautifulSoup

from .net import registered_domain

# Parâmetros que costumam merecer revisao (redirecionamentos, ficheiros, identificadores, debug).
INTERESTING_PARAMS = {
    "id", "user", "uid", "userid", "account", "file", "filename", "path", "dir", "doc", "document",
    "page", "url", "uri", "redirect", "redirect_uri", "return", "returnurl", "next", "dest", "goto",
    "callback", "token", "key", "apikey", "api_key", "auth", "password", "pass", "debug", "test",
    "admin", "cmd", "exec", "query", "q", "search", "lang", "template", "include", "src", "email",
}

FILE_TYPES: dict[str, tuple[str, ...]] = {
    "Documentos": (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf", ".csv"),
    "Backups e arquivos": (".bak", ".old", ".orig", ".backup", ".swp", ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z", ".sql", ".dump"),
    "Configuracao": (".env", ".ini", ".conf", ".config", ".yml", ".yaml", ".xml", ".json", ".log", ".htaccess", ".git"),
    "Codigo": (".php", ".asp", ".aspx", ".jsp", ".py", ".rb", ".pl", ".cgi", ".sh"),
    "Source maps": (".map",),
}
SENSITIVE_GROUPS = {"Backups e arquivos", "Configuracao", "Source maps"}
ENDPOINT_RX = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|\.open)\s*\(\s*(?:["'](?:GET|POST|PUT|DELETE|PATCH)["']\s*,\s*)?["'`]([^"'`\s]{2,200})["'`]"""
    r"""|["'`]((?:https?://[^"'`\s]+)?/(?:api|rest|graphql|v\d+|ajax|wp-json)/[^"'`\s]{0,200})["'`]""", re.I)


def extract_links(html: str, base_url: str, navigable_only: bool = False) -> list[str]:
    soup = BeautifulSoup(html, "lxml")
    links: list[str] = []
    for tag, attr in (("a", "href"), ("link", "href"), ("script", "src"), ("img", "src"),
                      ("iframe", "src"), ("form", "action"), ("source", "src")):
        if navigable_only and tag not in ("a", "iframe"):
            continue
        for el in soup.find_all(tag):
            value = el.get(attr)
            if value and not value.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                links.append(urljoin(base_url, value.strip()).split("#")[0])
    return list(dict.fromkeys(links))


def extract_endpoints(html: str, base_url: str) -> list[str]:
    found = []
    for m in ENDPOINT_RX.finditer(html):
        raw = m.group(1) or m.group(2)
        if raw and not raw.startswith(("data:", "blob:")) and "${" not in raw:
            found.append(urljoin(base_url, raw))
    return sorted(set(found))


def analyze_urls(urls: Iterable[str], base_url: str, html_pages: Iterable[str] = ()) -> dict[str, Any]:
    base_host = (urlparse(base_url).hostname or "").lower()
    base_domain = registered_domain(base_host)
    tree: dict[str, Any] = {}
    params: dict[str, dict[str, Any]] = {}
    files: dict[str, list[str]] = {}
    subdomains: set[str] = set()
    external: dict[str, int] = {}
    internal: list[str] = []

    for url in dict.fromkeys(urls):
        p = urlparse(url)
        host = (p.hostname or "").lower()
        if not host:
            continue
        if host == base_host or host.endswith("." + base_domain) or host == base_domain:
            if host != base_host:
                subdomains.add(host)
            else:
                internal.append(url)
                node = tree
                for seg in [s for s in p.path.split("/") if s][:-1 if "." in p.path.rsplit("/", 1)[-1] else None]:
                    node = node.setdefault(seg, {})
        else:
            external[registered_domain(host)] = external.get(registered_domain(host), 0) + 1
            continue
        for name, value in parse_qsl(p.query, keep_blank_values=True):
            entry = params.setdefault(name, {"name": name, "interesting": name.lower() in INTERESTING_PARAMS,
                                             "examples": [], "urls": 0})
            entry["urls"] += 1
            if value and value not in entry["examples"] and len(entry["examples"]) < 3:
                entry["examples"].append(value[:80])
        path = p.path.lower()
        for group, exts in FILE_TYPES.items():
            if path.endswith(exts) or any(path.endswith("/" + e) for e in exts if e.startswith(".")):
                files.setdefault(group, [])
                if url not in files[group]:
                    files[group].append(url)
                break

    endpoints: set[str] = set()
    for html in html_pages:
        endpoints.update(extract_endpoints(html, base_url))

    return {
        "internal_url_count": len(internal),
        "directory_tree": tree,
        "parameters": sorted(params.values(), key=lambda x: (not x["interesting"], x["name"])),
        "interesting_parameters": sorted(p["name"] for p in params.values() if p["interesting"]),
        "files": files,
        "sensitive_files": [u for g in SENSITIVE_GROUPS for u in files.get(g, [])],
        "endpoints": sorted(endpoints),
        "subdomains": sorted(subdomains),
        "external_domains": [{"domain": d, "references": n} for d, n in
                             sorted(external.items(), key=lambda kv: -kv[1])],
    }


def osint_links(host: str) -> dict[str, str]:
    """Links para fontes públicas onde a organização pode ver o que já esta indexado sobre si."""
    domain = registered_domain(host)
    return {
        "urlscan.io": f"https://urlscan.io/search/#domain:{domain}",
        "crt.sh (certificados)": f"https://crt.sh/?q=%25.{domain}",
        "Wayback Machine": f"https://web.archive.org/web/*/{domain}/*",
        "BuiltWith": f"https://builtwith.com/{domain}",
        "Google: ficheiros": f"https://www.google.com/search?q=site:{domain}+filetype:pdf+OR+filetype:docx+OR+filetype:xlsx",
        "Google: listagens de diretorias": f"https://www.google.com/search?q=site:{domain}+intitle:%22index+of%22",
        "Google: subdomínios": f"https://www.google.com/search?q=site:*.{domain}+-www",
    }
