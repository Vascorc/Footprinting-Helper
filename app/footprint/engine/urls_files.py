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
    r"""(?:fetch|axios(?:\.(?P<verb>get|post|put|delete|patch))?|\.open)\s*\(\s*"""
    r"""(?:["'](?P<method>GET|POST|PUT|DELETE|PATCH)["']\s*,\s*)?["'`](?P<call>[^"'`\s]{2,200})["'`]"""
    r"""|["'`](?P<url>(?:https?://[^"'`\s]+)?(?:/(?:api|rest|graphql|v\d+|ajax|wp-json)/[^"'`\s]{0,200}"""
    r"""|/wp-admin/admin-(?:ajax|post)\.php[^"'`\s]{0,120}|/xmlrpc\.php|\?rest_route=[^"'`\s]{0,200}))["'`]""", re.I)
_METHOD_OPT_RX = re.compile(r"""method\s*:\s*["'](GET|POST|PUT|DELETE|PATCH)["']""", re.I)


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


def extract_endpoints_detailed(html: str, base_url: str, seen_on: str = "") -> list[dict[str, Any]]:
    """Endpoints referenciados no código da página, com o método (quando dá para saber) e onde foram vistos."""
    out: list[dict[str, Any]] = []
    for m in ENDPOINT_RX.finditer(html):
        raw = m.group("call") or m.group("url")
        if not raw or raw.startswith(("data:", "blob:")) or "${" in raw:
            continue
        method = (m.group("method") or (m.group("verb") or "").upper() or "").upper()
        if not method and m.group("call") is not None:
            # fetch('url', {method:'POST'}): o método está no objeto de opções, a seguir ao URL.
            opt = _METHOD_OPT_RX.search(html, m.end(), m.end() + 160)
            if opt:
                method = opt.group(1).upper()
        kind = "fetch/XHR" if m.group("call") is not None else "URL"
        out.append({"url": urljoin(base_url, raw), "method": method, "kind": kind, "seen_on": seen_on or base_url})
    return out


def extract_endpoints(html: str, base_url: str) -> list[str]:
    return sorted({e["url"] for e in extract_endpoints_detailed(html, base_url)})


def extract_forms(html: str, page_url: str) -> list[dict[str, Any]]:
    """Formulários HTML da página: action (endpoint), método e nomes/tipos dos campos (os parâmetros que recebe)."""
    soup = BeautifulSoup(html, "lxml")
    forms: list[dict[str, Any]] = []
    for f in soup.find_all("form"):
        action = (f.get("action") or "").strip()
        action_url = urljoin(page_url, action) if action and not action.startswith(("javascript:", "#")) else page_url
        method = (f.get("method") or "GET").strip().upper() or "GET"
        fields: list[dict[str, str]] = []
        for el in f.find_all(["input", "select", "textarea", "button"]):
            name = el.get("name")
            if not name:
                continue
            ftype = (el.get("type") or el.name or "").lower()
            fields.append({"name": name, "type": ftype})
        forms.append({"action": action_url, "method": method, "fields": fields,
                      "has_password": any(x["type"] == "password" for x in fields), "page": page_url})
    return forms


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

    # As páginas podem vir como texto (só o HTML) ou como {"url", "html"} para saber em que subpágina foi visto.
    endpoints_detail: dict[tuple[str, str], dict[str, Any]] = {}
    forms: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
    for item in html_pages:
        if isinstance(item, dict):
            page_url, html = item.get("url") or base_url, item.get("html") or ""
        else:
            page_url, html = base_url, item
        for e in extract_endpoints_detailed(html, base_url, page_url):
            key = (e["url"], e["method"])
            if key in endpoints_detail:
                if e["seen_on"] not in endpoints_detail[key]["seen_on"]:
                    endpoints_detail[key]["seen_on"].append(e["seen_on"])
            else:
                endpoints_detail[key] = {**e, "seen_on": [e["seen_on"]]}
        for fm in extract_forms(html, page_url):
            key = (fm["action"], fm["method"], tuple(x["name"] for x in fm["fields"]))
            forms.setdefault(key, fm)

    endpoints = sorted({k[0] for k in endpoints_detail})
    return {
        "internal_url_count": len(internal),
        "directory_tree": tree,
        "parameters": sorted(params.values(), key=lambda x: (not x["interesting"], x["name"])),
        "interesting_parameters": sorted(p["name"] for p in params.values() if p["interesting"]),
        "files": files,
        "sensitive_files": [u for g in SENSITIVE_GROUPS for u in files.get(g, [])],
        "endpoints": endpoints,
        "endpoints_detail": sorted(endpoints_detail.values(), key=lambda e: e["url"]),
        "forms": list(forms.values()),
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
