"""Deteção de tecnologias e versões por assinaturas (estilo Wappalyzer / Footprint Lens), com confiança e evidências.

Modelo: cada pista (cabeçalho, cookie, meta, recurso, HTML, ficheiro JS/CSS, sonda ativa…) é uma *evidência* com
confiança, versão opcional e um *grupo*. Dentro de um grupo conta só a melhor evidência (20 scripts em /wp-content/
valem como uma); grupos diferentes combinam-se como probabilidades independentes: conf = 1 − Π(1 − pᵢ).
A pontuação é sempre recalculada a partir da lista completa de evidências (``_evidence``), por isso as fases
seguintes (páginas de erro, leitura de ficheiros JS, sondas de CMS) apenas acrescentam evidências.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from .tech_sigs import (CATEGORY_OF, CDN_LIBS, CDN_PATHS, CMS, COMP, DB_CATEGORY, DB_INFERENCE,
                        DISTRO_MAP, DRUPAL_COMPONENT, FILE_SIGS, GEN, IMPLIES, JOOMLA_COMPONENT, KNOWN_TOKENS, LANG, norm_token,
                        LIB, OS, OS_INFERENCE, PLG, PLUGIN_IMPLIES_WP, SIGS, SRV, V, WP_COMPONENT, WP_CORE_ASSET,
                        WP_PLUGINS, DEFAULT_CONF)

MIN_CONFIDENCE = 20
PROXY_CATEGORIES = {"CDN", "WAF"}
PROXY_NAMES = {"Varnish", "Squid"}   # caches reverse-proxy (os plugins de cache de CMS não contam)
MAX_EVIDENCE_SHOWN = 12
MAX_HTML = 2_000_000
Ev = dict[str, Any]

_BY_KIND: dict[str, list] = {}
for _s in SIGS:
    _BY_KIND.setdefault(_s.kind, []).append(_s)
_HEADER_SIGS: dict[str, list] = {}
for _s in _BY_KIND["header"]:
    _HEADER_SIGS.setdefault(_s.key, []).append(_s)
_META_SIGS: dict[str, list] = {}
for _s in _BY_KIND["meta"]:
    _META_SIGS.setdefault(_s.key, []).append(_s)


def _ev(name: str, category: str, group: str, conf: int | float, text: str, version: str | None = None,
        version_only: bool = False) -> Ev:
    return {"name": name, "category": category, "group": group, "conf": int(round(conf)), "text": text,
            "version": version, "version_only": version_only}


def _ver(match: re.Match) -> str | None:
    for g in match.groups():
        if g:
            g = g.strip(". ")
            if g:
                return g
    return None


def _clean_version(value: Any) -> str | None:
    m = re.match(r"\d+(?:\.\d+)*", str(value or "").strip().lstrip("vV"))
    return m.group(0) if m else None


def _snip(text: str, m: re.Match, pad: int = 40) -> str:
    a, b = max(0, m.start() - pad), min(len(text), m.end() + pad)
    return re.sub(r"\s+", " ", text[a:b]).strip()[:120]


def _short(url: str, n: int = 110) -> str:
    return url if len(url) <= n else url[: n - 1] + "…"


def combine(confs) -> int:
    p = 1.0
    for c in confs:
        p *= 1 - min(max(c, 0), 99) / 100
    return min(99, round((1 - p) * 100))


# ───────────────────────────── Recolha da página ─────────────────────────────

class _Page:
    """Tudo o que se pode ler de uma resposta (e, opcionalmente, de uma renderização com browser)."""

    def __init__(self, response: httpx.Response, html: str, rendered: dict[str, Any] | None):
        self.base_url = str(response.url)
        self.host = (urlparse(self.base_url).hostname or "").lower()
        self.headers: list[tuple[str, str]] = [(k.lower(), v) for k, v in response.headers.multi_items()]
        self.cookies: list[str] = [v.split("=", 1)[0].strip() for k, v in self.headers if k == "set-cookie"]
        self.cookies += [c for c in response.cookies.keys() if c not in self.cookies]
        self.htmls = [html[:MAX_HTML]] if html else []
        self.globals: dict[str, Any] = {}
        extra_assets: list[str] = []
        if rendered:
            if rendered.get("html"):
                self.htmls.append(rendered["html"][:MAX_HTML])
            self.globals = rendered.get("globals") or {}
            extra_assets = list(rendered.get("requests") or [])
            self.cookies += [c for c in rendered.get("cookies", []) if c not in self.cookies]
        self.metas: dict[str, list[str]] = {}
        self.assets: list[str] = []
        self.anchors: list[str] = []
        self.soups: list[BeautifulSoup] = []
        seen: set[str] = set()

        def add_asset(u: str | None) -> None:
            if not u or u.startswith(("data:", "javascript:", "#", "mailto:")):
                return
            u = urljoin(self.base_url, u.strip())
            if u.startswith(("http://", "https://")) and u not in seen:
                seen.add(u)
                self.assets.append(u)

        for h in self.htmls:
            soup = BeautifulSoup(h, "lxml")
            self.soups.append(soup)
            for m in soup.find_all("meta"):
                key = (m.get("name") or m.get("property") or m.get("http-equiv") or m.get("itemprop") or "").lower()
                if key and m.get("content"):
                    vals = self.metas.setdefault(key, [])
                    if m["content"] not in vals:
                        vals.append(m["content"])
            for tag, attr in (("script", "src"), ("link", "href"), ("img", "src"), ("iframe", "src"), ("source", "src"),
                              ("video", "src"), ("audio", "src"), ("embed", "src"), ("object", "data")):
                for el in soup.find_all(tag, attrs={attr: True}):
                    add_asset(el.get(attr))
            for a in soup.find_all(["a", "area", "form"]):
                u = a.get("href") or a.get("action")
                if u and not u.startswith(("#", "mailto:", "tel:", "javascript:")):
                    self.anchors.append(urljoin(self.base_url, u))
        for u in extra_assets:
            add_asset(u)
        self.assets = self.assets[:3000]
        self.internal = [u for u in dict.fromkeys(self.anchors + self.assets)
                         if (urlparse(u).hostname or "").lower() == self.host][:3000]


# ───────────────────────────── Evidências passivas ─────────────────────────────

def _header_evidence(headers: list[tuple[str, str]], prefix: str = "", factor: float = 1.0, where: str = "") -> list[Ev]:
    out: list[Ev] = []
    for name, value in headers:
        if name == "set-cookie":
            continue
        for sig in _HEADER_SIGS.get(name, ()):
            m = sig.rx.search(value)
            if m:
                out.append(_ev(sig.name, sig.category, f"{prefix}header:{name}:{sig.index}", sig.conf * factor,
                               f"Cabeçalho {name}: {value[:120]}{where}", _ver(m)))
        # tokens genéricos "Produto/versão" em Server e X-Powered-By que ainda não têm assinatura
        if name in ("server", "x-powered-by"):
            first = True
            for m in re.finditer(r"([A-Za-z][\w.+-]*)/v?(\d[\w.+~-]*)", value):
                token = m.group(1)
                if norm_token(token) not in KNOWN_TOKENS:
                    cat = SRV if (name == "server" and first) else (LANG if name == "x-powered-by" else COMP)
                    out.append(_ev(token, cat, f"{prefix}header:{name}:token:{token.lower()}", 88 * factor,
                                   f"Cabeçalho {name}: {value[:120]}{where}", _clean_version(m.group(2))))
                first = False
    return out


def _passive_evidence(page: _Page) -> tuple[list[Ev], list[str]]:
    evs = _header_evidence(page.headers)

    cookie_low = [(c, c.lower()) for c in page.cookies]
    for sig in _BY_KIND["cookie"]:
        key = sig.key.lower()
        for c, low in cookie_low:
            if low.startswith(key):
                evs.append(_ev(sig.name, sig.category, f"cookie:{sig.index}", sig.conf, f"Cookie {c}"))
                break

    generator_matched: set[str] = set()
    for key, sigs in _META_SIGS.items():
        for value in page.metas.get(key, ()):
            for sig in sigs:
                m = sig.rx.search(value)
                if m:
                    if key == "generator":
                        generator_matched.add(value)
                    evs.append(_ev(sig.name, sig.category, f"meta:{key}:{sig.index}", sig.conf,
                                   f'<meta name="{key}" content="{value[:100]}">', _ver(m)))
    # <meta name="generator"> desconhecido ("Divi v4.2", "Hugo 0.120") → regista tal como vem
    for value in page.metas.get("generator", ()):
        if value in generator_matched:
            continue
        m = re.match(r"^\s*([A-Za-z][\w .!+-]{1,40}?)[\s/]+v?(\d+(?:\.\d+)+)", value)
        if m:
            evs.append(_ev(m.group(1).strip(), GEN, "meta:generator:generic", 80, f'<meta name="generator" content="{value[:100]}">',
                           m.group(2)))

    asset_hits: Counter = Counter()
    for sig in _BY_KIND["asset"]:
        for u in page.assets:
            m = sig.rx.search(u)
            if not m:
                continue
            v = _ver(m)
            asset_hits[sig.index] += 1
            if asset_hits[sig.index] > 6 and not v:
                continue
            evs.append(_ev(sig.name, sig.category, f"asset:{sig.index}", sig.conf, _short(u), v))

    for sig in _BY_KIND["html"]:
        for html in page.htmls:
            m = sig.rx.search(html)
            if m:
                evs.append(_ev(sig.name, sig.category, f"html:{sig.index}", sig.conf, f"HTML: {_snip(html, m)}", _ver(m)))
                break

    for sig in _BY_KIND["url"]:
        for u in page.internal:
            p = urlparse(u)
            m = sig.rx.search(p.path + ("?" + p.query if p.query else ""))
            if m:
                evs.append(_ev(sig.name, sig.category, f"url:{sig.index}", sig.conf, f"URL {_short(u)}"))
                break

    for sig in _BY_KIND["dom"]:
        for soup in page.soups:
            try:
                el = soup.select_one(sig.key)
            except Exception:  # seletor não suportado
                el = None
            if el is not None:
                v = _clean_version(el.get(sig.attr)) if sig.attr else None
                evs.append(_ev(sig.name, sig.category, f"dom:{sig.index}", sig.conf, f"Elemento {sig.key}", v))
                break

    for sig in _BY_KIND["js"]:
        if sig.key in page.globals:
            val = page.globals[sig.key]
            v = _clean_version(val) if isinstance(val, (str, int, float)) and not isinstance(val, bool) else None
            what = f"Deteção em runtime ({sig.key[8:]})" if sig.key.startswith("special:") else f"window.{sig.key}"
            evs.append(_ev(sig.name, sig.category, f"js:{sig.index}", sig.conf, f"{what}{' = ' + str(val) if v else ''}", v))

    evs += _cdn_path_evidence(page.assets)
    comp_evs, plugins = _cms_component_evidence(page, evs)
    return evs + comp_evs, plugins


def _cdn_path_evidence(assets: list[str]) -> list[Ev]:
    """Bibliotecas servidas por CDNs públicos: o caminho traz o nome e a versão exatos (cdnjs, jsDelivr, unpkg…)."""
    out: list[Ev] = []
    for u in assets:
        for rx in CDN_PATHS:
            m = rx.search(u)
            if not m:
                continue
            raw = m.group(1).lower()
            name, cat = CDN_LIBS.get(raw, (m.group(1), LIB))
            out.append(_ev(name, cat, f"cdnpath:{name}", 90, _short(u), _clean_version(m.group(2))))
            break
    return out


def _plugin_name(slug: str, kind: str) -> tuple[str, str]:
    if kind == "plugins" and slug.lower() in WP_PLUGINS:
        return WP_PLUGINS[slug.lower()]
    return (f"{slug} ({'plugin' if kind == 'plugins' else 'tema'} WordPress)", PLG)


def _cms_component_evidence(page: _Page, so_far: list[Ev]) -> tuple[list[Ev], list[str]]:
    """Plugins/temas WordPress (com versão em ?ver=), versão do núcleo WP, e módulos Drupal/Joomla."""
    out: list[Ev] = []
    blob = "\n".join(page.assets) + "\n" + "\n".join(page.htmls)[:1_500_000]

    # versão do núcleo do WordPress (generator + ficheiros do próprio núcleo com ?ver=<versão do WP>)
    core: list[str] = []
    for value in page.metas.get("generator", ()):
        m = re.search(r"wordpress\s*" + V, value, re.I)
        if m:
            core.append(m.group(1))
    for m in WP_CORE_ASSET.finditer(blob):
        out.append(_ev("WordPress", CMS, "wpcore", 65, f"Ficheiro do núcleo com ?ver={m.group(1)}: {_short(m.group(0), 80)}",
                       m.group(1)))
        core.append(m.group(1))
    core_set = set(core)

    comps: dict[tuple[str, str], dict[str, Any]] = {}
    for m in WP_COMPONENT.finditer(blob):
        kind, slug = m.group(1).lower(), m.group(2)
        c = comps.setdefault((kind, slug), {"sample": m.group(0), "ver": Counter(), "n": 0})
        c["n"] += 1
        ver = re.search(r"[?&]ver=(\d+(?:\.\d+)+)", m.group(0))
        if ver:
            c["ver"][ver.group(1)] += 1
    for (kind, slug), c in comps.items():
        name, cat = _plugin_name(slug, kind)
        more = f"  (+{c['n'] - 1} referências)" if c["n"] > 1 else ""
        out.append(_ev(name, cat, f"wpcomp:{kind}:{slug}", 90, f"{_short(c['sample'], 100)}{more}"))
        if c["ver"]:
            ver = c["ver"].most_common(1)[0][0]
            # sem versão própria, o WordPress põe a sua em ?ver= (cache busting): não é a versão do plugin/tema
            if ver not in core_set:
                out.append(_ev(name, cat, f"wpver:{slug}", 55, f"parâmetro ?ver={ver}", ver, version_only=True))
    wp_plugins = sorted(slug for (kind, slug) in comps if kind == "plugins")

    pre = _score(so_far + out)
    if pre.get("Drupal", {}).get("confidence", 0) >= 40:
        for m in DRUPAL_COMPONENT.finditer(blob):
            slug = m.group(2)
            if slug not in ("system", "core", "all", "default", "files", "modules", "themes"):
                kind = "módulo" if m.group(1) == "modules" else "tema"
                out.append(_ev(f"{slug} ({kind} Drupal)", PLG, f"drcomp:{slug}", 85, _short(m.group(0), 80)))
    if pre.get("Joomla", {}).get("confidence", 0) >= 40:
        for m in JOOMLA_COMPONENT.finditer(blob):
            slug = m.group(2)
            if slug.startswith(("com_", "plg_")) or m.group(1) == "templates":
                label = {"components": "componente", "plugins": "plugin", "templates": "template"}[m.group(1)]
                out.append(_ev(f"{slug} ({label} Joomla)", PLG, f"jocomp:{slug}", 85, _short(m.group(0), 80)))
    return out, wp_plugins


# ───────────────────────────── Pontuação ─────────────────────────────

def _score(evs: list[Ev]) -> dict[str, dict[str, Any]]:
    by_name: dict[str, list[Ev]] = {}
    for e in evs:
        if "name" in e:
            by_name.setdefault(e["name"], []).append(e)
    found: dict[str, dict[str, Any]] = {}
    for name, items in by_name.items():
        groups: dict[str, int] = {}
        for e in items:
            if not e["version_only"]:
                groups[e["group"]] = max(groups.get(e["group"], 0), e["conf"])
        vers: dict[str, dict[str, int]] = {}
        for e in items:
            if e["version"]:
                g = vers.setdefault(e["version"], {})
                g[e["group"]] = max(g.get(e["group"], 0), e["conf"])
        cand = {v: combine(g.values()) for v, g in vers.items()}
        # "2.4" e "2.4.41" não são conflito: a versão mais curta reforça a mais específica
        for a in list(cand):
            for b in cand:
                if a != b and b.startswith(a + "."):
                    cand[b] = max(cand[b], min(99, round(cand[b] + (100 - cand[b]) * cand[a] / 300)))
                    cand.pop(a, None)
                    break
        ranked = sorted(cand.items(), key=lambda kv: (-kv[1], -len(kv[0]), kv[0]))
        texts: list[str] = []
        for e in sorted(items, key=lambda e: -e["conf"]):
            if e["text"] not in texts:
                texts.append(e["text"])
        if len(texts) > MAX_EVIDENCE_SHOWN:
            texts = texts[:MAX_EVIDENCE_SHOWN] + [f"(+{len(texts) - MAX_EVIDENCE_SHOWN} evidências)"]
        entry = {"name": name, "category": items[0]["category"], "version": ranked[0][0] if ranked else None,
                 "confidence": combine(groups.values()), "version_confidence": ranked[0][1] if ranked else 0,
                 "evidence": texts}
        if len(ranked) > 1:
            entry["version_conflicts"] = [v for v, _ in ranked[1:]]
        found[name] = entry
    return found


def _implications(found: dict[str, dict[str, Any]]) -> list[Ev]:
    out: list[Ev] = []
    for name, t in found.items():
        conf = t["confidence"]
        if conf < 30:
            continue
        targets = list(IMPLIES.get(name, []))
        if t["category"] == PLG and name != "WordPress":
            targets.append(("WordPress", PLUGIN_IMPLIES_WP))
        for target, factor in targets:
            out.append(_ev(target, CATEGORY_OF.get(target, COMP), f"implied:{name}", conf * factor,
                           f"Implicado por {name} ({conf}%)"))
    return out


def _distro_evidence(found: dict[str, dict[str, Any]]) -> list[Ev]:
    out: list[Ev] = []
    for os_name, mapping in DISTRO_MAP.items():
        os_t = found.get(os_name)
        if not os_t or os_t["confidence"] < 30:
            continue
        for tech, versions in mapping.items():
            t = found.get(tech)
            if not t or not t["version"]:
                continue
            key = ".".join(t["version"].split(".")[:2]) if tech == "PHP" else t["version"]
            if key in versions:
                # PHP sem sufixo de distribuição no cabeçalho é menos fiável (compilação própria / backports)
                weak = tech == "PHP" and not any("ubuntu" in x.lower() or "deb" in x.lower() for x in t["evidence"])
                out.append(_ev(os_name, OS, f"map:{tech}", 45 if weak else 65,
                               f"{tech} {t['version']} é a versão empacotada em {os_name} {versions[key]}",
                               versions[key], version_only=True))
    return out


def _build(evs: list[Ev], servers: list[str], ctx: dict[str, Any]) -> dict[str, Any]:
    os_guess = None
    os_evs: list[Ev] = []
    for server in servers:
        for pattern, os_name, os_version in OS_INFERENCE:
            if re.search(pattern, server.lower()):
                text = f"Pacote do servidor: {server} (versão inferida pelo pacote)"
                os_guess = {"name": os_name, "version": os_version, "confidence": 70, "evidence": f"Pacote do servidor: {server}"}
                os_evs.append(_ev(os_name, OS, "map:server", 70, text, os_version))
                break
        if os_guess:
            break
    base = evs + os_evs

    implied: list[Ev] = []
    for _ in range(4):
        new = _implications(_score(base + implied))
        if new == implied:
            break
        implied = new
    found = _score(base + implied)
    distro = _distro_evidence(found)
    if distro:
        found = _score(base + implied + distro)
        if os_guess is None:
            best = max(distro, key=lambda e: e["conf"])
            os_guess = {"name": best["name"], "version": best["version"], "confidence": best["conf"], "evidence": best["text"]}

    dbs: dict[str, tuple[int, str]] = {}
    for name, (db, conf) in DB_INFERENCE.items():
        if name in found and found[name]["confidence"] >= 35 and conf > dbs.get(db, (0, ""))[0]:
            dbs[db] = (conf, name)
    for db, (conf, source) in dbs.items():
        found[db] = {"name": db, "category": DB_CATEGORY, "version": None, "confidence": conf, "version_confidence": 0,
                     "evidence": [f"Inferida: {source} usa normalmente {db} (não confirmado por fora)"]}

    found = {n: t for n, t in found.items() if t["confidence"] >= MIN_CONFIDENCE}
    warnings: list[str] = []
    proxies = [t["name"] for t in found.values() if t["category"] in PROXY_CATEGORIES or t["name"] in PROXY_NAMES]
    if proxies:
        warnings.append("Ha um intermediário à frente do servidor (" + ", ".join(sorted(set(proxies))) +
                        "). O cabeçalho Server e o IP podem ser do intermediário e não da origem.")
    for cat in (SRV, CMS):
        names = [t["name"] for t in found.values() if t["category"] == cat and t["confidence"] >= 50]
        if len(names) > 1 and not (cat == SRV and proxies):
            warnings.append(f"Evidências contraditórias em '{cat}': " + ", ".join(names) + ".")
    for t in found.values():
        if t.get("version_conflicts"):
            warnings.append(f"{t['name']}: versões diferentes detetadas ({t['version']}, " + ", ".join(t["version_conflicts"]) + ").")

    techs = sorted(found.values(), key=lambda t: (t["category"], -t["confidence"], t["name"]))
    stack = {role: [{"name": t["name"], "version": t["version"], "confidence": t["confidence"]}
                    for t in sorted(techs, key=lambda t: -t["confidence"]) if t["category"] in cats]
             for role, cats in STACK_ROLES.items()}
    return {
        "technologies": techs, "stack": stack, "versions_exposed": [t for t in techs if t["version"]],
        "os_inference": os_guess, "warnings": warnings, "signature_count": len(SIGS) + len(FILE_SIGS),
        "_servers": servers, "_evidence": evs, "_ctx": ctx,
    }


# Papéis da pilha tecnológica, na ordem em que aparecem no relatório.
STACK_ROLES: dict[str, set[str]] = {
    "Plataforma de scripting": {LANG},
    "CMS / E-commerce": {CMS, "E-commerce", GEN},
    "Plugins / módulos": {PLG},
    DB_CATEGORY: {DB_CATEGORY},
    "Framework": {"Framework", "Framework JS"},
    "Bibliotecas JS / UI": {LIB, "UI / CSS"},
    "CDN / Proxy / Cache": {"CDN", "WAF", "Cache"},
    "Software do servidor": {SRV, COMP},
    "Sistema operativo": {OS},
}


# ───────────────────────────── API pública ─────────────────────────────

def detect_technologies(response: httpx.Response, html: str | None = None,
                        rendered: dict[str, Any] | None = None) -> dict[str, Any]:
    """Análise passiva de uma resposta. ``rendered`` (opcional) traz o DOM final, pedidos e variáveis JS de um browser."""
    if html is None:
        html = response.text if "html" in response.headers.get("content-type", "") else ""
    page = _Page(response, html, rendered)
    evs, plugins = _passive_evidence(page)
    servers = [v for k, v in page.headers if k == "server"][:1]
    ctx = {"base_url": page.base_url, "assets": page.assets[:600], "wp_plugins": plugins, "rendered": bool(rendered)}
    return _build(evs, servers, ctx)


# Assinaturas no corpo das páginas de erro (ServerSignature do Apache, nginx, IIS, Tomcat...).
_ERROR_BODY_SERVERS = [
    re.compile(r"(Apache/\d+(?:\.\d+)+[^<\n]{0,100}?)\s+Server at", re.I),
    re.compile(r"<(?:center|address)>\s*((?:nginx|openresty)(?:/\d+(?:\.\d+)+)?)", re.I),
    re.compile(r"(Microsoft-IIS/\d+(?:\.\d+)+)", re.I),
    re.compile(r"Apache Tomcat/(\d+(?:\.\d+)+)", re.I),
    re.compile(r"(LiteSpeed)", re.I),
]
# Sondas por extensão: cada motor responde ao seu próprio estilo a ficheiros inexistentes.
_EXT_PROBES = [
    ("php", "PHP", LANG, re.compile(r"^\s*File not found\.?\s*$", re.I), "php-fpm: 'File not found.'"),
    ("aspx", "ASP.NET", LANG, re.compile(r"ASP\.NET|Server Error in '/' Application|HTTP Error 404\.0", re.I),
     "página de erro ASP.NET/IIS"),
    ("jsp", "Java", LANG, re.compile(r"Apache Tomcat|HTTP Status 404|Whitelabel Error Page", re.I),
     "página de erro Java (Tomcat/Spring)"),
]


def _with(tech: dict[str, Any], new: list[Ev], servers: list[str] | None = None) -> dict[str, Any]:
    out = _build(list(tech.get("_evidence", [])) + new, list(tech.get("_servers", [])) + (servers or []), tech.get("_ctx", {}))
    for k, v in tech.items():
        if not k.startswith("_") and k not in out:
            out[k] = v
    return out


def enrich_with_error_pages(tech: dict[str, Any], pages: dict[str, httpx.Response | None]) -> dict[str, Any]:
    """Junta as pistas das páginas de erro (URL aleatório, .php, .aspx, .jsp) ao resultado da deteção.

    `pages` tem as chaves "generic", "php", "aspx", "jsp"."""
    new: list[Ev] = []
    servers: list[str] = []
    generic = pages.get("generic")
    if generic is not None:
        body = generic.text[:20000] if "html" in generic.headers.get("content-type", "text/html") else ""
        page = _Page(generic, body, None)
        for e in _passive_evidence(page)[0]:
            new.append(dict(e, group="err:" + e["group"], conf=round(e["conf"] * 0.85), text=f"Página de erro: {e['text']}"))
        if generic.headers.get("server"):
            servers.append(generic.headers["server"])
        for rx in _ERROR_BODY_SERVERS:
            m = rx.search(body)
            if m:
                synth = f"Tomcat/{m.group(1)}" if rx is _ERROR_BODY_SERVERS[3] else m.group(1)
                new += [dict(e, group="err:body:" + e["group"], text=f"Página de erro (assinatura no corpo): {synth}")
                        for e in _header_evidence([("server", synth)])]
                servers.append(synth)
                break
    for key, name, category, rx, note in _EXT_PROBES:
        r = pages.get(key)
        if r is not None and rx.search(r.text[:5000]):
            new.append(_ev(name, category, f"probe:ext:{key}", DEFAULT_CONF["html"], f"Sonda .{key}: {note}"))
    out = _with(tech, new, servers)
    out["error_page_probed"] = sorted(k for k, v in pages.items() if v is not None)
    return out


def enrich_with_files(tech: dict[str, Any], files: list[dict[str, str]]) -> dict[str, Any]:
    """Procura banners e constantes de versão dentro de ficheiros JS/CSS já descarregados (``url`` + ``text``).

    É o equivalente, sem browser, a ler ``jQuery.fn.jquery`` ou ``React.version`` na página."""
    new: list[Ev] = []
    for f in files:
        text, url = f.get("text", ""), f.get("url", "")
        low = text.lower()
        for name, category, rx, hint, conf in FILE_SIGS:
            if hint and hint not in low:
                continue
            m = rx.search(text)
            if m:
                new.append(_ev(name, category, f"file:{name}", conf, f"Ficheiro {_short(urlparse(url).path or url, 70)}: {_snip(text, m, 10)}",
                               _clean_version(m.group(1))))
    out = _with(tech, new)
    out["files_scanned"] = len(files)
    return out


def _wp_plugin_from_readme(slug: str, text: str) -> list[Ev]:
    name, cat = _plugin_name(slug, "plugins")
    m = re.search(r"Stable tag:\s*v?(\d+(?:\.\d+)+)", text, re.I)
    if not m:
        return []
    return [_ev(name, cat, f"probe:readme:{slug}", 88, f"Sonda ativa: readme.txt do plugin ('Stable tag: {m.group(1)}')", m.group(1))]


def enrich_with_probes(tech: dict[str, Any], probes: list[dict[str, Any]]) -> dict[str, Any]:
    """Interpreta as sondas ativas de CMS (feed, readme, wp-json, CHANGELOG, manifestos). ``probes``: kind/url/text."""
    new: list[Ev] = []
    for p in probes:
        kind, text, url = p["kind"], p.get("text") or "", p.get("url", "")
        tag = f"Sonda ativa {urlparse(url).path or url}"
        if kind == "wp_feed":
            m = re.search(r"<generator>\s*https?://wordpress\.org/\?v=" + V + r"\s*</generator>", text, re.I)
            if m:
                new.append(_ev("WordPress", CMS, "probe:wpfeed", 92, f"{tag}: generator {m.group(1)}", m.group(1)))
        elif kind == "wp_readme":
            m = re.search(r"\bVersion\s+" + V, text, re.I)
            if m and "wordpress" in text.lower():
                new.append(_ev("WordPress", CMS, "probe:wpreadme", 80, f"{tag}: Version {m.group(1)}", m.group(1)))
        elif kind == "wp_json":
            try:
                data = json.loads(text)
            except ValueError:
                continue
            if isinstance(data, dict) and "namespaces" in data:
                new.append(_ev("WordPress", CMS, "probe:wpjson", 90, f"{tag}: API REST do WordPress ativa"))
                for ns in data.get("namespaces", []):
                    slug = str(ns).split("/")[0]
                    hit = _WP_NAMESPACES.get(slug)
                    if hit:
                        new.append(_ev(hit[0], hit[1], f"probe:wpns:{slug}", 85, f"{tag}: namespace REST '{ns}'"))
        elif kind == "wp_plugin_readme":
            new += _wp_plugin_from_readme(p["slug"], text)
        elif kind == "drupal_changelog":
            m = re.search(r"Drupal\s+(\d+\.\d+(?:\.\d+)?)", text)
            if m:
                new.append(_ev("Drupal", CMS, "probe:drupal", 90, f"{tag}: Drupal {m.group(1)}", m.group(1)))
        elif kind == "joomla_manifest":
            m = re.search(r"<version>\s*" + V + r"\s*</version>", text, re.I)
            if m and "joomla" in text.lower():
                new.append(_ev("Joomla", CMS, "probe:joomla", 92, f"{tag}: versão {m.group(1)}", m.group(1)))
    out = _with(tech, new)
    out["cms_probes"] = [{"kind": p["kind"], "url": p.get("url", ""), "status": p.get("status")} for p in probes]
    return out


_WP_NAMESPACES = {
    "wc": ("WooCommerce", "E-commerce"), "wc-admin": ("WooCommerce", "E-commerce"), "wc-analytics": ("WooCommerce", "E-commerce"),
    "yoast": ("Yoast SEO", PLG), "contact-form-7": ("Contact Form 7", PLG), "elementor": ("Elementor", PLG),
    "jetpack": ("Jetpack", PLG), "wordfence": ("Wordfence", PLG), "rankmath": ("Rank Math", PLG),
    "wpforms": ("WPForms", PLG), "acf": ("Advanced Custom Fields", PLG), "litespeed": ("LiteSpeed Cache", "Cache"),
    "wp-rocket": ("WP Rocket", "Cache"), "mailchimp-for-wp": ("Mailchimp for WP", PLG),
    "complianz": ("Complianz", PLG), "wpml": ("WPML", PLG), "gravityforms": ("Gravity Forms", PLG),
    "ninja-forms": ("Ninja Forms", PLG), "updraftplus": ("UpdraftPlus", PLG),
}
