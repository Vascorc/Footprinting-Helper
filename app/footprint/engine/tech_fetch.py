"""Fase de rede da deteção de tecnologias: ficheiros JS/CSS (banners com versão), sondas de CMS e renderização opcional.

Tudo aqui é opcional e limitado: poucos pedidos, só a ficheiros que a própria página já referencia (ou a ficheiros
públicos bem conhecidos do CMS detetado, só com a verificação ativa ligada) e só ao próprio site ou a CDNs públicos.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from ..config import USER_AGENT
from .net import registered_domain
from .tech_sigs import LIB_CDN_HOSTS, SKIP_FETCH_HOSTS

MAX_FILES = 14            # ficheiros JS/CSS lidos por análise
MAX_FILE_BYTES = 200_000  # os banners estão no início; as constantes de versão raramente passam daqui
WP_PLUGIN_PROBES = 8      # readme.txt de plugins WordPress


def _versioned_in_url(url: str) -> bool:
    """URLs de CDN que já trazem a versão (…@4.6.0/…, …/3.6.0/…) não precisam de ser lidos."""
    return bool(re.search(r"@\d+\.\d+|/\d+\.\d+(?:\.\d+)?/", url))


def _is_static(url: str) -> bool:
    return bool(re.search(r"\.(?:js|css)(?:$|\?)", url.lower()))


def pick_files(assets: list[str], base_url: str) -> list[str]:
    """Escolhe os JS/CSS a ler: primeiro os do próprio site, depois os de CDNs de bibliotecas sem versão no URL."""
    host = (urlparse(base_url).hostname or "").lower()
    site = registered_domain(host)
    own: list[str] = []
    cdn: list[str] = []
    for u in assets:
        p = urlparse(u)
        h = (p.hostname or "").lower()
        if not _is_static(u) or SKIP_FETCH_HOSTS.search(u):
            continue
        if h == host or (h and registered_domain(h) == site):
            own.append(u)
        elif h in LIB_CDN_HOSTS and not _versioned_in_url(u):
            cdn.append(u)
    # ficheiros com "min" ou nome de biblioteca primeiro: é onde os banners vivem
    own.sort(key=lambda u: (0 if re.search(r"jquery|bootstrap|vendor|lib|plugins?|bundle|main|app", u, re.I) else 1))
    return list(dict.fromkeys(own + cdn))[:MAX_FILES]


async def _read_head(client: httpx.AsyncClient, url: str) -> dict[str, str] | None:
    try:
        async with client.stream("GET", url, follow_redirects=True, headers={"Range": f"bytes=0-{MAX_FILE_BYTES - 1}"}) as r:
            if r.status_code not in (200, 206):
                return None
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) >= MAX_FILE_BYTES:
                    break
            return {"url": url, "text": bytes(buf[:MAX_FILE_BYTES]).decode("utf-8", "ignore")}
    except httpx.HTTPError:
        return None


async def fetch_script_files(client: httpx.AsyncClient, base_url: str, assets: list[str]) -> list[dict[str, str]]:
    sem = asyncio.Semaphore(6)

    async def one(u: str) -> dict[str, str] | None:
        async with sem:
            return await _read_head(client, u)

    got = await asyncio.gather(*(one(u) for u in pick_files(assets, base_url)))
    return [g for g in got if g]


async def _probe(client: httpx.AsyncClient, kind: str, url: str, **extra: Any) -> dict[str, Any] | None:
    try:
        r = await client.get(url, follow_redirects=True)
    except httpx.HTTPError:
        return None
    if r.status_code != 200:
        return None
    ctype = r.headers.get("content-type", "")
    text = r.text[:200_000]
    # um 404 "bonito" a responder 200 com a página inicial não é uma sonda válida
    if "html" in ctype and kind in ("wp_json", "drupal_changelog", "wp_plugin_readme", "joomla_manifest", "wp_feed"):
        return None
    return {"kind": kind, "url": url, "status": r.status_code, "text": text, **extra}


async def fetch_cms_probes(client: httpx.AsyncClient, base_url: str, tech: dict[str, Any]) -> list[dict[str, Any]]:
    """Ficheiros públicos que confirmam a versão do CMS já detetado. Só corre com a verificação ativa ligada."""
    p = urlparse(base_url)
    root = f"{p.scheme}://{p.netloc}"
    names = {t["name"]: t for t in tech.get("technologies", [])}
    tasks = []
    if names.get("WordPress", {}).get("confidence", 0) >= 40:
        tasks += [_probe(client, "wp_feed", f"{root}/feed/"), _probe(client, "wp_json", f"{root}/wp-json/"),
                  _probe(client, "wp_readme", f"{root}/readme.html")]
        for slug in (tech.get("_ctx", {}).get("wp_plugins") or [])[:WP_PLUGIN_PROBES]:
            tasks.append(_probe(client, "wp_plugin_readme", f"{root}/wp-content/plugins/{slug}/readme.txt", slug=slug))
    if names.get("Drupal", {}).get("confidence", 0) >= 40:
        tasks += [_probe(client, "drupal_changelog", f"{root}/CHANGELOG.txt"),
                  _probe(client, "drupal_changelog", f"{root}/core/CHANGELOG.txt")]
    if names.get("Joomla", {}).get("confidence", 0) >= 40:
        tasks += [_probe(client, "joomla_manifest", f"{root}/administrator/manifest/files/joomla.xml"),
                  _probe(client, "joomla_manifest", f"{root}/language/en-GB/en-GB.xml")]
    return [r for r in await asyncio.gather(*tasks) if r]


# Variáveis globais lidas na página renderizada (só leitura): é o que a extensão Footprint Lens faz no "mundo MAIN".
GLOBAL_PATHS = [
    "jQuery.fn.jquery", "jQuery.ui.version", "jQuery.migrateVersion", "React.version", "Vue.version",
    "angular.version.full", "Ember.VERSION", "Backbone.VERSION", "Alpine.version", "htmx.version", "ko.version",
    "Ext.versions.extjs.version", "bootstrap.Tooltip.VERSION", "jQuery.fn.tooltip.Constructor.VERSION",
    "moment.version", "Modernizr._version", "gsap.version", "THREE.REVISION", "d3.version", "Chart.version",
    "Prototype.Version", "MooTools.version", "dojo.version", "YUI.version", "Handlebars.VERSION", "axios.VERSION",
    "Foundation.version", "Sentry.SDK_VERSION", "next.version", "__NUXT__", "wpApiSettings", "Joomla", "Drupal",
    "drupalSettings", "Liferay", "mw.config", "Shopify", "wc_add_to_cart_params", "prestashop", "Livewire", "NREUM",
    "GoogleAnalyticsObject", "Zepto",
]
_PROBE_JS = """(paths) => {
  const res = {};
  const get = (p) => { let o = window; for (const k of p.split('.')) { if (o == null) return undefined; try { o = o[k]; } catch (e) { return undefined; } } return o; };
  for (const p of paths) { try { const v = get(p); if (v === undefined || v === null) continue;
    res[p] = (typeof v === 'string' || typeof v === 'number') ? String(v).slice(0, 60) : true; } catch (e) {} }
  try {
    const els = document.querySelectorAll('body *'); const lim = Math.min(els.length, 400);
    for (let i = 0; i < lim; i++) { const el = els[i];
      if (!res['special:react']) { for (const k of Object.keys(el)) { if (k.startsWith('__reactFiber$') || k.startsWith('__reactContainer$') || k.startsWith('__reactInternalInstance$')) { res['special:react'] = true; break; } } if (el._reactRootContainer) res['special:react'] = true; }
      if (!res['special:vue']) { if (el.__vue_app__) res['special:vue'] = el.__vue_app__.version || true; else if (el.__vue__) res['special:vue'] = true; }
      if (!res['special:svelte']) { for (const k of Object.keys(el)) { if (k.startsWith('__svelte')) { res['special:svelte'] = true; break; } } } }
  } catch (e) {}
  try { const u = window._; if (u && u.VERSION) { if (typeof u.chunk === 'function' && typeof u.flatMapDeep === 'function') res['special:lodash'] = String(u.VERSION); else res['special:underscore'] = String(u.VERSION); } } catch (e) {}
  return res;
}"""


async def render_probe(url: str, timeout: float) -> dict[str, Any] | None:
    """Abre a página num browser (Playwright, se instalado) e devolve DOM final, pedidos feitos e variáveis JS.

    É o que permite detetar React/Vue/Angular/jQuery e respetivas versões em sites renderizados no cliente."""
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return None
    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch()
            try:
                page = await browser.new_page(user_agent=USER_AGENT)
                requests: list[str] = []
                page.on("request", lambda r: requests.append(r.url))
                await page.goto(url, wait_until="networkidle", timeout=timeout * 1000)
                html = await page.content()
                globals_ = await page.evaluate(_PROBE_JS, GLOBAL_PATHS)
                cookies = [c["name"] for c in await page.context.cookies()]
            finally:
                await browser.close()
            return {"html": html, "requests": requests[:2000], "globals": globals_, "cookies": cookies}
    except Exception:
        return None
