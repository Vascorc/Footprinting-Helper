"""Crawler/spider: percorre o próprio site, respeita o robots.txt e le metadados de documentos."""
from __future__ import annotations

import asyncio
from typing import Any, Callable
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser

import httpx
from bs4 import BeautifulSoup

from ..config import USER_AGENT, USER_AGENT_TOKEN
from .doc_metadata import SUPPORTED, extract_metadata
from .source_analysis import extract_emails, extract_names, extract_phones
from .urls_files import extract_links

MAX_DOC_BYTES = 15 * 1024 * 1024
MAX_DOCS = 25


async def _render_js(url: str, timeout: float) -> str | None:
    """Renderiza a página com um browser, se o Playwright estiver instalado."""
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return None
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch()
            page = await browser.new_page(user_agent=USER_AGENT)
            await page.goto(url, wait_until="networkidle", timeout=timeout * 1000)
            html = await page.content()
            await browser.close()
            return html
    except Exception:
        return None


async def crawl(client: httpx.AsyncClient, start_url: str, max_depth: int = 2, max_pages: int = 40,
                render_js: bool = False, concurrency: int = 8, timeout: float = 15.0,
                progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    start = urlparse(start_url)
    if not start.path:
        start_url = start_url + "/"
        start = urlparse(start_url)
    netloc = start.netloc
    robots = RobotFileParser()
    robots_found = False
    try:
        r = await client.get(f"{start.scheme}://{start.netloc}/robots.txt", follow_redirects=True)
        if r.status_code == 200 and "html" not in r.headers.get("content-type", ""):
            robots.parse(r.text.splitlines())
            robots_found = True
    except httpx.HTTPError:
        pass

    def allowed(url: str) -> bool:
        return not robots_found or robots.can_fetch(USER_AGENT_TOKEN, url)

    visited: set[str] = set()
    all_urls: list[str] = []
    pages: list[dict[str, Any]] = []
    html_pages: list[str] = []
    pages_html: list[dict[str, str]] = []
    emails: dict[str, dict[str, Any]] = {}
    phones: set[str] = set()
    names: dict[str, str] = {}
    documents: list[str] = []
    skipped_by_robots: list[str] = []
    sem = asyncio.Semaphore(concurrency)

    async def fetch(url: str) -> list[str]:
        async with sem:
            try:
                r = await client.get(url, follow_redirects=True)
            except httpx.HTTPError as exc:
                pages.append({"url": url, "status": None, "error": type(exc).__name__})
                return []
        ctype = r.headers.get("content-type", "")
        pages.append({"url": url, "status": r.status_code, "content_type": ctype.split(";")[0]})
        if "html" not in ctype or r.status_code >= 400:
            return []
        html = r.text
        if render_js:
            html = await _render_js(url, timeout) or html
        html_pages.append(html)
        pages_html.append({"url": str(r.url), "html": html})
        soup = BeautifulSoup(html, "lxml")
        for e in extract_emails(html, soup):
            emails.setdefault(e["email"], {**e, "found_on": url})
        phones.update(extract_phones(soup))
        for n in extract_names(soup):
            names.setdefault(n["name"], url)
        all_urls.extend(extract_links(html, str(r.url)))
        return extract_links(html, str(r.url), navigable_only=True)

    frontier = [start_url]
    visited.add(start_url)
    for depth in range(max_depth + 1):
        if not frontier or len(pages) >= max_pages:
            break
        batch = frontier[: max(0, max_pages - len(pages))]
        if progress:
            progress(f"crawler: nível {depth}, {len(batch)} páginas")
        results = await asyncio.gather(*(fetch(u) for u in batch))
        frontier = []
        for links in results:
            for link in links:
                p = urlparse(link)
                if p.netloc != netloc or p.scheme not in ("http", "https") or link in visited:
                    continue
                visited.add(link)
                if p.path.lower().endswith(SUPPORTED):
                    documents.append(link)
                elif not allowed(link):
                    skipped_by_robots.append(link)
                elif not p.path.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
                                                  ".css", ".js", ".woff", ".woff2", ".ttf", ".mp4", ".mp3",
                                                  ".zip", ".gz", ".xml", ".json", ".bak", ".old", ".sql",
                                                  ".tar", ".tgz", ".rar", ".7z", ".dump", ".env", ".log", ".map")):
                    frontier.append(link)

    async def fetch_doc(url: str) -> dict[str, Any]:
        async with sem:
            try:
                r = await client.get(url, follow_redirects=True)
                if r.status_code != 200 or len(r.content) > MAX_DOC_BYTES:
                    return {"url": url, "error": f"HTTP {r.status_code}", "metadata": {}, "users_in_paths": []}
                return extract_metadata(r.content, url)
            except httpx.HTTPError as exc:
                return {"url": url, "error": type(exc).__name__, "metadata": {}, "users_in_paths": []}

    docs = list(dict.fromkeys(documents))[:MAX_DOCS]
    if docs and progress:
        progress(f"crawler: a ler metadados de {len(docs)} documentos")
    doc_meta = await asyncio.gather(*(fetch_doc(d) for d in docs)) if docs else []

    authors = sorted({d["metadata"][k] for d in doc_meta for k in ("autor", "último editor") if d["metadata"].get(k)})
    software = sorted({d["metadata"][k] for d in doc_meta for k in ("software", "produtor") if d["metadata"].get(k)})
    users = sorted({u for d in doc_meta for u in d["users_in_paths"]})

    return {
        "pages_crawled": len(pages),
        "max_depth": max_depth,
        "robots_txt_respected": robots_found,
        "rendered_js": render_js,
        "pages": pages,
        "emails": sorted(emails.values(), key=lambda e: e["email"]),
        "phones": sorted(phones),
        "names": [{"name": n, "found_on": u} for n, u in sorted(names.items())],
        "documents_found": len(set(documents)),
        "documents": list(doc_meta),
        "document_authors": authors,
        "document_software": software,
        "users_in_paths": users,
        "skipped_by_robots": skipped_by_robots[:50],
        "_all_urls": all_urls,
        "_html_pages": html_pages,
        "_pages_html": pages_html,
    }
