"""Análise do codigo-fonte: meta, comentários, contactos, formulários, scripts e cookies."""
from __future__ import annotations

import html as htmllib
import re
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup, Comment

EMAIL_RX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,}")
OBFUSCATED_RX = re.compile(
    r"([a-zA-Z0-9._%+-]+)\s*(?:\[at\]|\(at\)|\{at\}|\s+at\s+|\[arroba\]|\(arroba\))\s*"
    r"([a-zA-Z0-9-]+(?:\s*(?:\[dot\]|\(dot\)|\[ponto\]|\(ponto\)|\s+dot\s+|\.)\s*[a-zA-Z0-9-]+)+)", re.I)
PHONE_RX = re.compile(r"(?<![\w.])(?:\+|00)\d{1,3}[\s.-]?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{2,4}(?![\w.])"
                      r"|(?<![\w.])(?:2\d{2}|9[1236]\d)[\s.-]?\d{3}[\s.-]?\d{3}(?![\w.])")
IP_RX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IMAGE_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")

# Alertas em comentários: (rotulo, regex, gravidade).
COMMENT_ALERTS: list[tuple[str, re.Pattern, str]] = [
    ("Credenciais", re.compile(r"passw(?:or)?d|pwd\s*[:=]|senha|secret|api[_-]?key|token\s*[:=]", re.I), "alta"),
    ("Endereço IP", IP_RX, "baixa"),
    ("Caminho interno", re.compile(r"(?:[A-Za-z]:\\[\w\\.-]+|/(?:var|home|etc|usr|opt|srv)/[\w/.-]+)"), "baixa"),
    ("SQL", re.compile(r"\b(?:select\s+.+\s+from|insert\s+into|update\s+\w+\s+set|delete\s+from)\b", re.I), "media"),
    ("Nota de desenvolvimento", re.compile(r"\b(?:todo|fixme|hack|xxx|debug|tempor[aá]rio)\b", re.I), "baixa"),
]


def decode_cfemail(encoded: str) -> str | None:
    """Descodifica os e-mails protegidos pelo Cloudflare (data-cfemail)."""
    try:
        key = int(encoded[:2], 16)
        return "".join(chr(int(encoded[i:i + 2], 16) ^ key) for i in range(2, len(encoded), 2))
    except ValueError:
        return None


def extract_emails(html: str, soup: BeautifulSoup | None = None) -> list[dict[str, str]]:
    found: dict[str, str] = {}
    text = htmllib.unescape(html)
    for m in EMAIL_RX.findall(text):
        if not m.lower().endswith(IMAGE_EXT) and "@2x" not in m.lower():
            found.setdefault(m.lower().rstrip("."), "texto")
    for m in OBFUSCATED_RX.finditer(text):
        domain = re.sub(r"\s*(?:\[dot\]|\(dot\)|\[ponto\]|\(ponto\)|\s+dot\s+)\s*", ".", m.group(2), flags=re.I)
        domain = re.sub(r"\s+", "", domain)
        if "." in domain and re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", domain):
            found.setdefault(f"{m.group(1)}@{domain}".lower(), "ofuscado")
    if soup:
        for el in soup.select("[data-cfemail]"):
            decoded = decode_cfemail(el.get("data-cfemail", ""))
            if decoded and EMAIL_RX.fullmatch(decoded):
                found[decoded.lower()] = "protegido pelo Cloudflare"
        for a in soup.select('a[href*="/cdn-cgi/l/email-protection#"]'):
            decoded = decode_cfemail(a["href"].split("#", 1)[1])
            if decoded and EMAIL_RX.fullmatch(decoded):
                found[decoded.lower()] = "protegido pelo Cloudflare"
        for a in soup.select('a[href^="mailto:"]'):
            addr = a["href"][7:].split("?")[0].strip()
            if EMAIL_RX.fullmatch(addr):
                found.setdefault(addr.lower(), "mailto")
    return [{"email": e, "source": s} for e, s in sorted(found.items())]


def extract_phones(soup: BeautifulSoup) -> list[str]:
    phones: set[str] = set()
    for a in soup.select('a[href^="tel:"]'):
        phones.add(a["href"][4:].strip())
    for m in PHONE_RX.findall(soup.get_text(" ")):
        digits = re.sub(r"\D", "", m)
        if 9 <= len(digits) <= 15:
            phones.add(m.strip())
    return sorted(phones)


def extract_names(soup: BeautifulSoup) -> list[dict[str, str]]:
    names: dict[str, str] = {}
    for m in soup.find_all("meta"):
        key = (m.get("name") or m.get("property") or "").lower()
        if key in ("author", "article:author", "dc.creator", "twitter:creator") and m.get("content"):
            names.setdefault(m["content"].strip(), f"meta {key}")
    for el in soup.select('[rel="author"], [itemprop="author"], [itemprop="name"], .author, .byline'):
        text = el.get_text(" ", strip=True)
        if 3 < len(text) < 60 and re.fullmatch(r"[A-ZÀ-Ý][\wÀ-ÿ'.-]+(?: [A-ZÀ-Ýa-zà-ÿ][\wÀ-ÿ'.-]*){1,4}", text):
            names.setdefault(text, "marcacao de autor")
    return [{"name": n, "source": s} for n, s in names.items()]


def analyze_comments(soup: BeautifulSoup) -> list[dict[str, Any]]:
    out = []
    for c in soup.find_all(string=lambda t: isinstance(t, Comment)):
        text = c.strip()
        if not text or text.startswith("[if ") or text.startswith("<![endif"):
            continue
        alerts = [{"type": label, "severity": sev} for label, rx, sev in COMMENT_ALERTS if rx.search(text)]
        out.append({"text": text[:500], "alerts": alerts})
    out.sort(key=lambda c: -len(c["alerts"]))
    return out


def parse_cookies(response: httpx.Response) -> list[dict[str, Any]]:
    cookies = []
    for raw in response.headers.get_list("set-cookie"):
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0]
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
        issues = []
        if "secure" not in attrs:
            issues.append("sem Secure")
        if "httponly" not in attrs:
            issues.append("sem HttpOnly")
        if "samesite" not in attrs:
            issues.append("sem SameSite")
        cookies.append({"name": name, "secure": "secure" in attrs, "httponly": "httponly" in attrs,
                        "samesite": attrs.get("samesite") if isinstance(attrs.get("samesite"), str) else None,
                        "domain": attrs.get("domain"), "path": attrs.get("path"), "issues": issues})
    return cookies


def analyze_source(response: httpx.Response, html: str | None = None) -> dict[str, Any]:
    html = html if html is not None else response.text
    base = str(response.url)
    host = urlparse(base).hostname or ""
    soup = BeautifulSoup(html, "lxml")

    metas = {}
    for m in soup.find_all("meta"):
        key = (m.get("name") or m.get("property") or "").lower()
        if key in ("author", "generator", "description", "application-name", "copyright", "designer"):
            metas[key] = m.get("content", "")

    forms = []
    for f in soup.find_all("form"):
        fields = [{"name": i.get("name") or i.get("id") or "", "type": i.get("type", i.name),
                   "autocomplete": i.get("autocomplete")}
                  for i in f.find_all(["input", "select", "textarea"])]
        action = urljoin(base, f.get("action") or "")
        issues = []
        has_password = any(x["type"] == "password" for x in fields)
        if has_password and action.startswith("http://"):
            issues.append("palavra-passe enviada por HTTP sem cifra")
        if (f.get("method") or "get").lower() == "get" and has_password:
            issues.append("palavra-passe enviada por GET")
        if any(x["type"] == "file" for x in fields):
            issues.append("permite envio de ficheiros")
        forms.append({"action": action, "method": (f.get("method") or "GET").upper(),
                      "fields": fields, "issues": issues})

    external, inline, source_maps = [], 0, []
    for s in soup.find_all("script"):
        if s.get("src"):
            src = urljoin(base, s["src"])
            is_ext = (urlparse(src).hostname or host) != host
            external.append({"src": src, "third_party": is_ext, "sri": bool(s.get("integrity")),
                             "missing_sri": is_ext and not s.get("integrity")})
        else:
            inline += 1
            m = re.search(r"sourceMappingURL=(\S+)", s.string or "")
            if m:
                source_maps.append(m.group(1))

    return {
        "title": soup.title.get_text(strip=True) if soup.title else "",
        "meta": metas,
        "comments": analyze_comments(soup),
        "emails": extract_emails(html, soup),
        "phones": extract_phones(soup),
        "names": extract_names(soup),
        "forms": forms,
        "scripts": {"external": external, "inline_count": inline, "source_maps": source_maps,
                    "third_party_without_sri": sum(1 for e in external if e["missing_sri"])},
        "cookies": parse_cookies(response),
    }
