"""Análise de cabeçalhos de e-mail (texto colado ou ficheiro .eml)."""
from __future__ import annotations

import email
import email.policy
import ipaddress
import re
from email.utils import parseaddr, parsedate_to_datetime
from typing import Any

import httpx

from .net import tls_verify

IP_RX = re.compile(r"\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{6,39})\]?")
TRACKERS = {
    "Mailchimp": r"list-manage\.com|mailchimp\.com|mcusercontent", "SendGrid": r"sendgrid\.net|ct\.sendgrid",
    "HubSpot": r"hubspotemail|hs-sites|track\.hubspot", "Mailgun": r"mailgun\.(?:org|net)",
    "Amazon SES": r"awstrack\.me|amazonses\.com", "Salesforce": r"exacttarget|salesforce\.com/.*track",
    "Google": r"google\.com/url\?|googleadservices", "Microsoft SafeLinks": r"safelinks\.protection\.outlook",
    "Brevo": r"sendinblue|brevo\.com", "ActiveCampaign": r"activehosted|acemlna", "Klaviyo": r"klaviyo|trk\.klclick",
    "Mailtrack": r"mailtrack\.io", "Yesware": r"yesware\.com", "Bitly": r"bit\.ly/",
}


def _public_ip(text: str) -> str | None:
    for m in IP_RX.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if ip.is_global:
            return str(ip)
    return None


def _auth(results: str, mech: str) -> str | None:
    m = re.search(rf"\b{mech}=(\w+)", results, re.I)
    return m.group(1).lower() if m else None


async def geolocate(ip: str) -> dict[str, Any]:
    """Geolocalizacao via ipwho.is. E o único pedido externo deste módulo e pode ser desligado."""
    try:
        async with httpx.AsyncClient(timeout=10, verify=tls_verify()) as c:
            d = (await c.get(f"https://ipwho.is/{ip}")).json()
        if not d.get("success", True):
            return {"error": d.get("message", "sem dados")}
        conn = d.get("connection", {})
        return {"country": d.get("country"), "city": d.get("city"), "latitude": d.get("latitude"),
                "longitude": d.get("longitude"), "organization": conn.get("org") or conn.get("isp"),
                "asn": conn.get("asn")}
    except Exception as exc:
        return {"error": f"geolocalizacao indisponível ({type(exc).__name__})"}


async def analyze_email(raw: str | bytes, geo: bool = True) -> dict[str, Any]:
    msg = (email.message_from_bytes(raw, policy=email.policy.default) if isinstance(raw, bytes)
           else email.message_from_string(raw, policy=email.policy.default))
    h = lambda name: str(msg.get(name, "") or "")
    from_name, from_addr = parseaddr(h("From"))
    _, return_path = parseaddr(h("Return-Path"))
    _, reply_to = parseaddr(h("Reply-To"))

    hops: list[dict[str, Any]] = []
    prev = None
    for line in reversed(msg.get_all("Received", [])):  # do mais antigo para o mais recente
        text = re.sub(r"\s+", " ", str(line))
        when = None
        if ";" in text:
            try:
                when = parsedate_to_datetime(text.rsplit(";", 1)[1].strip())
            except (TypeError, ValueError):
                pass
        frm = re.search(r"from\s+(\S+)", text)
        by = re.search(r"by\s+(\S+)", text)
        delay = None
        if when and prev:
            try:
                delay = int((when - prev).total_seconds())
            except TypeError:
                pass
        hops.append({"from": frm.group(1) if frm else None, "by": by.group(1).rstrip(";") if by else None,
                     "ip": _public_ip(text.split(" by ")[0]), "time": when.isoformat() if when else None,
                     "delay_seconds": delay})
        prev = when or prev

    origin_ip = h("X-Originating-IP").strip("[] ") or next((x["ip"] for x in hops if x["ip"]), None)
    auth_results = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    received_spf = h("Received-SPF")
    spf = _auth(auth_results, "spf") or (received_spf.split()[0].lower() if received_spf else None)
    dkim = _auth(auth_results, "dkim") or ("assinado, sem resultado" if msg.get("DKIM-Signature") else None)
    dmarc = _auth(auth_results, "dmarc")

    alerts = []
    dom = lambda a: a.rsplit("@", 1)[-1].lower() if "@" in a else ""
    if reply_to and dom(reply_to) != dom(from_addr):
        alerts.append({"severity": "alta", "text": f"Reply-To ({reply_to}) tem domínio diferente do remetente ({from_addr})."})
    if return_path and dom(return_path) != dom(from_addr):
        alerts.append({"severity": "media", "text": f"Return-Path ({return_path}) tem domínio diferente do remetente."})
    for mech, value in (("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)):
        if value in ("fail", "softfail", "permerror", "temperror"):
            alerts.append({"severity": "alta" if value == "fail" else "media", "text": f"{mech}: {value}."})
        elif value is None:
            alerts.append({"severity": "baixa", "text": f"{mech}: sem resultado no cabeçalho."})
    for hop in hops:
        if hop["delay_seconds"] and hop["delay_seconds"] > 300:
            alerts.append({"severity": "baixa", "text": f"Atraso de {hop['delay_seconds']} s em {hop['by']}."})

    body = ""
    if msg.is_multipart() or msg.get_content_maintype() == "text":
        for part in msg.walk():
            if part.get_content_type() in ("text/html", "text/plain"):
                try:
                    body += part.get_content()
                except Exception:
                    pass
    pixels = re.findall(r"""<img[^>]+(?:width=["']?[01]["']?[^>]+height=["']?[01]["']?|height=["']?[01]["']?[^>]+width=["']?[01]["']?|display:\s*none)[^>]*>""", body, re.I)
    pixel_urls = [u for p in pixels for u in re.findall(r"""src=["']([^"']+)""", p)]
    links = re.findall(r"""href=["'](https?://[^"']+)""", body, re.I)
    services = sorted({name for name, rx in TRACKERS.items() if re.search(rx, body + auth_results + h("Received"), re.I)})
    redirects = [l for l in links if re.search(r"track|click|redirect|url\?|/c/|/ls/|safelinks", l, re.I)]

    return {
        "from": {"name": from_name, "address": from_addr},
        "to": h("To"), "subject": h("Subject"), "date": h("Date"), "message_id": h("Message-ID"),
        "return_path": return_path, "reply_to": reply_to,
        "origin_ip": origin_ip,
        "geolocation": await geolocate(origin_ip) if (origin_ip and geo) else None,
        "hops": hops,
        "spf": spf, "dkim": dkim, "dmarc": dmarc,
        "sending_software": h("X-Mailer") or h("User-Agent") or None,
        "tracking": {"pixels": pixel_urls, "redirect_links": redirects[:30], "services": services,
                     "link_count": len(links)},
        "alerts": alerts,
    }
