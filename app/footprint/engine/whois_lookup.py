"""WHOIS do domínio (aula 03, slides 41-43): titular, contactos, registrar, servidores de nomes e datas.

Primeiro tenta o RDAP (o sucessor do WHOIS, em JSON), com o servidor indicado pela IANA para o TLD. Quando o TLD não
tem RDAP (é o caso do .pt), usa o WHOIS clássico na porta 43: pergunta à IANA (whois.iana.org) qual é o servidor
do TLD (para .pt é o whois.dns.pt) e consulta-o. Não precisa de conta nem de chave.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

import httpx

IANA_WHOIS = "whois.iana.org"
IANA_RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
# Servidores conhecidos, usados se a IANA não responder.
KNOWN_WHOIS = {"pt": "whois.dns.pt", "com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
               "org": "whois.publicinterestregistry.org", "eu": "whois.eu", "es": "whois.nic.es",
               "io": "whois.nic.io", "uk": "whois.nic.uk", "fr": "whois.nic.fr", "de": "whois.denic.de",
               "br": "whois.registro.br"}
PRIVACY_WORDS = ("redacted", "privacy", "private", "proxy", "not disclosed", "data protected", "gdpr", "withheld",
                 "contact privacy", "whoisguard", "domains by proxy", "non-public", "statutory masking")
EMAIL_RX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# Chaves do WHOIS clássico (variam de registo para registo) -> campo normalizado.
FIELD_KEYS: list[tuple[str, str]] = [
    (r"registrar( name)?|sponsoring registrar|registrar organization", "registrar"),
    (r"creation date|created( on)?|registered( on)?|registration (date|time)|domain registration date", "created"),
    (r"updated date|last updated|last[- ]modified|changed|modified", "updated"),
    (r"(registry |registrar registration )?expir(y|ation) date|expires( on)?|paid-till|expiration time", "expires"),
    (r"domain status|status|estado", "status"),
    (r"name ?servers?|nserver|dns", "nameservers"),
    (r"registrant( name)?|owner( name)?|holder( name)?|titular", "registrant.name"),
    (r"registrant organi[sz]ation|owner organi[sz]ation|org(anization)?", "registrant.org"),
    (r"registrant e-?mail|owner e-?mail", "registrant.email"),
    (r"registrant (country|country code)|owner country( code)?|country", "registrant.country"),
    (r"registrant (address|street|city)|owner (address|city|zip ?code|locality|locality zip ?code)", "registrant.address"),
    (r"admin(istrative)? (contact )?(name)?", "admin.name"),
    (r"admin(istrative)? (contact )?e-?mail", "admin.email"),
    (r"tech(nical)? (contact )?(name)?", "tech.name"),
    (r"tech(nical)? (contact )?e-?mail", "tech.email"),
    (r"registrar whois server|whois server|refer", "_referral"),
]
_KEY_RX = [(re.compile(rf"^(?:{rx})$", re.I), field) for rx, field in FIELD_KEYS]


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


async def whois_query(server: str, query: str, timeout: float = 12.0) -> str:
    """Pergunta WHOIS clássica (RFC 3912): liga à porta 43, envia a pergunta e lê até o servidor fechar."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 43), timeout=timeout)
    try:
        writer.write((query + "\r\n").encode("idna" if query.isascii() else "utf-8"))
        await writer.drain()
        chunks: list[bytes] = []
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=timeout)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) > 400_000:
                break
    finally:
        writer.close()
    data = b"".join(chunks)
    for enc in ("utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


async def whois_server_for(tld: str, timeout: float = 10.0) -> str | None:
    """O servidor WHOIS do TLD segundo a IANA (linha 'whois:'), com uma lista conhecida como reserva."""
    try:
        text = await whois_query(IANA_WHOIS, tld, timeout)
        m = re.search(r"^whois:\s*(\S+)", text, re.M | re.I)
        if m:
            return m.group(1).strip()
    except (OSError, asyncio.TimeoutError):
        pass
    return KNOWN_WHOIS.get(tld)


async def rdap_base_for(client: httpx.AsyncClient, tld: str) -> str | None:
    """URL base do RDAP do TLD, segundo o ficheiro de bootstrap da IANA (None se o TLD não tem RDAP)."""
    try:
        r = await client.get(IANA_RDAP_BOOTSTRAP, timeout=15, follow_redirects=True)
        if r.status_code != 200:
            return None
        for tlds, urls in r.json().get("services", []):
            if tld.lower() in (t.lower() for t in tlds) and urls:
                https = [u for u in urls if u.startswith("https://")]
                return (https or urls)[0].rstrip("/") + "/"
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        pass
    return None


# ------------------------------------------------------------------ interpretação
def _empty() -> dict[str, Any]:
    return {"registrar": None, "created": None, "updated": None, "expires": None, "status": [], "nameservers": [],
            "registrant": {}, "admin": {}, "tech": {}}


def parse_whois_text(text: str) -> dict[str, Any]:
    """Normaliza a resposta do WHOIS clássico (formato 'Chave: valor', que muda de registo para registo)."""
    out = _empty()
    referral = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("%", "#", ">>>", "NOTICE", "TERMS")) or ":" not in line:
            continue
        key, value = (p.strip() for p in line.split(":", 1))
        if not value:
            continue
        for rx, field in _KEY_RX:
            if not rx.match(key):
                continue
            if field == "_referral":
                referral = referral or value.split()[0]
            elif field == "status":
                v = value.split()[0] if value.startswith(("client", "server", "ok", "active")) else value
                if v not in out["status"]:
                    out["status"].append(v)
            elif field == "nameservers":
                ns = value.split()[0].split("|")[0].strip().rstrip(".").lower()
                if ns and ns not in out["nameservers"] and "." in ns:
                    out["nameservers"].append(ns)
            elif "." in field:
                group, sub = field.split(".")
                if sub == "address" and out[group].get(sub):
                    out[group][sub] += ", " + value
                else:
                    out[group].setdefault(sub, value)
            else:
                out[field] = out[field] or value
            break
    for key in ("created", "updated", "expires"):
        out[key] = iso_date(out[key])
    out["_referral"] = referral
    return out


def _vcard(entity: dict[str, Any]) -> dict[str, str]:
    info: dict[str, str] = {}
    try:
        for prop in entity.get("vcardArray", [None, []])[1]:
            name, params, _type, value = prop[0], prop[1], prop[2], prop[3]
            if name == "fn" and value:
                info["name"] = value
            elif name == "org" and value:
                info["org"] = value if isinstance(value, str) else " ".join(map(str, value))
            elif name == "email" and value:
                info.setdefault("email", value)
            elif name == "tel" and value:
                info.setdefault("phone", str(value).replace("tel:", ""))
            elif name == "adr":
                label = (params or {}).get("label")
                parts = [p for p in (value if isinstance(value, list) else [value]) if p and isinstance(p, str)]
                addr = label or ", ".join(parts)
                if addr:
                    info["address"] = addr.replace("\n", ", ")
                if isinstance(value, list) and len(value) >= 7 and value[6]:
                    info["country"] = value[6]
                elif (params or {}).get("cc"):
                    info["country"] = params["cc"]
    except (IndexError, TypeError, AttributeError):
        pass
    return info


def parse_rdap_domain(data: dict[str, Any]) -> dict[str, Any]:
    out = _empty()
    for ev in data.get("events", []):
        action, date = ev.get("eventAction"), ev.get("eventDate")
        if action == "registration":
            out["created"] = date
        elif action in ("last changed", "last update of RDAP database") and not out["updated"]:
            out["updated"] = date if action == "last changed" else out["updated"]
        elif action == "expiration":
            out["expires"] = date
    out["status"] = list(data.get("status", []))
    out["nameservers"] = [n.get("ldhName", "").lower().rstrip(".") for n in data.get("nameservers", []) if n.get("ldhName")]

    def walk(entities: list[dict[str, Any]]) -> None:
        for e in entities or []:
            roles = e.get("roles", [])
            card = _vcard(e)
            if "registrar" in roles and not out["registrar"]:
                out["registrar"] = card.get("name") or card.get("org") or e.get("handle")
            for role, key in (("registrant", "registrant"), ("administrative", "admin"), ("technical", "tech")):
                if role in roles and card and not out[key]:
                    out[key] = card
            walk(e.get("entities", []))
    walk(data.get("entities", []))
    return out


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    v = value.strip().replace("Z", "+00:00")
    for fmt in (None, "%d/%m/%Y %H:%M:%S", "%d/%m/%Y", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y", "%Y.%m.%d",
                "%Y-%m-%dT%H:%M:%S", "%d.%m.%Y"):
        try:
            d = datetime.fromisoformat(v) if fmt is None else datetime.strptime(v.split(" (")[0][:len(v)], fmt)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def iso_date(value: str | None) -> str | None:
    """Data do WHOIS em ISO 8601, como no RDAP: '27/12/2024 15:56:22' -> '2024-12-27T15:56:22', '15/03/2001' ->
    '2001-03-15'. Valores já em ISO ficam como estão; um formato desconhecido fica tal como veio."""
    if not value or re.match(r"^\d{4}-\d{2}-\d{2}", value.strip()):
        return value
    d = _parse_date(value)
    if d is None:
        return value
    return d.strftime("%Y-%m-%dT%H:%M:%S" if ":" in value else "%Y-%m-%d")


def _privacy(info: dict[str, Any], raw: str) -> bool:
    text = " ".join(str(v) for c in ("registrant", "admin", "tech") for v in (info.get(c) or {}).values()).lower()
    if not text.strip():
        text = raw.lower()
    return any(w in text for w in PRIVACY_WORDS)


def findings_for(info: dict[str, Any], now: datetime | None = None) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    reg = info.get("registrant") or {}
    exposed = [k for k in ("name", "email", "phone", "address") if reg.get(k) and not any(
        w in str(reg[k]).lower() for w in PRIVACY_WORDS)]
    contacts = [c for c in (info.get("admin") or {}, info.get("tech") or {}) if c.get("email")]
    if (exposed or contacts) and not info.get("privacy"):
        what = ", ".join({"name": "nome", "email": "e-mail", "phone": "telefone", "address": "morada"}[k] for k in exposed)
        findings.append({"severity": "baixa", "kind": "whois_contacts", "text": "O WHOIS mostra dados de contacto do titular ou dos contactos do "
                         f"domínio ({what or 'e-mails dos contactos'}): úteis para engenharia social e phishing."})
    expires = _parse_date(info.get("expires"))
    now = now or datetime.now(timezone.utc)
    if expires:
        days = (expires - now).days
        info["days_to_expiry"] = days
        if 0 <= days <= 30:
            findings.append({"severity": "media", "kind": "whois_expiry", "text": f"O domínio expira daqui a {days} dias ({info['expires']}). "
                             "Se não for renovado, qualquer pessoa o pode registar."})
    return findings


async def lookup_domain(domain: str, client: httpx.AsyncClient, timeout: float = 12.0) -> dict[str, Any]:
    """WHOIS completo do domínio registado. Nunca levanta exceção: os erros ficam em 'error'."""
    if is_ip(domain) or "." not in domain:
        return {"domain": domain, "skipped": "O alvo é um endereço IP ou um nome local: não há WHOIS de domínio."}
    tld = domain.rsplit(".", 1)[-1].lower()
    result: dict[str, Any] = {"domain": domain, "source": None, "server": None, "raw": "", "errors": []}
    info: dict[str, Any] | None = None

    base = await rdap_base_for(client, tld)
    if base:
        url = f"{base}domain/{domain}"
        try:
            r = await client.get(url, timeout=timeout + 8, follow_redirects=True,
                                 headers={"Accept": "application/rdap+json, application/json"})
            if r.status_code == 200:
                data = r.json()
                info = parse_rdap_domain(data)
                result.update(source="RDAP", server=url)
                result["raw"] = r.text[:12000]
                # O RDAP do registo (ex.: .com) às vezes só tem o registrar; o do registrar tem os contactos.
                related = next((l.get("href") for l in data.get("links", []) if l.get("rel") == "related"
                                and "domain/" in str(l.get("href", ""))), None)
                if related and not info["registrant"]:
                    try:
                        r2 = await client.get(related, timeout=timeout + 8, follow_redirects=True)
                        if r2.status_code == 200:
                            extra = parse_rdap_domain(r2.json())
                            for k in ("registrant", "admin", "tech"):
                                info[k] = info[k] or extra[k]
                    except (httpx.HTTPError, ValueError):
                        pass
            else:
                result["errors"].append(f"RDAP respondeu HTTP {r.status_code}")
        except (httpx.HTTPError, ValueError) as exc:
            result["errors"].append(f"RDAP indisponível ({type(exc).__name__})")

    if info is None:
        server = await whois_server_for(tld)
        if not server:
            result["errors"].append(f"Não foi encontrado servidor WHOIS para .{tld}.")
        else:
            try:
                raw = await whois_query(server, domain, timeout)
                info = parse_whois_text(raw)
                referral = info.pop("_referral", None)
                # Registos "thin" (.com/.net): os contactos estão no WHOIS do registrar.
                if referral and referral.lower() != server.lower() and not info["registrant"] and "." in referral:
                    try:
                        raw2 = await whois_query(referral.replace("whois://", "").split("/")[0], domain, timeout)
                        extra = parse_whois_text(raw2)
                        extra.pop("_referral", None)
                        for k, v in extra.items():
                            if v and not info.get(k):
                                info[k] = v
                        raw += f"\n\n--- {referral} ---\n" + raw2
                    except (OSError, asyncio.TimeoutError):
                        pass
                result.update(source="WHOIS (porta 43)", server=server, raw=raw[:12000])
            except (OSError, asyncio.TimeoutError) as exc:
                result["errors"].append(f"WHOIS em {server} sem resposta ({type(exc).__name__}). "
                                        "Algumas redes bloqueiam a porta 43.")

    if info is None:
        result["error"] = "; ".join(result["errors"]) or "WHOIS indisponível."
        return result
    info.pop("_referral", None)
    result.update(info)
    result["emails"] = sorted(set(EMAIL_RX.findall(result["raw"])))[:20]
    result["privacy"] = _privacy(info, result["raw"])
    result["findings"] = findings_for(result)
    if not result["errors"]:
        result.pop("errors")
    return result
