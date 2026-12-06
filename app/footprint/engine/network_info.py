"""Network footprinting (aula 03, slides 41 e 47): a quem pertence cada IP, o bloco de endereços (network range),
o sistema autónomo (ASN) e o registo regional (RIPE NCC, ARIN, …).

Fontes sem conta nem chave:
  * RDAP de IP (rdap.org encaminha para a RIR certa: RIPE, ARIN, APNIC, LACNIC ou AFRINIC) — inetnum, netname,
    organização, país e CIDR;
  * RIPEstat (stat.ripe.net) — prefixo anunciado na Internet e o ASN/operador que o anuncia.
Os IPs privados (10.x, 192.168.x, 127.x…) não são consultados.
"""
from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

import httpx

RDAP_IP = "https://rdap.org/ip/{ip}"
RIPESTAT_PREFIX = "https://stat.ripe.net/data/prefix-overview/data.json"
SOURCEAPP = "footprinting-helper"
MAX_IPS = 10
RIRS = {"ripe": "RIPE NCC (Europa, Médio Oriente)", "arin": "ARIN (América do Norte)", "apnic": "APNIC (Ásia-Pacífico)",
        "lacnic": "LACNIC (América Latina)", "afrinic": "AFRINIC (África)"}
PROVIDERS = ("cloudflare", "amazon", "aws", "google", "microsoft", "azure", "akamai", "fastly", "ovh", "hetzner",
             "digitalocean", "linode", "incapsula", "imperva", "sucuri", "godaddy", "hostinger", "ionos",
             "contabo", "scaleway", "oracle", "alibaba", "leaseweb", "ptisp", "webhs", "hosting", "datacenter",
             "data center", "cloud")


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _vcard_name(entity: dict[str, Any]) -> str | None:
    try:
        for prop in entity.get("vcardArray", [None, []])[1]:
            if prop[0] in ("fn", "org") and prop[3]:
                return prop[3] if isinstance(prop[3], str) else " ".join(map(str, prop[3]))
    except (IndexError, TypeError):
        pass
    return None


def parse_rdap_ip(data: dict[str, Any], url: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {
        "range": f"{data.get('startAddress')} - {data.get('endAddress')}" if data.get("startAddress") else None,
        "cidr": [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in data.get("cidr0_cidrs", [])
                 if (c.get("v4prefix") or c.get("v6prefix")) and c.get("length") is not None],
        "netname": data.get("name"), "handle": data.get("handle"), "country": data.get("country"),
        "net_type": data.get("type"), "org": None, "abuse_email": None, "description": None,
    }
    for e in data.get("entities", []):
        roles = e.get("roles", [])
        if not out["org"] and ("registrant" in roles or "owner" in roles):
            out["org"] = _vcard_name(e) or e.get("handle")
        if "abuse" in roles:
            for prop in (e.get("vcardArray") or [None, []])[1]:
                if prop[0] == "email":
                    out["abuse_email"] = prop[3]
        for sub in e.get("entities", []):
            if "abuse" in sub.get("roles", []):
                for prop in (sub.get("vcardArray") or [None, []])[1]:
                    if prop[0] == "email" and not out["abuse_email"]:
                        out["abuse_email"] = prop[3]
    for r in data.get("remarks", []):
        desc = " ".join(r.get("description", [])).strip()
        if desc:
            out["description"] = desc[:300]
            break
    where = (url + " " + str(data.get("port43", ""))).lower()
    out["rir"] = next((label for key, label in RIRS.items() if key in where), None)
    return out


def provider_hint(*names: str | None) -> str | None:
    """Se o dono do bloco parece um fornecedor de alojamento/CDN/nuvem e não a própria organização."""
    text = " ".join(n for n in names if n).lower()
    return next((p for p in PROVIDERS if p in text), None)


async def _rdap(client: httpx.AsyncClient, ip: str, timeout: float) -> tuple[dict[str, Any] | None, str | None]:
    try:
        r = await client.get(RDAP_IP.format(ip=ip), timeout=timeout, follow_redirects=True,
                             headers={"Accept": "application/rdap+json, application/json"})
        if r.status_code != 200:
            return None, f"RDAP respondeu HTTP {r.status_code}"
        return parse_rdap_ip(r.json(), str(r.url)), None
    except (httpx.HTTPError, ValueError) as exc:
        return None, f"RDAP indisponível ({type(exc).__name__})"


async def _ripestat(client: httpx.AsyncClient, ip: str, timeout: float) -> tuple[dict[str, Any] | None, str | None]:
    try:
        r = await client.get(RIPESTAT_PREFIX, params={"resource": ip, "sourceapp": SOURCEAPP}, timeout=timeout,
                             follow_redirects=True)
        if r.status_code != 200:
            return None, f"RIPEstat respondeu HTTP {r.status_code}"
        d = r.json().get("data") or {}
        asns = [{"asn": a.get("asn"), "holder": a.get("holder")} for a in d.get("asns", [])]
        return {"announced": d.get("announced"), "announced_prefix": d.get("resource") if d.get("announced") else None,
                "asns": asns}, None
    except (httpx.HTTPError, ValueError) as exc:
        return None, f"RIPEstat indisponível ({type(exc).__name__})"


async def lookup_ip(client: httpx.AsyncClient, ip: str, ptr: list[str] | None = None,
                    timeout: float = 20.0) -> dict[str, Any]:
    entry: dict[str, Any] = {"ip": ip, "ptr": ptr or [], "public": is_public(ip)}
    if not entry["public"]:
        entry["note"] = "Endereço privado ou reservado: não aparece nas bases públicas."
        return entry
    (rdap, e1), (stat, e2) = await asyncio.gather(_rdap(client, ip, timeout), _ripestat(client, ip, timeout))
    entry.update(rdap or {})
    entry.update(stat or {})
    errors = [e for e in (e1, e2) if e]
    if errors:
        entry["errors"] = errors
    holders = [a.get("holder") for a in entry.get("asns", [])]
    hint = provider_hint(entry.get("org"), entry.get("netname"), entry.get("description"), *holders, *(ptr or []))
    if hint:
        entry["provider_hint"] = hint
    return entry


async def analyze_network(ips: list[str], client: httpx.AsyncClient, ptr: dict[str, list[str]] | None = None,
                          timeout: float = 20.0) -> dict[str, Any]:
    ptr = ptr or {}
    unique = list(dict.fromkeys(ips))[:MAX_IPS]
    entries = await asyncio.gather(*(lookup_ip(client, ip, ptr.get(ip), timeout) for ip in unique))
    ranges = sorted({c for e in entries for c in (e.get("cidr") or [])} |
                    {e["announced_prefix"] for e in entries if e.get("announced_prefix")})
    asns: dict[str, str] = {}
    for e in entries:
        for a in e.get("asns", []):
            if a.get("asn"):
                asns[f"AS{a['asn']}"] = a.get("holder") or ""
    result: dict[str, Any] = {"ips": list(entries), "ranges": ranges,
                              "asns": [{"asn": k, "holder": v} for k, v in asns.items()],
                              "skipped": [ip for ip in dict.fromkeys(ips)][MAX_IPS:]}
    providers = sorted({e["provider_hint"] for e in entries if e.get("provider_hint")})
    result["findings"] = []
    if providers:
        result["findings"].append({"severity": "baixa", "kind": "provider", "text": "Parte dos IPs pertence a um fornecedor externo "
                                   f"({', '.join(providers)}): o alojamento, a CDN ou a nuvem também fazem parte da superfície "
                                   "de ataque e dos contactos a envolver num incidente."})
    if unique and all(e.get("errors") and not e.get("range") and not e.get("asns") for e in entries if e.get("public")) \
            and any(e.get("public") for e in entries):
        result["error"] = "Não foi possível consultar o RDAP nem o RIPEstat (sem acesso à Internet?)."
    return result
