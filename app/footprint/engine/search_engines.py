"""Motores de pesquisa de dispositivos (aula 03, slides 13-15): Shodan, Censys, Netcraft, FOFA.

Estes serviços já analisaram a Internet inteira, por isso mostram portas, serviços e CVE de um IP sem a ferramenta
contactar o alvo. Sem conta nem chave só o Shodan tem uma API gratuita (InternetDB), que é consultada; para os
outros a aplicação gera as ligações prontas para abrir no browser.
"""
from __future__ import annotations

import asyncio
import base64
from typing import Any
from urllib.parse import quote

import httpx

from .network_info import is_public

INTERNETDB = "https://internetdb.shodan.io/{ip}"
MAX_IPS = 10
# Portas que, abertas para a Internet, merecem atenção (administração remota, partilhas, bases de dados).
RISKY = {21: "FTP", 23: "Telnet", 445: "SMB", 139: "NetBIOS", 3389: "RDP", 5900: "VNC", 1433: "SQL Server",
         3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB", 11211: "Memcached",
         2375: "Docker API", 5985: "WinRM", 161: "SNMP"}


async def internetdb(client: httpx.AsyncClient, ip: str, timeout: float = 15.0) -> dict[str, Any]:
    entry: dict[str, Any] = {"ip": ip}
    try:
        r = await client.get(INTERNETDB.format(ip=ip), timeout=timeout, follow_redirects=True)
        if r.status_code == 404:
            entry["not_found"] = True
            return entry
        if r.status_code != 200:
            entry["error"] = f"InternetDB respondeu HTTP {r.status_code}"
            return entry
        d = r.json()
        entry.update(ports=sorted(d.get("ports", [])), hostnames=d.get("hostnames", []), cpes=d.get("cpes", []),
                     tags=d.get("tags", []), vulns=sorted(d.get("vulns", [])))
    except (httpx.HTTPError, ValueError) as exc:
        entry["error"] = f"InternetDB indisponível ({type(exc).__name__})"
    return entry


def links(host: str, domain: str, ips: list[str]) -> dict[str, str]:
    """Pesquisas prontas nos motores que precisam de conta para a API (abrem no browser)."""
    fofa = base64.b64encode(f'domain="{domain}"'.encode()).decode()
    out = {
        "Netcraft: relatório do site": f"https://sitereport.netcraft.com/?url={quote('https://' + host, safe='')}",
        "Netcraft: subdomínios": f"https://searchdns.netcraft.com/?restriction=site+ends+with&host={quote(domain)}",
        "Shodan: pesquisa pelo domínio": f"https://www.shodan.io/search?query={quote('hostname:' + domain)}",
        "Censys: pesquisa pelo domínio": f"https://search.censys.io/search?resource=hosts&q={quote(domain)}",
        "FOFA: pesquisa pelo domínio": f"https://en.fofa.info/result?qbase64={quote(fofa)}",
        "DNSDumpster": "https://dnsdumpster.com/",
    }
    for ip in ips[:5]:
        out[f"Shodan: {ip}"] = f"https://www.shodan.io/host/{ip}"
        out[f"Censys: {ip}"] = f"https://search.censys.io/hosts/{ip}"
    return out


async def analyze_search_engines(host: str, domain: str, ips: list[str], client: httpx.AsyncClient,
                                 timeout: float = 15.0) -> dict[str, Any]:
    public = [ip for ip in dict.fromkeys(ips) if is_public(ip)][:MAX_IPS]
    hosts = list(await asyncio.gather(*(internetdb(client, ip, timeout) for ip in public)))
    findings: list[dict[str, str]] = []
    for h in hosts:
        risky = [f"{p} ({RISKY[p]})" for p in h.get("ports", []) if p in RISKY]
        if risky:
            findings.append({"severity": "media", "kind": "shodan_ports", "ip": h["ip"], "text": f"O Shodan vê em {h['ip']} serviços sensíveis abertos para a "
                             f"Internet: {', '.join(risky)}."})
        if h.get("vulns"):
            findings.append({"severity": "media", "kind": "shodan_cves", "ip": h["ip"], "text": f"O Shodan associa {len(h['vulns'])} CVE ao IP {h['ip']} "
                             f"(ex.: {', '.join(h['vulns'][:4])}). Qualquer pessoa vê isto sem tocar no servidor; "
                             "a correspondência é pela versão anunciada e pode ter falsos positivos."})
    result: dict[str, Any] = {"internetdb": hosts, "links": links(host, domain, public or ips), "findings": findings}
    if not public:
        result["note"] = "Nenhum IP público para consultar no Shodan."
    elif all(h.get("error") for h in hosts):
        result["error"] = "Não foi possível consultar o Shodan InternetDB (sem acesso à Internet?)."
    return result
