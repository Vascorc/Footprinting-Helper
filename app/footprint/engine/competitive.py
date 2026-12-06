"""Informação competitiva (aula 03, slides 39-40): quando começou a atividade, como evoluiu, quem a lidera e onde está.

Recolha automática, sem conta nem chave:
  * Wikidata (a base de dados por trás da Wikipédia): procura a entidade cujo site oficial é o domínio e traz a data
    de fundação, fundadores, CEO/presidente, sede, país, setor, número de trabalhadores, forma jurídica e empresa-mãe;
  * Wayback Machine (archive.org): primeira e última vez que o site foi arquivado e quantos anos de histórico existem.
O resto (relatórios de contas, notícias, reputação, ofertas de emprego, tráfego) não tem API gratuita: a aplicação
gera as pesquisas prontas para abrir no browser, e o quadro "quando / como / quem / onde" junta o que foi encontrado.
"""
from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any
from urllib.parse import quote, quote_plus

import httpx

from .whois_lookup import PRIVACY_WORDS

WIKIDATA_SPARQL = "https://query.wikidata.org/sparql"
WAYBACK_CDX = "https://web.archive.org/cdx/search/cdx"
# A Wikimedia recusa (HTTP 403) clientes sem User-Agent identificável com contacto: https://w.wiki/4wJS
WIKIDATA_UA = "FootprintingHelper/1.0 (https://github.com/Vascorc/Footprinting-Helper; educational OSINT) httpx"

SPARQL = """
SELECT ?item ?itemLabel ?itemDescription ?inception ?employees ?website
  (GROUP_CONCAT(DISTINCT ?founderLabel; separator="; ") AS ?founders)
  (GROUP_CONCAT(DISTINCT ?ceoLabel; separator="; ") AS ?ceos)
  (GROUP_CONCAT(DISTINCT ?chairLabel; separator="; ") AS ?chairs)
  (GROUP_CONCAT(DISTINCT ?hqLabel; separator="; ") AS ?hqs)
  (GROUP_CONCAT(DISTINCT ?countryLabel; separator="; ") AS ?countries)
  (GROUP_CONCAT(DISTINCT ?industryLabel; separator="; ") AS ?industries)
  (GROUP_CONCAT(DISTINCT ?legalLabel; separator="; ") AS ?legal)
  (GROUP_CONCAT(DISTINCT ?parentLabel; separator="; ") AS ?parents)
  (SAMPLE(?ptwiki) AS ?pt) (SAMPLE(?enwiki) AS ?en)
WHERE {
  VALUES ?website { %WEBSITES% }
  ?item wdt:P856 ?website .
  OPTIONAL { ?item wdt:P571 ?inception . }
  OPTIONAL { ?item wdt:P1128 ?employees . }
  OPTIONAL { ?item wdt:P112 ?founder . }
  OPTIONAL { ?item wdt:P169 ?ceo . }
  OPTIONAL { ?item wdt:P488 ?chair . }
  OPTIONAL { ?item wdt:P159 ?hq . }
  OPTIONAL { ?item wdt:P17 ?country . }
  OPTIONAL { ?item wdt:P452 ?industry . }
  OPTIONAL { ?item wdt:P1454 ?legal . }
  OPTIONAL { ?item wdt:P749 ?parent . }
  OPTIONAL { ?ptwiki schema:about ?item ; schema:isPartOf <https://pt.wikipedia.org/> . }
  OPTIONAL { ?enwiki schema:about ?item ; schema:isPartOf <https://en.wikipedia.org/> . }
  # Uma etiqueta por entidade: em português se existir, senão em inglês (sem repetir "Lisboa" e "Lisbon").
  SERVICE wikibase:label {
    bd:serviceParam wikibase:language "pt,en".
    ?item rdfs:label ?itemLabel . ?item schema:description ?itemDescription .
    ?founder rdfs:label ?founderLabel .
    ?ceo rdfs:label ?ceoLabel .
    ?chair rdfs:label ?chairLabel .
    ?hq rdfs:label ?hqLabel .
    ?country rdfs:label ?countryLabel .
    ?industry rdfs:label ?industryLabel .
    ?legal rdfs:label ?legalLabel .
    ?parent rdfs:label ?parentLabel .
  }
}
GROUP BY ?item ?itemLabel ?itemDescription ?inception ?employees ?website
LIMIT 10
"""


def website_variants(domain: str) -> list[str]:
    return [f"<{scheme}://{www}{domain}{slash}>" for scheme in ("https", "http") for www in ("", "www.")
            for slash in ("", "/")]


def _split(value: str | None) -> list[str]:
    return [v for v in dict.fromkeys((value or "").split("; ")) if v]


async def wikidata(client: httpx.AsyncClient, domain: str, timeout: float = 25.0) -> dict[str, Any]:
    query = SPARQL.replace("%WEBSITES%", " ".join(website_variants(domain)))
    try:
        r = await client.get(WIKIDATA_SPARQL, params={"query": query, "format": "json"}, timeout=timeout,
                             headers={"Accept": "application/sparql-results+json", "User-Agent": WIKIDATA_UA},
                             follow_redirects=True)
        if r.status_code != 200:
            return {"error": f"Wikidata respondeu HTTP {r.status_code}"}
        rows = r.json().get("results", {}).get("bindings", [])
    except (httpx.HTTPError, ValueError) as exc:
        return {"error": f"Wikidata indisponível ({type(exc).__name__})"}
    if not rows:
        return {"found": False}
    v = {k: x.get("value") for k, x in rows[0].items()}
    inception = (v.get("inception") or "")[:10] or None
    employees = v.get("employees")
    try:
        employees = f"{int(float(employees)):,}".replace(",", " ") if employees else None
    except ValueError:
        pass
    return {
        "found": True, "id": (v.get("item") or "").rsplit("/", 1)[-1], "url": v.get("item"),
        "name": v.get("itemLabel"), "description": v.get("itemDescription"), "inception": inception,
        "founders": _split(v.get("founders")), "ceo": _split(v.get("ceos")), "chair": _split(v.get("chairs")),
        "headquarters": _split(v.get("hqs")), "country": _split(v.get("countries")),
        "industry": _split(v.get("industries")), "legal_form": _split(v.get("legal")),
        "parent": _split(v.get("parents")), "employees": employees,
        "wikipedia": v.get("pt") or v.get("en"), "matches": len(rows),
    }


async def wayback(client: httpx.AsyncClient, domain: str, timeout: float = 25.0) -> dict[str, Any]:
    """Primeira e última captura do site na Wayback Machine."""
    async def one(limit: int) -> str | None:
        params: dict[str, Any] = {"url": domain, "output": "json", "fl": "timestamp", "limit": limit}
        if limit < 0:
            params["fastLatest"] = "true"     # a última captura sem percorrer o índice todo
        r = await client.get(WAYBACK_CDX, params=params, timeout=timeout, follow_redirects=True)
        if r.status_code != 200:
            raise httpx.HTTPStatusError(f"HTTP {r.status_code}", request=r.request, response=r)
        rows = r.json() if r.text.strip() else []
        return rows[1][0] if len(rows) > 1 else None
    try:
        first, last = await asyncio.gather(one(1), one(-1))
    except (httpx.HTTPError, ValueError, IndexError) as exc:
        return {"error": f"Wayback Machine indisponível ({type(exc).__name__})"}
    fmt = lambda ts: datetime.strptime(ts[:8], "%Y%m%d").strftime("%Y-%m-%d") if ts else None  # noqa: E731
    out = {"first_capture": fmt(first), "last_capture": fmt(last),
           "first_url": f"https://web.archive.org/web/{first}/{domain}" if first else None,
           "calendar": f"https://web.archive.org/web/*/{domain}"}
    if first and last:
        out["years"] = int(last[:4]) - int(first[:4])
    return out


def search_links(name: str, domain: str) -> dict[str, dict[str, str]]:
    """Pesquisas manuais agrupadas pelas perguntas do slide 39-40 (sem API gratuita)."""
    q = lambda text: "https://www.google.com/search?q=" + quote_plus(text)  # noqa: E731
    n = f'"{name}"'
    return {
        "Empresa e registo (quem, onde, quando)": {
            "Racius (NIF, CAE, morada, gerência)": q(f"site:racius.com {n}"),
            "eInforma (dados financeiros)": q(f"site:einforma.pt {n}"),
            "Portal da Justiça (atos societários)": "https://publicacoes.mj.pt/pesquisa.aspx",
            "LinkedIn da empresa": "https://www.linkedin.com/search/results/companies/?keywords=" + quote(name),
            "Google Maps (localizações)": "https://www.google.com/maps/search/" + quote(name),
        },
        "Finanças, planos e projetos": {
            "Relatórios e contas (PDF)": q(f"{n} \"relatório e contas\" filetype:pdf"),
            "Relatórios no próprio site": q(f"site:{domain} (relatório OR contas OR plano OR estratégia) filetype:pdf"),
            "Projetos e financiamento (Portugal 2030/PRR)": q(f"{n} (PRR OR \"Portugal 2030\" OR \"Portugal 2020\" OR projeto)"),
        },
        "Notícias e reputação online": {
            "Google Notícias": "https://news.google.com/search?q=" + quote(name) + "&hl=pt-PT&gl=PT&ceid=PT:pt-150",
            "Reviews (Trustpilot)": f"https://www.trustpilot.com/review/{domain}",
            "Reclamações (Portal da Queixa)": q(f"site:portaldaqueixa.com {n}"),
            "Opiniões de trabalhadores (Glassdoor)": q(f"site:glassdoor.com {n}"),
        },
        "Tráfego e presença na web": {
            "SimilarWeb (tráfego do site)": f"https://www.similarweb.com/website/{domain}/",
            "Histórico do site (Wayback Machine)": f"https://web.archive.org/web/*/{domain}",
            "Ofertas de emprego (tecnologias que usam)": q(f"{n} (emprego OR vaga OR recrutamento OR careers)"),
        },
    }


def _guess_name(domain: str, whois: dict[str, Any] | None, wd: dict[str, Any]) -> str:
    if wd.get("found") and wd.get("name"):
        return wd["name"]
    reg = (whois or {}).get("registrant") or {}
    for key in ("org", "name"):
        value = (reg.get(key) or "").strip()
        if value and not (whois or {}).get("privacy") and not any(w in value.lower() for w in PRIVACY_WORDS):
            return value
    return domain.split(".")[0]


def summary_table(name: str, whois: dict[str, Any] | None, wd: dict[str, Any], wb: dict[str, Any]) -> dict[str, list[str]]:
    """Quadro do slide 39: quando iniciou, como se desenvolveu, quem lidera, onde está/esteve."""
    whois = whois or {}
    when, how, who, where = [], [], [], []
    if wd.get("inception"):
        when.append(f"Fundada em {wd['inception']} (Wikidata)")
    if whois.get("created"):
        when.append(f"Domínio registado em {whois['created']} (WHOIS)")
    if wb.get("first_capture"):
        when.append(f"Site arquivado pela primeira vez em {wb['first_capture']} (Wayback Machine)")
    if wd.get("description"):
        how.append(wd["description"])
    if wd.get("industry"):
        how.append("Setor: " + ", ".join(wd["industry"]))
    if wd.get("legal_form"):
        how.append("Forma jurídica: " + ", ".join(wd["legal_form"]))
    if wd.get("employees"):
        how.append(f"Trabalhadores: {wd['employees']}")
    if wd.get("parent"):
        how.append("Pertence a: " + ", ".join(wd["parent"]))
    if wb.get("years") is not None and wb.get("first_capture"):
        how.append(f"{wb['years']} anos de histórico do site arquivado ({wb['first_capture']} a {wb.get('last_capture')})")
    if wd.get("ceo"):
        who.append("CEO: " + ", ".join(wd["ceo"]))
    if wd.get("chair"):
        who.append("Presidente: " + ", ".join(wd["chair"]))
    if wd.get("founders"):
        who.append("Fundadores: " + ", ".join(wd["founders"]))
    reg = whois.get("registrant") or {}
    if reg.get("name") or reg.get("org"):
        who.append("Titular do domínio: " + " / ".join(v for v in (reg.get("org"), reg.get("name")) if v))
    if wd.get("headquarters"):
        where.append("Sede: " + ", ".join(wd["headquarters"]))
    if wd.get("country"):
        where.append("País: " + ", ".join(wd["country"]))
    if reg.get("address") or reg.get("country"):
        where.append("Morada no WHOIS: " + ", ".join(v for v in (reg.get("address"), reg.get("country")) if v))
    return {"Quando": when, "Como": how, "Quem": who, "Onde": where, "_name": [name]}


async def analyze_competitive(domain: str, client: httpx.AsyncClient, whois: dict[str, Any] | None = None,
                              timeout: float = 25.0) -> dict[str, Any]:
    wd, wb = await asyncio.gather(wikidata(client, domain, timeout), wayback(client, domain, timeout))
    name = _guess_name(domain, whois, wd)
    table = summary_table(name, whois, wd, wb)
    table.pop("_name", None)
    result: dict[str, Any] = {"name": name, "wikidata": wd, "wayback": wb, "table": table,
                              "links": search_links(name, domain)}
    if wd.get("error") and wb.get("error"):
        result["error"] = "Não foi possível consultar a Wikidata nem a Wayback Machine (sem acesso à Internet?)."
    return result
