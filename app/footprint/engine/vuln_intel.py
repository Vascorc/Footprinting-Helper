"""Vulnerabilidades conhecidas (CVE) dos serviços encontrados no varrimento de portas, e a sua prioridade.

De onde vêm os CVE: do script NSE ``vulners`` do nmap (``nmap -sV --script vulners``), que cruza o produto e a
versão detetados com a base vulners.com e devolve, por CPE, os CVE e os exploits públicos conhecidos (Exploit-DB,
Packet Storm, Metasploit, GitHub...). A deteção é por versão: não confirma que a falha existe de facto (as
distribuições Linux corrigem muitas vezes sem mudar o número da versão), por isso cada CVE é um *candidato* a
validar, como pedem os slides (fase "Identificar e priorizar" + "validar com OSINT").

Para priorizar ("as mais fáceis de explorar primeiro") cada CVE é enriquecido com fontes gratuitas e abertas:
  - EPSS (FIRST.org): probabilidade de ser explorado nos próximos 30 dias. Sem chave; até 100 CVE por pedido.
  - CISA KEV: catálogo de CVE com exploração ativa confirmada, com a ação de correção exigida. Sem chave.
  - NVD (NIST): CVSS (vetor e subpontuação de "exploitability"), SSVC da CISA (exploração/automatizável) e as
    referências marcadas como "Exploit" e "Patch"/"Vendor Advisory". Sem chave: 5 pedidos por 30 s
    (por isso só os CVE mais graves são consultados); com chave gratuita (FOOTPRINT_NVD_API_KEY) 50 por 30 s.
  - cvedetails.com (opcional): a API exige um token de conta (sem token responde 401 "Authorization required");
    com FOOTPRINT_CVEDETAILS_TOKEN definido, acrescenta os indicadores de exploit/EPSS/KEV que a API devolver.
    Sem token, o relatório leva só a ligação para a página do CVE no cvedetails.

Isto é só informação para corrigir: a aplicação mostra ligações e referências, nunca corre exploits.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
from typing import Any, Callable

import httpx

from ..config import DATA_DIR, USER_AGENT
from .net import tls_verify

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVEDETAILS_URL = "https://www.cvedetails.com/api/v1/vulnerability/info"
CACHE_DIR = DATA_DIR / "cache"
KEV_CACHE = CACHE_DIR / "cisa_kev.json"
KEV_MAX_AGE = 24 * 3600

NVD_LIMIT_NO_KEY = 10       # CVE consultados na NVD sem chave (~6,5 s entre pedidos)
NVD_LIMIT_WITH_KEY = 60
CVEDETAILS_LIMIT = 25        # contas gratuitas têm uma quota diária pequena
MAX_CVES = 300

# Onde obter o token do cvedetails.com (mostrado nas Definições e no aviso ao arrancar).
CVEDETAILS_SITE_URL = "https://www.cvedetails.com/"
CVEDETAILS_DOCS_URL = "https://www.cvedetails.com/documentation/apis"
CVEDETAILS_INSTRUCTIONS = [
    "Abra cvedetails.com e crie uma conta gratuita (Sign up) ou inicie sessão (Log in).",
    "No menu da sua conta, abra a página dos tokens da API (\"API Tokens\"/\"API access\") e gere um token novo.",
    "Copie o token (só é mostrado uma vez), cole-o no campo abaixo e carregue em Guardar.",
    "As contas gratuitas têm uma quota diária pequena; a aplicação só consulta os CVE mais prioritários.",
]
# Aviso mostrado ao descarregar um relatório que tenha CVE (pode ser desligado pelo utilizador).
FALSE_POSITIVE_NOTICE = ("A correspondência dos CVE é feita pela versão que cada serviço anuncia, por isso pode haver "
                         "falsos positivos (por exemplo, distribuições Linux que corrigem a falha sem mudar o número "
                         "da versão). Valide cada CVE antes de agir.")
NOTICE_CVEDETAILS = "cvedetails_token"
NOTICE_FALSE_POSITIVES = "false_positives_download"


def has_vulns(result: dict[str, Any]) -> bool:
    """True se a análise (ou um varrimento de portas) tiver CVE: só aí faz sentido o aviso de falsos positivos."""
    targets = result.get("targets") if isinstance(result.get("targets"), list) else []
    scans = [t.get("ports") or {} for t in targets if isinstance(t, dict)] + [result]
    return any((s.get("vulns") or {}).get("vulns") for s in scans if isinstance(s, dict))

# Prioridades (1 = corrigir primeiro). A gravidade é a usada no resto da aplicação (alta/media/baixa).
PRIORITY = {
    1: {"label": "P1 — Imediata", "severity": "alta",
        "why": "explorada ativamente (CISA KEV), ou exploit público/EPSS muito alto com impacto crítico"},
    2: {"label": "P2 — Alta", "severity": "alta",
        "why": "exploit público, EPSS ≥ 10% ou crítica e fácil de explorar pela rede"},
    3: {"label": "P3 — Média", "severity": "media", "why": "CVSS ≥ 7 ou EPSS ≥ 1%"},
    4: {"label": "P4 — Baixa", "severity": "baixa", "why": "sem sinais de exploração e impacto moderado/baixo"},
}
PATCH_TAGS = ("Patch", "Vendor Advisory", "Mitigation", "Release Notes")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_EXPLOIT_TYPES = {"exploitdb": "Exploit-DB", "packetstorm": "Packet Storm", "metasploit": "Metasploit",
                  "githubexploit": "GitHub", "zdt": "0day.today", "seebug": "Seebug", "exploitpack": "Exploit Pack",
                  "dsquare": "D2 Elliot", "saint": "SAINT", "canvas": "Immunity Canvas"}


# ─────────────────────────── recolha a partir do varrimento ───────────────────────────
def collect(scan: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Devolve ({CVE: dados}, [serviços com exploits públicos]) a partir das saídas do vulners."""
    cves: dict[str, dict[str, Any]] = {}
    services: list[dict[str, Any]] = []
    for h in scan.get("hosts", []):
        for p in h.get("ports", []):
            entries = p.get("vulners") or []
            if p.get("state") != "open" or not entries:
                continue
            svc = {"ip": h["ip"], "port": p["port"], "protocol": p.get("protocol", "tcp"),
                   "service": p.get("service"), "product": " ".join(x for x in (p.get("product"), p.get("version")) if x),
                   "cpe": sorted({e.get("cpe") for e in entries if e.get("cpe")})}
            exploits = [e for e in entries if e.get("is_exploit") or e.get("type") in _EXPLOIT_TYPES]
            if exploits:
                services.append({**svc, "exploits": [
                    {"id": e["id"], "source": _EXPLOIT_TYPES.get(e.get("type"), e.get("type") or "vulners"),
                     "cvss": e.get("cvss"), "url": e["url"]} for e in exploits[:25]],
                    "exploits_total": len(exploits)})
            for e in entries:
                vid = e["id"].upper()
                if not _CVE_RE.match(vid):
                    continue
                cur = cves.setdefault(vid, {"cve": vid, "cvss": e.get("cvss"), "affected": [],
                                            "vulners_url": e.get("url"), "vulners_exploit": False})
                if e.get("is_exploit"):
                    cur["vulners_exploit"] = True
                if e.get("cvss") is not None and (cur["cvss"] is None or e["cvss"] > cur["cvss"]):
                    cur["cvss"] = e["cvss"]
                where = f"{svc['ip']}:{svc['port']}/{svc['protocol']} {svc['product'] or svc['service'] or ''}".strip()
                if where not in cur["affected"]:
                    cur["affected"].append(where)
    if len(cves) > MAX_CVES:
        keep = sorted(cves.values(), key=lambda c: -(c["cvss"] or 0))[:MAX_CVES]
        cves = {c["cve"]: c for c in keep}
    return cves, services


# ─────────────────────────── fontes ───────────────────────────
async def fetch_epss(client: httpx.AsyncClient, cve_ids: list[str]) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for i in range(0, len(cve_ids), 100):
        r = await client.get(EPSS_URL, params={"cve": ",".join(cve_ids[i:i + 100])})
        r.raise_for_status()
        for row in r.json().get("data", []):
            out[row["cve"].upper()] = {"epss": float(row.get("epss") or 0), "percentile": float(row.get("percentile") or 0),
                                       "date": row.get("date")}
    return out


async def fetch_kev(client: httpx.AsyncClient) -> dict[str, dict[str, Any]]:
    """Catálogo CISA KEV, com cache local de 24 h (o ficheiro tem ~2 MB)."""
    data = None
    if KEV_CACHE.exists() and time.time() - KEV_CACHE.stat().st_mtime < KEV_MAX_AGE:
        try:
            data = json.loads(KEV_CACHE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = None
    if data is None:
        try:
            r = await client.get(KEV_URL)
            r.raise_for_status()
            data = r.json()
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            KEV_CACHE.write_text(json.dumps(data), encoding="utf-8")
        except Exception:
            if KEV_CACHE.exists():  # sem rede: usa a cópia antiga, se houver
                data = json.loads(KEV_CACHE.read_text(encoding="utf-8"))
            else:
                raise
    return {v["cveID"].upper(): v for v in data.get("vulnerabilities", []) if v.get("cveID")}


def parse_nvd(cve: dict[str, Any]) -> dict[str, Any]:
    metrics = cve.get("metrics") or {}
    out: dict[str, Any] = {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key) or []
        if not items:
            continue
        m = next((x for x in items if x.get("type") == "Primary"), items[0])
        data = m.get("cvssData", {})
        out.setdefault("cvss", data.get("baseScore"))
        out.setdefault("cvss_version", data.get("version"))
        out.setdefault("vector", data.get("vectorString"))
        if "exploitabilityScore" in m and "exploitability" not in out:
            out["exploitability"] = m["exploitabilityScore"]
            out["exploitability_max"] = 10.0 if key == "cvssMetricV2" else 3.9
        if data.get("attackVector") and "attack_vector" not in out:
            out.update(attack_vector=data.get("attackVector"), attack_complexity=data.get("attackComplexity"),
                       privileges=data.get("privilegesRequired"), user_interaction=data.get("userInteraction"))
    for s in metrics.get("ssvcV203") or []:
        opts = {k: v for o in (s.get("ssvcData") or {}).get("options", []) for k, v in o.items()}
        out["ssvc"] = {"exploitation": opts.get("exploitation"), "automatable": opts.get("automatable"),
                       "technical_impact": opts.get("technicalImpact")}
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    out["description"] = desc[:400]
    out["cwe"] = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                         if d.get("value", "").startswith("CWE-")})
    refs = cve.get("references") or []
    out["exploit_refs"] = [r["url"] for r in refs if "Exploit" in (r.get("tags") or [])][:10]
    out["patch_refs"] = [r["url"] for r in refs if any(t in (r.get("tags") or []) for t in PATCH_TAGS)][:10]
    if cve.get("cisaRequiredAction"):
        out["cisa_action"] = cve["cisaRequiredAction"]
    return out


async def fetch_nvd(client: httpx.AsyncClient, cve_id: str, api_key: str = "") -> dict[str, Any] | None:
    headers = {"apiKey": api_key} if api_key else {}
    for attempt in range(3):
        r = await client.get(NVD_URL, params={"cveId": cve_id}, headers=headers)
        if r.status_code in (403, 429, 503):  # limite de pedidos: espera e tenta de novo
            await asyncio.sleep(6 * (attempt + 1))
            continue
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities") or []
        return parse_nvd(vulns[0]["cve"]) if vulns else None
    return None


async def fetch_cvedetails(client: httpx.AsyncClient, cve_id: str, token: str) -> dict[str, Any] | None:
    """API do cvedetails.com (precisa de token). Os nomes dos campos não estão garantidos, por isso guardamos
    os que tratam de exploit/EPSS/KEV/CVSS e interpretamos de forma tolerante."""
    r = await client.get(CVEDETAILS_URL, params={"cveId": cve_id},
                         headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    if r.status_code in (401, 403):
        raise PermissionError("token do cvedetails recusado")
    if r.status_code == 429:
        raise PermissionError("quota diária do cvedetails esgotada")
    r.raise_for_status()
    body = r.json()
    data = body.get("results", body) if isinstance(body, dict) else {}
    if isinstance(data, list):
        data = data[0] if data else {}
    keep = {k: v for k, v in data.items()
            if re.search(r"exploit|epss|kev|cvss|score|ransom", k, re.I) and not isinstance(v, (dict, list))}
    exploit = any(bool(v) and v not in ("0", 0) for k, v in keep.items() if re.search(r"exploit(s)?(exist|count|ed)?$|exploitExists", k, re.I))
    return {"fields": keep, "exploit": exploit}


# ─────────────────────────── priorização ───────────────────────────
def ease_of_exploitation(v: dict[str, Any]) -> str:
    """'fácil' / 'moderada' / 'difícil' / '?' a partir do CVSS (vetor e exploitability) e do SSVC."""
    if v.get("attack_vector"):
        easy = (v["attack_vector"] == "NETWORK" and v.get("attack_complexity") == "LOW"
                and v.get("privileges") == "NONE" and v.get("user_interaction") == "NONE")
        if easy:
            return "fácil"
    if (v.get("ssvc") or {}).get("automatable") == "yes":
        return "fácil"
    if v.get("exploitability") is not None:
        ratio = v["exploitability"] / (v.get("exploitability_max") or 3.9)
        return "fácil" if ratio >= 0.9 else "moderada" if ratio >= 0.5 else "difícil"
    if v.get("vector"):
        vec = v["vector"]
        if "AV:N" in vec and ("AC:L" in vec) and ("PR:N" in vec or "Au:N" in vec) and "UI:R" not in vec and "UI:A" not in vec:
            return "fácil"
        return "moderada"
    return "?"


def prioritize(v: dict[str, Any]) -> dict[str, Any]:
    cvss = v.get("cvss") or 0.0
    epss = (v.get("epss") or {}).get("epss", 0.0)
    kev = bool(v.get("kev"))
    ssvc_exp = (v.get("ssvc") or {}).get("exploitation")
    exploit = bool(v.get("vulners_exploit") or v.get("exploit_refs") or (v.get("cvedetails") or {}).get("exploit")
                   or ssvc_exp in ("poc", "active") or kev)
    ease = ease_of_exploitation(v)
    reasons = []
    if kev:
        reasons.append("na lista CISA KEV (explorada ativamente)")
    if ssvc_exp == "active" and not kev:
        reasons.append("SSVC: exploração ativa")
    if exploit and not kev:
        reasons.append("exploit/prova de conceito público")
    if epss >= 0.01:
        reasons.append(f"EPSS {epss:.1%}")
    if cvss:
        reasons.append(f"CVSS {cvss:g}")
    if ease == "fácil":
        reasons.append("fácil de explorar (rede, sem autenticação nem interação)")

    if kev or ssvc_exp == "active" or (exploit and cvss >= 9) or epss >= 0.5:
        level = 1
    elif exploit or epss >= 0.1 or (cvss >= 9 and ease == "fácil"):
        level = 2
    elif cvss >= 7 or epss >= 0.01:
        level = 3
    else:
        level = 4
    # Risco na mesma escala do CVSS (0 a 10): parte do CVSS base e sobe/desce com os sinais de exploração.
    base = cvss if cvss else 5.0
    ease_adj = {"fácil": 0.5, "moderada": 0.0, "difícil": -0.5, "?": 0.0}[ease]
    score = round(max(0.0, min(10.0, base + epss * 2 + (1.5 if kev else 0) + (1.0 if exploit else 0) + ease_adj)), 1)
    return {"priority": level, "priority_label": PRIORITY[level]["label"], "severity": PRIORITY[level]["severity"],
            "risk_score": score, "exploit_public": exploit, "ease": ease, "reasons": reasons}


def links_for(cve_id: str) -> dict[str, str]:
    num = cve_id.upper().removeprefix("CVE-")
    return {"nvd": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "cvedetails": f"https://www.cvedetails.com/cve/{cve_id}/",
            "vulners": f"https://vulners.com/cve/{cve_id}",
            "euvd": f"https://euvd.enisa.europa.eu/search?text={cve_id}",
            "exploitdb_search": f"https://www.exploit-db.com/search?cve={num}"}


def mitigation_for(v: dict[str, Any]) -> str:
    """Recomendação concreta e curta para este CVE (o plano de remediação usa-a por ordem de prioridade)."""
    where = ", ".join(v.get("affected", [])[:3])
    parts = []
    if v.get("kev"):
        k = v["kev"]
        parts.append(f"CISA: {k.get('requiredAction', 'aplicar as correções do fabricante')}"
                     + (f" (prazo federal EUA: {k['dueDate']})" if k.get("dueDate") else ""))
    if v.get("patch_refs"):
        parts.append("Aplicar a correção/atualização do fabricante (ver ligações de correção)")
    else:
        parts.append("Atualizar o componente para uma versão sem este CVE (confirmar no aviso do fabricante)")
    if v.get("priority", 4) <= 2:
        parts.append("até corrigir: restringir o acesso ao serviço (firewall/VPN), ativar regras IPS/WAF para este CVE "
                     "e vigiar os registos no SIEM")
    parts.append("depois de corrigir, voltar a analisar para verificar")
    return f"{where}: " + "; ".join(parts) + "." if where else "; ".join(parts) + "."


# ─────────────────────────── ponto de entrada ───────────────────────────
def _settings() -> dict[str, Any]:
    try:
        from ..storage import load_settings
        s = load_settings().get("vuln_intel", {}) or {}
    except Exception:
        s = {}
    return {"nvd_api_key": os.environ.get("FOOTPRINT_NVD_API_KEY") or s.get("nvd_api_key", ""),
            "cvedetails_token": os.environ.get("FOOTPRINT_CVEDETAILS_TOKEN") or s.get("cvedetails_token", ""),
            "nvd_limit": int(s.get("nvd_limit") or 0)}


async def analyze(scan: dict[str, Any], progress: Callable[[str], None] | None = None,
                  settings: dict[str, Any] | None = None, client: httpx.AsyncClient | None = None) -> dict[str, Any] | None:
    """Junta os CVE do vulners, enriquece-os (EPSS, KEV, NVD, cvedetails) e ordena-os por prioridade.

    Devolve None quando o varrimento não trouxe resultados do vulners. Falhas de rede numa fonte não
    impedem as outras: ficam em "warnings" e a prioridade usa o que houver.
    """
    cves, services = collect(scan)
    if not cves and not services:
        return None
    say = progress or (lambda _m: None)
    cfg = {**_settings(), **(settings or {})}
    warnings: list[str] = []
    sources: dict[str, str] = {"vulners": f"{len(cves)} CVE em {len({a for c in cves.values() for a in c['affected']})} serviço(s)"}
    own_client = client is None
    client = client or httpx.AsyncClient(timeout=30, headers={"User-Agent": USER_AGENT}, follow_redirects=True,
                                         verify=tls_verify())
    try:
        ids = sorted(cves)
        if ids:
            say(f"vulns: EPSS para {len(ids)} CVE")
            try:
                epss = await fetch_epss(client, ids)
                for cid, e in epss.items():
                    if cid in cves:
                        cves[cid]["epss"] = e
                sources["epss"] = f"{len(epss)} CVE com pontuação EPSS"
            except Exception as exc:
                warnings.append(f"EPSS (FIRST.org) indisponível: {type(exc).__name__}: {exc}")
            say("vulns: catálogo CISA KEV")
            try:
                kev = await fetch_kev(client)
                hits = 0
                for cid in ids:
                    if cid in kev:
                        k = kev[cid]
                        cves[cid]["kev"] = {x: k.get(x) for x in ("dateAdded", "dueDate", "requiredAction",
                                                                   "knownRansomwareCampaignUse", "vulnerabilityName")}
                        hits += 1
                sources["kev"] = f"{hits} CVE na lista de exploração ativa"
            except Exception as exc:
                warnings.append(f"CISA KEV indisponível: {type(exc).__name__}: {exc}")

            # A NVD tem limite de pedidos: consultar primeiro os candidatos mais perigosos.
            pre = sorted(cves.values(), key=lambda c: (-bool(c.get("kev")), -(c.get("epss") or {}).get("epss", 0),
                                                       -(c.get("cvss") or 0)))
            limit = cfg.get("nvd_limit") or (NVD_LIMIT_WITH_KEY if cfg.get("nvd_api_key") else NVD_LIMIT_NO_KEY)
            pause = 0.7 if cfg.get("nvd_api_key") else 6.5
            done = 0
            for i, c in enumerate(pre[:limit]):
                say(f"vulns: NVD {i + 1}/{min(limit, len(pre))} ({c['cve']})")
                try:
                    info = await fetch_nvd(client, c["cve"], cfg.get("nvd_api_key", ""))
                    if info:
                        nvd_cvss = info.pop("cvss", None)
                        c.update(info)
                        if nvd_cvss is not None:
                            c["cvss_nvd"] = nvd_cvss
                            c["cvss"] = nvd_cvss
                        done += 1
                except Exception as exc:
                    warnings.append(f"NVD falhou para {c['cve']}: {type(exc).__name__}")
                if i + 1 < min(limit, len(pre)):
                    await asyncio.sleep(pause)
            sources["nvd"] = f"{done} CVE detalhados" + ("" if len(pre) <= limit else
                                                         f" (os {limit} mais prioritários; defina FOOTPRINT_NVD_API_KEY para mais)")

            if cfg.get("cvedetails_token"):
                n = 0
                for c in pre[:CVEDETAILS_LIMIT]:
                    try:
                        info = await fetch_cvedetails(client, c["cve"], cfg["cvedetails_token"])
                        if info:
                            c["cvedetails"] = info
                            n += 1
                    except PermissionError as exc:
                        warnings.append(f"cvedetails.com: {exc}.")
                        break
                    except Exception as exc:
                        warnings.append(f"cvedetails.com falhou para {c['cve']}: {type(exc).__name__}")
                sources["cvedetails"] = f"{n} CVE com dados da API"
            else:
                sources["cvedetails"] = "só ligações (a API exige token: defina FOOTPRINT_CVEDETAILS_TOKEN)"
    finally:
        if own_client:
            await client.aclose()

    vulns = []
    for c in cves.values():
        c.update(prioritize(c))
        c["links"] = links_for(c["cve"])
        c["mitigation"] = mitigation_for(c)
        vulns.append(c)
    # Dentro da mesma prioridade: exploração ativa confirmada (KEV) primeiro, depois a pontuação de risco.
    vulns.sort(key=lambda c: (c["priority"], not c.get("kev"), -c["risk_score"], c["cve"]))
    counts = {lvl: sum(1 for v in vulns if v["priority"] == lvl) for lvl in PRIORITY}
    from .. import cmdlog
    lines = [f"{v['priority_label']:<16} {v['cve']:<18} risco {v['risk_score']:<4g} CVSS {v.get('cvss') if v.get('cvss') is not None else '-':<5} "
             f"EPSS {(v.get('epss') or {}).get('epss', 0):.1%}  {'KEV ' if v.get('kev') else ''}{'EXPLOIT ' if v.get('exploit_public') else ''}"
             f"{v['ease']:<9} {'; '.join(v.get('affected', []))}\n    {v['links']['nvd']}"
             + "".join(f"\n    correção: {u}" for u in v.get("patch_refs", [])[:3])
             + "".join(f"\n    exploit/PoC: {u}" for u in v.get("exploit_refs", [])[:3]) for v in vulns]
    for svc in services:
        lines.append(f"\n{svc['ip']}:{svc['port']} {svc['product']}: {svc['exploits_total']} exploits públicos")
        lines += [f"    {e['source']} {e['id']}: {e['url']}" for e in svc["exploits"]]
    output_file = cmdlog.write("vuln-lookup", "vulners+epss+kev+nvd", ",".join(sorted({a.split(':')[0] for c in cves.values()
                                                                                   for a in c['affected']})) or "alvos",
                               "nmap -sV --script vulners (+ consultas EPSS, CISA KEV, NVD, cvedetails)", "\n".join(lines),
                               {"Fontes": cmdlog.as_text(sources), "Avisos": "\n".join(warnings)},
                               description=f"Pesquisa de vulnerabilidades: juntou os {len(vulns)} CVE que o script vulners "
                                           "associou às versões dos serviços e enriqueceu-os com EPSS, CISA KEV e NVD (e "
                                           "cvedetails, com token). Ordenou-os por prioridade e risco, com links de exploits e correções.")
    return {"output_file": output_file,"vulns": vulns, "exploit_services": services, "counts": counts, "sources": sources, "warnings": warnings,
            "note": "Correspondência feita pela versão anunciada pelo serviço: pode haver falsos positivos (ex.: "
                    "correções aplicadas pela distribuição sem mudar a versão). Validar cada CVE antes de agir."}
