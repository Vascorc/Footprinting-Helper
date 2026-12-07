"""Importar os resultados do Nessus e do OpenVAS (aula 06: "Ferramentas de análise de vulnerabilidades").

O Nessus Essentials e o OpenVAS/GVM correm à parte (no Kali, como nos guias de instalação da cadeira). Aqui só se
lê o relatório que exportam e se junta à análise de IP da aplicação, para que o relatório final tenha numa só
tabela o que o nmap, o Nessus e o OpenVAS encontraram, com a prioridade (CVSS, EPSS, CISA KEV) e a correção.

Formatos aceites:
  - Nessus: ficheiro ``.nessus`` (exportar o scan em "Nessus" / NessusClientData_v2).
  - OpenVAS/GVM: relatório em XML (Report → Download → formato "XML").
Nada disto contacta o alvo: é só leitura de ficheiros.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
SEVERITY_FROM_NESSUS = {"4": "critica", "3": "alta", "2": "media", "1": "baixa", "0": "info"}
# Na aplicação a gravidade tem 3 níveis (alta/media/baixa); "crítica" conta como alta e "info" como baixa.
APP_SEVERITY = {"critica": "alta", "alta": "alta", "media": "media", "baixa": "baixa", "info": "baixa"}
SEVERITY_LABEL = {"critica": "Crítica", "alta": "Alta", "media": "Média", "baixa": "Baixa", "info": "Informativa"}


class ImportErrorFormat(Exception):
    """O ficheiro não é um relatório do Nessus nem do OpenVAS que se consiga ler."""


def _severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "info"
    return "critica" if score >= 9 else "alta" if score >= 7 else "media" if score >= 4 else "baixa" if score > 0 else "info"


def _float(v: Any) -> float | None:
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return None


def _text(el: ET.Element | None, path: str) -> str:
    if el is None:
        return ""
    found = el.find(path)
    return (found.text or "").strip() if found is not None and found.text else ""


def detect_format(path: Path) -> str:
    head = path.read_bytes()[:4000].decode("utf-8", "ignore")
    if "NessusClientData" in head:
        return "nessus"
    if "<report" in head or "<get_reports_response" in head or "<results" in head:
        return "openvas"
    raise ImportErrorFormat("Formato não reconhecido: use o .nessus exportado do Nessus ou o XML do OpenVAS/GVM.")


def parse_nessus(path: Path) -> list[dict[str, Any]]:
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise ImportErrorFormat(f"O ficheiro .nessus não é XML válido: {exc}") from exc
    items: list[dict[str, Any]] = []
    for host in root.iter("ReportHost"):
        props = {t.get("name"): (t.text or "").strip() for t in host.findall("HostProperties/tag")}
        ip = props.get("host-ip") or host.get("name") or "?"
        for it in host.findall("ReportItem"):
            cvss = _float(_text(it, "cvss3_base_score")) or _float(_text(it, "cvss_base_score"))
            sev = SEVERITY_FROM_NESSUS.get(it.get("severity", "0"), "info")
            cves = sorted({(c.text or "").strip().upper() for c in it.findall("cve") if c.text})
            items.append({
                "source": "Nessus", "ip": ip, "hostname": props.get("host-fqdn") or props.get("netbios-name") or "",
                "os": props.get("operating-system", ""), "port": int(it.get("port") or 0),
                "protocol": it.get("protocol") or "tcp", "service": it.get("svc_name") or "",
                "name": it.get("pluginName") or "", "plugin_id": it.get("pluginID") or "",
                "family": it.get("pluginFamily") or "", "severity": sev, "cvss": cvss,
                "cvss_vector": _text(it, "cvss3_vector") or _text(it, "cvss_vector"),
                "cves": cves, "synopsis": _text(it, "synopsis"), "description": _text(it, "description"),
                "solution": _text(it, "solution"), "output": _text(it, "plugin_output")[:3000],
                "exploit_available": _text(it, "exploit_available").lower() == "true",
                "references": [(x.text or "").strip() for x in it.findall("see_also") if x.text][:5],
            })
    return items


def parse_openvas(path: Path) -> list[dict[str, Any]]:
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise ImportErrorFormat(f"O XML do OpenVAS não é válido: {exc}") from exc
    items: list[dict[str, Any]] = []
    os_by_ip: dict[str, str] = {}
    for h in root.iter("host"):
        ip = (h.text or "").strip() if h.find("ip") is None else _text(h, "ip")
        for d in h.findall("detail"):
            if _text(d, "name") in ("best_os_txt", "OS") and ip:
                os_by_ip.setdefault(ip, _text(d, "value"))
    for r in root.iter("result"):
        nvt = r.find("nvt")
        if nvt is None:
            continue
        host_el = r.find("host")
        ip = ((host_el.text or "").strip() if host_el is not None else "") or "?"
        port_txt = _text(r, "port")             # ex.: "445/tcp", "general/tcp", "80/tcp"
        m = re.match(r"(\d+)/(\w+)", port_txt)
        port, proto = (int(m.group(1)), m.group(2)) if m else (0, (port_txt.split("/")[-1] or "tcp"))
        cvss = _float(_text(r, "severity")) or _float(_text(nvt, "cvss_base"))
        threat = _text(r, "threat").lower()
        sev = {"high": "alta", "medium": "media", "low": "baixa", "log": "info", "debug": "info"}.get(threat) \
            or _severity_from_cvss(cvss)
        if cvss is not None and cvss >= 9:
            sev = "critica"
        cves = {(ref.get("id") or "").upper() for ref in nvt.findall("refs/ref") if (ref.get("type") or "").lower() == "cve"}
        cves |= {c.upper() for c in _CVE_RE.findall(_text(nvt, "cve"))}
        refs = [ref.get("id") for ref in nvt.findall("refs/ref") if (ref.get("type") or "").lower() == "url"][:5]
        tags = _text(nvt, "tags")
        tag = lambda k: (re.search(rf"(?:^|\|){k}=([^|]*)", tags) or [None, ""])[1].strip()
        items.append({
            "source": "OpenVAS", "ip": ip, "hostname": "", "os": os_by_ip.get(ip, ""), "port": port, "protocol": proto,
            "service": "", "name": _text(r, "name") or _text(nvt, "name"), "plugin_id": nvt.get("oid") or "",
            "family": _text(nvt, "family"), "severity": sev, "cvss": cvss, "cvss_vector": tag("cvss_base_vector"),
            "cves": sorted(c for c in cves if c), "synopsis": tag("summary"), "description": _text(r, "description")[:3000],
            "solution": _text(nvt, "solution") or tag("solution"), "output": "",
            "exploit_available": False, "references": refs,
        })
    return items


def parse_file(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    if not path.is_file():
        raise ImportErrorFormat(f"Ficheiro não encontrado: {path}")
    fmt = detect_format(path)
    items = parse_nessus(path) if fmt == "nessus" else parse_openvas(path)
    return {"format": fmt, "file": str(path), "items": items}


def to_scan(imported: dict[str, Any], include_info: bool = False) -> dict[str, Any]:
    """Converte os achados para o formato de um varrimento (hosts → portas → "vulners"), para reaproveitar a
    priorização (EPSS, CISA KEV, NVD) e o relatório da análise de IP."""
    hosts: dict[str, dict[str, Any]] = {}
    for it in imported["items"]:
        h = hosts.setdefault(it["ip"], {"ip": it["ip"], "mac": None, "status": "up", "ports": [], "os_guesses": []})
        if it.get("os") and not h.get("os_reported"):
            h["os_reported"] = f"{it['os']} (segundo o {it['source']})"
        if it["port"] <= 0:
            continue
        port = next((p for p in h["ports"] if p["port"] == it["port"] and p["protocol"] == it["protocol"]), None)
        if port is None:
            port = {"port": it["port"], "protocol": it["protocol"], "state": "open", "reason": imported["format"],
                    "service": it.get("service") or None, "product": None, "version": None, "extra_info": None,
                    "scripts": [], "cpe": []}
            h["ports"].append(port)
        if it["severity"] == "info" and not include_info:
            continue
        for cve in it["cves"]:
            entries = port.setdefault("vulners", [])
            if cve not in {e["id"] for e in entries}:
                entries.append({"id": cve, "type": "cve", "cvss": it.get("cvss"), "is_exploit": bool(it.get("exploit_available")),
                                "cpe": "", "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "source": it["source"]})
    for h in hosts.values():
        h["ports"].sort(key=lambda p: (p["protocol"], p["port"]))
    return {"engine": imported["format"], "hosts": list(hosts.values())}


def findings(imported: dict[str, Any], include_info: bool = False) -> list[dict[str, Any]]:
    """Lista ordenada (mais grave primeiro) para o relatório: cada achado com a correção sugerida pela ferramenta."""
    order = {"critica": 0, "alta": 1, "media": 2, "baixa": 3, "info": 4}
    out = [it for it in imported["items"] if include_info or it["severity"] != "info"]
    return sorted(out, key=lambda x: (order.get(x["severity"], 5), -(x.get("cvss") or 0), x["ip"], x["port"]))


def merge_into(scan: dict[str, Any], imported: dict[str, Any], include_info: bool = False) -> dict[str, Any]:
    """Junta um relatório importado a um varrimento já feito (ou cria um), sem perder o que já lá estava."""
    extra = to_scan(imported, include_info)
    by_ip = {h["ip"]: h for h in scan.setdefault("hosts", [])}
    for h in extra["hosts"]:
        cur = by_ip.get(h["ip"])
        if cur is None:
            scan["hosts"].append(h)
            by_ip[h["ip"]] = h
            continue
        if h.get("os_reported") and not cur.get("os_reported"):
            cur["os_reported"] = h["os_reported"]
        for p in h["ports"]:
            same = next((x for x in cur["ports"] if x["port"] == p["port"] and x["protocol"] == p["protocol"]), None)
            if same is None:
                cur["ports"].append(p)
                continue
            have = {e["id"] for e in same.get("vulners", [])}
            same.setdefault("vulners", []).extend(e for e in p.get("vulners", []) if e["id"] not in have)
    imports = scan.setdefault("imports", [])
    imports.append({"format": imported["format"], "file": Path(imported["file"]).name,
                    "items": findings(imported, include_info),
                    "counts": {s: sum(1 for i in imported["items"] if i["severity"] == s) for s in SEVERITY_LABEL}})
    return scan
