"""Relatório da análise de IP: a Etapa 3 do trabalho (footprinting já está no relatório do domínio).

Segue as fases das aulas 04 a 06 e o que o enunciado pede ("footprinting, scanning, enumeração e a identificação e
análise das vulnerabilidades ... sugerir soluções de mitigação" e "documentar e justificar as técnicas e
ferramentas"):
  1. Âmbito e metodologia (técnicas, ferramentas e comandos reais de cada fase)
  2. Descoberta de hosts (ping sweep)
  3. Scanning de portas, serviços, banners e SO
  4. Enumeração por protocolo (o que cada script revelou e os achados)
  5. Vulnerabilidades: confirmadas pelo nmap (NSE), importadas do Nessus/OpenVAS e CVE priorizados (CVSS, EPSS, KEV)
  6. Plano de mitigação por prioridade
  7. Ferramentas e comandos usados (com os equivalentes dos slides para reproduzir à mão)
Usa os mesmos blocos e renderizadores (PDF, HTML, Markdown) do relatório de footprinting.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from ..storage import REPORTS_DIR
from ..engine.enumeration import COUNTERMEASURES, EQUIVALENT_COMMANDS
from ..engine.port_scan import RISKY_PORTS, SCAN_TYPES, SCRIPT_LABELS, mode_label, risky_findings
from ..engine.scanner_import import APP_SEVERITY, SEVERITY_LABEL
from .builder import CODE, H, L, P, T, _vuln_blocks, render_html, render_markdown, render_pdf

IP_REPORT_TITLE = "Relatório de análise de IP: scanning, enumeração e vulnerabilidades"
SEV_WORD = {"alta": "Alta", "media": "Média", "baixa": "Baixa"}
TOOL_NAME = {"nessus": "Nessus", "openvas": "OpenVAS"}
NSE_RISK = {"critical": ("alta", "Crítica"), "high": ("alta", "Alta"), "medium": ("media", "Média"), "low": ("baixa", "Baixa")}


def _where(ip: str, port: Any, protocol: str | None = None) -> str:
    """'10.1.1.15:445/tcp'; scripts de anfitrião e achados gerais (porta 0) ficam só com o IP."""
    if port in (None, "", 0, "0", "anfitrião"):
        return f"{ip} (anfitrião)"
    return f"{ip}:{port}/{protocol}" if protocol else f"{ip}:{port}"

SCANNING_COUNTERMEASURES = [
    "Configurar a firewall e o IDS/IPS para detetar e bloquear sondas de varrimento (e confirmar, com um varrimento "
    "próprio como este, que o alarme dispara).",
    "Fechar na firewall as portas que não precisam de estar acessíveis e desligar os serviços desnecessários.",
    "Filtrar parte das mensagens ICMP (echo, timestamp) vindas de fora.",
    "Manter atualizados o firmware de routers, firewall e IDS.",
    "Esconder ou alterar banners (ex.: Apache ServerSignature Off e ServerTokens Prod; nginx server_tokens off) e "
    "esconder as extensões das páginas web.",
]


def _sev(sev: str, label: str | None = None) -> dict[str, str]:
    sev = sev if sev in SEV_WORD else "baixa"
    return {"sev": sev, "label": label or SEV_WORD[sev]}


def _ip_data(result: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    record = result.get("ip_record") or {}
    return record, record.get("result") or {}


def _technique_rows(res: dict[str, Any], opts: dict[str, Any]) -> list[list[str]]:
    cmds = [" ".join(map(str, c)) for c in res.get("commands", [])]
    nmap_cmd = "\n".join(cmds) or "-"
    scan_type = opts.get("scan_type") or "auto"
    flag, desc = SCAN_TYPES.get(scan_type, ("", ""))
    rows: list[list[str]] = []
    if res.get("discovery"):
        rows.append(["Descoberta de hosts", "Ping sweep: " + SCAN_TYPES["ping"][1], "nmap", nmap_cmd])
        return rows
    if res.get("engine") in ("nessus", "openvas"):
        rows.append(["Análise de vulnerabilidades", "Scanner de vulnerabilidades (importado)",
                     TOOL_NAME.get(res["engine"], res["engine"]), "Relatório exportado e importado na aplicação"])
    elif cmds:
        rows.append(["Scanning de portas", f"{flag or 'auto'}: {desc}" + (f" · modo {mode_label(opts.get('mode'))}"
                                                                         if opts.get("mode") else ""), "nmap", nmap_cmd])
        rows.append(["Banners, serviços e SO", "Banner grabbing ativo (-sV, script banner) e fingerprint do SO (-O)",
                     "nmap", nmap_cmd])
        script = opts.get("scripts") or "none"
        if script in ("enumeracao", "auditoria", "padrao", "seguro"):
            rows.append(["Enumeração", SCRIPT_LABELS.get(script, script), "nmap NSE", nmap_cmd])
        if "vuln" in script:
            rows.append(["Vulnerabilidades", SCRIPT_LABELS.get(script, script)
                         + ("; priorização com EPSS, CISA KEV e NVD" if opts.get("vuln_lookup", True) else ""),
                         "nmap NSE (vulners, vuln)", nmap_cmd])
    for imp in res.get("imports", []):
        rows.append(["Análise de vulnerabilidades", f"Scanner de vulnerabilidades ({len(imp['items'])} achados)",
                     TOOL_NAME.get(imp["format"], imp["format"]), f"Importado de {imp['file']}"])
    return rows


def _summary_blocks(record: dict[str, Any], res: dict[str, Any]) -> list[dict[str, Any]]:
    hosts = res.get("hosts", [])
    open_ports = [(h["ip"], p) for h in hosts for p in h.get("ports", []) if p.get("state") == "open"]
    enum = res.get("enumeration") or {}
    vr = res.get("vulns") or {}
    imports = res.get("imports") or []
    b = [H("Resumo", 1)]
    if res.get("discovery"):
        d = res["discovery"]
        b.append(P(f"Descoberta de hosts em {', '.join(d.get('requested', []))}: {len(d.get('hosts_up', []))} anfitrião(ões) "
                   f"ativo(s) em {d.get('addresses')} endereços testados."))
    else:
        c = vr.get("counts", {})
        b.append(P(f"Alvos: {', '.join(res.get('targets', [])) or '-'}. {len([h for h in hosts if h.get('status') == 'up'])} "
                   f"anfitrião(ões) a responder, {len(open_ports)} porta(s) aberta(s), "
                   f"{len(enum.get('findings', []))} achado(s) da enumeração e dos scripts de vulnerabilidades, "
                   f"{len(vr.get('vulns', []))} CVE candidato(s) (P1 {c.get(1, c.get('1', 0))}, P2 {c.get(2, c.get('2', 0))}, "
                   f"P3 {c.get(3, c.get('3', 0))}, P4 {c.get(4, c.get('4', 0))})"
                   + "".join(f", {len(i['items'])} achado(s) do {TOOL_NAME.get(i['format'], i['format'])}" for i in imports) + "."))
    top = _all_findings(res)[:12]
    if top:
        b.append(H("Riscos principais", 3))
        b.append(T(["Gravidade", "Onde", "O que foi encontrado", "Fonte"],
                   [[_sev(f["severity"]), f["where"], f["text"], f["source"]] for f in top]))
    return b


def _all_findings(res: dict[str, Any]) -> list[dict[str, Any]]:
    """Todos os achados (portas de risco, enumeração, NSE, Nessus/OpenVAS e CVE P1-P2), mais grave primeiro."""
    out: list[dict[str, Any]] = []
    for f in risky_findings(res):
        if f["severity"] in ("alta", "media"):
            out.append({"severity": f["severity"], "where": _where(f["ip"], f["port"], f["protocol"]),
                        "text": f["text"].split(": ", 1)[-1], "source": "nmap (porta exposta)",
                        "fix": "Fechar a porta na firewall ou restringi-la à rede de gestão; desligar o serviço se não "
                               "for necessário."})
    for f in (res.get("enumeration") or {}).get("findings", []):
        out.append({"severity": f["severity"], "where": _where(f["ip"], f["port"]), "text": f["text"],
                    "source": f"nmap {f['script']}", "fix": f.get("fix", "")})
    for imp in res.get("imports", []):
        for it in imp["items"]:
            if it["severity"] in ("critica", "alta", "media"):
                out.append({"severity": APP_SEVERITY[it["severity"]], "where": _where(it["ip"], it["port"], it["protocol"]),
                            "text": it["name"] + (f" ({', '.join(it['cves'][:3])})" if it["cves"] else ""),
                            "source": it["source"], "fix": it.get("solution", "")})
    for v in (res.get("vulns") or {}).get("vulns", []):
        if v.get("priority", 4) <= 2:
            out.append({"severity": v["severity"], "where": "; ".join(v.get("affected", [])),
                        "text": f"{v['cve']} ({v['priority_label']})", "source": "CVE (vulners/NSE/importação)",
                        "fix": v.get("mitigation", "")})
    order = {"alta": 0, "media": 1, "baixa": 2}
    return sorted(out, key=lambda f: order.get(f["severity"], 3))


def _scope_blocks(record: dict[str, Any], res: dict[str, Any]) -> list[dict[str, Any]]:
    opts = record.get("options") or res.get("options") or {}
    b = [H("1. Âmbito e metodologia", 1),
         P("Etapa 3 do teste de intrusão: footprinting, scanning, enumeração e identificação e análise das "
           "vulnerabilidades de um sistema virtualizado autorizado, com sugestões de mitigação. Todos os testes foram "
           "feitos ao abrigo do pedido de autorização assinado (Etapa 1) e apenas aos endereços indicados."),
         P("Sequência seguida (slides 'Scanning Pentest' e 'Avaliação de vulnerabilidades'): 1) descobrir os hosts ligados; "
           "2) varrer as portas dos hosts ativos; 3) obter banners, versões e SO; 4) enumerar cada serviço; 5) procurar e "
           "confirmar vulnerabilidades (nmap NSE, Nessus, OpenVAS) e priorizá-las (CVSS, EPSS, CISA KEV); "
           "6) documentar e propor a mitigação.")]
    rows = _technique_rows(res, opts)
    if rows:
        b.append(T(["Fase", "Técnica", "Ferramenta", "Comando"], rows))
    if opts:
        b.append(P(f"Opções do varrimento: portas '{opts.get('preset')}', protocolo {opts.get('protocol')}, técnica "
                   f"{opts.get('scan_type')}, perfil de tempo {opts.get('timing_override') or 'pelo modo'}, versões "
                   f"{'sim' if opts.get('service_version') else 'não'}, SO {'sim' if opts.get('os_detection') else 'não'}, "
                   f"scripts '{SCRIPT_LABELS.get(opts.get('scripts'), opts.get('scripts'))}'."))
    return b


def _discovery_blocks(res: dict[str, Any]) -> list[dict[str, Any]]:
    b = [H("2. Descoberta de hosts", 1)]
    d = res.get("discovery")
    if not d:
        b.append(P("Esta análise não incluiu a descoberta de hosts: os alvos foram indicados diretamente. Para a fazer "
                   "numa rede: footprint ports 10.1.1.0/24 --scan-type ping (equivalente a nmap -sn -PE <rede>)."))
        return b
    up = [h for h in res.get("hosts", []) if h.get("status") == "up"]
    b.append(P(f"{len(up)} anfitrião(ões) ativos em {d.get('addresses')} endereços ({', '.join(d.get('requested', []))})."))
    if up:
        b.append(T(["IP", "Nome", "MAC", "Fabricante", "Como respondeu"],
                   [[h["ip"], ", ".join(h.get("hostnames", [])) or "-", h.get("mac") or "-", h.get("vendor") or "-",
                     h.get("reason") or "-"] for h in up]))
        b.append(CODE("Lista de hosts ativos (um por linha, para usar com nmap -iL)", [h["ip"] for h in up]))
    return b


def _scanning_blocks(record: dict[str, Any], res: dict[str, Any]) -> list[dict[str, Any]]:
    b = [H("3. Scanning de portas, serviços e sistema operativo", 1)]
    opts = record.get("options") or {}
    st = opts.get("scan_type") or "auto"
    if st in SCAN_TYPES:
        b.append(P(f"Técnica usada: {SCAN_TYPES[st][0] or 'automática'} — {SCAN_TYPES[st][1]}."))
    rows = []
    for h in res.get("hosts", []):
        ports = [p for p in h.get("ports", []) if p.get("state") in ("open", "open|filtered", "filtered", "unfiltered")]
        if not ports:
            rows.append([h["ip"], "-", "-", "-", "-", "Nenhuma porta aberta nas testadas."])
        for p in sorted(ports, key=lambda x: (x["protocol"], x["port"])):
            risk = RISKY_PORTS.get(p["port"])
            rows.append([h["ip"], f"{p['port']}/{p['protocol']}", p.get("state", "-"), p.get("service") or "-",
                         " ".join(x for x in (p.get("product"), p.get("version"), p.get("extra_info")) if x) or "-",
                         f"{risk[0]} exposto ({SEV_WORD[risk[1]].lower()})" if risk and p.get("state") == "open" else ""])
    if rows:
        b.append(T(["IP", "Porta", "Estado", "Serviço", "Produto / versão (banner)", "Nota"], rows))
    banners = []
    for h in res.get("hosts", []):
        for p in h.get("ports", []):
            for s in p.get("scripts", []):
                if s.get("id") == "banner" and s.get("output"):
                    banners.append(f"{h['ip']}:{p['port']}/{p['protocol']}  {s['output'].strip()}")
    if banners:
        b.append(CODE("Banners obtidos (banner grabbing ativo)", banners))
    os_lines = []
    for h in res.get("hosts", []):
        for g in h.get("os_guesses", []):
            os_lines.append(f"{h['ip']}: {g['name']} ({g['accuracy']}%, nmap -O)")
        if h.get("os_reported"):
            os_lines.append(f"{h['ip']}: {h['os_reported']}")
        ident = ((res.get("enumeration") or {}).get("hosts") and next(
            (x["identity"] for x in res["enumeration"]["hosts"] if x["ip"] == h["ip"]), {})) or {}
        if ident.get("SO") and not any(ident["SO"] in x for x in os_lines):
            os_lines.append(f"{h['ip']}: {ident['SO']} (enumeração SMB/SNMP/NTLM)")
    if os_lines:
        b.append(H("Sistema operativo", 3))
        b.append(L(os_lines))
    for h in res.get("hosts", []):
        if h.get("trace"):
            b.append(H(f"Traceroute até {h['ip']}", 3))
            b.append(T(["Salto (TTL)", "IP", "Nome", "RTT (ms)"],
                       [[x.get("ttl") or "-", x.get("ip") or "-", x.get("host") or "-", x.get("rtt") or "-"] for x in h["trace"]]))
    if res.get("diff"):
        b.append(H("Alterações desde o último varrimento aos mesmos IPs", 3))
        b.append(L(res["diff"]))
    b.append(H("Contramedidas ao scanning e à obtenção de banners", 3))
    b.append(L(SCANNING_COUNTERMEASURES))
    return b


def _enumeration_blocks(res: dict[str, Any]) -> list[dict[str, Any]]:
    b = [H("4. Enumeração", 1)]
    enum = res.get("enumeration")
    if not enum:
        b.append(P("Não houve enumeração nesta análise (nenhum script NSE correu). Para a fazer, use as verificações "
                   "'Enumeração' ou 'Etapa 3 completa' (footprint ports <IP> --scripts auditoria)."))
        return b
    b.append(P("Ligações ativas a cada serviço encontrado para extrair nomes, domínio, SO, partilhas, utilizadores e "
               "grupos, configurações e banners (scripts NSE do nmap; sem força bruta)."))
    for host in enum["hosts"]:
        b.append(H(f"Anfitrião {host['ip']}", 2))
        if host.get("identity"):
            b.append(T(["Campo", "Valor"], [[k, v] for k, v in host["identity"].items()]))
        for cat, items in host["sections"].items():
            b.append(H(cat, 3))
            for it in items:
                lines = [ln.rstrip() for ln in it["output"].strip().splitlines() if ln.strip()] or ["(sem output)"]
                b.append(CODE(f"{it['script']} ({it['port']})", lines))
    findings = [f for f in enum.get("findings", []) if f.get("kind") == "enumeracao"]
    if findings:
        b.append(H("Achados da enumeração", 2))
        b.append(T(["Gravidade", "Onde", "Achado", "Como corrigir"],
                   [[_sev(f["severity"]), _where(f["ip"], f["port"]), f["text"], f["fix"]] for f in findings]))
    if enum.get("countermeasures"):
        b.append(H("Contramedidas por protocolo", 2))
        b.append(T(["Protocolo", "Contramedida"], [[k, v] for k, v in enum["countermeasures"].items()]))
    return b


def _vulnerability_blocks(res: dict[str, Any]) -> list[dict[str, Any]]:
    b = [H("5. Identificação e análise de vulnerabilidades", 1),
         P("Três fontes, como nos slides: os scripts NSE do nmap (vulners: CVE pela versão; categoria 'vuln': falhas "
           "confirmadas pelo próprio script), e os scanners Nessus e OpenVAS (quando importados). Cada CVE é pontuado "
           "pelo CVSS e priorizado com o EPSS (probabilidade de exploração) e a lista CISA KEV (exploração ativa). "
           "Consultas: nvd.nist.gov, cve.org, euvd.enisa.europa.eu, cvedetails.com.")]
    nse = (res.get("enumeration") or {}).get("nse_vulns") or []
    if nse:
        b.append(H("Vulnerabilidades confirmadas pelos scripts NSE", 2))
        b.append(T(["Risco", "Onde", "Vulnerabilidade", "CVE", "Estado", "Referências"],
                   [[_sev(*NSE_RISK.get(v["risk"], ("alta", "Alta"))), _where(v["ip"], v["port"]), f"{v['title']} ({v['script']})",
                     ", ".join(v["cves"]) or "-", "Provável" if v["likely"] else "Vulnerável",
                     "\n".join(v["references"][:3]) or "-"] for v in nse]))
    for imp in res.get("imports", []):
        b.append(H(f"Resultados do {TOOL_NAME.get(imp['format'], imp['format'])} ({imp['file']})", 2))
        counts = imp.get("counts", {})
        b.append(P("Achados por gravidade: " + ", ".join(f"{SEVERITY_LABEL[k]} {v}" for k, v in counts.items()) + "."))
        if imp["items"]:
            b.append(T(["Gravidade", "CVSS", "Onde", "Vulnerabilidade", "CVE", "Solução"],
                       [[_sev(APP_SEVERITY[i["severity"]], SEVERITY_LABEL[i["severity"]]),
                         "-" if i.get("cvss") is None else f"{i['cvss']:g}", _where(i["ip"], i["port"], i["protocol"]),
                         i["name"], ", ".join(i["cves"][:6]) or "-", i.get("solution") or "-"] for i in imp["items"]]))
    vr = res.get("vulns") or {}
    if vr.get("vulns") or vr.get("exploit_services"):
        b += _vuln_blocks(vr)
    if not (nse or res.get("imports") or vr.get("vulns")):
        b.append(P("Não foram identificadas vulnerabilidades conhecidas com as verificações feitas. Para uma análise "
                   "completa use as verificações 'Etapa 3 completa' (deteção de versões, vulners e scripts 'vuln') e "
                   "importe os relatórios do Nessus e do OpenVAS."))
    return b


def _mitigation_blocks(res: dict[str, Any]) -> list[dict[str, Any]]:
    b = [H("6. Plano de mitigação", 1),
         P("Por ordem de prioridade (mais grave primeiro). Depois de corrigir, repetir a análise de IP: a comparação com "
           "o varrimento anterior mostra o que mudou.")]
    seen: set[str] = set()
    items = []
    for f in _all_findings(res):
        fix = (f.get("fix") or "").strip()
        key = f["text"] + fix
        if not fix or key in seen:
            continue
        seen.add(key)
        items.append(f"[{SEV_WORD.get(f['severity'], 'Baixa')}] {f['where']} — {f['text']} → {fix}")
    if items:
        b.append(L(items))
    cm = (res.get("enumeration") or {}).get("countermeasures") or {}
    if cm:
        b.append(H("Boas práticas por protocolo enumerado", 3))
        b.append(L([f"{k}: {v}" for k, v in cm.items()]))
    b.append(H("Boas práticas gerais", 3))
    b.append(L(SCANNING_COUNTERMEASURES[:3] + [
        "Gestão de vulnerabilidades contínua: aplicar patches por ordem de prioridade, voltar a verificar e "
        "monitorizar (logs do IDS/IPS num SIEM)."]))
    return b


def _tools_blocks(res: dict[str, Any]) -> list[dict[str, Any]]:
    b = [H("7. Ferramentas e comandos usados", 1)]
    if res.get("commands"):
        b.append(CODE("Comandos executados pela aplicação", [" ".join(map(str, c)) for c in res["commands"]]))
    if res.get("output_files"):
        b.append(P("Outputs completos (texto e XML do nmap) guardados em:"))
        b.append(L(res["output_files"]))
    eq = (res.get("enumeration") or {}).get("equivalents") or {}
    if eq:
        b.append(H("Comandos equivalentes com as ferramentas dos slides", 3))
        b.append(P("Para reproduzir ou aprofundar à mão a enumeração de cada protocolo encontrado (substituir <IP>):"))
        for cat, cmds in eq.items():
            b.append(CODE(cat, cmds))
    b.append(H("Outras ferramentas das aulas", 3))
    b.append(L(["Descoberta e scanning: nmap/Zenmap, hping3, netdiscover, masscan, Angry IP Scanner, unicornscan.",
                "Banners: telnet, netcat (nc -v <IP> 80), curl -I.",
                "Enumeração: nbtscan, enum4linux(-ng), rpcclient, NetExec (nxc), smbclient, snmpwalk, snmp-check, "
                "onesixtyone, ldapsearch, smtp-user-enum, dnsrecon, dnsenum, ike-scan, svmap, AutoRecon.",
                "Vulnerabilidades: Nessus, OpenVAS/GVM, Nikto, nmap NSE (vulners, vuln). Importe os relatórios do "
                "Nessus (.nessus) e do OpenVAS (XML) com 'footprint import-vulns'."]))
    if res.get("warnings"):
        b.append(H("Avisos da execução", 3))
        b.append(L(res["warnings"]))
    return b


def build_ip_blocks(result: dict[str, Any]) -> list[dict[str, Any]]:
    record, res = _ip_data(result)
    return (_summary_blocks(record, res) + _scope_blocks(record, res) + _discovery_blocks(res)
            + _scanning_blocks(record, res) + _enumeration_blocks(res) + _vulnerability_blocks(res)
            + _mitigation_blocks(res) + _tools_blocks(res))


def as_result(record: dict[str, Any]) -> dict[str, Any]:
    """Embrulha o registo da análise de IP no formato que os renderizadores do relatório esperam."""
    res = record.get("result") or {}
    return {"scan_id": f"ip-{record.get('id', 'analise')}", "started_at": record.get("started_at", ""),
            "finished_at": record.get("finished_at") or record.get("started_at", ""),
            "targets": [{"target": t} for t in (res.get("targets") or record.get("targets") or [])][:64]
                       or [{"target": "-"}],
            "ip_record": record}


def generate_ip_report(record: dict[str, Any], formats: list[str], organization: str = "",
                       out_dir: Path | str | None = None) -> dict[str, str]:
    out_dir = Path(out_dir or REPORTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    result = as_result(record)
    options = {"level": "detalhado", "part": "falhas", "kind": "ip"}
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = out_dir / f"{result['scan_id']}_{stamp}_analise-ip"
    paths: dict[str, str] = {}
    for fmt in formats:
        if fmt == "pdf":
            render_pdf(result, options, stem.with_suffix(".pdf"), organization)
        elif fmt == "html":
            stem.with_suffix(".html").write_text(render_html(result, options, organization), encoding="utf-8")
        elif fmt in ("md", "markdown"):
            fmt = "md"
            stem.with_suffix(".md").write_text(render_markdown(result, options, organization), encoding="utf-8")
        elif fmt == "json":
            stem.with_suffix(".json").write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            continue
        paths[fmt] = str(stem.with_suffix("." + fmt))
    return paths
