"""Relatórios em PDF, HTML, Markdown e JSON, só com as secções que o utilizador escolheu.

Os tres formatos legiveis saem do mesmo modelo intermedio (lista de blocos),
para dizerem sempre o mesmo. Há dois níveis (opção "level"):
  - "detalhado" (equipa de TI): as secções técnicas e, para cada achado, o risco, a ferramenta, o comando usado e a
    origem dos dados; no fim, as ferramentas e comandos usados por módulo;
  - "simplificado" (direção e RH): linguagem simples, por temas, com as ações recomendadas (reports/simplified.py).
"""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from ..config import MODULES, REPORT_LEVELS, REPORT_SECTIONS, report_level
from ..engine.port_scan import mode_label
from ..engine.provenance import enrich_finding, finding_title, ip_origins, finding_fact, legacy_found, refresh_findings, tools_used
from ..storage import REPORTS_DIR
from .good_practices import build_good_blocks, summary_sentence
from .simplified import RISK_WORD, build_simple_blocks

SEV_ORDER = {"alta": 0, "media": 1, "baixa": 2}
SEV_LABEL = {"alta": "Alta", "media": "Média", "baixa": "Baixa"}
SEV_COLOR = {"alta": "#b42318", "media": "#9a5a00", "baixa": "#5f6f86"}
# Secção do relatório -> chave dos dados em bruto (para o JSON filtrado).
SECTION_DATA = {"http": "http", "seguranca": "http", "tech": "tech", "source": "source",
                "urls": "urls", "crawler": "crawler", "dns": "dns", "active": "active", "ports": "ports", "vulns": "ports"}

Block = dict[str, Any]
# Nome curto de cada módulo (secção "Ferramentas e comandos usados").
MODULE_NAMES = {"http": "HTTP", "tech": "Tecnologias", "source": "Código-fonte", "urls": "URLs e ficheiros",
                "crawler": "Crawler e documentos", "dns": "DNS", "whois": "WHOIS", "rede": "Rede (dono dos IPs)",
                "motores": "Motores de pesquisa", "competitiva": "Informação competitiva",
                "active": "Verificação ativa", "ports": "Portas e vulnerabilidades"}


def H(text: str, level: int = 2) -> Block: return {"t": "h", "level": level, "text": text}
def P(text: str) -> Block: return {"t": "p", "text": text}
def T(headers: list[str], rows: list[list[Any]]) -> Block: return {"t": "table", "headers": headers, "rows": rows}
def L(items: list[str]) -> Block: return {"t": "list", "items": items}
def LK(label: str, links: list[tuple[str, str]]) -> Block: return {"t": "links", "label": label, "links": links}
def F(label: str, text: str = "", items: list[str] | None = None) -> Block:
    return {"t": "field", "label": label, "text": text, "items": items or []}
def CODE(label: str, lines: list[str]) -> Block: return {"t": "code", "label": label, "lines": lines}


# O nível detalhado gera dois relatórios: possíveis falhas e configurações corretas (opção "part").
REPORT_PARTS = {"falhas": ("Possíveis falhas", "falhas"),
                "configuracoes": ("Configurações corretas e dados obtidos", "configuracoes-corretas")}


def level_of(options: dict[str, Any] | None) -> str:
    return report_level((options or {}).get("level"))


def part_of(options: dict[str, Any] | None) -> str:
    """Parte do relatório detalhado: "falhas" (por omissão) ou "configuracoes". O simplificado não tem partes."""
    if level_of(options) != "detalhado":
        return ""
    v = str((options or {}).get("part") or "").strip().lower()
    return "configuracoes" if v.startswith("config") else "falhas"


def report_title(level: str, part: str = "", kind: str = "") -> str:
    if kind == "ip":
        return "Relatório de análise de IP: scanning, enumeração e vulnerabilidades"
    if level == "simplificado":
        return "Relatório de exposição: resumo para a direção e os RH"
    if part == "configuracoes":
        return "Relatório detalhado: configurações corretas e dados obtidos (equipa de TI)"
    return "Relatório detalhado: possíveis falhas (equipa de TI)"


def _finding_detail_blocks(t: dict[str, Any], shown: list[dict[str, Any]], extra_ips: list[str]) -> list[Block]:
    """Achados em detalhe: risco, ferramenta, comando usado e origem de cada variável (IPs, portas, versões)."""
    b: list[Block] = [H("Achados em detalhe"),
                      P("Para cada achado: o que é e porque é um risco, a ferramenta que o descobriu, o comando usado "
                        "(o exato quando a aplicação corre um programa, como o nmap; senão o equivalente reproduzível "
                        "com os mesmos valores) e de onde veio cada valor usado.")]
    origins = ip_origins(t, extra_ips)
    for i, f in enumerate(shown, start=1):
        f = enrich_finding(dict(f), t, extra_ips, origins)    # achados antigos: completa a partir dos dados guardados
        title = finding_title(f)
        b.append({"t": "h", "level": 3, "text": f"{i}. {f.get('area', '')}: {title}", "sev": f.get("severity")})
        b.append(F("Gravidade e área", f"{SEV_LABEL.get(f.get('severity'), '-')} · {f.get('area', '-')}"))
        found, why = finding_fact(f), f.get("explanation") or ""
        # As duas secções dizem coisas diferentes: o facto (com os valores reais) e o risco. Se forem quase iguais,
        # fica só a explicação.
        if found and found.strip() != title and not _same(found, why):
            b.append(F("O que foi encontrado", found))
        if why:
            b.append(F("O que é e porque é um risco", why))
        if f.get("tool"):
            b.append(F("Ferramenta", f["tool"]))
        cmd = f.get("command")
        lines = [x for x in (cmd.splitlines() if isinstance(cmd, str) else list(cmd or [])) if x.strip()]
        if lines:
            b.append(CODE("Comando usado para a descoberta", lines))
        origin = f.get("origin")
        items = [origin] if isinstance(origin, str) else list(origin or [])
        if items:
            b.append(F("Origem dos dados", items=items))
        if f.get("fix"):
            b.append(F("Como corrigir", f["fix"]))
    return b


def _same(a: str, b: str) -> bool:
    """True quando dois textos são quase iguais (ou um contém o outro)."""
    from difflib import SequenceMatcher
    a, b = a.strip().lower(), b.strip().lower()
    return bool(a and b) and (a in b or b in a or SequenceMatcher(None, a, b).ratio() >= 0.5)


def _tools_blocks(result: dict[str, Any]) -> list[Block]:
    """Secção final do detalhado: por módulo executado, a ferramenta e o comando ou pedido feito."""
    b: list[Block] = [H("Ferramentas e comandos usados", 1),
                      P("Por módulo executado: as ferramentas (bibliotecas, programas externos e serviços) e o comando "
                        "ou pedido feito. Para os módulos que usam uma biblioteca, o comando é o equivalente "
                        "reproduzível na linha de comandos, com os valores reais desta análise.")]
    multi = len(result.get("targets", [])) > 1
    for t in result.get("targets", []):
        if multi:
            b.append(H(t.get("target", "?")))
        rows = [[MODULE_NAMES.get(x["module"], x["module"]), ", ".join(x["tools"]) or "-",
                 "\n".join(x["commands"]) or "-"] for x in tools_used(t, result.get("config"))]
        if rows:
            b.append(T(["Módulo", "Ferramentas", "Comando ou pedido"], rows))
    return b


def _vuln_blocks(vr: dict[str, Any]) -> list[Block]:
    """Secção de vulnerabilidades: tabela priorizada, exploits/correções por CVE e plano de remediação."""
    vulns = vr.get("vulns", [])
    b: list[Block] = [H("Vulnerabilidades conhecidas (CVE) e prioridade de correção")]
    c = vr.get("counts", {})
    b.append(P(f"{len(vulns)} CVE candidatos nos serviços expostos: {c.get(1, c.get('1', 0))} de prioridade imediata (P1), "
               f"{c.get(2, c.get('2', 0))} alta (P2), {c.get(3, c.get('3', 0))} média (P3), {c.get(4, c.get('4', 0))} baixa (P4). "
               "Ordenados do mais fácil/provável de explorar para o menos."))
    b.append(P("Como se prioriza: P1 = explorada ativamente (CISA KEV / SSVC 'active'), ou exploit público ou EPSS ≥ 50% "
               "com CVSS ≥ 9; P2 = exploit público, EPSS ≥ 10%, ou CVSS ≥ 9 explorável pela rede sem autenticação "
               "nem interação; P3 = CVSS ≥ 7 ou EPSS ≥ 1%; P4 = o resto. EPSS = probabilidade (FIRST.org) de "
               "exploração nos próximos 30 dias. 'Risco' está na escala do CVSS (0 a 10): parte do CVSS base e sobe com "
               "EPSS, CISA KEV e exploit público, e com a facilidade de exploração."))
    if vr.get("sources"):
        b.append(P("Fontes: " + "; ".join(f"{k}: {v}" for k, v in vr["sources"].items()) + "."))
    if vulns:
        b.append(T(["Prioridade", "CVE", "Onde", "CVSS", "EPSS", "Facilidade", "KEV", "Exploit", "Risco (0-10)"],
                   [[{"sev": v["severity"], "label": v["priority_label"].split(" ")[0]}, v["cve"],
                     _c("; ".join(v.get("affected", [])), 70), "-" if v.get("cvss") is None else f"{v['cvss']:g}",
                     f"{v['epss']['epss']:.1%}" if v.get("epss") else "-", v.get("ease", "?"),
                     "Sim" if v.get("kev") else "", "Sim" if v.get("exploit_public") else "", f"{v.get('risk_score', 0):g}"]
                    for v in vulns[:80]]))
        if len(vulns) > 80:
            b.append(P(f"(mais {len(vulns) - 80} CVE de prioridade inferior no relatório JSON)"))
    detailed = [v for v in vulns if v["priority"] <= 3][:30]
    if detailed:
        b.append(H("Exploits públicos e correções por CVE", 3))
        for v in detailed:
            info = [v["priority_label"]] + v.get("reasons", [])
            b.append(P(f"{v['cve']} — " + "; ".join(info) + "." + (f" {v['description']}" if v.get("description") else "")))
            refs = [("NVD", v["links"]["nvd"]), ("CVEdetails", v["links"]["cvedetails"]), ("Vulners", v["links"]["vulners"]),
                    ("EUVD (ENISA)", v["links"]["euvd"])]
            b.append(LK("Referências", refs))
            exp = [(f"Exploit {i + 1}", u) for i, u in enumerate(v.get("exploit_refs", []))]
            exp.append(("Pesquisa Exploit-DB", v["links"]["exploitdb_search"]))
            b.append(LK("Exploits/PoC (só para validar a exposição)", exp))
            if v.get("patch_refs"):
                b.append(LK("Correções/avisos do fabricante", [(f"Correção {i + 1}", u) for i, u in enumerate(v["patch_refs"])]))
            if v.get("kev"):
                k = v["kev"]
                b.append(P(f"CISA KEV desde {k.get('dateAdded')}: {k.get('requiredAction')}"
                           + (" Usada em campanhas de ransomware." if str(k.get("knownRansomwareCampaignUse")).lower() == "known" else "")))
            if v.get("cvedetails"):
                b.append(P("cvedetails.com: " + ", ".join(f"{k}={val}" for k, val in v["cvedetails"].get("fields", {}).items())))
    if vr.get("exploit_services"):
        b.append(H("Serviços com exploits públicos conhecidos (vulners)", 3))
        for svc in vr["exploit_services"]:
            b.append(P(f"{svc['ip']}:{svc['port']}/{svc['protocol']} {svc['product'] or svc['service'] or ''} — "
                       f"{svc['exploits_total']} referências de exploits públicos."))
            b.append(LK("Exploits", [(f"{e['source']} {e['id']}" + (f" (CVSS {e['cvss']:g})" if e.get("cvss") else ""), e["url"])
                                     for e in svc["exploits"][:15]]))
    if vulns:
        b.append(H("Plano de remediação (por ordem de prioridade)", 3))
        b.append(L([f"{i + 1}. [{v['priority_label'].split(' ')[0]}] {v['cve']}: {v['mitigation']}"
                    for i, v in enumerate([v for v in vulns if v["priority"] <= 3][:25])]
                   + ["Depois: voltar a correr a análise de IP para verificar (a comparação com o varrimento anterior "
                      "mostra o que mudou) e manter a monitorização (IDS/IPS, SIEM) sobre estes serviços."]))
    # O aviso de falsos positivos não vai no relatório: é mostrado ao descarregar (pode ser desligado).
    if vr.get("warnings"):
        b.append(L(vr["warnings"]))
    return b


def _c(v: Any, n: int = 0) -> str:
    """Texto de uma célula, sempre completo: os relatórios quebram linha em vez de cortar com "…".

    O argumento n ficou por compatibilidade e é ignorado.
    """
    return "" if v is None else str(v)


def _more(items: list[Any], limit: int) -> list[str]:
    """Os primeiros `limit` itens de uma lista enorme, mais uma linha "e mais N" (cada item vai completo)."""
    items = [str(x) for x in items]
    return items[:limit] + ([f"e mais {len(items) - limit} (ver o relatório JSON)"] if len(items) > limit else [])


def _more_text(items: list[Any], limit: int) -> str:
    items = [str(x) for x in items]
    return ", ".join(items[:limit]) + (f" e mais {len(items) - limit}" if len(items) > limit else "")


def _tree_lines(tree: dict, prefix: str = "") -> list[str]:
    out = []
    for name, sub in sorted(tree.items()):
        out.append(f"{prefix}/{name}")
        out.extend(_tree_lines(sub, f"{prefix}/{name}"))
    return out


def _contact(c: dict[str, Any] | None) -> str:
    c = c or {}
    return " · ".join(str(v) for v in (c.get("name"), c.get("org"), c.get("email"), c.get("phone"), c.get("address"),
                                        c.get("country")) if v) or "-"


def _recon_blocks(t: dict[str, Any], sections: list[str]) -> list[Block]:
    """WHOIS, rede, motores de pesquisa e informação competitiva (aula 03, slides 13-15 e 39-48)."""
    b: list[Block] = []
    w = t.get("whois") or {}
    if "whois" in sections and w:
        b.append(H("WHOIS do domínio"))
        if w.get("skipped") or w.get("error"):
            b.append(P(w.get("skipped") or w["error"]))
        else:
            b.append(T(["Campo", "Valor"], [
                ["Domínio", w.get("domain")], ["Fonte", f"{w.get('source')} ({w.get('server')})"],
                ["Registrar", w.get("registrar") or "-"], ["Criado em", w.get("created") or "-"],
                ["Atualizado em", w.get("updated") or "-"],
                ["Expira em", (w.get("expires") or "-") + (f" (daqui a {w['days_to_expiry']} dias)"
                                                           if w.get("days_to_expiry") is not None else "")],
                ["Estado", ", ".join(w.get("status") or []) or "-"],
                ["Servidores de nomes", ", ".join(w.get("nameservers") or []) or "-"],
                ["Titular", _c(_contact(w.get("registrant")), 160)],
                ["Contacto administrativo", _c(_contact(w.get("admin")), 160)],
                ["Contacto técnico", _c(_contact(w.get("tech")), 160)],
                ["Privacidade WHOIS", "sim" if w.get("privacy") else "não"],
                ["E-mails no registo", ", ".join(w.get("emails") or []) or "-"]]))
    n = t.get("rede") or {}
    if "rede" in sections and n:
        b.append(H("Rede: dono dos IPs e network range"))
        if n.get("error"):
            b.append(P(n["error"]))
        rows = []
        for e in n.get("ips", []):
            if not e.get("public"):
                rows.append([e["ip"], ", ".join(e.get("ptr") or []) or "-", "-", "-", "-", e.get("note", "privado")])
                continue
            asn = ", ".join(f"AS{a['asn']} {a.get('holder') or ''}".strip() for a in e.get("asns", [])) or "-"
            rows.append([e["ip"], ", ".join(e.get("ptr") or []) or "-",
                         _c(f"{e.get('range') or '-'} {('(' + ', '.join(e['cidr']) + ')') if e.get('cidr') else ''}", 70),
                         _c(" / ".join(v for v in (e.get("netname"), e.get("org")) if v) or "-", 70),
                         _c(asn, 60), " · ".join(v for v in (e.get("country"), e.get("rir")) if v) or "-"])
        if rows:
            b.append(T(["IP", "DNS inverso (PTR)", "Network range", "Bloco / organização", "ASN", "País · RIR"], rows))
        if n.get("ranges"):
            b.append(P("Blocos de endereços identificados: " + ", ".join(n["ranges"])))
        hints = [f"{e['ip']}: {e['provider_hint']}" for e in n.get("ips", []) if e.get("provider_hint")]
        if hints:
            b.append(P("IPs que parecem de um fornecedor externo (alojamento/CDN/nuvem): " + "; ".join(hints)))
    m = t.get("motores") or {}
    if "motores" in sections and m:
        b.append(H("Motores de pesquisa (Shodan, Censys, Netcraft)"))
        if m.get("error") or m.get("note"):
            b.append(P(m.get("error") or m["note"]))
        rows = []
        for h in m.get("internetdb", []):
            if h.get("not_found"):
                rows.append([h["ip"], "O Shodan não tem dados deste IP.", "-", "-", "-"])
            elif not h.get("error"):
                rows.append([h["ip"], ", ".join(map(str, h.get("ports", []))) or "-", _c(", ".join(h.get("cpes", [])), 90) or "-",
                             _c(", ".join(h.get("vulns", [])), 120) or "-", _more_text(h.get("hostnames", []), 5) or "-"])
        if rows:
            b.append(P("Shodan InternetDB (dados já recolhidos pelo Shodan, sem contactar o alvo):"))
            b.append(T(["IP", "Portas", "Produtos (CPE)", "CVE", "Nomes"], rows))
        if m.get("links"):
            b.append(LK("Pesquisas prontas", list(m["links"].items())))
    c = t.get("competitiva") or {}
    if "competitiva" in sections and c:
        b.append(H("Informação competitiva"))
        if c.get("skipped") or c.get("error"):
            b.append(P(c.get("skipped") or c["error"]))
        if c.get("table"):
            b.append(P(f"Organização: {c.get('name')}."))
            b.append(T(["Pergunta", "O que foi encontrado"],
                       [[k, "; ".join(v) if v else "Sem dados automáticos: pesquisar com as ligações abaixo."]
                        for k, v in c["table"].items()]))
        wd = c.get("wikidata") or {}
        if wd.get("found"):
            b.append(P(f"Fonte: Wikidata {wd.get('id')}" + (f" · Wikipédia: {wd['wikipedia']}" if wd.get("wikipedia") else "")))
        for group, links in (c.get("links") or {}).items():
            b.append(LK(group, list(links.items())))
    return b


def _target_blocks(t: dict[str, Any], sections: list[str], min_sev: str, extra_ips: list[str] | None = None) -> list[Block]:
    b: list[Block] = [H(t.get("target", "?"), 1)]
    # Análises antigas: os textos dos achados são recalculados na hora (o JSON guardado não muda).
    s = dict(t.get("summary") or {}, findings=refresh_findings(t, extra_ips or []))
    if t.get("errors"):
        b.append(P("Erros durante a análise: " + "; ".join(f"{k}: {v}" for k, v in t["errors"].items())))

    if "resumo" in sections:
        counts = s.get("counts", {})
        b.append(H("Resumo"))
        b.append(P(f"Pontuação de exposição: {s.get('exposure_score', 0)}/100 (nível {SEV_LABEL.get(s.get('exposure_level'), '-').lower()}). "
                   f"Achados: {counts.get('alta', 0)} de gravidade alta, {counts.get('media', 0)} média, {counts.get('baixa', 0)} baixa. "
                   f"URL analisado: {t.get('url')}. Duração: {t.get('duration_seconds', '?')} s."))
        shown = [f for f in s.get("findings", []) if SEV_ORDER[f["severity"]] <= SEV_ORDER[min_sev]]
        if shown:
            b.append(T(["Gravidade", "Área", "O que foi encontrado", "Como corrigir"],
                       [[{"sev": f["severity"]}, f["area"], _c(finding_fact(f), 160), _c(f.get("fix", ""), 140)] for f in shown]))
            b.extend(_finding_detail_blocks(t, shown, list(extra_ips or [])))
        else:
            b.append(P("Nenhum achado com a gravidade mínima escolhida."))

    http = t.get("http") or {}
    if "http" in sections and http and not http.get("error"):
        b.append(H("Cabeçalhos HTTP e redirecionamentos"))
        b.append(P(f"URL final: {http.get('final_url')} · Estado: {http.get('status')} · Protocolo: {http.get('protocol')} · "
                   f"IP do servidor: {', '.join(http.get('server_ips') or ['-'])}"))
        if len(http.get("redirect_chain", [])) > 1:
            b.append(T(["#", "URL", "Estado"], [[i + 1, _c(h["url"]), h["status"]] for i, h in enumerate(http["redirect_chain"])]))
        b.append(T(["Cabeçalho", "Valor", "Revela informação", "Explicação"],
                   [[h["name"], _c(h["value"], 70), "Sim" if h["leaks_info"] else "", h["explanation"]] for h in http.get("headers", [])]))
    if "seguranca" in sections and http.get("security_headers"):
        b.append(H("Cabeçalhos de segurança"))
        b.append(T(["Cabeçalho", "Estado", "Nota"],
                   [[x["header"], x["status"], x["note"]] for x in http["security_headers"]]))

    tech = t.get("tech") or {}
    if "tech" in sections and tech:
        b.append(H("Tecnologias detetadas"))
        if tech.get("stack"):
            b.append(T(["Componente", "Identificado"],
                       [[role, ", ".join(f"{x['name']}{' ' + x['version'] if x['version'] else ''} ({x['confidence']}%)"
                                         for x in items) or "não identificado"]
                        for role, items in tech["stack"].items()]))
        if tech.get("technologies"):
            b.append(T(["Categoria", "Tecnologia", "Versão", "Confiança", "Evidência"],
                       [[x["category"], x["name"], x["version"] or "-", f"{x['confidence']}%", _c("; ".join(x["evidence"]), 120)]
                        for x in tech["technologies"]]))
        else:
            b.append(P("Nenhuma tecnologia identificada pelas assinaturas."))
        if tech.get("warnings"):
            b.append(L(tech["warnings"]))

    src = t.get("source") or {}
    if "source" in sections and src:
        b.append(H("Código-fonte da página inicial"))
        if src.get("meta"):
            b.append(T(["Meta", "Valor"], [[k, _c(v)] for k, v in src["meta"].items()]))
        if src.get("emails"):
            b.append(T(["E-mail", "Como estava"], [[e["email"], e["source"]] for e in src["emails"]]))
        if src.get("phones"):
            b.append(P("Telefones: " + ", ".join(src["phones"])))
        if src.get("names"):
            b.append(P("Nomes: " + ", ".join(f"{n['name']} ({n['source']})" for n in src["names"])))
        flagged = [c for c in src.get("comments", []) if c["alerts"]]
        if flagged:
            b.append(T(["Comentário HTML", "Alertas"],
                       [[_c(c["text"], 150), ", ".join(a["type"] for a in c["alerts"])] for c in flagged[:30]]))
            if len(flagged) > 30:
                b.append(P(f"e mais {len(flagged) - 30} comentários (ver o relatório JSON)"))
        if src.get("forms"):
            b.append(T(["Formulário", "Método", "Campos", "Problemas"],
                       [[_c(f["action"], 70), f["method"], _c(", ".join(x["name"] or x["type"] for x in f["fields"]), 60),
                         "; ".join(f["issues"])] for f in src["forms"]]))
        sc = src.get("scripts", {})
        b.append(P(f"Scripts: {len(sc.get('external', []))} externos, {sc.get('inline_count', 0)} inline, "
                   f"{sc.get('third_party_without_sri', 0)} de terceiros sem SRI, {len(sc.get('source_maps', []))} source maps."))
        if src.get("cookies"):
            b.append(T(["Cookie", "Secure", "HttpOnly", "SameSite"],
                       [[c["name"], "Sim" if c["secure"] else "Não", "Sim" if c["httponly"] else "Não", c["samesite"] or "Não"]
                        for c in src["cookies"]]))

    urls = t.get("urls") or {}
    if "urls" in sections and urls:
        b.append(H("URLs e ficheiros"))
        tree = _tree_lines(urls.get("directory_tree", {}))
        if tree:
            b.append(P("Diretorias encontradas:"))
            b.append(L(_more(tree, 60)))
        if urls.get("parameters"):
            b.append(T(["Parâmetro", "A rever", "Exemplos"],
                       [[p["name"], "Sim" if p["interesting"] else "", _c(", ".join(p["examples"]), 80)] for p in urls["parameters"][:40]]))
            if len(urls["parameters"]) > 40:
                b.append(P(f"e mais {len(urls['parameters']) - 40} parâmetros (ver o relatório JSON)"))
        for group, items in (urls.get("files") or {}).items():
            b.append(P(f"{group} ({len(items)}):"))
            b.append(L(_more(items, 25)))
        if urls.get("endpoints"):
            b.append(P("Endpoints XHR/fetch:"))
            b.append(L(_more(urls["endpoints"], 40)))
        if urls.get("subdomains"):
            b.append(P("Subdomínios referenciados: " + _more_text(urls["subdomains"], 40)))
        if urls.get("external_domains"):
            b.append(P("Domínios externos: " + _more_text([f"{d['domain']} ({d['references']})" for d in urls["external_domains"]], 30)))

    cr = t.get("crawler") or {}
    if "crawler" in sections and cr:
        b.append(H("Crawler e metadados de documentos"))
        b.append(P(f"{cr.get('pages_crawled', 0)} páginas percorridas até à profundidade {cr.get('max_depth')}. "
                   f"robots.txt {'respeitado' if cr.get('robots_txt_respected') else 'não encontrado'}. "
                   f"{cr.get('documents_found', 0)} documentos encontrados."))
        if cr.get("emails"):
            b.append(T(["E-mail", "Como estava", "Página"], [[e["email"], e["source"], _c(e["found_on"], 70)] for e in cr["emails"][:80]]))
            if len(cr["emails"]) > 80:
                b.append(P(f"e mais {len(cr['emails']) - 80} e-mails (ver o relatório JSON)"))
        if cr.get("phones"):
            b.append(P("Telefones: " + _more_text(cr["phones"], 40)))
        if cr.get("names"):
            b.append(P("Nomes: " + _more_text([n["name"] for n in cr["names"]], 40)))
        docs = [d for d in cr.get("documents", []) if d.get("metadata") or d.get("users_in_paths")]
        if docs:
            b.append(T(["Documento", "Autor", "Software", "Empresa", "Utilizadores em caminhos"],
                       [[_c(d["url"].rsplit("/", 1)[-1], 40),
                         _c(", ".join(x for x in (d["metadata"].get("autor"), d["metadata"].get("último editor")) if x), 50),
                         _c(d["metadata"].get("software") or d["metadata"].get("produtor"), 40),
                         _c(d["metadata"].get("empresa"), 30), ", ".join(d["users_in_paths"])] for d in docs]))

    dns_r = t.get("dns") or {}
    if "dns" in sections and dns_r:
        b.append(H("DNS"))
        if dns_r.get("error"):
            b.append(P(dns_r["error"]))
        else:
            rows = [[name, rtype, _c(v, 110)] for name, recs in dns_r.get("records", {}).items()
                    for rtype, values in recs.items() for v in values]
            if rows:
                b.append(T(["Nome", "Tipo", "Valor"], rows[:80]))
                if len(rows) > 80:
                    b.append(P(f"e mais {len(rows) - 80} registos (ver o relatório JSON)"))
            b.append(T(["Verificação", "Estado", "Detalhe"], [
                ["SPF", dns_r["spf"]["status"], _c(dns_r["spf"]["record"] or dns_r["spf"]["note"], 120)],
                ["DMARC", dns_r["dmarc"]["status"], _c(dns_r["dmarc"]["record"] or dns_r["dmarc"]["note"], 120)]] + [
                [f"Transferência de zona em {z['nameserver']}", "ABERTA" if z["allowed"] else "recusada",
                 _c(f"{z['records']} nomes obtidos. " + z["detail"] if z["allowed"] else z["detail"], 120)]
                for z in dns_r.get("zone_transfer", [])]))
            if dns_r.get("ptr"):
                b.append(P("DNS inverso (PTR) dos IPs do domínio:"))
                b.append(T(["IP", "Nome (PTR)"], [[ip, ", ".join(names) or "sem registo PTR"]
                                                  for ip, names in dns_r["ptr"].items()]))
            if dns_r.get("txt_services"):
                b.append(P("Serviços externos revelados por registos TXT: " + ", ".join(dns_r["txt_services"])))
            if dns_r.get("ct_subdomains"):
                b.append(P(f"Subdomínios em certificados públicos ({len(dns_r['ct_subdomains'])}):"))
                b.append(L(_more(dns_r["ct_subdomains"], 80)))
            elif dns_r.get("ct_error"):
                b.append(P("Certificate Transparency: " + dns_r["ct_error"]))

    b.extend(_recon_blocks(t, sections))

    ports = t.get("ports") or {}
    if "ports" in sections and ports:
        b.append(H("Varrimento de portas (análise de IP)"))
        opts = ports.get("options") or {}
        b.append(P(f"Motor: {ports.get('engine', '-')} · modo: {mode_label(opts.get('mode'))} · "
                   f"alvos: {', '.join(ports.get('targets', []))}."))
        rows = []
        for h in ports.get("hosts", []):
            open_ports = [p for p in h.get("ports", []) if p.get("state") == "open"]
            if not open_ports:
                rows.append([h["ip"], h.get("status", "-"), "-", "-", "-", "Nenhuma porta aberta nas testadas."])
                continue
            for p in sorted(open_ports, key=lambda x: x["port"]):
                extra = " ".join(x for x in (p.get("product"), p.get("version")) if x)
                rows.append([h["ip"], h.get("status", "-"), f"{p['port']}/{p['protocol']}",
                           p.get("service") or "-", extra or "-",
                           "; ".join(s["id"] for s in p.get("scripts", [])) or "-"])
        if rows:
            b.append(T(["IP", "Estado", "Porta", "Serviço", "Produto/versão", "Scripts"], rows))
        for h in ports.get("hosts", []):
            for g in h.get("os_guesses", []):
                b.append(P(f"SO provável em {h['ip']}: {g['name']} ({g['accuracy']}%)."))
        if ports.get("diff"):
            b.append(P("Alterações desde o último varrimento a estes mesmos IPs:"))
            b.append(L(ports["diff"]))
        if ports.get("warnings"):
            b.append(L(ports["warnings"]))
        if ports.get("commands"):
            b.append(P("Comando(s) usado(s): " + " ; ".join(" ".join(map(str, cmd)) for cmd in ports["commands"])))
    if ("vulns" in sections or "ports" in sections) and ports.get("vulns"):
        b.extend(_vuln_blocks(ports["vulns"]))
    enum = ports.get("enumeration") or {}
    if "ports" in sections and enum.get("findings"):
        b.append(H("Enumeração dos serviços e vulnerabilidades confirmadas (nmap NSE)", 3))
        b.append(T(["Gravidade", "Onde", "Achado", "Como corrigir"],
                   [[{"sev": f["severity"]}, f"{f['ip']}:{f['port']}", f["text"], f.get("fix", "")]
                    for f in enum["findings"]]))

    act = t.get("active") or {}
    if "active" in sections and act:
        b.append(H("Verificação ativa"))
        b.append(T(["Ficheiro", "Encontrado", "Notas"], [
            [name, "Sim" if f["found"] else f"Não ({f['status']})",
             _c("Caminhos sensíveis: " + ", ".join(f["sensitive_paths"]) if f.get("sensitive_paths")
                else f"{f['url_count']} URLs" if f.get("url_count") is not None
                else "Contactos: " + ", ".join(f["contacts"]) if f.get("contacts") else "", 110)]
            for name, f in act.get("files", {}).items()]))
        ep = act.get("error_page", {})
        b.append(P(f"Página de erro: HTTP {ep.get('status')}, assinatura {ep.get('signature') or 'não identificada'}"
                   f"{' ' + ep['version'] if ep.get('version') else ''}. {ep.get('note', '')}"))
    return b


def build_blocks(result: dict[str, Any], options: dict[str, Any]) -> list[Block]:
    if options.get("kind") == "ip":           # relatório da análise de IP (Etapa 3): ver reports/ip_report.py
        from .ip_report import build_ip_blocks
        return build_ip_blocks(result)
    if level_of(options) == "simplificado":
        return build_simple_blocks(result, options)
    if part_of(options) == "configuracoes":
        return build_good_blocks(result, options)
    sections = options.get("sections") or list(REPORT_SECTIONS)
    min_sev = options.get("min_severity", "baixa")
    extra_ips = ((result.get("config") or {}).get("port_scan") or {}).get("extra_ips") or []
    blocks: list[Block] = []
    for t in result.get("targets", []):
        blocks.extend(_target_blocks(t, sections, min_sev, extra_ips))
    if "metodologia" in sections:
        cfg = result.get("config", {})
        blocks.append(H("Metodologia e âmbito", 1))
        blocks.append(P("Esta análise foi feita pela própria organização, sobre os seus sistemas, para saber que informação "
                        "fica visível a quem a observa de fora. A ferramenta só faz pedidos HTTP e DNS normais, identifica-se "
                        "no User-Agent, respeita o robots.txt no crawler e não tenta explorar nenhuma falha."))
        blocks.append(T(["Módulo executado", "O que faz"], [[m, MODULES.get(m, "")] for m in cfg.get("modules", [])]))
        blocks.append(P(f"Fluxo de procura: {cfg.get('preset')}. Profundidade do crawler: {cfg.get('crawl_depth')}. "
                        f"Máximo de páginas: {cfg.get('crawl_max_pages')}. Renderização de JavaScript: "
                        f"{'sim' if cfg.get('render_js') else 'não'}. Versão da ferramenta: {result.get('tool_version')}."))
        blocks.append(P("Limitações: a deteção de tecnologias baseia-se em assinaturas e pode falhar ou enganar-se quando há "
                        "uma CDN ou proxy à frente; a pontuação de exposição é um indicador para comparar análises ao longo "
                        "do tempo, não uma medida de risco absoluta."))
    blocks.extend(_tools_blocks(result))
    return blocks


# ---- HTML -----------------------------------------------------------------
CSS = """
:root{--bg:#eef2f1;--card:#fff;--ink:#14211f;--muted:#5d6e6b;--line:#d8e0de;--accent:#0b7a75}
@media (prefers-color-scheme:dark){:root{--bg:#0e1716;--card:#152120;--ink:#e3ecea;--muted:#8fa3a0;--line:#253634;--accent:#4cc2b8}}
body{font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink);margin:0;padding:24px 16px}
main{max-width:1000px;margin:auto}h1{font-size:22px;border-bottom:2px solid var(--accent);padding-bottom:6px;margin-top:36px;overflow-wrap:anywhere}
h2{font-size:17px;margin-top:26px}.cover{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:22px}
.cover h1{border:0;margin:0 0 6px;font-size:26px}.muted{color:var(--muted)}
.tw{overflow-x:auto}table{border-collapse:collapse;width:100%;background:var(--card);font-size:13.5px;margin:10px 0}
th,td{border:1px solid var(--line);padding:6px 9px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:rgba(127,127,127,.12)}.sev{color:#fff;border-radius:4px;padding:1px 8px;font-size:12px;white-space:nowrap}
ul{margin:6px 0 10px 20px;padding:0}li,p,h1,h2,h3{overflow-wrap:anywhere}a{color:var(--accent)}.links{font-size:13.5px;margin:2px 0 10px}
h3{font-size:15px;margin-top:20px}.field{margin:3px 0 6px}.field b{color:var(--muted);font-weight:600}
pre.cmd{background:#0f1f1e;color:#d7f0ec;border-radius:6px;padding:8px 10px;font:12.5px/1.45 Consolas,monospace;
white-space:pre-wrap;overflow-wrap:anywhere;margin:4px 0 8px}.risk{color:#fff;border-radius:8px;padding:10px 14px;
font-size:17px;font-weight:600;display:inline-block;margin:6px 0}
"""


def _sev_text(v: dict[str, Any]) -> str:
    return v.get("label") or SEV_LABEL[v["sev"]]


def _safe_url(u: str) -> str:
    return u if u.startswith(("https://", "http://")) else "#"


def _cell_html(v: Any) -> str:
    if isinstance(v, dict) and "sev" in v:
        return f'<span class="sev" style="background:{SEV_COLOR[v["sev"]]}">{html.escape(_sev_text(v))}</span>'
    return html.escape("" if v is None else str(v)).replace("\n", "<br>")


def _block_html(blk: Block) -> str:
    if blk["t"] == "h":
        badge = (f'<span class="sev" style="background:{SEV_COLOR[blk["sev"]]}">{SEV_LABEL[blk["sev"]]}</span> '
                 if blk.get("sev") in SEV_COLOR else "")
        return f"<h{blk['level']}>{badge}{html.escape(blk['text'])}</h{blk['level']}>"
    if blk["t"] == "p":
        return f"<p>{html.escape(blk['text'])}</p>"
    if blk["t"] == "list":
        tag = "ol" if blk.get("ordered") else "ul"
        return f"<{tag}>" + "".join(f"<li>{html.escape(i)}</li>" for i in blk["items"]) + f"</{tag}>"
    if blk["t"] == "links":
        return (f"<p class='links'><span class='muted'>{html.escape(blk['label'])}:</span> " + " · ".join(
            f"<a href='{html.escape(_safe_url(u))}' target='_blank' rel='noopener noreferrer'>{html.escape(t)}</a>"
            for t, u in blk["links"]) + "</p>")
    if blk["t"] == "table":
        return ("<div class='tw'><table><tr>" + "".join(f"<th>{html.escape(h)}</th>" for h in blk["headers"]) + "</tr>" +
                "".join("<tr>" + "".join(f"<td>{_cell_html(c)}</td>" for c in row) + "</tr>" for row in blk["rows"]) +
                "</table></div>")
    if blk["t"] == "field":
        if blk.get("items"):
            return (f"<div class='field'><b>{html.escape(blk['label'])}:</b><ul>" +
                    "".join(f"<li>{html.escape(i)}</li>" for i in blk["items"]) + "</ul></div>")
        return f"<p class='field'><b>{html.escape(blk['label'])}:</b> {html.escape(blk['text'])}</p>"
    if blk["t"] == "code":
        return (f"<div class='field'><b>{html.escape(blk['label'])}:</b></div>"
                f"<pre class='cmd'>{html.escape(chr(10).join(blk['lines']))}</pre>")
    if blk["t"] == "risk":
        return f"<div class='risk' style='background:{SEV_COLOR[blk['level']]}'>{html.escape(blk['label'])}</div>"
    return ""


def _date(result: dict[str, Any]) -> str:
    return str(result.get("started_at", "")).replace("T", " ")[:16]


def render_html(result: dict[str, Any], options: dict[str, Any], organization: str = "", css: str = "") -> str:
    level = level_of(options)
    title = report_title(level, part_of(options), options.get("kind", ""))
    simple = level == "simplificado"
    meta = (f"{html.escape(organization)}{' · ' if organization else ''}{html.escape(_date(result))}" if simple else
            f"{html.escape(organization)}{' · ' if organization else ''}Análise {html.escape(result.get('scan_id', ''))} · "
            f"{html.escape(result.get('started_at', ''))}")
    out = [f"<!DOCTYPE html><html lang='pt'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<title>{html.escape(title)} {html.escape(result.get('scan_id', ''))}</title><style>{css or CSS}</style></head><body><main>",
           f"<div class='cover'><h1>{html.escape(title)}</h1>",
           f"<div class='muted'>{meta}</div>",
           f"<p>Alvos: {html.escape(', '.join(t.get('target', '') for t in result.get('targets', [])))}</p></div>"]
    out += [_block_html(blk) for blk in build_blocks(result, options)]
    out.append("</main></body></html>")
    return "".join(out)


# ---- Markdown -------------------------------------------------------------
def _cell_md(v: Any) -> str:
    if isinstance(v, dict) and "sev" in v:
        return _sev_text(v)
    return ("" if v is None else str(v)).replace("|", "\\|").replace("\n", " ; ")


def render_markdown(result: dict[str, Any], options: dict[str, Any], organization: str = "") -> str:
    level = level_of(options)
    when = _date(result) if level == "simplificado" else f"Análise {result.get('scan_id')} · {result.get('started_at')}"
    out = [f"# {report_title(level, part_of(options), options.get('kind', ''))}", "",
           f"{organization + ' · ' if organization else ''}{when}", "",
           "Alvos: " + ", ".join(t.get("target", "") for t in result.get("targets", [])), ""]
    for blk in build_blocks(result, options):
        if blk["t"] == "h":
            badge = f"[{SEV_LABEL[blk['sev']]}] " if blk.get("sev") in SEV_LABEL else ""
            out += ["#" * (blk["level"] + 1) + " " + badge + blk["text"], ""]
        elif blk["t"] == "field":
            if blk.get("items"):
                out += [f"**{blk['label']}:**", ""] + [f"- {i}" for i in blk["items"]] + [""]
            else:
                out += [f"**{blk['label']}:** {blk['text']}", ""]
        elif blk["t"] == "code":
            out += [f"**{blk['label']}:**", "", "```"] + blk["lines"] + ["```", ""]
        elif blk["t"] == "risk":
            out += [f"**{blk['label']}**", ""]
        elif blk["t"] == "p":
            out += [blk["text"], ""]
        elif blk["t"] == "list":
            out += [f"{n + 1}. {i}" if blk.get("ordered") else f"- {i}" for n, i in enumerate(blk["items"])] + [""]
        elif blk["t"] == "links":
            out += [f"{blk['label']}: " + " · ".join(f"[{t}]({_safe_url(u)})" for t, u in blk["links"]), ""]
        elif blk["t"] == "table":
            out.append("| " + " | ".join(blk["headers"]) + " |")
            out.append("|" + "---|" * len(blk["headers"]))
            out += ["| " + " | ".join(_cell_md(c) for c in row) + " |" for row in blk["rows"]]
            out.append("")
    return "\n".join(out)


# ---- JSON -----------------------------------------------------------------
def render_json(result: dict[str, Any], options: dict[str, Any]) -> str:
    sections = options.get("sections") or list(REPORT_SECTIONS)
    keep = {SECTION_DATA[s] for s in sections if s in SECTION_DATA}
    module_keys = set(SECTION_DATA.values())
    filtered = {k: v for k, v in result.items() if k != "targets"}
    filtered["report_sections"] = sections
    filtered["report_level"] = level_of(options)
    filtered["targets"] = []
    for t in result.get("targets", []):
        ft = {k: v for k, v in t.items() if k not in module_keys or k in keep}
        if "resumo" not in sections:
            ft.pop("summary", None)
        filtered["targets"].append(ft)
    return json.dumps(filtered, ensure_ascii=False, indent=2)


# ---- PDF ------------------------------------------------------------------
def render_pdf(result: dict[str, Any], options: dict[str, Any], path: Path, organization: str = "") -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (ListFlowable, ListItem, PageBreak, Paragraph, SimpleDocTemplate,
                                    Spacer, Table, TableStyle)

    base = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=base["BodyText"], fontSize=9.5, leading=13)
    cell = ParagraphStyle("c", parent=body, fontSize=7.8, leading=9.8, wordWrap="CJK")
    head = ParagraphStyle("hc", parent=cell, fontName="Helvetica-Bold", textColor=colors.white)
    h1 = ParagraphStyle("h1", parent=base["Heading1"], fontSize=16, spaceBefore=6, textColor=colors.HexColor("#0b7a75"))
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontSize=12, spaceBefore=10)
    h3 = ParagraphStyle("h3", parent=base["Heading3"], fontSize=10.5, spaceBefore=8, spaceAfter=3)
    code = ParagraphStyle("code", parent=cell, fontName="Courier", fontSize=7.8, leading=9.6,
                          textColor=colors.HexColor("#d7f0ec"), backColor=colors.HexColor("#0f1f1e"), borderPadding=4,
                          leftIndent=4, rightIndent=4, spaceBefore=6, spaceAfter=8)
    esc = lambda s: html.escape("" if s is None else str(s))
    width = A4[0] - 30 * mm
    level = level_of(options)
    simple = level == "simplificado"
    part = part_of(options)
    kind = options.get("kind", "")
    title = report_title(level, part, kind)

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(15 * mm, 10 * mm, f"{title} · {result.get('scan_id', '')} · Confidencial")
        canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Página {doc.page}")
        canvas.restoreState()

    name, audience, _ = REPORT_LEVELS[level]
    story: list[Any] = [Spacer(1, 40 * mm if simple else 60 * mm),
                        Paragraph("Relatório de exposição" if simple else
                                  "Relatório de análise de IP<br/>Scanning, enumeração e vulnerabilidades" if kind == "ip" else
                                  "Relatório de footprinting<br/>" + ("Configurações corretas e dados obtidos" if part == "configuracoes"
                                                                      else "Possíveis falhas"),
                                  ParagraphStyle("t", parent=base["Title"], fontSize=28, leading=34)),
                        Paragraph("Etapa 3 do teste de intrusão: descoberta de hosts, scanning, enumeração, "
                                  "identificação e análise de vulnerabilidades e mitigação" if kind == "ip" else
                                  f"{name}, {audience}: " + ("o que qualquer pessoa consegue saber sobre a organização a "
                                                              "partir da Internet e o que fazer" if simple else
                                                              "configurações corretas e dados obtidos: os domínios, IPs, "
                                                              "contactos e tecnologias descobertos e o que está bem, "
                                                              "com o comando e o output que o comprovam"
                                                              if part == "configuracoes" else
                                                              "possíveis falhas: o que é possível descobrir a partir "
                                                              "de fora, com que ferramentas e comandos"),
                                  ParagraphStyle("s", parent=body, fontSize=12, leading=16, alignment=1, textColor=colors.grey)),
                        Spacer(1, 20 * mm)]
    targets = ", ".join(t.get("target", "") for t in result.get("targets", []))
    cover_rows = ([["Organização", organization or "-"], ["Alvos", targets], ["Data", _date(result)]] if simple else
                  [["Organização", organization or "-"], ["Análise", result.get("scan_id", "")],
                   ["Início", result.get("started_at", "")], ["Fim", result.get("finished_at", "")], ["Alvos", targets]]
                  + ([["Resumo", summary_sentence(result)]] if part == "configuracoes" else []))
    ct = Table([[Paragraph(esc(a), head), Paragraph(esc(b), body)] for a, b in cover_rows], colWidths=[35 * mm, width - 35 * mm])
    ct.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#0b7a75")),
                            ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [ct, PageBreak()]

    first = True
    for blk in build_blocks(result, options):
        if blk["t"] == "h":
            if blk["level"] == 1 and not first and not simple:     # o simplificado é curto: sem quebras de página
                story.append(PageBreak())
            first = False
            text = esc(blk["text"])
            if blk.get("sev") in SEV_COLOR:
                text = f"<font color='{SEV_COLOR[blk['sev']]}'>[{SEV_LABEL[blk['sev']]}]</font> " + text
            story.append(Paragraph(text, {1: h1, 2: h2}.get(blk["level"], h3)))
        elif blk["t"] == "field":
            if blk.get("items"):
                story.append(Paragraph(f"<b>{esc(blk['label'])}:</b>", body))
                story.append(ListFlowable([ListItem(Paragraph(esc(i), cell), leftIndent=10) for i in blk["items"]],
                                          bulletType="bullet", bulletFontSize=6, leftIndent=12))
            else:
                story.append(Paragraph(f"<b>{esc(blk['label'])}:</b> {esc(blk['text'])}", body))
            story.append(Spacer(1, 1 * mm))
        elif blk["t"] == "code":
            story.append(Paragraph(f"<b>{esc(blk['label'])}:</b>", body))
            story.append(Paragraph("<br/>".join(esc(x) for x in blk["lines"]), code))
        elif blk["t"] == "risk":
            rt = Table([[Paragraph(f"<b>{esc(blk['label'])}</b>", ParagraphStyle("rk", parent=body, fontSize=14, leading=18,
                                                                                 textColor=colors.white))]],
                       colWidths=[width * 0.6])
            rt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(SEV_COLOR[blk["level"]])),
                                    ("LEFTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 7),
                                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
            rt.hAlign = "LEFT"
            story += [rt, Spacer(1, 3 * mm)]
        elif blk["t"] == "p":
            story.append(Paragraph(esc(blk["text"]), body))
            story.append(Spacer(1, 2 * mm))
        elif blk["t"] == "list":
            if blk.get("ordered"):
                story.append(ListFlowable([ListItem(Paragraph(esc(i), body), leftIndent=14) for i in blk["items"]],
                                          bulletType="1", bulletFontSize=9, leftIndent=16))
            else:
                story.append(ListFlowable([ListItem(Paragraph(esc(i), cell), leftIndent=10) for i in blk["items"]],
                                          bulletType="bullet", bulletFontSize=6, leftIndent=12))
            story.append(Spacer(1, 2 * mm))
        elif blk["t"] == "links":
            story.append(Paragraph(f"<font color='grey'>{esc(blk['label'])}:</font> " + " · ".join(
                f"<link href='{esc(_safe_url(u))}' color='#0b7a75'>{esc(t)}</link>" for t, u in blk["links"]), cell))
            story.append(Spacer(1, 1.5 * mm))
        elif blk["t"] == "table" and blk["rows"]:
            n = len(blk["headers"])
            sample = [blk["headers"]] + [[_sev_text(c) if isinstance(c, dict) else max(str(c or "").split("\n"), key=len)
                                          for c in r] for r in blk["rows"][:40]]
            # Colunas com valores muito longos (CSP, registos TXT, listas de CVE) ganham largura, para o texto
            # completo caber sem a célula ficar mais alta do que a página.
            longest = [max(len(r[i]) for r in sample) for i in range(n)]
            weights = [max(9, min(48, m)) if m <= 200 else min(160, m / 4) for m in longest]
            col_w = [width * w / sum(weights) for w in weights]
            # Uma coluna nunca fica mais estreita do que a sua palavra mais comprida (até 24 letras): evita partir
            # nomes como "transfer-encoding" a meio. A largura em falta sai da coluna mais larga.
            words = [max((len(w) for r in [blk["headers"]] + sample[1:] for w in str(r[i]).split()), default=0)
                     for i in range(n)]
            for i, wd in enumerate(words):
                need = min(24, wd) * 4.6 + 8 - col_w[i]
                widest = max(range(n), key=lambda k: col_w[k])
                if need > 0 and widest != i and col_w[widest] - need > 60:
                    col_w[i] += need
                    col_w[widest] -= need
            data = [[Paragraph(esc(hd), head) for hd in blk["headers"]]]
            style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12302f")),
                     ("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                     ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]
            for ri, row in enumerate(blk["rows"], start=1):
                cells = []
                for ci, c in enumerate(row):
                    if isinstance(c, dict) and "sev" in c:
                        cells.append(Paragraph(f"<b>{esc(_sev_text(c))}</b>", ParagraphStyle("sv", parent=cell, textColor=colors.white)))
                        style.append(("BACKGROUND", (ci, ri), (ci, ri), colors.HexColor(SEV_COLOR[c["sev"]])))
                    else:
                        cells.append(Paragraph(esc(c).replace("\n", "<br/>"), cell))
                data.append(cells)
            tbl = Table(data, colWidths=col_w, repeatRows=1, splitInRow=1)   # uma linha enorme parte entre páginas
            tbl.setStyle(TableStyle(style))
            story += [tbl, Spacer(1, 3 * mm)]

    SimpleDocTemplate(str(path), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                      bottomMargin=18 * mm, title=f"{title} {result.get('scan_id', '')}",
                      author=organization or "Footprinting Helper").build(story, onFirstPage=footer, onLaterPages=footer)


def report_stem(result: dict[str, Any], options: dict[str, Any] | None = None, prefix: str = "") -> str:
    """Nome-base dos ficheiros do relatório, com o sufixo do nível: 20261205-101500_detalhado."""
    part = part_of(options)
    suffix = f"_{REPORT_PARTS[part][1]}" if part else ""
    return f"{prefix}{result.get('scan_id', 'relatorio')}_{level_of(options)}{suffix}"


def generate_reports(result: dict[str, Any], options: dict[str, Any], organization: str = "",
                     out_dir: Path | None = None) -> dict[str, str]:
    """Gera os formatos pedidos e devolve {formato: caminho}.

    Os nomes levam o sufixo do nível: _simplificado, ou, no detalhado, _detalhado_falhas e
    _detalhado_configuracoes-corretas. Sem "part" nas opções, o detalhado gera os dois relatórios: as chaves do
    segundo levam "_configuracoes" (ex.: "pdf_configuracoes"). O JSON sai só uma vez.
    """
    if level_of(options) == "detalhado" and not options.get("part"):
        paths = generate_reports(result, {**options, "part": "falhas"}, organization, out_dir)
        good = {**options, "part": "configuracoes",
                "formats": [f for f in options.get("formats") or ["pdf"] if f != "json"]}
        paths.update({f"{k}_configuracoes": v for k, v in generate_reports(result, good, organization, out_dir).items()})
        return paths
    out_dir = Path(out_dir or REPORTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = out_dir / report_stem(result, options)
    paths: dict[str, str] = {}
    for fmt in options.get("formats") or ["pdf"]:
        if fmt == "pdf":
            render_pdf(result, options, stem.with_suffix(".pdf"), organization)
        elif fmt == "html":
            stem.with_suffix(".html").write_text(render_html(result, options, organization), encoding="utf-8")
        elif fmt in ("md", "markdown"):
            fmt = "md"
            stem.with_suffix(".md").write_text(render_markdown(result, options, organization), encoding="utf-8")
        elif fmt == "json":
            stem.with_suffix(".json").write_text(render_json(result, options), encoding="utf-8")
        else:
            continue
        paths[fmt] = str(stem.with_suffix("." + fmt))
    return paths


def email_pdfs(result: dict[str, Any], options: dict[str, Any] | None = None, organization: str = "",
               out_dir: Path | None = None) -> list[str]:
    """Os 3 PDF que vão por e-mail: detalhado (possíveis falhas), detalhado (configurações corretas) e simplificado.

    Usa as secções e a gravidade mínima das opções; o nível e os formatos são sempre estes.
    """
    base = {k: v for k, v in (options or {}).items() if k != "part"}
    base["formats"] = ["pdf"]
    det = generate_reports(result, {**base, "level": "detalhado"}, organization, out_dir)
    simple = generate_reports(result, {**base, "level": "simplificado"}, organization, out_dir)
    return [det["pdf"], det["pdf_configuracoes"], simple["pdf"]]
