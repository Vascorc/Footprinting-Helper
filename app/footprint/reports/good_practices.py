"""Relatório "Configurações corretas e dados obtidos": os dados descobertos e o que a análise verificou e está bem configurado.

Complementa o relatório detalhado de possíveis falhas. Cada verificação positiva traz o que foi analisado e porque
importa, a ferramenta, o comando (o exato quando a aplicação corre um programa, como o nmap; senão o equivalente
reproduzível com os valores reais), um excerto do output que mostra o que está bem e de onde vieram os valores usados
no comando (IPs, portas, servidores de nomes...).

Só entram verificações que foram mesmo feitas e deram resultado positivo: o que não foi analisado vai para a secção
"Não verificado nesta análise".
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..engine.port_scan import RISKY_PORTS
from ..engine.provenance import _ctx, ip_origin_text, ip_origins, nmap_commands, whois_command

Block = dict[str, Any]
# Ordem das áreas no relatório.
AREAS = ["Proteção ativa", "HTTP", "Cookies", "Código-fonte", "URLs e ficheiros", "Ficheiros públicos", "DNS", "E-mail", "WHOIS",
         "Portas", "Shodan"]
MODULE_LABELS = {"http": "HTTP (cabeçalhos e HTTPS)", "tech": "Tecnologias", "source": "Código-fonte da página",
                 "urls": "URLs e ficheiros", "crawler": "Crawler e documentos", "dns": "DNS e e-mail (SPF/DMARC)",
                 "whois": "WHOIS", "rede": "Rede (dono dos IPs)", "motores": "Motores de pesquisa (Shodan)",
                 "competitiva": "Informação competitiva", "active": "Verificação ativa (ficheiros públicos)",
                 "ports": "Portas e vulnerabilidades (nmap)"}
HSTS_MIN = 15552000            # 6 meses, o mesmo limite da avaliação de cabeçalhos

HEADER_GOOD = {
    "strict-transport-security": (
        "HSTS ativo",
        "O HSTS obriga o browser a usar sempre HTTPS neste site durante o tempo indicado em max-age. Assim, um "
        "atacante na mesma rede não consegue forçar a ligação para HTTP (ataque 'SSL stripping')."),
    "content-security-policy": (
        "Content-Security-Policy definida",
        "A CSP diz ao browser de onde a página pode carregar scripts e outros recursos. É uma segunda barreira contra "
        "a injeção de JavaScript (XSS): mesmo que exista uma falha, o script do atacante fica limitado."),
    "x-frame-options": (
        "Proteção contra clickjacking",
        "O X-Frame-Options (ou o frame-ancestors da CSP) impede que outros sites mostrem esta página dentro de uma "
        "moldura invisível. Assim, ninguém consegue levar o visitante a clicar em botões da página sem saber."),
    "x-content-type-options": (
        "X-Content-Type-Options: nosniff",
        "Com nosniff, o browser respeita o tipo de ficheiro anunciado pelo servidor e não tenta adivinhá-lo. Evita que "
        "um ficheiro de texto ou imagem seja executado como script."),
    "referrer-policy": (
        "Referrer-Policy definida",
        "A Referrer-Policy limita o endereço da página que o browser envia aos sites para onde o visitante segue. "
        "Evita que caminhos ou parâmetros internos cheguem a terceiros."),
    "permissions-policy": (
        "Permissions-Policy definida",
        "A Permissions-Policy diz que funcionalidades do browser (câmara, microfone, localização...) a página e os "
        "scripts de terceiros podem usar. Reduz o que um script malicioso consegue fazer."),
}


def _check(area: str, title: str, what: str, tool: str, command: list[str], output: list[str], origin: list[str],
           output_label: str = "Excerto do output") -> dict[str, Any]:
    return {"area": area, "title": title, "what": what, "tool": tool, "command": [c for c in command if c],
            "output": [o for o in output if o is not None], "output_label": output_label,
            "origin": [o for o in origin if o]}


def _mask_cookie(raw: str) -> str:
    """Set-Cookie com o valor do cookie escondido: sessao=****; Path=/; Secure; HttpOnly."""
    first, _, rest = raw.partition(";")
    name = first.split("=", 1)[0].strip()
    return f"{name}=****" + (f";{rest}" if rest else "")


def _final_headers(t: dict[str, Any]) -> list[dict[str, Any]]:
    return (t.get("http") or {}).get("headers") or []


def _header_line(t: dict[str, Any], name: str) -> str | None:
    for h in _final_headers(t):
        if h.get("name", "").lower() == name:
            return f"{h['name']}: {h.get('value', '')}"
    return None


def _page_origin(t: dict[str, Any]) -> str:
    c = _ctx(t)
    return f"página {c['url']}: o alvo indicado ({t.get('target')}) depois de seguir os redirecionamentos" if c["url"] else ""


def _nmap_lines(t: dict[str, Any]) -> list[str]:
    """Output normal do nmap: o guardado na análise ou, nas análises antigas, o do ficheiro em command-output."""
    ports = t.get("ports") or {}
    lines: list[str] = []
    for r in ports.get("raw_outputs") or []:
        lines += (r.get("output") or "").splitlines()
    if lines:
        return lines
    for f in ports.get("output_files") or []:
        p = Path(f)
        if "port-scan" not in p.parts or not p.exists():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        parts = text.split("=" * 78)
        if len(parts) > 1:
            lines += parts[1].strip().splitlines()
    return lines


def _scanned_ports(cmd: list[str]) -> list[int]:
    out: list[int] = []
    for i, a in enumerate(cmd):
        if a == "-p" and i + 1 < len(cmd):
            for part in str(cmd[i + 1]).split(","):
                part = part.split(":")[-1]
                if "-" in part:
                    lo, _, hi = part.partition("-")
                    if lo.isdigit() and hi.isdigit() and int(hi) - int(lo) < 70000:
                        out += list(range(int(lo), int(hi) + 1))
                elif part.isdigit():
                    out.append(int(part))
    return out


# ─────────────────────────── verificações ───────────────────────────
def _http_checks(t: dict[str, Any], ips: dict[str, list[str]]) -> list[dict[str, Any]]:
    http = t.get("http") or {}
    if not http or http.get("error") and not http.get("final_url"):
        return []
    c = _ctx(t)
    out: list[dict[str, Any]] = []
    page = _page_origin(t)
    server_ips = [ip_origin_text(ip, ips) for ip in (http.get("server_ips") or [])[:2]]
    chain = http.get("redirect_chain") or []
    if http.get("is_https"):
        lines = []
        for hop in chain:
            loc = next((h.get("value") for h in hop.get("headers", []) if h.get("name", "").lower() == "location"), None)
            lines.append(f"{hop.get('protocol') or 'HTTP'} {hop.get('status')}  {hop.get('url')}")
            if loc:
                lines.append(f"  location: {loc}")
        from_http = any(str(h.get("url", "")).startswith("http://") for h in chain)
        start = t.get("url") or c["url"]
        http_start = "http://" + start.split("://", 1)[-1] if from_http else start
        out.append(_check(
            "HTTP", "HTTPS ativo" + (", com redirecionamento de http para https" if from_http else ""),
            "Verificou-se se o site responde por HTTPS (ligação cifrada). Sem HTTPS, quem está na mesma rede "
            "consegue ler ou alterar o que o visitante envia, incluindo palavras-passe.",
            "httpx (pedidos seguindo os redirecionamentos um a um)",
            [f"curl -sIL {http_start} | grep -iE '^(HTTP|location)'"],
            lines or [f"{http.get('protocol') or 'HTTP'} {http.get('status')}  {http.get('final_url')}"],
            [f"endereço {start}: o alvo indicado ({t.get('target')})"] + server_ips,
            "Cadeia de pedidos (estado e Location de cada salto)"))
    for sh in http.get("security_headers") or []:
        name = sh.get("header", "")
        if sh.get("status") != "presente" or name not in HEADER_GOOD:
            continue
        line = _header_line(t, name)
        note = sh.get("note") or ""
        if not line and "frame-ancestors" in note:
            line = _header_line(t, "content-security-policy")
        if not line:
            continue
        title, why = HEADER_GOOD[name]
        if name == "strict-transport-security":
            m = re.search(r"max-age=(\d+)", line, re.I)
            if m and int(m.group(1)) >= HSTS_MIN:
                title += f" (max-age de {int(m.group(1)) // 86400} dias)"
        grep = name if line.lower().startswith(name) else "content-security-policy"
        out.append(_check("HTTP", title, why, "httpx + avaliação de cabeçalhos de segurança da ferramenta",
                          [f"curl -sI {c['url']} | grep -i '^{grep}:'"], [line],
                          [page] + server_ips + [f"cabeçalho {name} lido na resposta HTTP dessa página"],
                          "Linha do cabeçalho na resposta"))
    names = {h.get("name", "").lower(): h.get("value", "") for h in _final_headers(t)}
    if _final_headers(t):
        server = names.get("server")
        leaks = [n for n in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator") if n in names]
        # Só quando o relatório de falhas também não aponta nada (leaking_headers vazio): sem contradições.
        if not leaks and not http.get("leaking_headers") and (server is None or not re.search(r"\d", server)):
            out.append(_check(
                "HTTP", "Os cabeçalhos não revelam versões de software",
                "Procurou-se nos cabeçalhos da resposta o nome e a versão do software do servidor (Server, X-Powered-By "
                "e semelhantes). Sem versões à vista, um atacante não sabe logo que falhas conhecidas procurar.",
                "httpx + tabela de cabeçalhos da ferramenta",
                [f"curl -sI {c['url']} | grep -iE '^(server|x-powered-by|x-aspnet-version|x-generator):'"],
                [f"server: {server}" if server is not None else "(sem cabeçalho Server)",
                 "(sem X-Powered-By, X-AspNet-Version nem X-Generator)"],
                [page] + server_ips, "Cabeçalhos relevantes na resposta"))
    return out


def _cookie_checks(t: dict[str, Any], ips: dict[str, list[str]]) -> list[dict[str, Any]]:
    cookies = (t.get("source") or {}).get("cookies") or []
    if not cookies or any(ck.get("issues") for ck in cookies):
        return []
    raw = [h.get("value", "") for h in _final_headers(t) if h.get("name", "").lower() == "set-cookie"]
    lines = [f"set-cookie: {_mask_cookie(r)}" for r in raw] or [
        f"set-cookie: {ck['name']}=****; Secure; HttpOnly; SameSite={ck.get('samesite')}" for ck in cookies]
    c = _ctx(t)
    return [_check(
        "Cookies", f"Cookies com Secure, HttpOnly e SameSite ({len(cookies)})",
        "Verificaram-se os atributos de cada cookie enviado pela página. Secure só deixa o cookie viajar por HTTPS, "
        "HttpOnly impede que scripts o leiam e SameSite limita o envio a partir de outros sites (CSRF).",
        "httpx + análise de cookies da ferramenta", [f"curl -sI {c['url']} | grep -i '^set-cookie:'"], lines,
        [_page_origin(t)] + [ip_origin_text(ip, ips) for ip in ((t.get("http") or {}).get("server_ips") or [])[:1]],
        "Linhas Set-Cookie (valor escondido)")]


def _source_checks(t: dict[str, Any]) -> list[dict[str, Any]]:
    src = t.get("source") or {}
    if not src:
        return []
    c = _ctx(t)
    out = []
    comments = src.get("comments") or []
    scripts = src.get("scripts") or {}
    ext = scripts.get("external") or []
    third = [s for s in ext if s.get("third_party")]
    summary = [(f"{len(comments)} comentário(s) HTML analisados, nenhum com palavras-passe, chaves ou caminhos internos"
                if comments else "nenhum comentário HTML na página")
               if not any(cm.get("alerts") for cm in comments) else None,
               f"{len(third)} script(s) de outros domínios, todos com integrity (SRI)"
               if third and not scripts.get("third_party_without_sri") else None,
               f"{len(ext)} script(s) externos, nenhum com source map publicado"
               if ext and not scripts.get("source_maps") else None]
    summary = [s for s in summary if s]
    if summary:
        out.append(_check(
            "Código-fonte", "Código-fonte da página sem dados sensíveis expostos",
            "Leu-se o HTML da página inicial à procura de comentários com dados internos, de scripts de terceiros sem "
            "verificação de integridade (SRI) e de source maps. Estes três pontos dão pistas ou um caminho de ataque "
            "quando estão mal.",
            "httpx + análise de código-fonte da ferramenta",
            [f"curl -s {c['url']} | grep -oE '<!--.*?-->|<script[^>]+src=[^>]+>|sourceMappingURL=[^ ]+'"],
            summary, [_page_origin(t)], "Resumo do que foi verificado"))
    return out


def _urls_checks(t: dict[str, Any]) -> list[dict[str, Any]]:
    u = t.get("urls")
    if not u or u.get("sensitive_files"):
        return []
    files = u.get("files") or []
    n = u.get("internal_url_count") or 0
    c = _ctx(t)
    return [_check(
        "URLs e ficheiros", "Nenhum ficheiro sensível ligado nas páginas",
        "Juntaram-se as ligações internas das páginas visitadas e procuraram-se ficheiros que não deviam estar "
        "públicos (backups, bases de dados, .env, .git, logs). Nenhum apareceu ligado no site.",
        "análise de URLs da ferramenta (sobre as páginas percorridas pelo crawler)",
        [f"curl -s {c['url']} | grep -oiE 'href=\"[^\"]+\\.(zip|bak|sql|env|log|old|tar|gz)\"'"],
        [f"{n} URL internos analisados, {len(files)} ficheiro(s) ligados, 0 sensíveis"],
        [_page_origin(t)], "Resumo do que foi verificado")]


def _active_checks(t: dict[str, Any]) -> list[dict[str, Any]]:
    act = t.get("active") or {}
    if not act:
        return []
    c = _ctx(t)
    out = []
    files = act.get("files") or {}
    for name in (".well-known/security.txt", "security.txt"):
        f = files.get(name) or {}
        if f.get("found"):
            url = f"{c['root']}/{name}"
            excerpt = (f.get("excerpt") or "").splitlines()[:6] or [f"HTTP {f.get('status')}"]
            out.append(_check(
                "Ficheiros públicos", "security.txt publicado",
                "Procurou-se o ficheiro security.txt, que diz a quem reportar uma falha de segurança. Com ele, quem "
                "encontra um problema sabe a quem avisar, em vez de o divulgar ou ignorar.",
                "httpx (pedido ao ficheiro)", [f"curl -s {url}"], excerpt,
                [f"endereço {url}: caminho padrão (RFC 9116) na raiz do site {c['root']}"], "Início do ficheiro"))
            break
    ep = act.get("error_page") or {}
    if ep and not ep.get("signature") and not ep.get("version"):
        probe = f"{c['root']}/<caminho-inexistente>"
        out.append(_check(
            "Ficheiros públicos", "Página de erro não revela o servidor",
            "Pediu-se uma página que não existe para ver a página de erro. Quando ela mostra o nome e a versão do "
            "servidor, dá a um atacante a informação de que precisa para procurar falhas conhecidas.",
            "httpx (pedido a um caminho aleatório)", [f"curl -s {probe}"],
            [f"HTTP {ep.get('status')}; sem assinatura de servidor nem versão no corpo da página de erro"],
            [f"site {c['root']}: o alvo indicado ({t.get('target')}) depois de seguir os redirecionamentos",
             "caminho aleatório gerado pela ferramenta para garantir uma página inexistente"],
            "Resultado registado pela aplicação"))
    return out


def _dns_checks(t: dict[str, Any], ips: dict[str, list[str]]) -> list[dict[str, Any]]:
    d = t.get("dns") or {}
    if not d:
        return []
    domain = d.get("domain") or _ctx(t)["domain"]
    recs = (d.get("records") or {}).get(domain, {})
    dom_origin = f"domínio {domain} derivado do alvo {t.get('target')}"
    out = []
    refused = [z for z in d.get("zone_transfer") or [] if not z.get("allowed")]
    if refused and not d.get("zone_transfer_open"):
        output, origin = [], [dom_origin]
        for z in refused:
            ns, ip = z.get("nameserver"), z.get("ip")
            output += [f"; <<>> AXFR {domain} @{ns}" + (f" ({ip})" if ip else ""),
                       f"; Transfer failed: {z.get('detail') or 'recusado'}"]
            origin += [f"servidor de nomes {ns} obtido do registo NS de {domain}",
                       f"IP {ip} de {ns} obtido do registo DNS A de {ns}" if ip else ""]
        n = len(refused)
        out.append(_check(
            "DNS", f"Transferência de zona (AXFR) recusada {'no servidor' if n == 1 else f'nos {n} servidores'} de nomes",
            "Pediu-se a cada servidor de nomes a cópia completa da zona DNS (AXFR). Recusar este pedido a "
            "desconhecidos impede que alguém obtenha de uma vez todos os nomes e IPs internos do domínio.",
            "dnspython (pedido AXFR a cada servidor de nomes)",
            [f"dig AXFR {domain} @{z.get('nameserver')}" for z in refused], output, origin,
            "Resposta registada pela aplicação (uma por servidor de nomes)"))
    ns_list = d.get("nameservers") or [n.rstrip(".") for n in recs.get("NS", [])]
    if len(ns_list) >= 2:
        out.append(_check(
            "DNS", f"{len(ns_list)} servidores de nomes",
            "Contaram-se os servidores de nomes do domínio. Com dois ou mais, o domínio continua a resolver quando um "
            "deles falha ou é atacado.",
            "dnspython (consulta NS)", [f"dig NS {domain} +short"], [f"{n}." for n in ns_list], [dom_origin],
            "Resposta à consulta NS"))
    if recs.get("CAA"):
        out.append(_check(
            "DNS", "Registo CAA presente",
            "Procurou-se o registo CAA, que diz que autoridades de certificação podem emitir certificados para o "
            "domínio. Limita quem consegue obter um certificado válido em nome da organização.",
            "dnspython (consulta CAA)", [f"dig CAA {domain} +short"], recs["CAA"], [dom_origin],
            "Resposta à consulta CAA"))
    spf = d.get("spf") or {}
    if spf.get("status") == "bom" and spf.get("record"):
        out.append(_check(
            "E-mail", "SPF restritivo (-all)" if "-all" in spf["record"] else "SPF bem configurado",
            "Avaliou-se o registo SPF, que diz que servidores podem enviar e-mail em nome do domínio. Com -all, os "
            "e-mails enviados por outros servidores são rejeitados, o que dificulta o phishing com o remetente da "
            "organização.",
            "dnspython (registo TXT) + avaliação SPF da ferramenta", [f"dig TXT {domain} +short | grep spf1"],
            [f'"{spf["record"]}"'], [dom_origin], "Registo TXT"))
    dmarc = d.get("dmarc") or {}
    rec = dmarc.get("record") or ""
    m = re.search(r"\bp=(\w+)", rec, re.I)
    if m and m.group(1).lower() in ("reject", "quarantine"):
        out.append(_check(
            "E-mail", f"DMARC com p={m.group(1).lower()}",
            "Avaliou-se a política DMARC, que diz aos servidores de e-mail o que fazer com mensagens que falham o SPF "
            "ou o DKIM. Com reject ou quarantine, os e-mails falsos com o domínio da organização são bloqueados ou "
            "vão para o spam.",
            "dnspython (registo TXT de _dmarc) + avaliação DMARC da ferramenta",
            [f"dig TXT _dmarc.{domain} +short"], [f'"{rec}"'],
            [dom_origin, f"nome _dmarc.{domain}: o nome padrão do registo DMARC"], "Registo TXT"))
    return out


def _whois_checks(t: dict[str, Any]) -> list[dict[str, Any]]:
    w = t.get("whois") or {}
    if not w or not (w.get("raw") or w.get("expires")):
        return []
    raw_lines = [ln.strip() for ln in (w.get("raw") or "").splitlines() if ln.strip()]
    domain = w.get("domain") or _ctx(t)["domain"]
    src = f"{w.get('source') or 'WHOIS'}" + (f" em {w['server']}" if w.get("server") else "")
    origin = [f"domínio {domain} derivado do alvo {t.get('target')}", f"servidor {w.get('server')} escolhido pelo "
              f"domínio de topo .{domain.rsplit('.', 1)[-1]}" if w.get("server") else ""]
    out = []

    def grab(*keys: str) -> list[str]:
        return [ln for ln in raw_lines if any(ln.lower().startswith(k) for k in keys)][:4]

    days = w.get("days_to_expiry")
    if isinstance(days, int) and days > 90:
        out.append(_check(
            "WHOIS", f"Domínio longe da expiração ({days} dias)",
            "Leu-se a data de expiração do registo do domínio. Um domínio que expira sem ser renovado pode ser "
            "registado por outra pessoa, que passa a controlar o site e o e-mail.",
            f"WHOIS/RDAP ({src})", [whois_command(t)],
            grab("expir", "registry expiry", "paid-till") or [f"Expira em: {w.get('expires')}"], origin,
            "Linhas do WHOIS"))
    if w.get("privacy"):
        out.append(_check(
            "WHOIS", "Privacidade WHOIS ativa",
            "Verificou-se se o registo WHOIS mostra nomes, e-mails ou moradas dos contactos do domínio. Com a "
            "privacidade ativa, esses dados não ficam disponíveis para engenharia social e phishing.",
            f"WHOIS/RDAP ({src})", [whois_command(t)],
            grab("registrant", "owner", "admin") or ["(contactos escondidos pelo serviço de privacidade)"], origin,
            "Linhas do WHOIS"))
    ds = [ln for ln in raw_lines if re.search(r"\bIN\s+DS\b|^ds record|delegation signed", ln, re.I)]
    if ds:
        out.append(_check(
            "WHOIS", "DNSSEC ativo (registo DS no domínio de topo)",
            "Procurou-se no WHOIS o registo DS, que liga o domínio à cadeia de assinaturas DNSSEC. Com DNSSEC, as "
            "respostas DNS vêm assinadas e não podem ser falsificadas pelo caminho.",
            f"WHOIS/RDAP ({src})", [whois_command(t), f"dig DS {domain} +short"], ds[:3], origin,
            "Linhas do WHOIS"))
    return out


def _port_checks(t: dict[str, Any], ips: dict[str, list[str]]) -> list[dict[str, Any]]:
    ports = t.get("ports") or {}
    hosts = ports.get("hosts") or []
    if not hosts:
        return []
    engine = ports.get("engine") or "nmap"
    lines = _nmap_lines(t)
    cmds = ports.get("commands") or []
    out = []
    for h in hosts:
        ip = h.get("ip")
        cmd_txt = nmap_commands(t, ip) if engine == "nmap" else [" ".join(map(str, c)) for c in cmds]
        scanned = []
        for c in cmds:
            if ip in map(str, c):
                scanned += _scanned_ports([str(x) for x in c])
        by_port = {p.get("port"): p for p in h.get("ports") or []}
        risky_scanned = [p for p in dict.fromkeys(scanned) if p in RISKY_PORTS]
        closed = [p for p in risky_scanned if (by_port.get(p) or {}).get("state") != "open"]
        open_risky = [p for p in risky_scanned if (by_port.get(p) or {}).get("state") == "open"]
        origin = [ip_origin_text(ip, ips), "portas da lista do perfil escolhido no varrimento (argumento -p do comando)"]
        if closed and not open_risky:
            shown = [p for p in closed if p in by_port]
            # O resumo do nmap e a tabela de portas: as sensíveis não aparecem abertas (estão nas "Not shown" ou
            # aparecem como filtered/closed).
            excerpt = [ln for ln in lines if re.match(r"^(PORT\s|Not shown:|All \d+ scanned|\d+/(tcp|udp)\s)", ln)]
            if not excerpt:
                excerpt = [f"{p}/{(by_port[p].get('protocol') or 'tcp')} {by_port[p].get('state')}" for p in shown]
                hidden = len(scanned) - len(h.get("ports") or [])
                if hidden > 0:
                    excerpt.insert(0, f"Not shown: {hidden} closed/filtered ports")
            names = ", ".join(f"{p} ({RISKY_PORTS[p][0]})" for p in closed[:10])
            more = f" e mais {len(closed) - 10}" if len(closed) > 10 else ""
            out.append(_check(
                "Portas", f"Portas sensíveis fechadas ou filtradas em {ip} ({len(closed)})",
                "Testaram-se as portas de serviços que nunca deviam estar abertos para a Internet (acesso remoto, "
                f"partilha de ficheiros, bases de dados). Em {ip} estão todas fechadas ou filtradas: {names}{more}.",
                f"{engine} (varrimento de portas)", cmd_txt, excerpt, origin, "Linhas do output do nmap"))
        open_ports = [p for p in h.get("ports") or [] if p.get("state") == "open"]
        # Só serviços com versão identificada: sem versão, o vulners não tem com que comparar.
        affected = " ".join(a for v in (ports.get("vulns") or {}).get("vulns") or [] for a in v.get("affected") or [])
        clean = [p for p in open_ports if p.get("product") and p.get("version") and not p.get("vulners")
                 and f"{ip}:{p.get('port')}/" not in affected and p.get("port") not in RISKY_PORTS
                 and not any(sc.get("id") == "vulners" and (sc.get("output") or "").strip() for sc in p.get("scripts") or [])]
        if clean and engine == "nmap" and any("vulners" in c for c in cmd_txt):
            excerpt = [ln for ln in lines if re.match(r"^PORT\s", ln)]
            for p in clean:
                excerpt += [ln for ln in lines if ln.startswith(f"{p['port']}/")]
            if len(excerpt) <= 1:
                excerpt = [f"{p['port']}/{p.get('protocol', 'tcp')} open {p.get('service') or ''} "
                           f"{p.get('product') or ''} {p.get('version') or ''}".rstrip() for p in clean]
            out.append(_check(
                "Portas", f"Serviços abertos sem CVE conhecidos em {ip}",
                "Para cada serviço aberto, o nmap identificou o produto e a versão e o script vulners procurou falhas "
                "públicas (CVE) dessa versão. Nenhuma foi encontrada para os serviços indicados.",
                "nmap -sV + script NSE vulners", cmd_txt, excerpt + ["(sem resultados do script vulners)"],
                origin + [f"versões identificadas pelo nmap -sV em {ip}"], "Linhas do output do nmap"))
    return out


def _shodan_checks(t: dict[str, Any], ips: dict[str, list[str]]) -> list[dict[str, Any]]:
    out = []
    for e in (t.get("motores") or {}).get("internetdb") or []:
        ip = e.get("ip")
        if not ip or e.get("error") or e.get("vulns") or any(p in RISKY_PORTS for p in e.get("ports") or []):
            continue
        summary = {"ip": ip, "ports": e.get("ports") or [], "vulns": e.get("vulns") or [], "cpes": e.get("cpes") or []}
        out.append(_check(
            "Shodan", f"Shodan sem CVE nem portas sensíveis para {ip}",
            "Consultou-se o Shodan InternetDB, que mostra o que o Shodan já viu neste IP, sem contactar o servidor. "
            "Não há CVE associados nem portas de serviços sensíveis, ou seja, quem procura alvos fáceis não o "
            "encontra aqui.",
            "Shodan InternetDB (API pública)", [f"curl -s https://internetdb.shodan.io/{ip}"],
            [json.dumps(summary, ensure_ascii=False)], [ip_origin_text(ip, ips)], "JSON resumido"))
    return out


def _protection_checks(t: dict[str, Any], probes: bool) -> list[dict[str, Any]]:
    """O site bloqueou a ferramenta a meio da análise: tem uma defesa ativa contra ataques automáticos."""
    blk = t.get("blocked") or {}
    if not blk:
        return []
    c = _ctx(t)
    files = (t.get("active") or {}).get("files") or {}
    answered = [f"{name} (HTTP {f['status']})" for name, f in files.items() if f.get("status")]
    if probes:
        trigger = ("poucos segundos depois de receber as sondas típicas de um ataque automático (páginas que não "
                   "existem, terminadas em .php, .aspx e .jsp, e caminhos de CMS)")
        sensitivity = ""
    else:
        trigger = ("ao fim de poucos pedidos normais (a página inicial, o robots.txt e ficheiros públicos como o "
                   "humans.txt), sem sondas de ataque e com pedidos espaçados")
        sensitivity = (" A proteção é muito sensível: reage ao padrão de um cliente automático (vários pedidos "
                       "seguidos, alguns com resposta 404) e não só a pedidos agressivos, e espaçar os pedidos apenas "
                       "atrasa o bloqueio.")
    return [_check(
        "Proteção ativa", "O site bloqueia ferramentas de reconhecimento automático",
        f"Durante a análise, o site deixou de aceitar ligações do IP da ferramenta {trigger}. Isto mostra que existe "
        "uma proteção ativa (firewall de aplicação/WAF, fail2ban ou equivalente) que reconhece tráfego automático e "
        f"bloqueia a origem.{sensitivity} É uma boa prática: trava a fase de reconhecimento de um atacante logo no "
        "início, antes de ele chegar a ver versões, páginas internas ou portas. A ter em conta: o bloqueio é por IP, "
        "por isso numa rede partilhada (empresa, universidade, operador móvel) pode cortar o acesso a utilizadores "
        "legítimos que saiam pelo mesmo IP; convém que a equipa saiba como desbloquear um IP e por quanto tempo dura "
        "o bloqueio. Consequência para este relatório: os passos seguintes (crawler, versões, portas) foram "
        "interrompidos, por isso a ausência de achados nessas áreas não significa que estejam bem.",
        "footprint (deteção de bloqueio)", [],
        [f"Bloqueio detetado às {blk.get('at')} ({blk.get('reason')}: o servidor deixou de aceitar ligações)",
         "Pedidos respondidos antes do bloqueio: página inicial" + (", " + ", ".join(answered) if answered else ""),
         "Sondas de atacante nesta análise: " + ("sim" if probes else "não"),
         "Passos que tocam no site interrompidos a partir daí (crawler, versões, portas e vulnerabilidades)"],
        [f"site {c['root']}: o alvo indicado ({t.get('target')})",
         "a aplicação considera bloqueio quando o site já tinha respondido e depois falha 2 pedidos seguidos"],
        "Resultado registado pela aplicação")]


def good_checks(t: dict[str, Any], extra_ips: list[str] | tuple[str, ...] = (),
                probes: bool = False) -> list[dict[str, Any]]:
    """Todas as verificações positivas de um alvo, pela ordem das áreas."""
    ips = ip_origins(t, extra_ips)
    ran = set(t.get("modules_run") or [])
    checks: list[dict[str, Any]] = _protection_checks(t, probes)
    if not ran or "http" in ran:
        checks += _http_checks(t, ips)
    if not ran or "source" in ran:
        checks += _cookie_checks(t, ips) + _source_checks(t)
    if not ran or "urls" in ran:
        checks += _urls_checks(t)
    if not ran or "active" in ran:
        checks += _active_checks(t)
    if not ran or "dns" in ran:
        checks += _dns_checks(t, ips)
    if not ran or "whois" in ran:
        checks += _whois_checks(t)
    if not ran or "ports" in ran:
        checks += _port_checks(t, ips)
    if not ran or "motores" in ran:
        checks += _shodan_checks(t, ips)
    return sorted(checks, key=lambda c: AREAS.index(c["area"]) if c["area"] in AREAS else 99)


def not_checked(t: dict[str, Any], all_modules: list[str]) -> list[str]:
    ran = set(t.get("modules_run") or [])
    return [MODULE_LABELS.get(m, m) for m in all_modules if m not in ran and m != "competitiva"]


# ─────────────────────────── blocos do relatório ───────────────────────────
def summary_sentence(result: dict[str, Any]) -> str:
    """ "N verificações bem configuradas em M áreas" (para a capa e o início do relatório)."""
    extra_ips = ((result.get("config") or {}).get("port_scan") or {}).get("extra_ips") or []
    probes = bool((result.get("config") or {}).get("attack_probes"))
    checks = [c for t in result.get("targets", []) for c in good_checks(t, extra_ips, probes)]
    total, areas = len(checks), len({c["area"] for c in checks})
    return (f"{total} verificaç{'ão' if total == 1 else 'ões'} bem configurada{'' if total == 1 else 's'} em "
            f"{areas} área{'' if areas == 1 else 's'}")


def build_good_blocks(result: dict[str, Any], options: dict[str, Any]) -> list[Block]:
    from ..config import MODULES
    from .builder import CODE, F, H, L, P, T
    from .data_inventory import build_data_blocks

    extra_ips = ((result.get("config") or {}).get("port_scan") or {}).get("extra_ips") or []
    blocks: list[Block] = []
    probes = bool((result.get("config") or {}).get("attack_probes"))
    per_target = [(t, good_checks(t, extra_ips, probes)) for t in result.get("targets", [])]
    blocks.append(P(f"{summary_sentence(result)}. Este relatório complementa o de possíveis falhas: "
                    "mostra primeiro os dados obtidos (domínios, IPs, contactos, pessoas, tecnologias) e depois o que "
                    "foi analisado e está bem, com o comando usado, a parte do output que o comprova e de onde vieram "
                    "os valores usados no comando."))
    for t, checks in per_target:
        blocks.append(H(t.get("target", "?"), 1))
        blocks.extend(build_data_blocks(t))
        blocks.append(H("Configurações corretas"))
        by_area: dict[str, list[dict[str, Any]]] = {}
        for c in checks:
            by_area.setdefault(c["area"], []).append(c)
        if checks:
            blocks.append(H("Índice por área"))
            blocks.append(T(["Área", "Verificações", "O que está bem"],
                            [[a, str(len(cs)), "; ".join(c["title"] for c in cs)] for a, cs in by_area.items()]))
        else:
            blocks.append(P("Nenhuma das verificações feitas deu um resultado claramente positivo neste alvo."))
        n = 0
        for area, cs in by_area.items():
            blocks.append(H(area))
            for c in cs:
                n += 1
                blocks.append(H(f"{n}. {c['title']}", 3))
                blocks.append(F("O que foi analisado e porque importa", c["what"]))
                blocks.append(F("Ferramenta", c["tool"]))
                if c["command"]:
                    blocks.append(CODE("Comando usado", c["command"]))
                if c["output"]:
                    blocks.append(CODE(c["output_label"], c["output"]))
                if c["origin"]:
                    blocks.append(F("Origem dos dados", items=c["origin"]))
        missing = not_checked(t, list(MODULES))
        if missing:
            blocks.append(H("Não verificado nesta análise"))
            blocks.append(P("Estes módulos não correram, por isso nada se pode afirmar sobre eles neste relatório:"))
            blocks.append(L(missing))
    return blocks
