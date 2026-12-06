"""Explicação, ferramenta, comando e origem dos dados de cada achado (para o relatório detalhado).

Cada achado criado em scan.summarize leva um "kind" (o tipo de achado) e o contexto que o identifica (IP, porta,
cabeçalho, CVE...). A partir disso e dos dados em bruto do alvo, este módulo junta:
  - explanation: o que é e porque é um risco (2 a 4 frases);
  - tool: a ferramenta que o descobriu;
  - command: o comando exato (nmap) ou o comando equivalente reproduzível com os valores reais (curl, dig, whois);
  - origin: de onde veio cada variável usada (IPs, servidores de nomes, portas, versões).

Os achados guardados antes desta versão não têm "kind": infer_kind deduz o tipo a partir da área e do texto, para os
JSON antigos continuarem a dar um relatório detalhado.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from .http_analysis import HEADER_RISK

# ─────────────────────────── explicações e ferramentas por tipo de achado ───────────────────────────
EXPLAIN: dict[str, tuple[str, str]] = {
    "https": ("O site aceita ligações em HTTP, sem cifra. Quem estiver na mesma rede do visitante (por exemplo num "
              "Wi-Fi público) pode ler e alterar o que é enviado, incluindo palavras-passe e cookies de sessão.",
              "httpx (pedido HTTP ao site, seguindo os redirecionamentos um a um)"),
    "header_leak": ("O servidor anuncia nos cabeçalhos da resposta o software que usa e, por vezes, a versão. Não é uma "
                    "falha por si, mas poupa trabalho a um atacante: basta procurar falhas conhecidas dessa versão.",
                    "httpx + tabela de cabeçalhos da ferramenta (HEADER_INFO)"),
    "sec_header": ("Os cabeçalhos de segurança pedem ao browser proteções extra (forçar HTTPS, bloquear molduras, "
                   "limitar scripts). Quando faltam ou estão fracos, o browser não ativa essa proteção e certos ataques "
                   "ao visitante ficam mais fáceis.",
                   "httpx + avaliação de cabeçalhos de segurança da ferramenta"),
    "tech_version": ("A versão exata de um componente fica visível para quem visita o site. Com ela, um atacante procura "
                     "logo as falhas conhecidas (CVE) dessa versão; o risco real depende de a versão estar desatualizada.",
                     "Assinaturas de tecnologias da ferramenta (como o Wappalyzer/WhatWeb), sobre a resposta HTTP"),
    "html_comment": ("Os comentários HTML não aparecem na página, mas qualquer pessoa os lê no código-fonte. Notas de "
                     "desenvolvimento, caminhos internos ou credenciais deixadas ali dão pistas a um atacante.",
                     "BeautifulSoup + lxml (leitura do código-fonte da página)"),
    "form_password": ("O formulário envia a palavra-passe de forma insegura (por GET, que a deixa no URL e nos registos, "
                      "ou sem HTTPS). A credencial pode ser intercetada ou ficar guardada em sítios que não devia.",
                      "BeautifulSoup + lxml (análise dos formulários da página)"),
    "cookie": ("Os atributos Secure, HttpOnly e SameSite protegem os cookies: sem Secure podem ir em HTTP sem cifra, sem "
               "HttpOnly um script injetado lê-os e sem SameSite podem ser enviados em pedidos forjados por outro site. "
               "Num cookie de sessão isto pode permitir roubar a sessão do utilizador.",
               "Análise de cookies da ferramenta (cabeçalhos Set-Cookie)"),
    "sri": ("O site carrega scripts de outros domínios sem o atributo integrity (SRI). Se esse fornecedor for "
            "comprometido, o script alterado corre no site com acesso a tudo o que o visitante vê e escreve.",
            "BeautifulSoup + lxml (etiquetas script da página)"),
    "source_maps": ("Os ficheiros .map reconstroem o código-fonte original (com nomes e comentários) a partir do código "
                    "minificado. Facilitam a um atacante perceber a lógica da aplicação e encontrar falhas.",
                    "BeautifulSoup + lxml (referências sourceMappingURL)"),
    "emails": ("Endereços de e-mail publicados são recolhidos automaticamente e usados em phishing e em ataques de "
               "adivinhação de palavras-passe. Quanto mais endereços pessoais estiverem expostos, maior a superfície de "
               "engenharia social.",
               "Extração de contactos por expressões regulares (como o theHarvester), na página e no crawler"),
    "doc_authors": ("Os metadados dos documentos (PDF, Office) guardam o nome do autor e de quem os editou, e às vezes "
                    "caminhos com nomes de utilizador. Dão nomes reais e formatos de conta úteis para phishing e "
                    "ataques a palavras-passe.",
                    "pypdf e leitura de Office/ODF (como o metagoofil/FOCA/exiftool)"),
    "doc_software": ("Os metadados dos documentos revelam o software e as versões usadas internamente para os produzir. "
                     "Ajuda a preparar anexos maliciosos dirigidos a esse software.",
                     "pypdf e leitura de Office/ODF (como o metagoofil/FOCA/exiftool)"),
    "sensitive_files": ("Há ligações para ficheiros que não deviam estar no servidor web (cópias de segurança, "
                        "configuração, source maps). Podem conter código, palavras-passe ou a estrutura interna.",
                        "Extração de links e classificação de ficheiros da ferramenta"),
    "url_params": ("Estes parâmetros de URL têm nomes associados a ficheiros, redirecionamentos ou comandos (file, url, "
                   "redirect, cmd...). Não é uma falha confirmada, mas são os primeiros a testar por injeção ou "
                   "redirecionamento aberto.",
                   "Extração de links e parâmetros da ferramenta"),
    "axfr": ("A transferência de zona (AXFR) serve para copiar o DNS entre servidores de nomes. Quando está aberta a "
             "qualquer pessoa, entrega de uma vez todos os nomes e IPs do domínio, incluindo sistemas internos que não "
             "deviam ser conhecidos.",
             "dnspython (pedido AXFR a cada servidor de nomes)"),
    "caa": ("O registo CAA diz que autoridades de certificação podem emitir certificados para o domínio. Sem ele, "
            "qualquer autoridade o pode fazer, o que facilita um certificado indevido em caso de erro ou fraude.",
            "dnspython (consulta CAA)"),
    "single_ns": ("Com um único servidor de nomes não há redundância: se ele falhar ou for atacado, o domínio deixa de "
                  "resolver e o site e o e-mail ficam indisponíveis.",
                  "dnspython (consulta NS)"),
    "spf": ("O SPF diz que servidores podem enviar e-mail em nome do domínio. Sem ele (ou com uma regra fraca), "
            "qualquer servidor pode enviar e-mails com o remetente da organização, o que facilita o phishing.",
            "dnspython (registo TXT v=spf1) + avaliação SPF da ferramenta"),
    "dmarc": ("O DMARC diz aos servidores que recebem e-mail o que fazer às mensagens que falham o SPF/DKIM (rejeitar, "
              "pôr em quarentena) e para onde mandar relatórios. Sem ele, os e-mails falsificados chegam à caixa de "
              "entrada.",
              "dnspython (registo TXT de _dmarc) + avaliação DMARC da ferramenta"),
    "ct_subdomains": ("Os registos públicos de Certificate Transparency guardam todos os certificados emitidos. Os nomes "
                      "neles mostram subdomínios (testes, administração, VPN) que de outra forma não seriam conhecidos.",
                      "crt.sh (Certificate Transparency)"),
    "security_txt": ("O ficheiro security.txt indica a quem reportar uma falha de segurança. Sem ele, quem encontra um "
                     "problema pode não conseguir avisar a organização a tempo.",
                     "Pedido dos ficheiros bem conhecidos (httpx)"),
    "robots": ("O robots.txt é público. Os caminhos que ele pede para não indexar (administração, backups, testes) "
               "ficam assim à vista de quem procura pontos de entrada.",
               "Pedido dos ficheiros bem conhecidos (httpx)"),
    "error_page": ("A página de erro mostra o software do servidor e a versão. Tal como os cabeçalhos, dá a um atacante "
                   "a versão exata para procurar falhas conhecidas.",
                   "Assinatura das páginas de erro (pedido de um URL que não existe)"),
    "whois_contacts": ("O registo WHOIS do domínio é público e mostra nomes, e-mails, telefones ou moradas dos "
                       "contactos. São dados úteis para engenharia social e phishing dirigido.",
                       "WHOIS/RDAP do domínio"),
    "whois_expiry": ("Se o domínio não for renovado a tempo, qualquer pessoa o pode registar e ficar com o site e o "
                     "e-mail da organização.",
                     "WHOIS/RDAP do domínio"),
    "provider": ("Parte dos IPs pertence a um fornecedor externo (alojamento, CDN ou nuvem). Esse fornecedor também faz "
                 "parte da superfície de ataque e tem de estar no inventário e no plano de resposta a incidentes.",
                 "RDAP de IP (rdap.org) e RIPEstat"),
    "shodan_ports": ("O Shodan já registou serviços sensíveis abertos neste IP. Qualquer pessoa vê isto sem tocar no "
                     "servidor e escolhe alvos assim.",
                     "Shodan InternetDB (sem contactar o alvo)"),
    "shodan_cves": ("O Shodan associa CVE a este IP pela versão que os serviços anunciam. Pode haver falsos positivos, "
                    "mas é a lista que um atacante vê primeiro.",
                    "Shodan InternetDB (sem contactar o alvo)"),
    "port": ("Uma porta aberta é um serviço a aceitar ligações a partir da Internet. Serviços de administração, bases "
             "de dados ou partilha de ficheiros expostos são alvo de ataques automáticos a palavras-passe e de falhas "
             "conhecidas.",
             "nmap (varrimento de portas com deteção de versões)"),
    "port_diff": ("O estado das portas mudou desde o último varrimento aos mesmos IPs. Uma porta nova pode ser um "
                  "serviço aberto por engano.",
                  "nmap + comparação com o varrimento anterior"),
    "port_cdn": ("Há um CDN/proxy à frente do site: as portas vistas podem ser as do fornecedor e não as do servidor "
                 "de origem.",
                 "nmap + deteção de tecnologias"),
    "cve": ("A versão do serviço tem uma vulnerabilidade pública (CVE). A prioridade combina a gravidade (CVSS), a "
            "probabilidade de exploração (EPSS), se já é explorada ativamente (CISA KEV) e se há exploit público. "
            "É uma correspondência por versão: confirme antes de agir.",
            "nmap -sV + script NSE vulners, enriquecido com EPSS (FIRST.org), CISA KEV e NVD"),
    "cve_rest": ("São falhas públicas com menor gravidade ou menor probabilidade de exploração (CVSS e EPSS mais baixos, "
                 "sem exploit conhecido). Não pedem ação imediata, mas ficam resolvidas ao manter o software atualizado.",
                 "nmap -sV + script NSE vulners"),
    "exploit_service": ("Existem exploits públicos para a versão deste serviço. Ferramentas automáticas usam-nos, por "
                        "isso o tempo entre a publicação e um ataque pode ser muito curto.",
                        "nmap -sV + script NSE vulners (referências a exploits)"),
}


def infer_kind(f: dict[str, Any]) -> str:
    """Tipo de um achado guardado antes de haver o campo "kind" (pela área e pelo texto)."""
    if f.get("kind"):
        return f["kind"]
    area, text = f.get("area", ""), f.get("text", "")
    low = text.lower()
    if area == "HTTP":
        return "https" if "https" in low and "não usa" in low else "header_leak"
    if area == "Cabeçalhos de segurança":
        return "sec_header"
    if area == "Tecnologias":
        return "tech_version"
    if area == "Código-fonte":
        if low.startswith("comentário"):
            return "html_comment"
        if low.startswith("formulário"):
            return "form_password"
        if "sri" in low:
            return "sri"
        return "source_maps"
    if area == "Cookies":
        return "cookie"
    if area == "Dados pessoais":
        return "emails"
    if area == "Metadados":
        return "doc_authors" if "autores" in low or "utilizadores" in low else "doc_software"
    if area == "Ficheiros":
        return "sensitive_files"
    if area == "URLs":
        return "url_params"
    if area == "DNS":
        if "axfr" in low or "transferência de zona" in low:
            return "axfr"
        if "caa" in low:
            return "caa"
        if "servidor de nomes" in low:
            return "single_ns"
        return "ct_subdomains"
    if area == "E-mail":
        return "dmarc" if low.startswith("dmarc") else "spf"
    if area == "Verificação ativa":
        if "security.txt" in low:
            return "security_txt"
        if "robots" in low:
            return "robots"
        return "error_page"
    if area == "WHOIS":
        return "whois_expiry" if "expira" in low else "whois_contacts"
    if area == "Rede":
        return "provider"
    if area == "Motores de pesquisa":
        return "shodan_cves" if "cve" in low else "shodan_ports"
    if area == "Portas":
        if "último varrimento" in low or "alvo novo" in low:
            return "port_diff"
        return "port" if re.search(r"porta \d+/\w+ aberta", low) else "port_cdn"
    if area == "Vulnerabilidades":
        if low.startswith("mais "):
            return "cve_rest"
        if "exploits" in low and "públicos conhecidos" in low:
            return "exploit_service"
        return "cve"
    return "outro"


def _context_from_text(kind: str, f: dict[str, Any]) -> dict[str, Any]:
    """O contexto (IP, porta, cabeçalho...) de um achado antigo, tirado do texto."""
    text, ctx = f.get("text", ""), {}
    if kind == "header_leak":
        m = re.search(r"cabeçalho (\S+) revela", text)
        ctx["header"] = m.group(1) if m else None
    elif kind == "sec_header":
        ctx["header"] = text.split(":", 1)[0].strip()
    elif kind == "tech_version":
        m = re.search(r"Versão exposta: (.+) (\S+) \(", text)
        if m:
            ctx.update(name=m.group(1), version=m.group(2))
    elif kind == "cookie":
        m = re.search(r"Cookie (\S+?):", text)
        ctx["cookie"] = m.group(1) if m else None
    elif kind in ("port", "port_diff"):
        m = re.match(r"(\S+?): (?:porta (\d+)/(\w+))?", text)
        if m:
            ctx["ip"] = m.group(1)
            if m.group(2):
                ctx.update(port=int(m.group(2)), protocol=m.group(3))
    elif kind in ("shodan_ports", "shodan_cves"):
        m = re.search(r"(?:em|IP) ([0-9a-fA-F:.]+[0-9a-fA-F])", text)
        ctx["ip"] = m.group(1) if m else None
    elif kind == "cve":
        m = re.search(r"(CVE-\d{4}-\d+)", text)
        ctx["cve"] = m.group(1) if m else None
    elif kind == "exploit_service":
        m = re.match(r"(\S+):(\d+)", text)
        if m:
            ctx.update(ip=m.group(1), port=int(m.group(2)))
    return {k: v for k, v in ctx.items() if v is not None}


# ─────────────────────────── proveniência dos IPs ───────────────────────────
def ip_origins(t: dict[str, Any], extra_ips: list[str] | tuple[str, ...] = ()) -> dict[str, list[str]]:
    """IP -> de onde veio ("do registo DNS A de x", "da resolução do nome no pedido HTTP"...)."""
    out: dict[str, list[str]] = {}

    def put(ip: str, text: str) -> None:
        lst = out.setdefault(ip, [])
        if text not in lst:
            lst.append(text)

    host = t.get("host") or t.get("target", "")
    http = t.get("http") or {}
    dns_r = t.get("dns") or {}
    for name, recs in (dns_r.get("records") or {}).items():
        for rtype in ("A", "AAAA"):
            for ip in recs.get(rtype, []):
                put(ip, f"do registo DNS {rtype} de {name}")
    final = http.get("final_url") or t.get("url") or ""
    final_host = urlparse(final).hostname or host     # o pedido HTTP resolve o nome do último salto
    for ip in http.get("server_ips") or []:
        put(ip, f"da resolução do nome {final_host} no pedido HTTP a {final}")
    for z in dns_r.get("zone_transfer", []):
        if z.get("ip"):
            put(z["ip"], f"do registo DNS A do servidor de nomes {z['nameserver']} (obtido do registo NS de "
                         f"{dns_r.get('domain')})")
    for ip in extra_ips or []:
        put(ip, "da lista de IPs extra do fluxo de procura")
    for h in (t.get("ports") or {}).get("hosts", []):
        if h.get("ip") and h["ip"] not in out:
            put(h["ip"], "da lista de alvos do varrimento de portas")
    return out


def ip_origin_text(ip: str, origins: dict[str, list[str]]) -> str:
    where = origins.get(ip)
    if not where:
        return f"IP {ip} indicado diretamente como alvo"
    return f"IP {ip} obtido " + " e ".join(where)


# ─────────────────────────── comandos ───────────────────────────
def _ctx(t: dict[str, Any]) -> dict[str, str]:
    http = t.get("http") or {}
    url = http.get("final_url") or t.get("url") or ""
    p = urlparse(url)
    host = t.get("host") or p.hostname or ""
    domain = (t.get("dns") or {}).get("domain") or (t.get("whois") or {}).get("domain") or host
    return {"url": url, "root": f"{p.scheme}://{p.netloc}" if p.netloc else url, "host": host, "domain": domain,
            "start": t.get("url") or url}


def nmap_commands(t: dict[str, Any], ip: str | None = None) -> list[str]:
    """Os comandos nmap que correram (os que incluem o IP, quando é dado)."""
    cmds = [" ".join(map(str, c)) for c in (t.get("ports") or {}).get("commands") or []]
    if ip:
        own = [c for c in cmds if ip in c.split()]
        cmds = own or cmds
    return cmds


def whois_command(t: dict[str, Any]) -> str:
    w = t.get("whois") or {}
    domain = w.get("domain") or _ctx(t)["domain"]
    server = w.get("server") or ""
    if str(w.get("source") or "").upper().startswith("RDAP") and server:
        return f'curl -s "{server}"'
    return f"whois -h {server} {domain}" if server else f"whois {domain}"


def _commands(kind: str, f: dict[str, Any], t: dict[str, Any]) -> list[str]:
    c = _ctx(t)
    url, root, domain = c["url"], c["root"], c["domain"]
    header = f.get("header")
    if kind == "https":
        return [f"curl -sIL {c['start']}"]
    if kind in ("header_leak", "sec_header"):
        return [f"curl -sI {url}" + (f" | grep -i '^{header}:'" if header else "")]
    if kind == "tech_version":
        return [f"curl -sIL {url}", f"curl -sL {url}"]
    if kind == "html_comment":
        return [f"curl -sL {url} | grep -o '<!--.*-->'"]
    if kind == "form_password":
        return [f"curl -sL {url} | grep -i '<form'"]
    if kind == "cookie":
        return [f"curl -sI {url} | grep -i '^set-cookie:'"]
    if kind == "sri":
        return [f"curl -sL {url} | grep -io '<script[^>]*src=[^>]*>'"]
    if kind == "source_maps":
        return [f"curl -sL {url} | grep -o 'sourceMappingURL=[^ ]*'"]
    if kind == "emails":
        pages = [e.get("found_on") for e in (t.get("crawler") or {}).get("emails", []) if e.get("found_on")]
        pages = list(dict.fromkeys(([url] if (t.get("source") or {}).get("emails") else []) + pages))[:3] or [url]
        return [f"curl -sL {p} | grep -Eo '[[:alnum:]._%+-]+@[[:alnum:].-]+\\.[a-z]{{2,}}'" for p in pages]
    if kind in ("doc_authors", "doc_software"):
        docs = [d["url"] for d in (t.get("crawler") or {}).get("documents", []) if d.get("metadata")][:3]
        return [f"curl -sO {d} && exiftool {d.rsplit('/', 1)[-1]}" for d in docs] or ["exiftool <documento>"]
    if kind == "sensitive_files":
        return [f"curl -sI {u}" for u in (t.get("urls") or {}).get("sensitive_files", [])[:3]]
    if kind == "url_params":
        return [f"curl -sL {url} | grep -Eo 'href=\"[^\"]*\\?[^\"]*\"'"]
    if kind == "axfr":
        dns_r = t.get("dns") or {}
        zs = [z for z in dns_r.get("zone_transfer", []) if z.get("allowed")]
        return [f"dig AXFR {domain} @{z['nameserver']}" for z in zs] or [f"dig AXFR {domain} @<servidor de nomes>"]
    if kind == "caa":
        return [f"dig CAA {domain}"]
    if kind == "single_ns":
        return [f"dig NS {domain}"]
    if kind == "spf":
        return [f"dig TXT {domain}"]
    if kind == "dmarc":
        return [f"dig TXT _dmarc.{domain}"]
    if kind == "ct_subdomains":
        return [f'curl -s "https://crt.sh/?q=%25.{domain}&output=json"']
    if kind == "security_txt":
        return [f"curl -sI {root}/.well-known/security.txt", f"curl -sI {root}/security.txt"]
    if kind == "robots":
        return [f"curl -s {root}/robots.txt"]
    if kind == "error_page":
        return [f"curl -s {root}/<caminho-aleatório-que-não-existe>"]
    if kind in ("whois_contacts", "whois_expiry"):
        return [whois_command(t)]
    if kind == "provider":
        ips = [e["ip"] for e in (t.get("rede") or {}).get("ips", []) if e.get("provider_hint")][:4]
        return [f'curl -s "https://rdap.org/ip/{ip}"' for ip in ips] + \
               [f'curl -s "https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}"' for ip in ips[:1]]
    if kind in ("shodan_ports", "shodan_cves"):
        ips = [f["ip"]] if f.get("ip") else [h["ip"] for h in (t.get("motores") or {}).get("internetdb", [])][:3]
        return [f"curl -s https://internetdb.shodan.io/{ip}" for ip in ips]
    if kind in ("port", "port_diff", "port_cdn", "exploit_service", "cve_rest"):
        return nmap_commands(t, f.get("ip"))
    if kind == "cve":
        ip = None
        for a in f.get("affected") or []:
            ip = a.split(":", 1)[0]
            break
        cve = f.get("cve") or "<CVE>"
        return nmap_commands(t, ip) + [f'curl -s "https://api.first.org/data/v1/epss?cve={cve}"',
                                       f'curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"']
    return []


# ─────────────────────────── origem dos dados ───────────────────────────
def _origins(kind: str, f: dict[str, Any], t: dict[str, Any], ips: dict[str, list[str]]) -> list[str]:
    c = _ctx(t)
    http = t.get("http") or {}
    page = (f"página {c['url']}: o alvo indicado ({t.get('target')}) depois de seguir os redirecionamentos"
            if c["url"] else "")
    server_ips = [ip_origin_text(ip, ips) for ip in (http.get("server_ips") or [])[:2]]
    if kind in ("https", "header_leak", "sec_header", "cookie", "form_password", "html_comment", "sri", "source_maps",
                "url_params"):
        out = [page] + server_ips
        if kind == "header_leak" and f.get("header"):
            out.append(f"cabeçalho {f['header']} lido na resposta HTTP dessa página")
        if kind == "sec_header" and f.get("header"):
            out.append(f"cabeçalho {f['header']} procurado na resposta HTTP dessa página")
        return [x for x in out if x]
    if kind == "tech_version":
        name = f.get("name")
        ev = []
        for x in (t.get("tech") or {}).get("technologies", []):
            if name and x.get("name") == name:
                ev = x.get("evidence", [])[:4]
        return [page] + [f"evidência: {e}" for e in ev] + server_ips[:1]
    if kind == "emails":
        out = []
        if (t.get("source") or {}).get("emails"):
            out.append(f"{len(t['source']['emails'])} endereço(s) no código-fonte da página {c['url']}")
        cr = t.get("crawler") or {}
        pages = list(dict.fromkeys(e.get("found_on") for e in cr.get("emails", []) if e.get("found_on")))
        if pages:
            out.append(f"{len(cr['emails'])} endereço(s) em {len(pages)} página(s) percorridas pelo crawler a partir de "
                       f"{c['url']} (ex.: {', '.join(pages[:3])})")
        return out
    if kind in ("doc_authors", "doc_software"):
        docs = [d["url"] for d in (t.get("crawler") or {}).get("documents", []) if d.get("metadata")]
        return [f"documento {d}, encontrado pelo crawler numa página do site" for d in docs[:4]]
    if kind == "sensitive_files":
        return [f"ligação {u} encontrada nas páginas do site" for u in (t.get("urls") or {}).get("sensitive_files", [])[:5]]
    if kind == "axfr":
        dns_r = t.get("dns") or {}
        out = []
        for z in dns_r.get("zone_transfer", []):
            if z.get("allowed"):
                out.append(f"servidor de nomes {z['nameserver']} obtido do registo NS de {dns_r.get('domain')}")
                if z.get("ip"):
                    out.append(f"IP {z['ip']} de {z['nameserver']} obtido do registo DNS A de {z['nameserver']}")
                out.append(f"{z.get('records', 0)} nomes devolvidos por {z['nameserver']}"
                           + (f" (ex.: {', '.join(z.get('sample', [])[:6])})" if z.get("sample") else ""))
        return out
    if kind in ("caa", "single_ns", "spf", "dmarc", "ct_subdomains"):
        dom = c["domain"]
        src = {"caa": f"domínio {dom}: o domínio registado de {c['host']}",
               "single_ns": f"registo NS de {dom}: {', '.join((t.get('dns') or {}).get('nameservers', []))}",
               "spf": f"registos TXT de {dom}" + (f": {(t.get('dns') or {}).get('spf', {}).get('record')}"
                                                  if (t.get('dns') or {}).get('spf', {}).get('record') else " (sem v=spf1)"),
               "dmarc": f"registo TXT de _dmarc.{dom}" + (f": {(t.get('dns') or {}).get('dmarc', {}).get('record')}"
                                                          if (t.get('dns') or {}).get('dmarc', {}).get('record') else " (vazio)"),
               "ct_subdomains": f"certificados emitidos para *.{dom} registados no crt.sh"}
        return [src[kind], f"domínio {dom} derivado do alvo {t.get('target')}"]
    if kind in ("security_txt", "robots", "error_page"):
        return [f"raiz do site {c['root']}, a partir da página {c['url']}"] + server_ips[:1]
    if kind in ("whois_contacts", "whois_expiry"):
        w = t.get("whois") or {}
        out = [f"domínio {w.get('domain') or c['domain']} derivado do alvo {t.get('target')}"]
        if w.get("server"):
            out.append(f"servidor {w['server']} ({w.get('source')}) escolhido pelo TLD (IANA)")
        return out
    if kind == "provider":
        return [ip_origin_text(e["ip"], ips) + f" (fornecedor: {e['provider_hint']})"
                for e in (t.get("rede") or {}).get("ips", []) if e.get("provider_hint")][:5]
    if kind in ("shodan_ports", "shodan_cves"):
        sel = [f["ip"]] if f.get("ip") else [h["ip"] for h in (t.get("motores") or {}).get("internetdb", [])][:3]
        return [ip_origin_text(ip, ips) for ip in sel]
    if kind == "port":
        out = [ip_origin_text(f["ip"], ips)] if f.get("ip") else []
        if f.get("port"):
            out.append(f"porta {f['port']}/{f.get('protocol', 'tcp')} encontrada pelo "
                       f"{(t.get('ports') or {}).get('engine', 'nmap')} (comando acima)")
        if f.get("product"):
            out.append(f"serviço {f['product']} {f.get('version') or ''}".strip() + " identificado pelo nmap -sV")
        return out
    if kind in ("port_diff",):
        out = [ip_origin_text(f["ip"], ips)] if f.get("ip") else []
        return out + ["comparação com o último varrimento guardado aos mesmos IPs (data/portscans)"]
    if kind == "port_cdn":
        return ["avisos da deteção de tecnologias (CDN/proxy à frente do site)"]
    if kind == "cve":
        out = []
        for a in (f.get("affected") or [])[:3]:
            m = re.match(r"(\S+?):(\d+)/(\w+)\s*(.*)", a)
            if m:
                ip, port, proto, prod = m.groups()
                out.append(ip_origin_text(ip, ips))
                out.append(f"porta {port}/{proto} encontrada pelo nmap (comando acima)")
                out.append(f"versão {prod or 'do serviço'} detetada pelo nmap -sV em {ip}:{port}, usada para procurar "
                           f"CVE no vulners/NVD")
        if f.get("cve"):
            out.append(f"{f['cve']} enriquecido com EPSS (api.first.org), CISA KEV e NVD")
        return list(dict.fromkeys(out))
    if kind == "exploit_service":
        out = [ip_origin_text(f["ip"], ips)] if f.get("ip") else []
        if f.get("port"):
            out.append(f"porta {f['port']} e versão detetadas pelo nmap -sV, enviadas ao vulners.com pelo script NSE")
        return out
    if kind == "cve_rest":
        return ["versões dos serviços detetadas pelo nmap -sV (ver o varrimento de portas)"]
    return []


_SENTENCE = re.compile(r"(.+?[.!?])(?:\s+(?=[A-ZÁÉÍÓÚÂÊÔÃÕÇ(«\"])|$)", re.S)


def finding_title(f: dict[str, Any]) -> str:
    """Título curto e completo do achado (nunca cortado a meio nem com "…"); o texto todo vai no corpo."""
    kind = infer_kind(f)
    ctx = {**_context_from_text(kind, f), **f}
    text = (f.get("text") or "").strip()
    if kind == "sec_header" and ctx.get("header"):
        status = ctx.get("status") or (text.split(":", 1)[1].split(".", 1)[0].strip() if ":" in text else "")
        return f"{ctx['header']} {status}".strip()
    if kind == "header_leak" and ctx.get("header"):
        return f"o cabeçalho {ctx['header']} revela o software do servidor"
    if kind == "port" and ctx.get("ip") and ctx.get("port"):
        m = re.search(r"aberta — (.+?)(?: \(|\.$)", text)
        return f"{ctx['ip']}: porta {ctx['port']}/{ctx.get('protocol', 'tcp')} aberta" + (f" ({m.group(1)})" if m else "")
    if kind == "cve" and ctx.get("cve"):
        where = (ctx.get("affected") or [None])[0]
        if not where:
            m = re.search(r" em (.+?) \(", text)
            where = m.group(1) if m else None
        prio = text.split(":", 1)[0] if ":" in text[:20] else ""
        return f"{prio + ': ' if prio else ''}{ctx['cve']}" + (f" em {where}" if where else "")
    if kind == "shodan_cves" and ctx.get("ip"):
        m = re.search(r"associa (\d+) CVE", text)
        return f"o Shodan associa {m.group(1) + ' ' if m else ''}CVE ao IP {ctx['ip']}"
    m = _SENTENCE.match(text)
    title = (m.group(1) if m else text).strip()
    # Frase longa com "explicação: pormenor": o título fica com a parte antes dos dois pontos (completa, sem "…").
    head = title.split(": ", 1)[0]
    if len(title) > 90 and ": " in title and len(head) >= 15:
        title = head + "."
    return title


# Cabeçalhos de segurança: o que é o mecanismo e como um atacante aproveita a falta dele (sem repetir o facto).
SEC_HEADER_EXPLAIN = {
    "strict-transport-security":
        "O HSTS obriga o browser a usar sempre HTTPS neste site, mesmo que o visitante escreva http:// ou siga um "
        "link antigo. Sem ele, um atacante na mesma rede (por exemplo num Wi-Fi público) pode forçar a primeira "
        "ligação em HTTP e ler ou alterar o que o visitante envia (ataque 'SSL stripping').",
    "content-security-policy":
        "A CSP diz ao browser de onde a página pode carregar scripts, estilos e imagens. É uma segunda barreira: se "
        "houver uma falha de injeção de JavaScript (XSS), a política impede o script do atacante de correr ou de "
        "enviar dados para fora. Sozinha, a falta da CSP não é explorável.",
    "x-frame-options":
        "O X-Frame-Options diz ao browser se outros sites podem mostrar esta página dentro de uma moldura (iframe). "
        "Sem ele, um site falso pode pôr a página numa moldura invisível e levar o visitante a clicar onde não queria "
        "(clickjacking). Só pesa em páginas com ações, como login ou formulários.",
    "x-content-type-options":
        "Com o valor nosniff, o browser respeita o tipo de ficheiro indicado pelo servidor em vez de o adivinhar. "
        "Sem ele, um ficheiro enviado por um utilizador (por exemplo um texto) pode ser interpretado como script. "
        "É um risco baixo e raro nos browsers atuais.",
    "referrer-policy":
        "A Referrer-Policy controla que parte do endereço da página é enviada aos sites para onde o visitante segue. "
        "Sem ela, endereços com identificadores ou parâmetros internos podem chegar a terceiros.",
    "permissions-policy":
        "A Permissions-Policy limita que funcionalidades do browser (câmara, microfone, localização…) a página e os "
        "scripts de terceiros podem pedir. Sem ela, um script de terceiros comprometido pode tentar usá-las.",
}


def _explanation(kind: str, f: dict[str, Any]) -> str:
    base = EXPLAIN.get(kind, ("", ""))[0]
    if kind == "sec_header":
        h = (f.get("header") or "").lower()
        if h in SEC_HEADER_EXPLAIN:
            return SEC_HEADER_EXPLAIN[h]
        if h in HEADER_RISK:
            return f"Este cabeçalho pede ao browser uma proteção extra; sem ele, {HEADER_RISK[h]}."
    return base


def _first_sentence(text: str) -> str:
    m = _SENTENCE.match(text.strip())
    return (m.group(1) if m else text).strip()


def legacy_found(text: str) -> str:
    """O facto de um achado antigo: o texto até "O que está em causa" (essa parte é o risco)."""
    text = re.split(r"\s*O que está em causa:", text or "", maxsplit=1)[0].strip()
    return text


def finding_fact(f: dict[str, Any]) -> str:
    """O que foi encontrado: o campo "found" ou, nos achados antigos, o texto antes de "O que está em causa"."""
    return f.get("found") or legacy_found(f.get("text", ""))


def finding_risk(f: dict[str, Any]) -> str:
    """Porque é um risco: a explicação ou, nos achados antigos, o texto depois de "O que está em causa"."""
    if f.get("explanation"):
        return f["explanation"]
    parts = re.split(r"\s*O que está em causa:\s*", f.get("text", "") or "", maxsplit=1)
    return parts[1].strip() if len(parts) > 1 else ""


def _ex(items: list[Any], n: int = 3) -> str:
    items = [str(x) for x in items if x]
    return ", ".join(items[:n]) + (f" e mais {len(items) - n}" if len(items) > n else "")


def found_text(kind: str, f: dict[str, Any], t: dict[str, Any]) -> str:
    """O facto concreto, com os valores reais, numa ou duas frases curtas e sem explicar o risco."""
    c = _ctx(t)
    url, root, domain = c["url"], c["root"], c["domain"]
    http, dns_r = t.get("http") or {}, t.get("dns") or {}
    src, cr, urls = t.get("source") or {}, t.get("crawler") or {}, t.get("urls") or {}
    text = f.get("text") or ""
    h = f.get("header") or ""
    if kind == "https":
        return f"O pedido a {c['start']} terminou em {url}, sem HTTPS."
    if kind == "header_leak":
        value = next((x.get("value") for x in http.get("leaking_headers", []) + http.get("headers", [])
                      if x.get("name", "").lower() == h.lower()), None)
        if value is None:
            m = re.search(r"revela: (.+?) \(ajuda", text)
            value = m.group(1) if m else ""
        return f"O cabeçalho {h} da resposta de {url} revela «{value}»." if value else legacy_found(text)
    if kind == "sec_header":
        status = f.get("status") or ("em falta" if "em falta" in text else "fraco")
        value = next((x.get("value") for x in http.get("headers", []) if x.get("name", "").lower() == h.lower()), None)
        out = (f"A resposta de {url} tem o cabeçalho {h} com um valor fraco" + (f": «{value}»." if value else ".")
               if status == "fraco" else f"A resposta de {url} não inclui o cabeçalho {h}.")
        if "Gravidade subida" in text:
            out += " A gravidade subiu porque o site tem login ou cookies de sessão."
        return out
    if kind == "tech_version":
        m = re.search(r"\(([^)]+)\)\.?$", text)
        cat = f" ({m.group(1)})" if m else ""
        name = f"{f.get('name') or ''} {f.get('version') or ''}".strip()
        return f"O site mostra a versão {name}{cat}." if name else legacy_found(text)
    if kind == "cookie":
        found = text.split(" Parece", 1)[0].strip()
        return found + (" Pelo nome, parece um cookie de sessão." if "Parece um cookie de sessão" in text else "")
    if kind == "sri":
        ext = [x["src"] for x in (src.get("scripts") or {}).get("external", []) if x.get("missing_sri")]
        return (f"{len(ext)} scripts de outros domínios carregados sem o atributo integrity, por exemplo {_ex(ext, 2)}."
                if ext else legacy_found(text))
    if kind == "source_maps":
        maps = (src.get("scripts") or {}).get("source_maps", [])
        return f"A página {url} referencia {len(maps)} ficheiro(s) .map: {_ex(maps)}." if maps else legacy_found(text)
    if kind == "emails":
        found = sorted({e["email"] for e in src.get("emails", [])} | {e["email"] for e in cr.get("emails", [])})
        return f"{len(found)} endereços de e-mail publicados no site: {_ex(found, 5)}." if found else legacy_found(text)
    if kind == "doc_authors":
        names = list(cr.get("document_authors", [])) + list(cr.get("users_in_paths", []))
        return (f"Os metadados de documentos do site têm {len(names)} nomes de autores ou utilizadores: {_ex(names, 5)}."
                if names else legacy_found(text))
    if kind == "sensitive_files":
        files = urls.get("sensitive_files", [])
        return f"{len(files)} ficheiros sensíveis ligados no site: {_ex(files)}." if files else legacy_found(text)
    if kind == "url_params":
        return legacy_found(text).replace("Parâmetros a rever:", "Parâmetros de URL com nomes a rever:")
    if kind == "axfr":
        zs = [z for z in dns_r.get("zone_transfer", []) if z.get("allowed")]
        if zs:
            return " ".join(f"O servidor de nomes {z['nameserver']}" + (f" ({z['ip']})" if z.get("ip") else "")
                            + f" entregou a zona completa de {domain}: {z.get('records', 0)} nomes." for z in zs)
    if kind == "caa":
        return f"O domínio {domain} não tem registo CAA."
    if kind == "single_ns":
        return f"O domínio {domain} só tem um servidor de nomes: {_ex(dns_r.get('nameservers', []))}."
    if kind in ("spf", "dmarc"):
        ev = dns_r.get(kind) or {}
        name = domain if kind == "spf" else f"_dmarc.{domain}"
        label = kind.upper()
        if ev.get("record"):
            return f"O registo {label} de {name} está {ev.get('status')}: «{ev['record']}»."
        return f"Não há registo {label} em {name}" + (" (TXT v=spf1)." if kind == "spf" else " (TXT v=DMARC1).")
    if kind == "ct_subdomains":
        subs = dns_r.get("ct_subdomains", [])
        return f"{len(subs)} subdomínios de {domain} aparecem no crt.sh, por exemplo {_ex(subs, 5)}." if subs else legacy_found(text)
    if kind == "security_txt":
        return f"Não existe {root}/.well-known/security.txt nem {root}/security.txt."
    if kind == "robots":
        paths = ((t.get("active") or {}).get("files", {}).get("robots.txt") or {}).get("sensitive_paths", [])
        return f"O {root}/robots.txt lista caminhos sensíveis: {_ex(paths, 6)}." if paths else legacy_found(text)
    if kind == "error_page":
        ep = (t.get("active") or {}).get("error_page") or {}
        sig = " ".join(x for x in (ep.get("signature"), ep.get("version")) if x)
        return f"A página de erro de {root} mostra «{sig}»." if sig else legacy_found(text)
    if kind == "whois_contacts":
        w = t.get("whois") or {}
        m = re.search(r"\(([^)]+)\)", text)
        return (f"O WHOIS de {w.get('domain') or domain} mostra dados de contacto: {m.group(1) if m else 'e-mails'}"
                + (f" (registo em {w['server']})." if w.get("server") else "."))
    if kind == "whois_expiry":
        return _first_sentence(text)
    if kind == "provider":
        hints = [f"{e['ip']} ({e['provider_hint']})" for e in (t.get("rede") or {}).get("ips", []) if e.get("provider_hint")]
        return f"IPs de fornecedores externos: {_ex(hints, 5)}." if hints else legacy_found(text).split(":")[0] + "."
    if kind == "shodan_ports":
        return _first_sentence(text)
    if kind == "shodan_cves":
        return text.split(" Qualquer pessoa", 1)[0].strip()
    if kind == "port" and f.get("ip") and f.get("port"):
        prod = " ".join(x for x in (f.get("product"), f.get("version")) if x)
        return f"A porta {f['port']}/{f.get('protocol', 'tcp')} está aberta em {f['ip']}" + (f", com {prod}." if prod else ".")
    if kind == "cve":
        return re.sub(r"\s*https?://\S+$", "", text).strip()
    if kind == "cve_rest":
        vulns = ((t.get("ports") or {}).get("vulns") or {}).get("vulns") or []
        low = [v for v in vulns if (v.get("priority") or 9) >= 3]
        n = f.get("count") or len(low)
        where = _ex(list(dict.fromkeys(a for v in low for a in v.get("affected") or [])), 2)
        if n and where:
            return f"O vulners associa mais {n} CVE de prioridade P3/P4 a {where}."
    return legacy_found(text)


def enrich_finding(f: dict[str, Any], t: dict[str, Any], extra_ips: list[str] | tuple[str, ...] = (),
                   origins: dict[str, list[str]] | None = None, refresh: bool = False) -> dict[str, Any]:
    """Completa o achado com kind, found, explanation, tool, command e origin.

    Sem refresh, só preenche o que falta. Com refresh, volta a calcular estes campos a partir do tipo e do contexto
    do achado (as análises antigas passam a ter os textos atuais); fica o valor guardado quando não dá para calcular.
    """
    kind = infer_kind(f)
    f.setdefault("kind", kind)
    for k, v in _context_from_text(kind, f).items():
        f.setdefault(k, v)
    ips = origins if origins is not None else ip_origins(t, extra_ips)
    if refresh and kind in EXPLAIN:
        saved = {k: f.pop(k) for k in ("found", "explanation", "tool", "command", "origin") if k in f}
        enrich_finding(f, t, extra_ips, ips)
        for k, v in saved.items():
            if not f.get(k):
                f[k] = v
        return f
    if not f.get("found"):
        f["found"] = found_text(kind, f, t)
    if not f.get("explanation"):
        f["explanation"] = _explanation(kind, f)
    if not f.get("tool"):
        tool = EXPLAIN.get(kind, ("", ""))[1]
        if kind == "port" and (t.get("ports") or {}).get("engine") not in (None, "nmap"):
            tool = "Scanner TCP interno da ferramenta (sem nmap)"
        f["tool"] = tool
    if not f.get("command"):
        f["command"] = "\n".join(_commands(kind, f, t))
    if not f.get("origin"):
        f["origin"] = _origins(kind, f, t, ips)
    return f


def refresh_findings(t: dict[str, Any], extra_ips: list[str] | tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """Cópias dos achados do alvo com os textos recalculados (para mostrar ou gerar relatórios de análises antigas)."""
    origins = ip_origins(t, extra_ips)
    return [enrich_finding(dict(f), t, extra_ips, origins, refresh=True)
            for f in (t.get("summary") or {}).get("findings", [])]


# ─────────────────────────── ferramentas e comandos por módulo ───────────────────────────
# Módulo -> ficheiros do engine (para ir buscar os nomes ao tools_catalog).
MODULE_FILES = {"http": ("http_analysis", "net.py"), "tech": ("tech_sigs", "tech_detect", "tech_fetch"),
                "source": ("source_analysis",), "urls": ("urls_files",), "crawler": ("crawler", "doc_metadata"),
                "dns": ("dns_analysis",), "whois": ("whois_lookup",), "rede": ("network_info",),
                "motores": ("search_engines",), "competitiva": ("competitive",), "active": ("active_checks",),
                "ports": ("port_scan", "vuln_intel")}


def tools_used(t: dict[str, Any], config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Para cada módulo executado: as ferramentas (do tools_catalog) e os comandos ou pedidos feitos."""
    from ..tools_catalog import TOOLS
    config = config or {}
    c = _ctx(t)
    url, root, domain = c["url"], c["root"], c["domain"]
    dns_r = t.get("dns") or {}
    cmds: dict[str, list[str]] = {
        "http": [f"curl -sIL {c['start']}"],
        "tech": [f"curl -sL {url}", f"curl -s {root}/<caminho-aleatório>.php  (páginas de erro)",
                 "curl -s <ficheiros JS/CSS carregados pela página>  (banners de versão)"],
        "source": [f"curl -sL {url}"],
        "urls": [f"curl -sL {url} | grep -Eo '(href|src)=\"[^\"]+\"'"],
        "crawler": [f"wget --spider -r -l {config.get('crawl_depth', 2)} {url}  (equivalente; respeita o robots.txt)"],
        "dns": [f"for t in A AAAA MX NS TXT SOA CAA CNAME; do dig +noall +answer {n} $t; done"
                for n in (dns_r.get("records") or {domain: {}})]
               + [f"dig TXT _dmarc.{domain}"]
               + [f"dig AXFR {domain} @{z['nameserver']}" for z in dns_r.get("zone_transfer", [])]
               + [f"dig -x {ip}" for ip in list(dns_r.get("ptr") or {})[:4]]
               + [f'curl -s "https://crt.sh/?q=%25.{domain}&output=json"'],
        "whois": [whois_command(t)],
        "rede": [f'curl -s "https://rdap.org/ip/{e["ip"]}"' for e in (t.get("rede") or {}).get("ips", [])[:5]]
                + [f'curl -s "https://stat.ripe.net/data/prefix-overview/data.json?resource={e["ip"]}"'
                   for e in (t.get("rede") or {}).get("ips", [])[:2]],
        "motores": [f"curl -s https://internetdb.shodan.io/{h['ip']}" for h in (t.get("motores") or {}).get("internetdb", [])[:5]],
        "competitiva": ["curl -s \"https://query.wikidata.org/sparql?query=<P856 = site oficial " + domain + ">\"",
                        f'curl -s "https://web.archive.org/cdx/search/cdx?url={domain}&limit=1"'],
        "active": [f"curl -s {root}/{p}" for p in ("robots.txt", "sitemap.xml", "humans.txt", "security.txt",
                                                    ".well-known/security.txt")],
        "ports": nmap_commands(t),
    }
    out = []
    for mod in t.get("modules_run", []):
        files = MODULE_FILES.get(mod, ())
        names = [x["name"] for x in TOOLS if any(f in x["module"] for f in files)]
        if mod == "ports" and (t.get("ports") or {}).get("engine") not in (None, "nmap"):
            names = [n for n in names if n != "nmap"]
        out.append({"module": mod, "tools": names, "commands": [x for x in cmds.get(mod, []) if x]})
    return out
