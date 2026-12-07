"""Enumeração de serviços (aula 05) e vulnerabilidades confirmadas pelos scripts NSE (aula 06).

A enumeração é feita pelo próprio nmap, numa só passagem, com os scripts NSE que os slides indicam para cada
protocolo (NetBIOS/SMB, SNMP, LDAP, SMTP, DNS, FTP, IPsec, VoIP, HTTP, SSH, RDP, bases de dados, NFS/RPC).
O nmap só corre cada script quando a porta do serviço está aberta, por isso pedir todos é seguro e barato.
Nenhum script de força bruta (``*-brute``) nem de negação de serviço (``dos``) é usado.

Este módulo não fala com a rede: lê o resultado do varrimento (``engine.port_scan``) e devolve
  - por anfitrião e por protocolo, o que cada script revelou (o output em bruto, para o relatório);
  - os achados de má configuração (gravidade, porquê, como corrigir), como na contramedidas dos slides;
  - as vulnerabilidades que os scripts da categoria ``vuln`` confirmaram ("State: VULNERABLE"), com os CVE;
  - os comandos equivalentes com as ferramentas dos slides (enum4linux, snmpwalk, rpcclient, ldapsearch...),
    para o relatório documentar e justificar as técnicas e ferramentas usadas, como pede o enunciado.
"""
from __future__ import annotations

import re
from typing import Any

# Scripts NSE de enumeração por protocolo (todos sem força bruta). Os marcados "intrusive" no nmap
# (smb-enum-users/groups/domains, smtp-enum-users) fazem muitos pedidos ao alvo, mas não alteram nada:
# são os que os slides pedem para enumerar contas e grupos.
ENUM_SCRIPTS: dict[str, list[str]] = {
    "NetBIOS e SMB": ["nbstat", "smb-os-discovery", "smb-protocols", "smb-security-mode", "smb2-security-mode",
                      "smb-enum-shares", "smb-enum-users", "smb-enum-groups", "smb-enum-domains",
                      "smb-enum-sessions", "smb-server-stats", "msrpc-enum"],
    "SNMP": ["snmp-info", "snmp-sysdescr", "snmp-interfaces", "snmp-netstat", "snmp-processes",
             "snmp-win32-users", "snmp-win32-shares", "snmp-win32-services", "snmp-win32-software"],
    "LDAP": ["ldap-rootdse"],
    "SMTP": ["smtp-commands", "smtp-enum-users", "smtp-open-relay", "smtp-ntlm-info"],
    "DNS": ["dns-nsid", "dns-recursion", "dns-zone-transfer", "dns-service-discovery"],
    "FTP": ["ftp-anon", "ftp-syst"],
    "IPsec (IKE)": ["ike-version"],
    "VoIP (SIP)": ["sip-methods"],
    "HTTP": ["http-title", "http-server-header", "http-methods", "http-enum", "http-robots.txt", "http-headers",
             "http-auth", "http-ntlm-info", "http-webdav-scan"],
    "SSH": ["ssh-hostkey", "ssh-auth-methods", "ssh2-enum-algos"],
    "RDP": ["rdp-ntlm-info", "rdp-enum-encryption"],
    "Bases de dados": ["mysql-info", "mysql-empty-password", "ms-sql-info", "ms-sql-ntlm-info", "ms-sql-empty-password",
                       "mongodb-info", "redis-info"],
    "NFS e RPC": ["rpcinfo", "nfs-showmount", "nfs-ls"],
    "Telnet e outros": ["telnet-ntlm-info", "vnc-info", "banner", "ssl-cert"],
}
ALL_ENUM_SCRIPTS: list[str] = [s for group in ENUM_SCRIPTS.values() for s in group]
SCRIPT_CATEGORY = {s: cat for cat, group in ENUM_SCRIPTS.items() for s in group}

# Portas UDP onde vivem serviços de enumeração (NetBIOS, SNMP, IKE, SIP, DNS, NTP, RPC).
ENUM_UDP_PORTS = [53, 111, 123, 137, 161, 500, 5060]
# Portas TCP dos serviços que a aula de enumeração cobre (mais os habituais de uma VM de laboratório).
ENUM_TCP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995,
                  1433, 1521, 2049, 3268, 3269, 3306, 3389, 5060, 5432, 5900, 5985, 6379, 8000, 8080, 8443, 27017]

# Equivalentes com as ferramentas dos slides (para documentar e reproduzir à mão). <IP> é substituído.
EQUIVALENT_COMMANDS: dict[str, list[str]] = {
    "NetBIOS e SMB": ["nbtscan -r <REDE>", "nmap -sV <IP> --script nbstat -v", "enum4linux -a <IP>",
                      "enum4linux-ng -A <IP>", "rpcclient -U \"\" -N <IP>  (querydominfo, enumdomusers, netshareenum, srvinfo)",
                      "nxc smb <IP> -u '' -p '' --shares --users", "smbclient -L //<IP> -N",
                      "nmap -p 445 <IP> --script smb-enum-users,smb-enum-groups,smb-enum-domains,smb-enum-shares"],
    "SNMP": ["onesixtyone <IP> public", "snmp-check -c public -v 2c <IP>", "snmpwalk -c public -v2c <IP>",
             "snmpwalk -c public -v2c <IP> 1.3.6.1.4.1.77.1.2.25  (utilizadores Windows)",
             "sudo nmap -sU -p 161 <IP> --script \"snmp*\""],
    "LDAP": ["ldapsearch -x -H ldap://<IP> -s base", "ldapsearch -x -H ldap://<IP> -b \"\" -s base namingContexts",
             "nmap -p 389 <IP> --script ldap-rootdse"],
    "SMTP": ["telnet <IP> 25  (HELO, VRFY root, EXPN, RCPT TO)", "smtp-user-enum -M VRFY -U users.txt -t <IP>",
             "nmap -p 25 <IP> --script smtp-commands,smtp-enum-users,smtp-open-relay"],
    "DNS": ["dig @<IP> <domínio> axfr", "host -l <domínio> <IP>", "dnsrecon -d <domínio> -n <IP> -t axfr",
            "nmap -p 53 <IP> --script dns-zone-transfer,dns-recursion,dns-nsid"],
    "FTP": ["ftp <IP>  (utilizador anonymous)", "nmap -p 21 <IP> --script \"ftp* and safe\""],
    "IPsec (IKE)": ["sudo nmap -sU -p 500 <IP> --script ike-version", "ike-scan -M <IP>"],
    "VoIP (SIP)": ["svmap <IP>", "nmap -sU -p 5060 <IP> --script sip-methods"],
    "HTTP": ["nc -v <IP> 80  (GET / HTTP/1.0)", "curl -I http://<IP>/", "nikto -h http://<IP>/",
             "nmap -p 80,443 <IP> --script http-enum,http-methods,http-headers"],
    "SSH": ["nc -v <IP> 22", "ssh -v <IP>", "nmap -p 22 <IP> --script ssh2-enum-algos,ssh-auth-methods"],
    "RDP": ["nmap -p 3389 <IP> --script rdp-ntlm-info,rdp-enum-encryption"],
    "Bases de dados": ["nmap -p 3306,1433 <IP> --script mysql-info,ms-sql-info"],
    "NFS e RPC": ["rpcinfo -p <IP>", "showmount -e <IP>"],
    "Telnet e outros": ["nc -v <IP> <porta>", "nmap -sV --script=banner <IP>"],
}

# Contramedidas por protocolo, tiradas dos slides de enumeração e scanning (vão para o plano de mitigação).
COUNTERMEASURES: dict[str, str] = {
    "NetBIOS e SMB": "Desativar o SMB/NetBIOS em servidores que não precisam dele (web, DNS) e bloquear 135-139/445 na "
                     "firewall; desativar o SMBv1; exigir assinatura SMB; impedir sessões nulas (RestrictAnonymous / "
                     "\"additional restrictions for anonymous connections\") e rever as permissões das partilhas.",
    "SNMP": "Remover ou desativar o agente SNMP se não for usado; caso contrário mudar as community strings por "
            "omissão (public/private), passar para SNMPv3 (autenticação e cifra) e limitar o acesso por ACL.",
    "LDAP": "Exigir autenticação (sem bind anónimo), cifrar com LDAPS ou STARTTLS, usar nomes de utilizador "
            "diferentes dos e-mails e ativar o bloqueio de contas (account lockout).",
    "SMTP": "Desativar VRFY e EXPN, ignorar mensagens para destinatários desconhecidos, não revelar informação do "
            "servidor nas respostas e desativar o open relay.",
    "DNS": "Recusar transferências de zona (AXFR) a hosts não autorizados, não publicar nomes privados em servidores "
           "públicos e desativar a recursão para clientes externos.",
    "FTP": "Desativar o acesso anónimo, trocar FTP por SFTP/FTPS e restringir o serviço por firewall.",
    "IPsec (IKE)": "Usar IKEv2 com algoritmos fortes, desativar o modo agressivo e restringir o porto 500/UDP.",
    "VoIP (SIP)": "Exigir autenticação nas extensões, separar a VoIP numa VLAN própria e restringir o acesso ao SIP.",
    "HTTP": "Desativar métodos desnecessários (PUT, DELETE, TRACE), remover diretórios de teste/administração "
            "expostos e esconder banners (ServerSignature Off, ServerTokens Prod).",
    "SSH": "Remover algoritmos fracos (CBC, arcfour, diffie-hellman-group1, ssh-dss), preferir chaves a passwords "
           "e restringir o acesso por firewall.",
    "RDP": "Exigir NLA (CredSSP) e TLS, não expor o RDP à Internet (usar VPN) e ativar o bloqueio de contas.",
    "Bases de dados": "Nunca expor bases de dados fora da rede interna, definir passwords fortes (sem contas vazias) "
                      "e aplicar as atualizações do fabricante.",
    "NFS e RPC": "Exportar apenas o necessário e só para os clientes autorizados (root_squash), e bloquear o rpcbind "
                 "(111) a redes externas.",
    "Telnet e outros": "Desligar serviços em texto claro (Telnet), trocar por SSH e esconder ou alterar banners.",
}

_VULN_STATE_RE = re.compile(r"State:\s*(LIKELY\s+)?VULNERABLE", re.I)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _finding(severity: str, category: str, ip: str, port: Any, text: str, fix: str, script: str) -> dict[str, Any]:
    return {"severity": severity, "category": category, "ip": ip, "port": port, "text": text, "fix": fix,
            "script": script, "kind": "enumeracao"}


def _items(ip: str, host: dict[str, Any]) -> list[tuple[Any, str, str]]:
    """(porta, id do script, output) de todos os scripts do anfitrião: os de porta e os de anfitrião."""
    out: list[tuple[Any, str, str]] = []
    for p in host.get("ports", []):
        if p.get("state") not in ("open", "open|filtered"):
            continue
        for s in p.get("scripts", []):
            out.append((f"{p['port']}/{p.get('protocol', 'tcp')}", s.get("id") or "", s.get("output") or ""))
    for s in host.get("host_scripts", []):
        out.append(("anfitrião", s.get("id") or "", s.get("output") or ""))
    return out


def parse_vuln_scripts(host: dict[str, Any]) -> list[dict[str, Any]]:
    """Vulnerabilidades que os scripts NSE "vuln" confirmaram (formato da biblioteca vulns do nmap)."""
    found: list[dict[str, Any]] = []
    for port, sid, output in _items(host["ip"], host):
        if not _VULN_STATE_RE.search(output):
            continue
        lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
        title = ""
        for i, ln in enumerate(lines):
            if _VULN_STATE_RE.search(ln):
                title = lines[i - 1] if i > 0 else sid
                break
        if title.upper() == "VULNERABLE:" or not title:
            title = sid
        risk = re.search(r"Risk factor:\s*(\w+)", output, re.I)
        cves = sorted({c.upper() for c in _CVE_RE.findall(output)})
        disclosure = re.search(r"Disclosure date:\s*([\d-]+)", output, re.I)
        refs = re.findall(r"https?://\S+", output)
        likely = bool(re.search(r"State:\s*LIKELY", output, re.I))
        found.append({"ip": host["ip"], "port": port, "script": sid, "title": title.rstrip(":"),
                      "risk": (risk.group(1).lower() if risk else ""), "cves": cves, "likely": likely,
                      "disclosure": disclosure.group(1) if disclosure else "", "references": refs[:8],
                      "source": "nmap NSE (categoria vuln)"})
    return found


def _severity_from_risk(risk: str) -> str:
    return {"critical": "alta", "high": "alta", "medium": "media", "low": "baixa"}.get(risk, "alta")


def _findings_for(ip: str, port: Any, sid: str, out: str) -> list[dict[str, Any]]:
    """Achados de configuração a partir do output de um script de enumeração."""
    f: list[dict[str, Any]] = []
    low = out.lower()
    cat = SCRIPT_CATEGORY.get(sid, "Outros")
    fix = COUNTERMEASURES.get(cat, "")
    if sid == "ftp-anon" and "anonymous ftp login allowed" in low:
        writable = "writeable" in low or "writable" in low
        f.append(_finding("alta", cat, ip, port, "FTP aceita login anónimo" + (" e há pastas com escrita" if writable else "")
                          + ": qualquer pessoa lê (e pode escrever) ficheiros sem password.", fix, sid))
    elif sid == "smb-protocols" and ("nt lm 0.12" in low or "smbv1" in low):
        f.append(_finding("alta", cat, ip, port, "SMBv1 ativo (protocolo obsoleto, usado pelo WannaCry/EternalBlue).",
                          "Desativar o SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false ou "
                          "'server min protocol = SMB2' no Samba) e aplicar as atualizações do SMB.", sid))
    elif sid == "smb-security-mode" and "message_signing: disabled" in low:
        f.append(_finding("media", cat, ip, port, "Assinatura SMB desativada: permite ataques de relay (NTLM relay).",
                          "Exigir a assinatura SMB ('server signing = mandatory' no Samba; GPO 'Digitally sign "
                          "communications (always)').", sid))
    elif sid == "smb-security-mode" and "account_used: guest" in low:
        f.append(_finding("media", cat, ip, port, "O servidor SMB aceita a conta guest.", fix, sid))
    elif sid == "smb2-security-mode" and "not required" in low:
        f.append(_finding("media", cat, ip, port, "SMB2/3: assinatura de mensagens ativa mas não obrigatória.",
                          "Tornar a assinatura SMB obrigatória.", sid))
    elif sid == "smb-enum-shares":
        anon = re.findall(r"\\\\[^\n]+\\(\S+):[\s\S]*?Anonymous access:\s*(READ(?:/WRITE)?)", out)
        if anon:
            names = ", ".join(f"{n} ({a})" for n, a in anon)
            sev = "alta" if any("WRITE" in a for _n, a in anon) else "media"
            f.append(_finding(sev, cat, ip, port, f"Partilhas acessíveis sem autenticação: {names}.", fix, sid))
    elif sid in ("smb-enum-users", "smb-enum-groups", "smb-enum-domains", "msrpc-enum") and out.strip() \
            and "error" not in low[:80]:
        f.append(_finding("media", cat, ip, port, f"Enumeração anónima possível ({sid}): o servidor revela "
                          "contas/grupos/domínios a quem não tem credenciais.", fix, sid))
    elif sid.startswith("snmp-") and out.strip():
        f.append(_finding("alta", cat, ip, port, f"SNMP responde com a community por omissão (public) e revela "
                          f"informação do sistema ({sid}).", fix, sid))
    elif sid == "ldap-rootdse" and out.strip():
        f.append(_finding("media", cat, ip, port, "LDAP responde a consultas anónimas (rootDSE: contextos de nomes, "
                          "domínio, versões).", fix, sid))
    elif sid == "smtp-commands" and re.search(r"\b(VRFY|EXPN)\b", out):
        f.append(_finding("media", cat, ip, port, "O servidor SMTP anuncia VRFY/EXPN: permite validar utilizadores.", fix, sid))
    elif sid == "smtp-enum-users" and re.search(r"(RCPT|VRFY|EXPN)", out) and "couldn't" not in low:
        f.append(_finding("media", cat, ip, port, "Foi possível enumerar utilizadores por SMTP.", fix, sid))
    elif sid == "smtp-open-relay" and "server is an open relay" in low:
        f.append(_finding("alta", cat, ip, port, "Servidor SMTP em open relay: pode ser usado para enviar spam.", fix, sid))
    elif sid == "dns-recursion" and "recursion appears to be enabled" in low:
        f.append(_finding("media", cat, ip, port, "Servidor DNS com recursão aberta (amplificação DDoS, envenenamento de cache).",
                          fix, sid))
    elif sid == "dns-zone-transfer" and out.strip() and "failed" not in low:
        f.append(_finding("alta", cat, ip, port, "Transferência de zona (AXFR) aceite: entrega todos os nomes da zona.",
                          fix, sid))
    elif sid == "http-methods" and re.search(r"Potentially risky methods:\s*(.+)", out):
        m = re.search(r"Potentially risky methods:\s*(.+)", out)
        f.append(_finding("media", cat, ip, port, f"Métodos HTTP de risco ativos: {m.group(1).strip()}.", fix, sid))
    elif sid == "http-enum" and out.strip():
        paths = re.findall(r"^\s*(/\S*):", out, re.M)
        if paths:
            f.append(_finding("baixa", cat, ip, port, "Diretórios/ficheiros interessantes encontrados: "
                              + ", ".join(paths) + ".", fix, sid))
    elif sid == "http-webdav-scan" and "allowed methods" in low:
        f.append(_finding("media", cat, ip, port, "WebDAV ativo no servidor web.", fix, sid))
    elif sid == "ssh2-enum-algos":
        weak = sorted({w for w in re.findall(r"\b([\w@.-]*(?:-cbc|arcfour\w*|diffie-hellman-group1-sha1|"
                                             r"diffie-hellman-group-exchange-sha1|ssh-dss|hmac-md5[\w-]*))\b", out)})
        if weak:
            f.append(_finding("baixa", cat, ip, port, "SSH aceita algoritmos fracos: " + ", ".join(weak[:10]) + ".", fix, sid))
    elif sid == "ssh-auth-methods" and "password" in low:
        f.append(_finding("baixa", cat, ip, port, "SSH aceita autenticação por password (sujeito a força bruta).", fix, sid))
    elif sid == "rdp-enum-encryption" and re.search(r"CredSSP \(NLA\):\s*FAILED|Native RDP:\s*SUCCESS", out):
        f.append(_finding("media", cat, ip, port, "RDP aceita ligações sem NLA (CredSSP).", fix, sid))
    elif sid in ("mysql-empty-password", "ms-sql-empty-password") and re.search(r"empty password|login success", low):
        f.append(_finding("alta", cat, ip, port, "Base de dados com conta sem password.", fix, sid))
    elif sid == "nfs-showmount" and out.strip():
        f.append(_finding("alta", cat, ip, port, "NFS exporta pastas para a rede: " + " ".join(out.split())[:200], fix, sid))
    elif sid == "redis-info" and out.strip():
        f.append(_finding("alta", cat, ip, port, "Redis responde sem autenticação.", fix, sid))
    elif sid == "mongodb-info" and out.strip() and "authentication" not in low:
        f.append(_finding("alta", cat, ip, port, "MongoDB responde sem autenticação.", fix, sid))
    elif sid == "vnc-info" and "none" in low and "security types" in low:
        f.append(_finding("alta", cat, ip, port, "VNC sem autenticação (security type None).", fix, sid))
    return f


def analyze(scan: dict[str, Any]) -> dict[str, Any] | None:
    """Resumo da enumeração e das vulnerabilidades confirmadas por NSE. None se nenhum script correu."""
    hosts_out: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    nse_vulns: list[dict[str, Any]] = []
    categories_seen: set[str] = set()
    for h in scan.get("hosts", []):
        items = _items(h["ip"], h)
        if not items:
            continue
        sections: dict[str, list[dict[str, Any]]] = {}
        for port, sid, out in items:
            if sid == "vulners":
                continue
            cat = SCRIPT_CATEGORY.get(sid) or ("Vulnerabilidades (NSE)" if _VULN_STATE_RE.search(out) or "vuln" in sid
                                               else "Outros scripts")
            sections.setdefault(cat, []).append({"port": port, "script": sid, "output": out})
            categories_seen.add(cat)
            findings += _findings_for(h["ip"], port, sid, out)
        vulns = parse_vuln_scripts(h)
        nse_vulns += vulns
        info = _host_identity(h)
        hosts_out.append({"ip": h["ip"], "identity": info, "sections": sections})
    if not hosts_out:
        return None
    for v in nse_vulns:
        findings.append({"severity": _severity_from_risk(v["risk"]), "category": "Vulnerabilidade confirmada (NSE)",
                         "ip": v["ip"], "port": v["port"], "script": v["script"], "kind": "nse_vuln",
                         "text": f"{v['title']}" + (f" ({', '.join(v['cves'])})" if v["cves"] else "")
                                 + (" — provável" if v["likely"] else " — confirmada pelo script"),
                         "fix": "Aplicar a atualização do fabricante indicada nas referências; até lá, restringir o "
                                "acesso ao serviço por firewall."})
    order = {"alta": 0, "media": 1, "baixa": 2}
    findings.sort(key=lambda x: (order.get(x["severity"], 3), x["ip"], str(x["port"])))
    return {"hosts": hosts_out, "findings": findings, "nse_vulns": nse_vulns,
            "categories": sorted(categories_seen),
            "countermeasures": {c: COUNTERMEASURES[c] for c in sorted(categories_seen) if c in COUNTERMEASURES},
            "equivalents": {c: EQUIVALENT_COMMANDS[c] for c in sorted(categories_seen) if c in EQUIVALENT_COMMANDS}}


def _host_identity(h: dict[str, Any]) -> dict[str, str]:
    """Nome, domínio, SO e grupo de trabalho a partir do smb-os-discovery / nbstat / *-ntlm-info."""
    info: dict[str, str] = {}
    for _port, sid, out in _items(h["ip"], h):
        if sid in ("smb-os-discovery", "nbstat", "rdp-ntlm-info", "http-ntlm-info", "smtp-ntlm-info", "ms-sql-ntlm-info",
                   "telnet-ntlm-info"):
            for key, label in (("OS", "SO"), ("Computer name", "Nome"), ("NetBIOS computer name", "NetBIOS"),
                               ("NetBIOS name", "NetBIOS"), ("Domain name", "Domínio"), ("Workgroup", "Grupo de trabalho"),
                               ("FQDN", "FQDN"), ("DNS_Computer_Name", "FQDN"), ("NetBIOS_Domain_Name", "Domínio"),
                               ("Product_Version", "Versão do SO"), ("System time", "Hora do sistema")):
                m = re.search(rf"{re.escape(key)}:\s*([^\n,]+)", out)
                if m and label not in info:
                    info[label] = m.group(1).strip()
        if sid == "snmp-sysdescr" and out.strip() and "SO" not in info:
            info["SO"] = out.strip().splitlines()[0][:160]
    if h.get("os_guesses") and "SO" not in info:
        g = h["os_guesses"][0]
        info["SO"] = f"{g.get('name')} ({g.get('accuracy')}%, nmap -O)"
    if h.get("mac"):
        info["MAC"] = h["mac"] + (f" ({h['vendor']})" if h.get("vendor") else "")
    return info


def inject_cves(scan: dict[str, Any]) -> int:
    """Junta os CVE confirmados pelos scripts "vuln" à lista que o vulners_intel prioriza (EPSS, KEV, NVD).

    Os de anfitrião (ex.: smb-vuln-ms17-010) ficam na porta do serviço (445/139 para SMB, senão a primeira aberta).
    Devolve quantos CVE novos foram acrescentados.
    """
    added = 0
    for h in scan.get("hosts", []):
        open_ports = [p for p in h.get("ports", []) if p.get("state") == "open"]
        if not open_ports:
            continue
        for v in parse_vuln_scripts(h):
            if not v["cves"]:
                continue
            target = None
            if v["port"] != "anfitrião":
                num = int(str(v["port"]).split("/")[0])
                target = next((p for p in open_ports if p["port"] == num), None)
            if target is None and v["script"].startswith("smb"):
                target = next((p for n in (445, 139) for p in open_ports if p["port"] == n), None)
            target = target or open_ports[0]
            entries = target.setdefault("vulners", [])
            have = {e["id"].upper() for e in entries}
            for cve in v["cves"]:
                if cve in have:
                    continue
                entries.append({"id": cve, "type": "cve", "cvss": None, "is_exploit": False, "cpe": "",
                                "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "source": f"nmap {v['script']}"})
                added += 1
    return added
