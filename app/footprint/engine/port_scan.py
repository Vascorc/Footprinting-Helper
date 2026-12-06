"""Varrimento de portas sobre os IPs encontrados pelo footprinting (via nmap, com alternativa própria).

Isto é deliberadamente mais intrusivo do que o resto da aplicação (manda pacotes ao alvo em vez de só
observar o que já é público), por isso quem usa este módulo tem de confirmar autorização explicitamente
(ver ``PortScanOptions`` e a confirmação pedida no CLI/GUI/web) e os limites de alvos/portas abaixo.

Duas filosofias de utilização, ambas pedidas explicitamente:
  - "conservador" (por omissão; identificador interno "furtivo"): só as portas de serviços conhecidos, com intervalos entre sondas (-T2),
    para um exercício de autoavaliação normal não disparar alarmes de IDS/IPS.
  - "rajada": um nmap "básico" (sem otimizações de descrição), com o conjunto de portas por omissão do
    próprio nmap (top 1000) e o perfil de tempo agressivo (-T4), para quando se quer ser rápido.

As opções de simulação de ataque (MAC/IP falsificados, decoys, fragmentação de pacotes) ficam disponíveis
para exercícios de red/blue team (testar o próprio IDS/IPS), mas só funcionam com o nmap e com privilégios
de administrador/root; sem isso são ignoradas e reportadas como aviso, nunca falham a análise toda.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .. import cmdlog
from ..config import PortScanOptions
from .net import resolve_ips

MAX_TARGETS_HARD = 64             # limite absoluto, mesmo que o utilizador peça mais
MAX_PORTS_CUSTOM = 20000          # limite de portas numa lista personalizada
FALLBACK_MAX_PORTS = 12000        # limite de portas no scanner interno (sem nmap) por alvo
DEFAULT_CONNECT_TIMEOUT = 1.2     # segundos, por porta, no scanner interno
DEFAULT_OVERALL_TIMEOUT = 25 * 60  # tecto de segurança para um varrimento nmap
FURTIVO_SCAN_DELAY_MS = 500       # intervalo entre sondas no modo furtivo, se o utilizador não indicar outro


def _hidden_window_kwargs() -> dict[str, Any]:
    """No Windows, lança o nmap sem abrir janela de consola (a app corre com pythonw, sem consola própria,
    e sem isto cada varrimento abria uma janela preta)."""
    if os.name != "nt":
        return {}
    import subprocess
    info = subprocess.STARTUPINFO()
    info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    info.wShowWindow = 0  # SW_HIDE
    return {"creationflags": subprocess.CREATE_NO_WINDOW, "startupinfo": info}


class PortScanError(Exception):
    """Falha a reportar ao utilizador (alvo inválido, nmap em falta quando é indispensável, etc.)."""


# ─────────────────────────── portas e serviços conhecidos ───────────────────────────
# Portas registadas para serviços conhecidos (IANA "well-known"/"registered" + os serviços mais comuns
# de administração, bases de dados e infraestrutura). E a lista usada no preset "conhecidas" (por omissão)
# e também a tabela de nomes de serviço quando não há nmap para os identificar.
KNOWN_SERVICE_PORTS: dict[int, str] = {
    20: "ftp-dados", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 37: "time", 42: "wins",
    53: "dns", 67: "dhcp-servidor", 68: "dhcp-cliente", 69: "tftp", 79: "finger", 80: "http",
    88: "kerberos", 102: "iso-tsap", 110: "pop3", 111: "rpcbind", 113: "ident", 119: "nntp",
    123: "ntp", 135: "msrpc", 137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 162: "snmptrap", 177: "xdmcp", 179: "bgp", 194: "irc",
    201: "appletalk", 264: "bgmp", 311: "macos-admin", 389: "ldap", 427: "svrloc",
    443: "https", 445: "smb", 465: "smtps", 497: "retrospect", 500: "isakmp/ipsec",
    512: "exec", 513: "login", 514: "syslog", 515: "printer", 520: "rip", 523: "ibm-db2",
    540: "uucp", 548: "afp", 554: "rtsp", 587: "smtp-submission", 631: "ipp/cups",
    636: "ldaps", 646: "ldp", 873: "rsync", 902: "vmware-auth", 903: "vmware-upgrade",
    989: "ftps-dados", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks",
    1099: "java-rmi", 1194: "openvpn", 1198: "cajo-rmi", 1214: "kazaa", 1241: "nessus",
    1337: "waste", 1414: "ibm-mq", 1433: "mssql", 1434: "mssql-monitor", 1521: "oracle-db",
    1701: "l2tp", 1723: "pptp", 1725: "steam-antigo", 1812: "radius", 1813: "radius-contas",
    1883: "mqtt", 1900: "ssdp/upnp", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl",
    2086: "whm", 2087: "whm-ssl", 2095: "webmail", 2096: "webmail-ssl", 2181: "zookeeper",
    2222: "ssh-alt", 2375: "docker", 2376: "docker-tls", 2379: "etcd-cliente",
    2380: "etcd-peer", 3000: "grafana/dev-web", 3050: "firebird", 3128: "proxy-squid",
    3200: "sap-router", 3260: "iscsi", 3268: "ldap-gc", 3269: "ldaps-gc", 3283: "apple-remote-desktop",
    3306: "mysql", 3389: "rdp", 3478: "stun/turn", 3690: "svn", 3790: "sap-router2",
    4000: "icq/erlang", 4040: "spark-ui", 4369: "erlang-epmd", 4443: "https-alt",
    4786: "cisco-smart-install", 4848: "glassfish-admin", 4949: "munin", 5000: "upnp/docker-registry",
    5001: "slingbox/iperf", 5044: "logstash", 5060: "sip", 5061: "sip-tls", 5222: "xmpp-cliente",
    5269: "xmpp-servidor", 5353: "mdns", 5357: "wsdapi", 5432: "postgresql", 5555: "android-debug",
    5601: "kibana", 5631: "pcanywhere", 5672: "amqp", 5683: "coap", 5800: "vnc-http",
    5900: "vnc", 5901: "vnc-1", 5984: "couchdb", 5985: "winrm", 5986: "winrm-https",
    6000: "x11", 6379: "redis", 6443: "kubernetes-api", 6660: "irc-alt", 6667: "irc",
    6881: "bittorrent", 7000: "cassandra", 7001: "weblogic", 7077: "spark-master",
    7474: "neo4j-http", 7687: "neo4j-bolt", 7777: "jogos/orient-db", 8000: "http-alt",
    8008: "http-alt2", 8009: "ajp13", 8080: "http-proxy", 8081: "http-alt3",
    8086: "influxdb", 8089: "splunkd", 8161: "activemq-admin", 8181: "http-alt4",
    8333: "bitcoin", 8443: "https-alt", 8500: "consul", 8545: "ethereum-rpc",
    8888: "http-alt5/jupyter", 8983: "solr", 9000: "php-fpm/sonarqube", 9042: "cassandra-cql",
    9080: "websphere", 9090: "prometheus/openfire", 9092: "kafka", 9100: "impressora-jetdirect",
    9200: "elasticsearch", 9300: "elasticsearch-transporte", 9418: "git", 9443: "https-alt2",
    9999: "urchin/abyss", 10000: "webmin", 11211: "memcached", 15672: "rabbitmq-admin",
    16992: "intel-amt", 20000: "usermin", 25565: "minecraft", 27017: "mongodb",
    27018: "mongodb-shard", 28017: "mongodb-http", 50000: "sap/jenkins-agente", 50070: "hadoop-namenode",
}

# Subconjuntos usados pelos outros presets.
_WEB_PORTS = [80, 81, 443, 3000, 4443, 8000, 8008, 8080, 8081, 8181, 8443, 8888, 9000, 9443]
_DB_PORTS = [1433, 1434, 1521, 2181, 3050, 3306, 3306, 5432, 5984, 6379, 7000, 7474, 7687, 8086,
            9042, 9200, 9300, 11211, 27017, 27018, 28017, 50000]
_REMOTE_ADMIN_PORTS = [21, 22, 23, 69, 135, 139, 445, 2082, 2083, 2086, 2087, 2375, 2376, 3283, 3389,
                       4848, 5631, 5800, 5900, 5901, 5985, 5986, 10000, 16992, 20000]
_MAIL_PORTS = [25, 110, 143, 465, 587, 993, 995]
_UDP_COMMON_PORTS = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 1194, 1701, 1900, 3478,
                     4500, 5353, 5683]
# Aproximação do "top N" do nmap para quando não há nmap instalado (a lista oficial fica mais acertada
# e muda com a versão); cobre os mesmos serviços habituais mais um alargamento de portas altas comuns.
_TOP_EXTRA = [1025, 1026, 1027, 1028, 1029, 1030, 1720, 2000, 2001, 3001, 3128, 4444, 5050, 5190,
             5351, 6001, 6002, 7001, 7002, 8010, 8089, 8090, 8091, 8140, 8880, 9001, 9002, 9090,
             9091, 9095, 9999, 32768, 49152, 49153, 49154]


def _top_n_fallback(n: int) -> list[int]:
    base = sorted(set(KNOWN_SERVICE_PORTS) | set(_TOP_EXTRA))
    if n <= len(base):
        return base[:n]
    extra = [p for p in range(1, 1025) if p not in base]
    return sorted(set(base) | set(extra[: n - len(base)]))[:n]


PORT_PRESETS: dict[str, dict[str, Any]] = {
    "conhecidas": {"label": "Portas de serviços conhecidos (recomendado)",
                   "description": "Só as portas registadas para serviços conhecidos: SSH, HTTP(S), SMTP, DNS, "
                                   "bases de dados, administração remota... Rápido e discreto.",
                   "ports": sorted(KNOWN_SERVICE_PORTS)},
    "top100": {"label": "100 portas mais comuns", "top_n": 100,
               "description": "As 100 portas mais vistas em varrimentos (lista oficial do nmap, se estiver instalado)."},
    "top1000": {"label": "1000 portas mais comuns (nmap por omissão)", "top_n": 1000,
                "description": "As 1000 portas mais vistas em varrimentos; é o conjunto que o nmap usa por omissão."},
    "web": {"label": "Serviços web", "ports": sorted(set(_WEB_PORTS)),
            "description": "Portas HTTP/HTTPS habituais, incluindo alternativas e consolas de administração web."},
    "bd": {"label": "Bases de dados", "ports": sorted(set(_DB_PORTS)),
           "description": "MySQL, PostgreSQL, MSSQL, Oracle, MongoDB, Redis, Elasticsearch e outras."},
    "admin-remota": {"label": "Administração remota", "ports": sorted(set(_REMOTE_ADMIN_PORTS)),
                     "description": "RDP, SSH, Telnet, VNC, WinRM, SMB, Docker e consolas de alojamento (cPanel/WHM)."},
    "correio": {"label": "Correio eletrónico", "ports": sorted(set(_MAIL_PORTS)),
               "description": "SMTP, POP3, IMAP e as suas variantes com TLS."},
    "todas": {"label": "Todas as portas (1-65535)", "ports": "1-65535",
             "description": "Muito mais lento e visível; pode disparar alarmes. Só com autorização clara para isso."},
    "udp-comuns": {"label": "UDP comuns", "ports": sorted(set(_UDP_COMMON_PORTS)), "protocol": "udp",
                   "description": "DNS, DHCP, NTP, SNMP, IKE/IPsec e outros serviços UDP habituais."},
    "personalizado": {"label": "Personalizado", "ports": None,
                      "description": "Define a sua própria lista de portas (ex.: 22,80,443,8000-8100)."},
}

# Perfil de tempo do nmap (-T0 a -T5); ver `man nmap`. "scripts" descreve o que --script=X faz.
TIMING_LABELS = {"T0": "Paranoico (uma sonda a cada 5 min)", "T1": "Muito lento (uma sonda a cada 15 s)",
                 "T2": "Educado (mais lento, menos carga/deteção)", "T3": "Normal (por omissão do nmap)",
                 "T4": "Agressivo (rápido, assume rede fiável)", "T5": "Insano (o mais rápido; perde fiabilidade)"}
RAJADA_WARNING = ("Atenção: no modo rajada as sondas são disparadas todas de seguida, sem intervalos. A probabilidade de fazer soar os alarmes do IDS/IPS ou da firewall (e de bloquearem o vosso IP) é muito maior. Use-o só com autorização clara para isso e, de preferência, com a equipa de segurança avisada.")
# Nome de cada modo na interface e nos relatórios ("furtivo" soava a ataque; é o modo cuidadoso).
MODE_LABELS = {"furtivo": "conservador", "rajada": "rajada"}


def mode_label(mode: str | None) -> str:
    return MODE_LABELS.get(mode or "", mode or "-")


MODE_DEFAULTS = {
    "furtivo": {"preset": "conhecidas", "timing": "T2"},
    "rajada": {"preset": "top1000", "timing": "T4"},
}
SCRIPT_SETS = {
    "none": None,
    "basico": "banner,http-title,http-server-header,ssl-cert",
    "seguro": "safe",
    # vulners: cruza o produto/versão detetado (-sV) com a base vulners.com e devolve CVEs e exploits públicos
    # conhecidos. Não manda nada de novo ao alvo (a consulta é feita ao vulners.com), por isso é "safe".
    "vulners": "vulners",
    "vulners-basico": "vulners,banner,http-title,http-server-header,ssl-cert",
}
# Scripts que só funcionam com a deteção de versões (-sV) ligada.
_NEEDS_VERSION = ("vulners",)
# Opções que precisam de criar pacotes em bruto: só funcionam com o nmap e privilégios elevados.
RAW_PACKET_FEATURES = ("scan_type=syn", "os_detection", "spoof_mac", "spoof_ip", "decoys", "fragment_packets")

# Portas cuja exposição à Internet é por si só um achado de segurança (gravidade alta/média).
RISKY_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "media"), 23: ("Telnet", "alta"), 69: ("TFTP", "media"), 111: ("RPC", "media"),
    135: ("MSRPC (Windows)", "media"), 137: ("NetBIOS", "media"), 138: ("NetBIOS", "media"),
    139: ("SMB/NetBIOS", "alta"), 161: ("SNMP", "media"), 445: ("SMB", "alta"), 512: ("rexec", "alta"),
    513: ("rlogin", "alta"), 1433: ("Microsoft SQL Server", "alta"), 1521: ("Oracle Database", "alta"),
    2049: ("NFS", "alta"), 2375: ("Docker (sem TLS)", "alta"), 2376: ("Docker", "media"),
    3306: ("MySQL/MariaDB", "alta"), 3389: ("RDP", "alta"), 5432: ("PostgreSQL", "alta"),
    5900: ("VNC", "alta"), 5901: ("VNC", "alta"), 5985: ("WinRM", "alta"), 5986: ("WinRM", "media"),
    6379: ("Redis", "alta"), 6443: ("Kubernetes API", "alta"), 8500: ("Consul", "alta"),
    9200: ("Elasticsearch", "alta"), 9300: ("Elasticsearch (transporte)", "media"),
    11211: ("Memcached", "alta"), 15672: ("RabbitMQ (admin)", "media"), 27017: ("MongoDB", "alta"),
    27018: ("MongoDB", "alta"), 5601: ("Kibana", "media"), 9090: ("Prometheus", "media"),
    10000: ("Webmin", "media"), 4786: ("Cisco Smart Install", "alta"),
}


# ─────────────────────────── capacidades da máquina ───────────────────────────
def nmap_path() -> str | None:
    p = shutil.which("nmap")
    if p:
        return p
    if os.name == "nt":
        for c in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
            if Path(c).exists():
                return c
    return None


def is_elevated() -> bool:
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def nmap_version(path: str | None = None) -> str | None:
    path = path or nmap_path()
    if not path:
        return None
    try:
        import subprocess
        out = subprocess.run([path, "-V"], capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
                             **_hidden_window_kwargs()).stdout
        m = re.search(r"Nmap version (\S+)", out)
        return m.group(1) if m else None
    except Exception:
        return None


def capabilities() -> dict[str, Any]:
    path = nmap_path()
    elevated = is_elevated()
    return {"nmap_installed": bool(path), "nmap_path": path, "nmap_version": nmap_version(path) if path else None,
            "elevated": elevated, "raw_packet_scans_available": bool(path) and elevated,
            "platform": os.name}


# ─────────────────────────── alvos e portas ───────────────────────────
def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _ip_version(value: str) -> int | None:
    try:
        return ipaddress.ip_address(value).version
    except ValueError:
        return None


def split_by_family(targets: list[str]) -> list[tuple[list[str], bool]]:
    """Separa os alvos em IPv4 e IPv6: o nmap não mistura as duas famílias e o IPv6 precisa de -6.
    Devolve [(alvos, é_ipv6), ...], só com os grupos que têm alvos (IPv4 primeiro)."""
    v4 = [t for t in targets if _ip_version(t) != 6]
    v6 = [t for t in targets if _ip_version(t) == 6]
    return [(group, is_v6) for group, is_v6 in ((v4, False), (v6, True)) if group]


async def normalize_targets(raw: list[str], max_targets: int) -> tuple[list[str], list[str]]:
    """Aceita IPs e nomes (resolve-os); devolve (ips únicos, avisos). Nunca lança por um alvo inválido."""
    ips: list[str] = []
    warnings: list[str] = []
    for item in raw:
        item = item.strip()
        if not item:
            continue
        if _is_ip(item):
            if item not in ips:
                ips.append(item)
            continue
        found = await resolve_ips(item)
        if not found:
            warnings.append(f"Não foi possível resolver '{item}'; ignorado.")
            continue
        # Prefere o IPv4: o getaddrinfo pode pôr o IPv6 primeiro (Windows), e o IPv6 exige "nmap -6" à parte.
        chosen = next((ip for ip in found if _ip_version(ip) == 4), found[0])
        if chosen not in ips:
            ips.append(chosen)
    if len(ips) > max_targets:
        warnings.append(f"{len(ips)} alvos pedidos; limitado aos primeiros {max_targets} por segurança.")
        ips = ips[:max_targets]
    if len(ips) > MAX_TARGETS_HARD:
        ips = ips[:MAX_TARGETS_HARD]
    return ips, warnings


def parse_port_spec(spec: str) -> list[int]:
    """'22,80,8000-8100' -> lista de portas. Lança PortScanError se o formato ou o tamanho forem inválidos."""
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", chunk)
        if not m:
            raise PortScanError(f"Especificação de portas inválida: '{chunk}'. Use algo como 22,80,8000-8100.")
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else a
        if not (1 <= a <= 65535 and 1 <= b <= 65535 and a <= b):
            raise PortScanError(f"Porta fora do intervalo 1-65535: '{chunk}'.")
        ports.update(range(a, b + 1))
        if len(ports) > MAX_PORTS_CUSTOM:
            raise PortScanError(f"Lista de portas demasiado grande (máximo {MAX_PORTS_CUSTOM}).")
    if not ports:
        raise PortScanError("Indique pelo menos uma porta.")
    return sorted(ports)


class ResolvedPorts:
    __slots__ = ("nmap_args", "fallback_ports", "protocol", "label", "warnings")

    def __init__(self, nmap_args: list[str], fallback_ports: list[int] | None, protocol: str, label: str,
                warnings: list[str]):
        self.nmap_args, self.fallback_ports, self.protocol, self.label, self.warnings = \
            nmap_args, fallback_ports, protocol, label, warnings


def resolve_ports(preset: str, custom_ports: str, protocol: str) -> ResolvedPorts:
    info = PORT_PRESETS.get(preset)
    if info is None:
        raise PortScanError(f"Preset de portas desconhecido: '{preset}'.")
    proto = info.get("protocol", protocol)
    warnings: list[str] = []
    if preset == "personalizado":
        if not custom_ports.strip():
            raise PortScanError("Preset 'personalizado' escolhido mas sem lista de portas.")
        ports = parse_port_spec(custom_ports)
        return ResolvedPorts(["-p", ",".join(map(str, ports))], ports, proto, custom_ports.strip(), warnings)
    if "top_n" in info:
        n = info["top_n"]
        return ResolvedPorts(["--top-ports", str(n)], _top_n_fallback(n), proto, info["label"], warnings)
    ports = info["ports"]
    if ports == "1-65535":
        return ResolvedPorts(["-p-"], list(range(1, FALLBACK_MAX_PORTS + 1)), proto, info["label"],
                             ["Sem nmap, 'todas as portas' fica limitado às primeiras "
                              f"{FALLBACK_MAX_PORTS} por alvo (o nmap não tem este limite)."])
    return ResolvedPorts(["-p", ",".join(map(str, ports))], list(ports), proto, info["label"], warnings)


# ─────────────────────────── construção do comando nmap ───────────────────────────
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
_DECOY_RE = re.compile(r"^(ME|RND:\d{1,3}|(\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f:]+)$")


def _timing_template(options: PortScanOptions) -> str:
    """Devolve sempre 'T0'..'T5' (aceita também só o dígito, por tolerância a entradas do utilizador)."""
    raw = options.timing_override or MODE_DEFAULTS.get(options.mode, MODE_DEFAULTS["furtivo"])["timing"]
    raw = str(raw).strip().upper()
    digit = raw[1:] if raw.startswith("T") else raw
    return f"T{digit}" if digit in "012345" else MODE_DEFAULTS["furtivo"]["timing"]


def build_nmap_args(options: PortScanOptions, targets: list[str], elevated: bool | None = None) -> dict[str, Any]:
    """Monta os argumentos do nmap (sem o caminho do binário). Devolve {"args", "warnings", "dropped"}."""
    elevated = is_elevated() if elevated is None else elevated
    args: list[str] = []
    warnings: list[str] = []
    dropped: list[str] = []

    def raw_ok(feature: str) -> bool:
        if elevated:
            return True
        dropped.append(feature)
        return False

    if options.scan_type == "ping":
        args.append("-sn")
    else:
        resolved = resolve_ports(options.preset, options.custom_ports, options.protocol)
        warnings += resolved.warnings
        proto = resolved.protocol
        if options.scan_type == "syn":
            args.append("-sS" if raw_ok("varrimento SYN (-sS)") else "")
        elif options.scan_type == "connect":
            args.append("-sT")
        elif options.scan_type == "udp":
            proto = "udp"
        # "auto": sem flag -s*, o nmap escolhe (SYN se root/admin, senão connect) — é o "nmap básico".
        if proto == "udp" or options.scan_type == "udp":
            args.append("-sU")
        elif proto == "ambos":
            pass  # tratado em scan_ips: duas invocações (tcp e udp)
        args += [a for a in resolved.nmap_args if a]
        args.append("-Pn")  # os IPs já vieram de http/DNS que responderam; não depender do ping ICMP

    args.append(f"-{_timing_template(options)}")
    delay = options.scan_delay_ms
    if not delay and options.mode == "furtivo":
        delay = FURTIVO_SCAN_DELAY_MS   # por omissão o modo furtivo espaça sempre as sondas (nunca em rajada)
    if delay:
        args += ["--scan-delay", f"{delay}ms"]
    if options.mode == "furtivo" and not options.max_rate:
        args += ["--max-parallelism", "1"]
    if options.max_rate:
        args += ["--max-rate", str(options.max_rate)]
    if options.host_timeout:
        args += ["--host-timeout", f"{options.host_timeout}s"]
    if not options.randomize_ports:
        args.append("-r")
    if options.randomize_hosts and len(targets) > 1:
        args.append("--randomize-hosts")
    if options.scan_type != "ping":
        script = SCRIPT_SETS.get(options.scripts)
        if options.service_version or (script and any(n in script for n in _NEEDS_VERSION)):
            if not options.service_version:
                warnings.append("O script vulners precisa da deteção de versões; foi ligado o -sV.")
            args.append("-sV")
        if options.os_detection:
            if raw_ok("deteção de SO (-O)"):
                args.append("-O")
        if script:
            args.append(f"--script={script}")
        if options.source_port:
            args += ["--source-port", str(options.source_port)]
        if options.spoof_mac and options.spoof_mac != "none":
            if raw_ok("MAC falsificado (--spoof-mac)"):
                args += ["--spoof-mac", "0" if options.spoof_mac == "random" else options.spoof_mac]
        decoys = [d.strip() for d in options.decoys if d.strip()]
        if decoys:
            bad = [d for d in decoys if not _DECOY_RE.match(d)]
            decoys = [d for d in decoys if _DECOY_RE.match(d)]
            if bad:
                warnings.append(f"Decoys ignorados por formato inválido: {', '.join(bad)}.")
            if decoys and raw_ok("decoys (-D)"):
                args += ["-D", ",".join(decoys)]
                warnings.append("Decoys só escondem a origem em redes sem proteção anti-spoofing; "
                                "úteis para testar o próprio IDS/IPS, não garantem anonimato real.")
        if options.fragment_packets or options.mtu:
            if raw_ok("fragmentação de pacotes (-f/--mtu)"):
                if options.mtu:
                    args += ["--mtu", str(options.mtu)]
                else:
                    args.append("-f")
        if options.spoof_ip:
            if raw_ok("IP de origem falsificado (-S)"):
                args += ["-S", options.spoof_ip]
                warnings.append("Com o IP de origem falsificado as respostas não voltam a esta máquina: serve "
                                "para gerar tráfego de teste (ex.: para o vosso IDS/IPS o ver), não para obter "
                                "resultados reais do varrimento.")
                if options.interface:
                    args += ["-e", options.interface]
                else:
                    warnings.append("IP de origem falsificado sem interface de rede indicada; o nmap vai tentar adivinhar.")
    if options.exclude_ips:
        args += ["--exclude", ",".join(options.exclude_ips)]
    if dropped:
        warnings.append("Sem privilégios de administrador/root, estas opções foram ignoradas: " + ", ".join(dropped) + ".")
    return {"args": [a for a in args if a], "warnings": warnings, "dropped": dropped}


def preview_command(options: PortScanOptions, targets: list[str], elevated: bool | None = None) -> dict[str, Any]:
    """O comando nmap exato (para mostrar ao utilizador antes de o correr). Não executa nada."""
    built = build_nmap_args(options, targets, elevated)
    if targets and all(_ip_version(t) == 6 for t in targets):
        built["args"] = ["-6"] + built["args"]
    path = nmap_path() or "nmap"
    command = [path, *built["args"], "-oX", "<ficheiro temporário>", *targets]
    return {"command": command, "command_text": " ".join(_shell_quote(c) for c in command),
            "warnings": built["warnings"], "nmap_installed": nmap_path() is not None}


def _shell_quote(s: str) -> str:
    return f'"{s}"' if re.search(r"\s", s) else s


# ─────────────────────────── execução com nmap ───────────────────────────
def _parse_nmap_xml(path: Path) -> dict[str, Any]:
    hosts: list[dict[str, Any]] = []
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return {"hosts": hosts}
    for h in root.findall("host"):
        status = h.find("status")
        addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        mac = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") == "mac"), None)
        ports: list[dict[str, Any]] = []
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None:
                continue
            svc = p.find("service")
            scripts = [{"id": s.get("id"), "output": (s.get("output") or "")[:500]} for s in p.findall("script")]
            vulners = _parse_vulners_script(p.find("script[@id='vulners']"))
            ports.append({
                "port": int(p.get("portid")), "protocol": p.get("protocol"), "state": state.get("state"),
                "reason": state.get("reason"),
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extra_info": svc.get("extrainfo") if svc is not None else None,
                "scripts": scripts,
                "cpe": [c.text for c in p.findall("service/cpe") if c.text],
                **({"vulners": vulners} if vulners else {}),
            })
        os_guesses = [{"name": m.get("name"), "accuracy": m.get("accuracy")}
                      for m in h.findall("os/osmatch")][:3]
        hosts.append({"ip": addr, "mac": mac, "status": status.get("state") if status is not None else "unknown",
                      "ports": sorted(ports, key=lambda x: (x["protocol"], x["port"])), "os_guesses": os_guesses})
    return {"hosts": hosts}


def _parse_vulners_script(el: ET.Element | None) -> list[dict[str, Any]]:
    """Lê a saída estruturada do script vulners: uma tabela por CPE, com {id, type, cvss, is_exploit}.

    Se o XML não tiver as tabelas (versões antigas do script), recorre à saída em texto, que tem o formato
    "CVE-2023-38408 <tab> 9.8 <tab> https://vulners.com/cve/CVE-2023-38408 <tab> *EXPLOIT*".
    """
    if el is None:
        return []
    out: list[dict[str, Any]] = []
    for cpe_table in el.findall("table"):
        cpe = cpe_table.get("key") or ""
        for row in cpe_table.findall("table"):
            elems = {e.get("key"): (e.text or "").strip() for e in row.findall("elem")}
            if not elems.get("id"):
                continue
            out.append(_vulners_entry(elems["id"], elems.get("type") or "", elems.get("cvss"),
                                      elems.get("is_exploit", "").lower() == "true", cpe))
    if out:
        return out
    cpe = ""
    for line in (el.get("output") or "").splitlines():
        line = line.strip()
        if line.endswith(":") and " " not in line:
            cpe = line[:-1]
            continue
        m = re.match(r"(\S+)\s+([\d.]*)\s*https?://vulners\.com/([^/\s]+)/\S+(\s+\*EXPLOIT\*)?", line)
        if m:
            out.append(_vulners_entry(m.group(1), m.group(3), m.group(2), bool(m.group(4)), cpe))
    return out


def _vulners_entry(vid: str, vtype: str, cvss: str | None, is_exploit: bool, cpe: str) -> dict[str, Any]:
    try:
        score = float(cvss) if cvss not in (None, "") else None
    except ValueError:
        score = None
    vtype = vtype or ("cve" if vid.upper().startswith("CVE-") else "")
    return {"id": vid, "type": vtype, "cvss": score, "is_exploit": is_exploit, "cpe": cpe,
            "url": f"https://vulners.com/{vtype}/{vid}" if vtype else f"https://vulners.com/search?query={vid}"}


def describe_nmap(args: list[str], targets: list[str]) -> str:
    """2-3 frases simples sobre o que um comando nmap faz (para o topo do ficheiro de output)."""
    ports = ("todas as portas" if "-p-" in args else
             f"as {args[args.index('--top-ports') + 1]} portas mais comuns" if "--top-ports" in args else
             f"{len(args[args.index('-p') + 1].split(','))} portas escolhidas" if "-p" in args else "as portas por omissão")
    proto = "UDP" if "-sU" in args else "TCP"
    timing = next((a[1:] for a in args if re.fullmatch(r"-T[0-5]", a)), "T3")
    delay = args[args.index("--scan-delay") + 1] if "--scan-delay" in args else None
    pace = (f"modo conservador (perfil {timing}, {delay} entre sondas, uma de cada vez)" if delay else
            f"perfil de tempo {timing}" + (" (rajada: sondas de seguida)" if timing in ("T4", "T5") else ""))
    out = [f"Varrimento de portas {proto} com o nmap a {', '.join(targets)}: testou {ports}, em {pace}."]
    extras = []
    if "-sV" in args:
        extras.append("identificou produto e versão dos serviços abertos (-sV)")
    if any("vulners" in a for a in args):
        extras.append("o script vulners procurou CVE e exploits conhecidos dessas versões (sem atacar o alvo)")
    if "-O" in args:
        extras.append("tentou identificar o sistema operativo (-O)")
    if extras:
        out.append("Também " + "; ".join(extras) + ".")
    return " ".join(out)


_ZERO_HOSTS_RX = re.compile(r"(?<![\d.])0 IP address(?:es)? \(0 hosts? up\)|(?<![\d.])0 hosts scanned", re.I)


def nmap_scanned_nothing(xml_text: str, text: str) -> bool:
    """True se o nmap terminou sem analisar nenhum alvo ("0 IP addresses", "0 hosts scanned" ou total="0")."""
    if re.search(r"<hosts\b[^>]*\btotal=\"0\"", xml_text or ""):
        return True
    return bool(_ZERO_HOSTS_RX.search(text or ""))


async def _run_nmap_once(path: str, args: list[str], targets: list[str], timeout: float) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="footprint-nmap-") as tmp:
        xml_path = Path(tmp) / "out.xml"
        argv = [path, *args, "-oX", str(xml_path), *targets]
        try:
            proc = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL,
                                                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                                                        **_hidden_window_kwargs())
        except OSError as exc:
            raise PortScanError(f"Não foi possível iniciar o nmap: {exc}") from exc
        timed_out = False
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            stdout, stderr, timed_out = b"", b"", True
        out_text = (stdout or b"").decode("utf-8", "ignore")
        err_text = (stderr or b"").decode("utf-8", "ignore").strip()
        xml_text = xml_path.read_text(encoding="utf-8", errors="ignore") if xml_path.exists() else ""
        # Output completo do nmap em <pasta de outputs>/command-output/port-scan/ (texto normal, erros e XML).
        saved = cmdlog.write("port-scan", "nmap", ",".join(targets), ["<XML no fim deste ficheiro>" if a == str(xml_path) else a for a in argv],
                             out_text + ("\n(o nmap excedeu o tempo limite e foi terminado)" if timed_out else ""),
                             {"Erros/avisos do nmap (stderr)": err_text, "Resultado em XML (-oX)": xml_text},
                             description=describe_nmap(args, targets))
        if timed_out and not xml_text:
            raise PortScanError("O nmap excedeu o tempo limite antes de produzir resultados.")
        parsed = _parse_nmap_xml(xml_path) if xml_path.exists() else {"hosts": []}
        parsed["command"] = argv
        parsed["output_files"] = [saved] if saved else []
        # Output normal do nmap sem as linhas dos scripts ("|"), que já estão em "scripts"/"vulners": são as linhas
        # que o relatório de configurações corretas cita (resumo, tabela de portas).
        parsed["raw_output"] = "\n".join(ln for ln in out_text.strip().splitlines()
                                         if ln.strip() and not ln.startswith("|"))[:20000]
        if not parsed["hosts"] and nmap_scanned_nothing(xml_text, out_text + "\n" + err_text):
            # O nmap sai com 0 mesmo quando não analisa nenhum alvo (ex.: IPv6 sem -6); isso não é um sucesso.
            raise PortScanError("O nmap não analisou nenhum alvo (0 hosts) em " + ", ".join(targets) + ". "
                                + (f"Mensagem do nmap: {err_text[:400]}" if err_text else "Sem detalhe do nmap."))
        if proc.returncode not in (0, None) and not parsed["hosts"]:
            raise PortScanError(f"O nmap terminou com erro ({proc.returncode}): {err_text[:400] or 'sem detalhe'}")
        if err_text:
            parsed["stderr"] = err_text[:800]
        return parsed


def _merge_hosts(a: list[dict[str, Any]], b: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_ip = {h["ip"]: h for h in a}
    for h in b:
        cur = by_ip.get(h["ip"])
        if cur is None:
            by_ip[h["ip"]] = dict(h)
            continue
        cur["status"] = "up" if "up" in (cur["status"], h["status"]) else cur["status"]
        seen = {(p["protocol"], p["port"]) for p in cur["ports"]}
        cur["ports"] = cur["ports"] + [p for p in h["ports"] if (p["protocol"], p["port"]) not in seen]
        cur["os_guesses"] = cur["os_guesses"] or h["os_guesses"]
    return list(by_ip.values())


async def run_nmap(options: PortScanOptions, targets: list[str], timeout: float = DEFAULT_OVERALL_TIMEOUT) -> dict[str, Any]:
    path = nmap_path()
    if not path:
        raise PortScanError("O nmap não está instalado nesta máquina.")
    elevated = is_elevated()
    want_udp = options.protocol == "ambos" or options.preset == "udp-comuns" or options.scan_type == "udp"
    want_tcp = options.protocol != "udp" or options.scan_type != "udp"
    chosen: list[str] = []
    if want_tcp and options.scan_type != "udp":
        chosen.append("tcp")
    if want_udp:
        chosen.append("udp")
    if not chosen:
        chosen = ["tcp"]

    all_hosts: list[dict[str, Any]] = []
    warnings: list[str] = []
    commands: list[list[str]] = []
    output_files: list[str] = []
    raw_outputs: list[dict[str, Any]] = []
    groups = split_by_family(targets)          # IPv4 e IPv6 em comandos separados (o IPv6 com -6)
    runs = len(chosen) * len(groups)
    failures: list[str] = []
    for group, is_v6 in groups:
        for proto in chosen:
            sub_options = options
            if proto == "udp" and options.preset != "udp-comuns" and options.protocol != "udp":
                sub_options = _udp_variant(options)
            built = build_nmap_args(sub_options, group, elevated)
            if proto == "udp" and "-sU" not in built["args"]:
                built["args"] = ["-sU"] + built["args"]
            if is_v6:
                built["args"] = ["-6"] + built["args"]
            warnings += [w for w in built["warnings"] if w not in warnings]
            try:
                parsed = await _run_nmap_once(path, built["args"], group, timeout / runs)
            except PortScanError as exc:
                if len(groups) == 1:
                    raise
                failures.append(str(exc))       # a outra família pode ter corrido bem
                continue
            all_hosts = _merge_hosts(all_hosts, parsed["hosts"])
            commands.append(parsed["command"])
            output_files += parsed.get("output_files", [])
            raw_outputs.append({"command": parsed["command"], "output": parsed.get("raw_output", "")})
            if parsed.get("stderr"):
                warnings.append(f"nmap (aviso): {parsed['stderr'][:300]}")
    if failures and not commands:
        raise PortScanError(" ".join(failures))
    warnings += failures
    return {"engine": "nmap", "hosts": all_hosts, "warnings": warnings, "commands": commands,
            "output_files": output_files, "raw_outputs": raw_outputs}


def _udp_variant(options: PortScanOptions) -> PortScanOptions:
    data = asdict(options)
    data.update(scan_type="udp", preset="udp-comuns" if options.preset == "personalizado" else options.preset,
                service_version=False, os_detection=False)
    return PortScanOptions(**data)


# ─────────────────────────── alternativa própria (sem nmap) ───────────────────────────
_HTTP_PROBE_PORTS = {80, 8000, 8008, 8080, 8081, 8181, 8888, 9000}


async def _probe_tcp_port(ip: str, port: int, timeout: float) -> dict[str, Any] | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    raw = ""
    try:
        if port in _HTTP_PROBE_PORTS:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=min(timeout, 1.0))
            raw = data.decode("latin-1", "ignore").strip()
        except (asyncio.TimeoutError, OSError):
            pass
    finally:
        writer.close()
    banner = raw.split("\r\n")[0][:160]
    service = KNOWN_SERVICE_PORTS.get(port)
    product, version = None, None
    m = re.search(r"^Server:\s*([^\r\n/]+?)/?(\d[\d.]*)?\s*$", raw, re.I | re.M)
    if m:
        product, version = m.group(1).strip(), m.group(2)
    return {"port": port, "protocol": "tcp", "state": "open", "reason": "connect",
            "service": service, "product": product, "version": version,
            "extra_info": banner if banner and not product else None, "scripts": []}


async def run_connect_scan(options: PortScanOptions, targets: list[str], timeout: float = DEFAULT_OVERALL_TIMEOUT,
                           progress=None) -> dict[str, Any]:
    """Scanner TCP connect próprio, em asyncio, para quando o nmap não está instalado.

    Não faz UDP, SYN, deteção de SO, MAC/IP falsificados, decoys nem fragmentação — essas opções
    precisam de pacotes em bruto, que só o nmap (com privilégios) sabe criar; ficam avisadas e ignoradas.
    """
    resolved = resolve_ports(options.preset, options.custom_ports, options.protocol)
    ports = resolved.fallback_ports or []
    if len(ports) > FALLBACK_MAX_PORTS:
        ports = ports[:FALLBACK_MAX_PORTS]
    warnings = list(resolved.warnings)
    if resolved.protocol in ("udp", "ambos"):
        warnings.append("Sem nmap não é possível fazer varrimento UDP; só foram testadas portas TCP.")
    dropped = [f for f in ("scan_type=syn", "os_detection", "spoof_mac", "spoof_ip", "decoys", "fragment_packets")
              if _wants_raw_feature(options, f)]
    if dropped:
        warnings.append("Sem nmap, estas opções não têm efeito: " + ", ".join(dropped) + ".")

    burst = options.mode == "rajada"
    delay = 0.0 if burst else max(0.0, (options.scan_delay_ms or 150) / 1000)
    concurrency = 400 if burst else 40
    sem = asyncio.Semaphore(concurrency)
    per_port_timeout = DEFAULT_CONNECT_TIMEOUT

    hosts: list[dict[str, Any]] = []
    for ip in targets:
        if progress:
            progress(f"ports: a sondar {len(ports)} portas em {ip} (sem nmap)")
        open_ports: list[dict[str, Any]] = []

        async def one(port: int) -> None:
            async with sem:
                r = await _probe_tcp_port(ip, port, per_port_timeout)
                if r:
                    open_ports.append(r)
                if delay:
                    await asyncio.sleep(delay)

        batch = 200 if burst else 20
        for i in range(0, len(ports), batch):
            await asyncio.wait_for(asyncio.gather(*(one(p) for p in ports[i:i + batch])), timeout=timeout)
        hosts.append({"ip": ip, "mac": None, "status": "up" if open_ports else "sem portas abertas (ou em falta)",
                      "ports": sorted(open_ports, key=lambda x: x["port"]), "os_guesses": []})
    lines = []
    for h in hosts:
        lines.append(f"{h['ip']} ({h['status']})")
        for p in h["ports"]:
            extra = " ".join(x for x in (p.get("product"), p.get("version"), p.get("extra_info")) if x)
            lines.append(f"  {p['port']}/tcp aberta  {p.get('service') or '?'}  {extra}".rstrip())
    saved = cmdlog.write("port-scan", "scanner-interno", ",".join(targets),
                         f"(scanner TCP connect interno, sem nmap) {len(ports)} portas por alvo, modo {mode_label(options.mode)}",
                         "\n".join(lines), {"Avisos": "\n".join(warnings)},
                         description=f"Varrimento de portas TCP sem nmap (scanner interno da aplicação, ligação TCP completa) a "
                                     f"{', '.join(targets)}: testou {len(ports)} portas por alvo e leu o banner das abertas "
                                     f"para tentar identificar o serviço. Não deteta versões com a precisão do nmap nem faz UDP.")
    return {"engine": "interno", "hosts": hosts, "warnings": warnings,
            "commands": [["(scanner interno em Python, sem nmap)"]], "output_files": [saved] if saved else []}


def _wants_raw_feature(options: PortScanOptions, feature: str) -> bool:
    return {
        "scan_type=syn": options.scan_type == "syn", "os_detection": options.os_detection,
        "spoof_mac": options.spoof_mac not in ("", "none"), "spoof_ip": bool(options.spoof_ip),
        "decoys": bool(options.decoys), "fragment_packets": options.fragment_packets or bool(options.mtu),
    }[feature]


# ─────────────────────────── ponto de entrada ───────────────────────────
async def scan_ips(raw_targets: list[str], options: PortScanOptions, timeout: float = DEFAULT_OVERALL_TIMEOUT,
                   progress=None) -> dict[str, Any]:
    """Resolve os alvos e corre o varrimento (nmap, ou o scanner interno se não houver nmap)."""
    requested = list(options.extra_ips) + [t for t in raw_targets if t not in options.exclude_ips]
    targets, target_warnings = await normalize_targets(requested, options.max_targets)
    targets = [t for t in targets if t not in options.exclude_ips]
    ip_file = cmdlog.write("ip-discovery", "resolucao-alvos", ",".join(targets) or "sem-alvos", None,
                           "Pedidos: " + ", ".join(requested) + "\nA analisar: " + (", ".join(targets) or "nenhum")
                           + "\nExcluídos: " + (", ".join(options.exclude_ips) or "nenhum"),
                           {"Avisos": "\n".join(target_warnings)},
                           description="Preparação do varrimento de portas: juntou os alvos pedidos (IPs encontrados e "
                                       "IPs extra), resolveu os nomes para IP e retirou os excluídos e o que passava do "
                                       "limite de alvos.")
    if not targets:
        raise PortScanError("Sem IPs válidos para analisar (depois de aplicar exclusões).")

    engine = "nmap" if nmap_path() else "interno"
    if progress:
        progress(f"ports: a analisar {', '.join(targets)} (modo {mode_label(options.mode)}, motor {engine})")
    if engine == "nmap":
        result = await run_nmap(options, targets, timeout)
    else:
        if options.scan_type in ("syn", "udp") or options.os_detection or options.spoof_ip or options.decoys or \
           options.fragment_packets or options.mtu or (options.spoof_mac not in ("", "none")):
            result = await run_connect_scan(options, targets, timeout, progress)
            result["warnings"].insert(0, "O nmap não está instalado; foi usado o scanner TCP interno (mais limitado).")
        else:
            result = await run_connect_scan(options, targets, timeout, progress)
    result["warnings"] = target_warnings + result["warnings"]
    if options.vuln_lookup and any(p.get("vulners") for h in result.get("hosts", []) for p in h.get("ports", [])):
        from . import vuln_intel
        try:
            vulns = await vuln_intel.analyze(result, progress)
            if vulns:
                result["vulns"] = vulns
        except Exception as exc:  # o enriquecimento nunca deita abaixo o varrimento
            result["warnings"].append(f"Não foi possível priorizar os CVE: {type(exc).__name__}: {exc}")
    elif options.scripts.startswith("vulners") and engine != "nmap":
        result["warnings"].append("O script vulners precisa do nmap; sem ele não há lista de CVE.")
    result["targets"] = targets
    result["options"] = asdict(options)
    if result.get("vulns", {}).get("output_file"):
        result.setdefault("output_files", []).append(result["vulns"]["output_file"])
    if ip_file:
        result.setdefault("output_files", []).insert(0, ip_file)
    return result


# ─────────────────────────── achados e comparação ───────────────────────────
def risky_findings(scan: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for h in scan.get("hosts", []):
        for p in h.get("ports", []):
            if p.get("state") != "open":
                continue
            risk = RISKY_PORTS.get(p["port"])
            label, sev = risk if risk else (p.get("service") or f"porta {p['port']}", "baixa")
            extra = f" ({p['product']} {p['version']})" if p.get("product") else ""
            out.append({"severity": sev, "ip": h["ip"], "port": p["port"], "protocol": p["protocol"],
                       "text": f"{h['ip']}: porta {p['port']}/{p['protocol']} aberta — {label}{extra}."})
    return out


def diff_scans(previous: dict[str, Any] | None, current: dict[str, Any]) -> list[str]:
    """Frases humanas sobre o que mudou desde o varrimento anterior aos mesmos alvos."""
    if not previous:
        return []
    prev_open: dict[str, set[tuple[int, str]]] = {}
    for h in previous.get("hosts", []):
        prev_open[h["ip"]] = {(p["port"], p["protocol"]) for p in h.get("ports", []) if p.get("state") == "open"}
    notes: list[str] = []
    for h in current.get("hosts", []):
        cur = {(p["port"], p["protocol"]) for p in h.get("ports", []) if p.get("state") == "open"}
        prev = prev_open.get(h["ip"])
        if prev is None:
            notes.append(f"{h['ip']}: alvo novo desde a última comparação.")
            continue
        for port, proto in sorted(cur - prev):
            notes.append(f"{h['ip']}: porta {port}/{proto} ficou aberta desde o último varrimento.")
        for port, proto in sorted(prev - cur):
            notes.append(f"{h['ip']}: porta {port}/{proto} já não está aberta (estava no último varrimento).")
    return notes
