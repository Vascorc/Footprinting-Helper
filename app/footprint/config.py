"""Configuração, modelos de dados e fluxos de procura (presets)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

# Diretoria de dados (resultados, agendamentos, configuração de e-mail).
DATA_DIR = Path(os.environ.get("FOOTPRINT_DATA", Path(__file__).resolve().parent.parent / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_DIR = DATA_DIR / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# Identificação honesta do cliente (não escondemos que somos uma ferramenta).
# Identifica a ferramenta e o propósito, mas sem a palavra "scanner": muitas WAF/fail2ban banem o IP de qualquer
# User-Agent com "scanner" (visto em testes reais), e a análise ficava quase vazia.
# O formato "Mozilla/5.0 (compatible; Nome/versão; +info)" é o que usam os robôs legítimos (Googlebot, Bingbot).
USER_AGENT_TOKEN = "FootprintHelper"       # o nome que o robots.txt pode usar em "User-agent:"
USER_AGENT = f"Mozilla/5.0 (compatible; {USER_AGENT_TOKEN}/1.0; +autoavaliacao autorizada)"
DEFAULT_TIMEOUT = 15.0
DEFAULT_MAX_CONCURRENCY = 20


# Módulos de análise disponíveis. A chave e o identificador usado no CLI/GUI/presets.
MODULES: dict[str, str] = {
    "http": "Cabeçalhos HTTP, redirecionamentos, IP do servidor e cabeçalhos de segurança",
    "tech": "Deteção de tecnologias (servidor, linguagem, framework, CMS, CDN, WAF, JS)",
    "source": "Código-fonte: meta, comentários, e-mails, telefones, formulários, scripts, cookies",
    "urls": "URLs e ficheiros: diretorias, parâmetros, endpoints, subdomínios, ficheiros sensíveis",
    "crawler": "Crawler/spider: percorre o site e lê metadados de documentos (PDF/Office)",
    "dns": "DNS: registos, DNS inverso (PTR), servidores de nomes e teste de transferência de zona (AXFR)",
    "whois": "WHOIS do domínio: titular, contactos, registrar, servidores de nomes e datas (RDAP ou whois)",
    "rede": "Rede: dono de cada IP, network range, ASN e RIR (RDAP de IP e RIPEstat)",
    "motores": "Motores de pesquisa: o que o Shodan já sabe dos IPs (InternetDB) e ligações para Censys/Netcraft",
    "competitiva": "Informação competitiva: fundação, liderança, sede e setor (Wikidata), histórico do site (archive.org)",
    "active": "Verificação ativa: robots.txt, sitemap.xml, security.txt, humans.txt, página 404",
    "ports": "Análise de IP: varrimento de portas (nmap) sobre os IPs encontrados — mais intrusivo, pede confirmação",
}


# Opções do varrimento de portas (módulo "ports"). Os detalhes de cada campo (presets de portas, perfis de
# tempo, o que cada opção avançada faz) estão documentados em engine/port_scan.py, que é quem os interpreta.
@dataclass
class PortScanOptions:
    enabled: bool = False
    mode: str = "furtivo"            # "furtivo" = modo CONSERVADOR na interface (espaçado) | "rajada" (rápido)
                                     # (o identificador interno fica "furtivo" para os fluxos guardados continuarem a funcionar)
    preset: str = "conhecidas"       # chave de engine.port_scan.PORT_PRESETS
    custom_ports: str = ""           # usado quando preset == "personalizado" (ex.: "22,80,8000-8100")
    protocol: str = "tcp"            # "tcp" | "udp" | "ambos"
    scan_type: str = "auto"          # "auto" | "connect" | "syn" | "udp" | "ping" | "null" | "fin" | "xmas" | "ack" | "idle"
    idle_zombie: str = ""            # -sI: anfitrião "zombie" (pouco usado) para o varrimento IDLE
    timing_override: str = ""       # "" (segue o 'mode') | "T0".."T5"
    scan_delay_ms: int = 0
    max_rate: int = 0
    host_timeout: int = 0            # segundos; 0 = sem limite explícito
    randomize_hosts: bool = True
    randomize_ports: bool = True
    service_version: bool = True
    os_detection: bool = False
    traceroute: bool = False         # --traceroute: caminho de rede até ao alvo (precisa de administrador/root)
    scripts: str = "vulners"        # chave de engine.port_scan.SCRIPT_SETS: "none" | "basico" | "padrao" | "seguro" |
                                     # "enumeracao" | "vuln-seguro" | "vuln-todos" | "vulners" | "vulners-basico" | "auditoria" (vulners por omissão:
                                     # versões dos serviços + CVE/exploits/correções conhecidos, sem atacar o alvo)
    vuln_lookup: bool = True         # com o vulners: enriquecer os CVE com EPSS, CISA KEV, NVD (e cvedetails)
    source_port: int = 0
    spoof_mac: str = "none"         # "none" | "random" | um MAC/prefixo de fabricante
    decoys: list[str] = field(default_factory=list)      # IPs, "RND:N" ou "ME" (nmap -D)
    fragment_packets: bool = False
    mtu: int = 0
    spoof_ip: str = ""              # -S: só para simulação/testar o próprio IDS (não traz resultados reais)
    interface: str = ""             # -e: interface de rede a usar com --spoof-mac/-S/decoys
    exclude_ips: list[str] = field(default_factory=list)
    extra_ips: list[str] = field(default_factory=list)   # IPs a acrescentar aos descobertos por http/dns
    max_targets: int = 5

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "PortScanOptions":
        data = data or {}
        allowed = {f for f in cls.__dataclass_fields__}
        clean: dict[str, Any] = {k: v for k, v in data.items() if k in allowed}
        if clean.get("mode") == "conservador":   # nome mostrado ao utilizador -> identificador interno
            clean["mode"] = "furtivo"
        for key in ("decoys", "exclude_ips", "extra_ips"):
            if key in clean and not isinstance(clean[key], list):
                clean[key] = [str(clean[key])] if clean[key] else []
        try:
            return cls(**clean)
        except TypeError:
            return cls()

# Fluxos de procura predefinidos. O utilizador pode partir destes e ajustar na GUI.
PRESETS: dict[str, dict[str, Any]] = {
    "completo": {
        "label": "Completo (recomendado)",
        "description": "Executa todos os módulos. Footprinting defensivo completo, incluindo a análise de portas "
                       "(modo conservador, espaçada) a todos os IPs identificados, com versões e CVE dos serviços. "
                       "Os pedidos ao site vão espaçados e, se o site bloquear a análise, ela para e avisa.",
        "modules": list(MODULES.keys()),
        "crawl_depth": 2,
        "crawl_max_pages": 40,
        "port_scan": {"enabled": True, "mode": "furtivo", "preset": "conhecidas", "scripts": "vulners"},
    },
    "ataque": {
        "label": "Simulação de atacante (intrusivo)",
        "description": "O mesmo que o Completo, mais as sondas que um ataque automático faz: páginas que não existem "
                       "(.php, .aspx, .jsp) e caminhos de CMS (wp-json, readme, CHANGELOG). Mostra o que um atacante "
                       "consegue saber, e se o site tem proteção: muitos sites bloqueiam o IP ao detetar estas sondas.",
        "modules": list(MODULES.keys()),
        "crawl_depth": 2,
        "crawl_max_pages": 40,
        "attack_probes": True,
        "port_scan": {"enabled": True, "mode": "furtivo", "preset": "conhecidas", "scripts": "vulners"},
    },
    "rapido": {
        "label": "Rápido",
        "description": "Só análise passiva do site e tecnologias. Sem crawler nem DNS.",
        "modules": ["http", "tech", "source", "active"],
        "crawl_depth": 0,
        "crawl_max_pages": 1,
    },
    "dns-infra": {
        "label": "DNS e infraestrutura",
        "description": "Foco em DNS (incluindo PTR e transferência de zona), WHOIS, dono dos IPs e network range, "
                       "o que o Shodan já sabe dos IPs e cabeçalhos do servidor.",
        "modules": ["dns", "whois", "rede", "motores", "http", "active"],
        "crawl_depth": 0,
        "crawl_max_pages": 1,
    },
    "informacao-publica": {
        "label": "Informação pública (WHOIS, rede, Shodan, competitiva)",
        "description": "Só fontes públicas, quase sem tocar no alvo: WHOIS, DNS, dono dos IPs e network range, "
                       "Shodan e informação competitiva sobre a organização.",
        "modules": ["dns", "whois", "rede", "motores", "competitiva"],
        "crawl_depth": 0,
        "crawl_max_pages": 1,
    },
    "exposicao-dados": {
        "label": "Exposição de dados",
        "description": "Procura e-mails, nomes, telefones, ficheiros e metadados expostos.",
        "modules": ["source", "urls", "crawler"],
        "crawl_depth": 2,
        "crawl_max_pages": 60,
    },
    "infra-portas": {
        "label": "Infraestrutura e portas (conservador)",
        "description": "DNS, cabeçalhos HTTP e um varrimento discreto às portas de serviços conhecidos nos IPs encontrados, "
                       "com o script vulners (CVE e exploits conhecidos para as versões detetadas).",
        "modules": ["http", "dns", "active", "ports"],
        "crawl_depth": 0,
        "crawl_max_pages": 1,
        "port_scan": {"enabled": True, "mode": "furtivo", "preset": "conhecidas", "scripts": "vulners"},
    },
    "infra-portas-rajada": {
        "label": "Infraestrutura e portas (rajada)",
        "description": "O mesmo que 'Infraestrutura e portas', mas com um varrimento nmap básico e rápido (modo rajada).",
        "modules": ["http", "dns", "active", "ports"],
        "crawl_depth": 0,
        "crawl_max_pages": 1,
        "port_scan": {"enabled": True, "mode": "rajada", "preset": "top1000", "scripts": "vulners"},
    },
}

# Campos que podem entrar no relatório (página de seleção do relatório).
REPORT_SECTIONS: dict[str, str] = {
    "resumo": "Resumo executivo e pontuação de exposição",
    "http": "Cabeçalhos HTTP e cadeia de redirecionamentos",
    "seguranca": "Avaliação dos cabeçalhos de segurança",
    "tech": "Tecnologias detetadas",
    "source": "Informação do código-fonte (e-mails, nomes, comentários...)",
    "urls": "URLs, parâmetros e ficheiros",
    "crawler": "Resultados do crawler e metadados de documentos",
    "dns": "Registos DNS, DNS inverso (PTR) e transferência de zona",
    "whois": "WHOIS do domínio (titular, contactos, registrar, datas)",
    "rede": "Rede: dono dos IPs, network range, ASN e RIR",
    "motores": "Motores de pesquisa (Shodan, Censys, Netcraft)",
    "competitiva": "Informação competitiva (quando, como, quem, onde)",
    "active": "Verificação ativa de ficheiros do servidor",
    "ports": "Varrimento de portas: serviços e versões expostos nos IPs",
    "vulns": "Vulnerabilidades (CVE) priorizadas, exploits públicos, correções e plano de remediação",
    "metodologia": "Metodologia e âmbito da análise",
}

# Níveis do relatório: o detalhado é para a equipa de TI, o simplificado para a direção e os RH.
# chave -> (nome, para quem, o que traz)
REPORT_LEVELS: dict[str, tuple[str, str, str]] = {
    "detalhado": ("Detalhado", "para a equipa de TI",
                  "Gera 2 relatórios: possíveis falhas (para cada achado, o risco, a ferramenta, o comando usado e de "
                  "onde vieram os IPs, portas e versões) e configurações corretas (o que está bem, com o comando e o "
                  "excerto do output que o comprovam)."),
    "simplificado": ("Simplificado", "para a direção e os RH",
                     "Linguagem simples, sem comandos nem termos técnicos: o nível de risco, o que foi encontrado por "
                     "temas e as ações recomendadas, com um responsável para cada uma."),
}
DEFAULT_REPORT_LEVEL = "detalhado"


def report_level(value: Any) -> str:
    """Normaliza o nível do relatório (aceita "detalhado"/"simplificado" e abreviaturas; o resto vira o omissão)."""
    v = str(value or "").strip().lower()
    for key in REPORT_LEVELS:
        if v and key.startswith(v[:4]):
            return key
    return DEFAULT_REPORT_LEVEL


@dataclass
class ScanConfig:
    """Define o que vai ser analisado e como."""
    targets: list[str]
    modules: list[str] = field(default_factory=lambda: list(MODULES.keys()))
    preset: str = "completo"
    crawl_depth: int = 2
    crawl_max_pages: int = 40
    render_js: bool = False
    timeout: float = DEFAULT_TIMEOUT
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY
    port_scan: PortScanOptions = field(default_factory=PortScanOptions)
    # Sondas de atacante: páginas inexistentes (.php, .aspx, .jsp) e caminhos de CMS (wp-json, readme, CHANGELOG…).
    # Mostram o que um ataque automático consegue saber, mas muitos sites banem o IP ao vê-las;
    # por isso ficam fora do "Completo" e só correm no fluxo de simulação de atacante (ou num fluxo próprio).
    attack_probes: bool = False

    @classmethod
    def from_preset(cls, targets: list[str], preset: str = "completo", **overrides: Any) -> "ScanConfig":
        p = PRESETS.get(preset, PRESETS["completo"])
        base = dict(
            targets=targets,
            modules=list(p["modules"]),
            preset=preset,
            crawl_depth=p.get("crawl_depth", 2),
            crawl_max_pages=p.get("crawl_max_pages", 40),
            port_scan=PortScanOptions.from_dict(p.get("port_scan")),
            attack_probes=bool(p.get("attack_probes", False)),
        )
        base.update({k: v for k, v in overrides.items() if v is not None})
        if isinstance(base.get("port_scan"), dict):
            base["port_scan"] = PortScanOptions.from_dict(base["port_scan"])
        return cls(**base)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
