"""Guarda o output de cada comando/ferramenta usada numa análise, em texto simples, para consulta posterior.

Estrutura (a pasta-base escolhe-se nas Definições; por omissão é a pasta de dados da aplicação):

    <pasta-base>/command-output/<fase>/<data-hora>_<ferramenta>_<alvo>.txt

Fases: ip-discovery (IPs encontrados e de onde vieram), dns (registos e transferência de zona), whois,
network (dono dos IPs e network range), osint (Shodan, Wikidata, Wayback),
port-scan (nmap ou o scanner interno) e vuln-lookup (CVE do vulners + EPSS/KEV/NVD/cvedetails).
Uma falha a escrever nunca interrompe a análise: só fica registada no resultado.
"""
from __future__ import annotations

import json
import re
import textwrap
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import DATA_DIR

FOLDER = "command-output"
PHASES = {
    "ip-discovery": "IPs identificados (site e DNS) e de onde vieram",
    "dns": "Consultas DNS: registos, SPF/DMARC e transferência de zona",
    "whois": "WHOIS do domínio (RDAP ou whois na porta 43)",
    "network": "Dono dos IPs, network range e ASN (RDAP de IP, RIPEstat) e DNS inverso",
    "osint": "Fontes públicas: Shodan InternetDB, Wikidata e Wayback Machine",
    "port-scan": "Varrimento de portas (nmap ou scanner interno)",
    "vuln-lookup": "CVE, exploits e correções (vulners, EPSS, CISA KEV, NVD, cvedetails)",
}
_lock = threading.Lock()


def base_dir() -> Path:
    """<pasta escolhida nas Definições, ou a pasta de dados>/command-output."""
    try:
        from .storage import load_settings
        chosen = (load_settings().get("output_dir") or "").strip()
    except Exception:
        chosen = ""
    return Path(chosen).expanduser() / FOLDER if chosen else DATA_DIR / FOLDER


def _safe(text: str, limit: int = 60) -> str:
    return (re.sub(r"[^A-Za-z0-9._-]+", "_", text or "").strip("._") or "x")[:limit]


def write(phase: str, tool: str, target: str, command: list[str] | str | None, output: str,
          extra: dict[str, str] | None = None, description: str = "") -> str | None:
    """Escreve um .txt e devolve o caminho (ou None se não foi possível escrever).

    O ficheiro começa por um resumo curto: 2-3 linhas sobre o que foi feito ("description") e uma com o comando.
    """
    try:
        folder = base_dir() / _safe(phase)
        folder.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        with _lock:
            path = folder / f"{stamp}_{_safe(tool, 30)}_{_safe(target)}.txt"
            n = 2
            while path.exists():
                path = folder / f"{stamp}_{_safe(tool, 30)}_{_safe(target)}_{n}.txt"
                n += 1
            cmd = command if isinstance(command, str) else " ".join(_quote(c) for c in (command or []))
            summary = description.strip() or PHASES.get(phase, phase)
            parts = ["O QUE FOI FEITO:"] + [f"  {line}" for line in textwrap.wrap(summary, 110)[:4]]
            parts.append(f"COMANDO: {cmd or '(processamento interno da aplicação, sem comando externo)'}")
            parts += ["", f"Fase: {phase} · Ferramenta: {tool} · Alvo: {target} · "
                          f"Data: {datetime.now().isoformat(timespec='seconds')}"]
            parts += ["", "=" * 78, "", (output or "(sem output)").rstrip()]
            for title, body in (extra or {}).items():
                if body:
                    parts += ["", "=" * 78, f"{title}:", "", body.rstrip()]
            path.write_text("\n".join(parts) + "\n", encoding="utf-8")
        return str(path)
    except Exception:
        return None


def as_text(data: Any) -> str:
    """Dados estruturados em texto legível (JSON indentado)."""
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


def _quote(s: Any) -> str:
    s = str(s)
    return f'"{s}"' if re.search(r"\s", s) else s
