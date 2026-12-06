"""Utilitarios de rede partilhados pelos módulos."""
from __future__ import annotations

import asyncio
import socket
import ssl
from urllib.parse import urlparse

import httpx

from ..config import USER_AGENT, DEFAULT_TIMEOUT


def normalize_target(target: str) -> str:
    """Aceita 'exemplo.pt' ou um URL completo e devolve sempre um URL."""
    target = target.strip()
    if not target:
        raise ValueError("alvo vazio")
    if "://" not in target:
        target = "https://" + target
    return target


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def registered_domain(host: str) -> str:
    """Aproximacao do domínio registado (sem lista de sufixos públicos completa)."""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two_level = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.br", "com.pt", "org.pt", "gov.pt",
                 "edu.pt", "com.au", "co.jp", "com.es", "co.za", "com.mx", "com.ar"}
    if ".".join(parts[-2:]) in two_level:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def tls_verify() -> ssl.SSLContext | bool:
    """Valida os certificados com o repositório do sistema operativo (truststore), como o browser e o curl.
    O certifi do Python pode ainda não ter raízes novas (ex.: "ISRG Root YR" da Let's Encrypt) e falhar com
    CERTIFICATE_VERIFY_FAILED em sites válidos. Sem o truststore instalado, fica a verificação por omissão do httpx."""
    try:
        import truststore
    except ImportError:
        return True
    return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def make_client(timeout: float = DEFAULT_TIMEOUT, follow_redirects: bool = False) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=follow_redirects,
        verify=tls_verify(),
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        limits=httpx.Limits(max_connections=40, max_keepalive_connections=20),
    )


async def resolve_ips(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return []
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen
