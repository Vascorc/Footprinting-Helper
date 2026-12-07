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


CLIENT_LIMITS = httpx.Limits(max_connections=40, max_keepalive_connections=20)
# Pedidos ao site analisado no modo conservador: no máximo 2 ligações ao mesmo tempo e meio segundo entre o
# início de cada pedido. Uma rajada de pedidos simultâneos é o que as WAF/fail2ban usam para banir um IP.
TARGET_MAX_CONNECTIONS = 2
TARGET_MIN_INTERVAL = 0.5
# Falhas de rede seguidas (depois de o site já ter respondido) a partir das quais se considera que nos bloqueou.
BLOCK_AFTER_FAILURES = 2
# Espera máxima por uma vaga: se algum código não fechar uma resposta, a análise abranda mas não encrava.
SLOT_WAIT_MAX = 60.0


class TargetBlocked(httpx.TransportError):
    """O site deixou de responder a meio da análise: os pedidos seguintes falham logo, sem lhe tocar."""


class _ReleasingStream(httpx.AsyncByteStream):
    """Corpo da resposta que devolve a vaga de ligação ao terminar e conta os timeouts de leitura."""

    def __init__(self, stream: httpx.AsyncByteStream, guard: "TargetGuard", release) -> None:
        self.stream, self.guard, self.release = stream, guard, release

    async def __aiter__(self):
        try:
            async for chunk in self.stream:
                yield chunk
        except (httpx.TimeoutException, httpx.NetworkError) as exc:
            self.guard.failed(exc)
            raise

    async def aclose(self) -> None:
        try:
            await self.stream.aclose()
        finally:
            self.release()


class TargetGuard(httpx.AsyncBaseTransport):
    """Fica entre o cliente HTTP e a rede, e só atua nos pedidos ao domínio analisado (e subdomínios); os pedidos a
    fontes públicas (RDAP, Shodan, crt.sh, Wikidata…) passam sem espera.

    - pace=True (modo conservador): limita as ligações simultâneas e espaça os pedidos ao site;
    - sempre: se o site já respondeu e depois falha BLOCK_AFTER_FAILURES vezes seguidas (timeout ou ligação
      recusada), marca-o como bloqueado e os pedidos seguintes falham logo com TargetBlocked, para não insistir."""

    def __init__(self, domain: str, pace: bool = True, inner: httpx.AsyncBaseTransport | None = None) -> None:
        self.domain = domain.lower().rstrip(".")
        self.pace = pace
        self.inner = inner or httpx.AsyncHTTPTransport(verify=tls_verify(), limits=CLIENT_LIMITS)
        self._sem = asyncio.Semaphore(TARGET_MAX_CONNECTIONS) if pace else None
        self._lock = asyncio.Lock()
        self._next_at = 0.0
        self.successes = 0
        self.failures = 0
        self.blocked_at: str | None = None      # hora local (HH:MM:SS) em que se detetou o bloqueio
        self.blocked_reason = ""

    def is_target(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        return host == self.domain or host.endswith("." + self.domain)

    def failed(self, exc: Exception) -> None:
        if self.blocked_at or not self.successes:
            return                               # sem nenhuma resposta antes não é bloqueio: o site pode estar em baixo
        self.failures += 1
        if self.failures >= BLOCK_AFTER_FAILURES:
            from datetime import datetime
            self.blocked_at = datetime.now().strftime("%H:%M:%S")
            self.blocked_reason = type(exc).__name__

    def _blocked_error(self, request: httpx.Request) -> TargetBlocked:
        return TargetBlocked(f"o site deixou de responder às {self.blocked_at} (provável bloqueio do IP); "
                             "pedido não enviado", request=request)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if not self.is_target(request.url.host):
            return await self.inner.handle_async_request(request)
        if self.blocked_at:
            raise self._blocked_error(request)
        released = False

        def release() -> None:
            nonlocal released
            if self._sem is not None and not released:
                released = True
                self._sem.release()

        if self._sem is not None:
            try:
                await asyncio.wait_for(self._sem.acquire(), SLOT_WAIT_MAX)
            except asyncio.TimeoutError:
                released = True                  # segue sem vaga; não há nada a devolver no fim
        try:
            if self.pace:
                async with self._lock:
                    loop = asyncio.get_running_loop()
                    wait = self._next_at - loop.time()
                    if wait > 0:
                        await asyncio.sleep(wait)
                    self._next_at = loop.time() + TARGET_MIN_INTERVAL
            if self.blocked_at:                  # bloqueado enquanto este pedido esperava a sua vez
                raise self._blocked_error(request)
            response = await self.inner.handle_async_request(request)
        except (httpx.TimeoutException, httpx.NetworkError) as exc:
            release()
            self.failed(exc)
            raise
        except BaseException:
            release()
            raise
        self.successes += 1
        self.failures = 0
        response.stream = _ReleasingStream(response.stream, self, release)
        return response

    async def aclose(self) -> None:
        await self.inner.aclose()


def make_client(timeout: float = DEFAULT_TIMEOUT, follow_redirects: bool = False,
                guard: TargetGuard | None = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=follow_redirects,
        verify=tls_verify(),
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        limits=CLIENT_LIMITS,
        transport=guard,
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
