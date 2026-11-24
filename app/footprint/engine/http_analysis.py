"""Análise passiva: cabeçalhos HTTP, redirecionamentos, IP e cabeçalhos de segurança."""
from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

import httpx

from .net import host_of, resolve_ips

# Explicação de cada cabeçalho e se revela informação sobre a infraestrutura.
HEADER_INFO: dict[str, tuple[str, bool]] = {
    "server": ("Software do servidor web. Revela produto e muitas vezes a versão.", True),
    "x-powered-by": ("Linguagem ou framework que gerou a resposta.", True),
    "x-aspnet-version": ("Versão exata do ASP.NET.", True),
    "x-aspnetmvc-version": ("Versão exata do ASP.NET MVC.", True),
    "x-generator": ("CMS ou gerador do site.", True),
    "x-drupal-cache": ("Indica que o site usa Drupal.", True),
    "x-varnish": ("Indica cache Varnish a frente do servidor.", True),
    "via": ("Proxies ou caches intermédios por onde a resposta passou.", True),
    "x-backend-server": ("Nome interno do servidor de backend.", True),
    "x-served-by": ("Identificador do no que serviu a resposta.", True),
    "x-runtime": ("Tempo de execução; costuma indicar Ruby on Rails.", True),
    "x-debug-token": ("Token de debug do Symfony; modo de desenvolvimento ativo.", True),
    "x-debug-token-link": ("Link para o profiler do Symfony.", True),
    "x-amz-request-id": ("Indica alojamento em Amazon S3/AWS.", True),
    "x-azure-ref": ("Indica alojamento em Microsoft Azure.", True),
    "cf-ray": ("Indica que o site esta atrás do Cloudflare.", True),
    "x-cache": ("Estado da cache (HIT/MISS) de uma CDN ou proxy.", True),
    "set-cookie": ("Define cookies; os nomes costumam revelar a tecnologia.", False),
    "content-type": ("Tipo de conteúdo da resposta.", False),
    "content-length": ("Tamanho do corpo da resposta.", False),
    "date": ("Data e hora do servidor.", False),
    "etag": ("Identificador da versão do recurso; em Apache antigo pode revelar inodes.", False),
    "last-modified": ("Data da última alteração do recurso.", False),
    "cache-control": ("Politica de cache.", False),
    "location": ("Destino de um redirecionamento.", False),
    "strict-transport-security": ("HSTS: obriga o browser a usar HTTPS.", False),
    "content-security-policy": ("CSP: restringe as origens de scripts e recursos.", False),
    "x-frame-options": ("Protege contra clickjacking.", False),
    "x-content-type-options": ("Impede o browser de adivinhar o tipo de conteúdo.", False),
    "referrer-policy": ("Controla o que e enviado no cabeçalho Referer.", False),
    "permissions-policy": ("Limita o acesso a funcionalidades do browser.", False),
    "access-control-allow-origin": ("CORS: origens autorizadas a ler a resposta.", False),
}

# Cabeçalhos de segurança avaliados: (nome, gravidade se faltar, recomendação).
# Nenhum destes é, sozinho, uma falha explorável: são proteções extra do browser. Por isso a gravidade base é
# média/baixa (como no ZAP, Nessus ou Qualys); o resumo (engine/scan.py) sobe-a quando o contexto o justifica
# (ex.: HSTS ou anti-clickjacking num site com login).
SECURITY_HEADERS: list[tuple[str, str, str]] = [
    ("strict-transport-security", "baixa", "Ativar HSTS com max-age de pelo menos 31536000 e includeSubDomains."),
    ("content-security-policy", "baixa", "Definir uma CSP que restrinja as origens de scripts."),
    ("x-frame-options", "baixa", "Usar DENY ou SAMEORIGIN, ou frame-ancestors na CSP."),
    ("x-content-type-options", "baixa", "Definir como nosniff."),
    ("referrer-policy", "baixa", "Usar strict-origin-when-cross-origin ou mais restritivo."),
    ("permissions-policy", "baixa", "Desativar as funcionalidades do browser que o site não usa."),
]

# O que está em causa, em linguagem simples (aparece no achado, antes da recomendação técnica).
HEADER_RISK: dict[str, str] = {
    "strict-transport-security": "sem HSTS, alguém na mesma rede do visitante (ex.: Wi-Fi público) pode manter a "
                                 "ligação em HTTP sem cifra e ver ou alterar o que é enviado (ataque 'SSL stripping')",
    "content-security-policy": "sem CSP não há uma segunda barreira: se o site tiver uma falha de injeção de "
                               "JavaScript (XSS), o script do atacante corre sem restrições. Sozinho não é explorável",
    "x-frame-options": "outro site pode mostrar este dentro de uma moldura invisível e levar o utilizador a clicar "
                       "sem saber (clickjacking); só pesa em páginas com ações (login, formulários)",
    "x-content-type-options": "o browser pode interpretar um ficheiro como outro tipo (ex.: texto como script); "
                              "risco baixo e raro em browsers atuais",
    "referrer-policy": "ao seguir links para fora, o browser pode enviar o endereço completo da página de origem",
    "permissions-policy": "não limita o acesso a câmara, microfone, localização, etc. por scripts de terceiros",
}


def explain_headers(headers: httpx.Headers) -> list[dict[str, Any]]:
    out = []
    for name, value in headers.multi_items():
        info = HEADER_INFO.get(name.lower())
        out.append({
            "name": name,
            "value": value,
            "explanation": info[0] if info else "",
            "leaks_info": bool(info and info[1]),
        })
    return out


def check_security_headers(headers: httpx.Headers, is_https: bool) -> list[dict[str, Any]]:
    results = []
    for name, severity, advice in SECURITY_HEADERS:
        value = headers.get(name)
        status, note = "presente", ""
        if value is None:
            if name == "strict-transport-security" and not is_https:
                status, note = "nao aplicavel", "O site não respondeu por HTTPS."
            elif name == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
                status, note = "presente", "Coberto por frame-ancestors na CSP."
            else:
                status, note = "em falta", advice
        else:
            low = value.lower()
            if name == "strict-transport-security":
                try:
                    max_age = int(low.split("max-age=")[1].split(";")[0].strip())
                except (IndexError, ValueError):
                    max_age = 0
                if max_age < 15552000:
                    status, note = "fraco", "max-age inferior a 6 meses."
            elif name == "content-security-policy":
                weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in low]
                if weak:
                    status, note = "fraco", "A política permite " + " e ".join(weak) + "."
            elif name == "x-content-type-options" and low.strip() != "nosniff":
                status, note = "fraco", "O valor devia ser nosniff."
        results.append({"header": name, "status": status, "severity": severity,
                        "value": value, "note": note})
    return results


async def analyze_http(client: httpx.AsyncClient, url: str, max_redirects: int = 10) -> dict[str, Any]:
    """Segue os redirecionamentos manualmente para registar toda a cadeia."""
    chain: list[dict[str, Any]] = []
    current = url
    response: httpx.Response | None = None
    error = None
    for _ in range(max_redirects + 1):
        try:
            response = await client.get(current)
        except httpx.HTTPError as exc:
            # Se o HTTPS falhar no primeiro pedido, tenta HTTP.
            if not chain and current.startswith("https://"):
                current = "http://" + current[len("https://"):]
                try:
                    response = await client.get(current)
                except httpx.HTTPError:
                    error = f"{type(exc).__name__}: {exc}"
                    break
            else:
                error = f"{type(exc).__name__}: {exc}"
                break
        chain.append({
            "url": str(response.url),
            "status": response.status_code,
            "protocol": response.http_version,
            "headers": explain_headers(response.headers),
        })
        if response.is_redirect and response.headers.get("location"):
            current = urljoin(str(response.url), response.headers["location"])
            continue
        break

    if response is None:
        return {"url": url, "error": error or "sem resposta", "redirect_chain": chain}

    final_url = str(response.url)
    host = host_of(final_url)
    headers = explain_headers(response.headers)
    return {
        "url": url,
        "final_url": final_url,
        "status": response.status_code,
        "protocol": response.http_version,
        "is_https": final_url.startswith("https://"),
        "server_ips": await resolve_ips(host),
        "redirect_chain": chain,
        "headers": headers,
        "leaking_headers": [h for h in headers if h["leaks_info"]],
        "security_headers": check_security_headers(response.headers, final_url.startswith("https://")),
        "error": error,
        # Guardados para os outros módulos; removidos antes de gravar.
        "_response": response,
    }
