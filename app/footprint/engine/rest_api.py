"""Enumeração da API REST do WordPress: pede o índice público (/wp-json/) e lista namespaces e rotas.

É footprinting passivo do que o próprio WordPress disponibiliza: o /wp-json/ é público por desenho e descreve
todos os namespaces e rotas registados (core e plugins). A ferramenta não força nada, só lê o índice e assinala as
rotas que merecem análise: as que têm um identificador numérico (candidatas a IDOR) e as que expõem utilizadores.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

import httpx

# Uma rota com um id numérico capturado (ex.: /loja/v1/item/(?P<id>\d+)) é o alvo típico de IDOR.
_ID_RX = re.compile(r"\(\?P<[^>]*>[^)]*\\d|/\(\?P<\w+>|/\d+(?:/|$)")
# Rotas que expõem dados de pessoas/utilizadores.
_USERS_RX = re.compile(r"/(users|authors)\b", re.I)


def _classify(route: str) -> str:
    notes = []
    if _USERS_RX.search(route):
        notes.append("expõe utilizadores")
    if _ID_RX.search(route) or "(?P<id" in route:
        notes.append("id numérico (candidata a IDOR)")
    return "; ".join(notes)


def _parse_index(data: dict[str, Any]) -> dict[str, Any]:
    namespaces = list(data.get("namespaces") or [])
    routes_raw = data.get("routes") or {}
    routes: list[dict[str, Any]] = []
    for route, spec in routes_raw.items():
        if route in ("/", ""):
            continue
        methods = spec.get("methods") if isinstance(spec, dict) else None
        if not methods and isinstance(spec, dict):
            methods = sorted({m for ep in spec.get("endpoints", []) for m in ep.get("methods", [])})
        ns = route.strip("/").split("/")[0] if route.strip("/") else ""
        routes.append({"route": route, "methods": methods or [], "namespace": ns, "note": _classify(route)})
    routes.sort(key=lambda r: r["route"])
    return {
        "available": True,
        "namespaces": namespaces,
        "routes": routes,
        "idor_candidates": [r["route"] for r in routes if "IDOR" in r["note"]],
        "user_routes": [r["route"] for r in routes if "utilizadores" in r["note"]],
    }


async def enumerate_rest(client: httpx.AsyncClient, base_url: str) -> dict[str, Any]:
    """Lê o índice REST do WordPress. Tenta /wp-json/ e, como alternativa, ?rest_route=/ (sem permalinks)."""
    empty = {"available": False, "namespaces": [], "routes": [], "idor_candidates": [], "user_routes": []}
    for path in ("/wp-json/", "/?rest_route=/"):
        try:
            r = await client.get(urljoin(base_url, path), follow_redirects=True)
        except httpx.HTTPError:
            continue
        if r.status_code != 200 or "json" not in r.headers.get("content-type", "").lower():
            continue
        try:
            data = r.json()
        except (ValueError, httpx.DecodingError):
            continue
        if isinstance(data, dict) and ("routes" in data or "namespaces" in data):
            result = _parse_index(data)
            result["source"] = str(r.url)
            return result
    return empty
