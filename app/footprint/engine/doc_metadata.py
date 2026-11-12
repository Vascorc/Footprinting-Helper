"""Leitura de metadados de documentos (PDF, DOCX, XLSX, PPTX, ODT), estilo metagoofil."""
from __future__ import annotations

import io
import re
import zipfile
from typing import Any
from xml.etree import ElementTree as ET

USER_PATH_RX = re.compile(r"(?:[A-Za-z]:\\(?:Users|Documents and Settings)\\([^\\/\s\"<>]+)|/(?:home|Users)/([^/\s\"<>]+))")
SUPPORTED = (".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp")


def _users_in(data: bytes) -> list[str]:
    text = data[:2_000_000].decode("latin-1", errors="ignore")
    users = {m.group(1) or m.group(2) for m in USER_PATH_RX.finditer(text)}
    return sorted(u for u in users if u and u.lower() not in ("public", "shared", "default"))


def _xml_fields(xml: bytes, wanted: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return out
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag in wanted and el.text and el.text.strip():
            out.setdefault(wanted[tag], el.text.strip())
    return out


def extract_metadata(data: bytes, url: str) -> dict[str, Any]:
    ext = "." + url.lower().split("?")[0].rsplit(".", 1)[-1]
    meta: dict[str, str] = {}
    try:
        if ext == ".pdf":
            from pypdf import PdfReader
            info = PdfReader(io.BytesIO(data)).metadata or {}
            for key, label in (("/Author", "autor"), ("/Creator", "software"), ("/Producer", "produtor"),
                               ("/Title", "titulo"), ("/Company", "empresa"),
                               ("/CreationDate", "criado"), ("/ModDate", "modificado")):
                if info.get(key):
                    meta[label] = str(info[key])
        elif ext in (".docx", ".xlsx", ".pptx"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
                if "docProps/core.xml" in names:
                    meta.update(_xml_fields(z.read("docProps/core.xml"), {
                        "creator": "autor", "lastModifiedBy": "último editor", "title": "titulo",
                        "created": "criado", "modified": "modificado"}))
                if "docProps/app.xml" in names:
                    meta.update(_xml_fields(z.read("docProps/app.xml"), {
                        "Application": "software", "AppVersion": "versão do software",
                        "Company": "empresa", "Manager": "gestor"}))
        elif ext in (".odt", ".ods", ".odp"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if "meta.xml" in z.namelist():
                    meta.update(_xml_fields(z.read("meta.xml"), {
                        "initial-creator": "autor", "creator": "último editor", "generator": "software",
                        "title": "titulo", "creation-date": "criado", "date": "modificado"}))
    except Exception as exc:  # documento corrompido ou protegido
        return {"url": url, "error": f"{type(exc).__name__}: {exc}", "metadata": {}, "users_in_paths": []}
    return {"url": url, "metadata": meta, "users_in_paths": _users_in(data)}
