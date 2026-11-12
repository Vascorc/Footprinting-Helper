"""Persistencia local em JSON: resultados, agendamentos e definições. Nada sai da máquina."""
from __future__ import annotations

import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any

from .config import DATA_DIR, RESULTS_DIR, REPORT_SECTIONS

_lock = threading.RLock()
SETTINGS_FILE = DATA_DIR / "settings.json"
SCHEDULES_FILE = DATA_DIR / "schedules.json"
REPORTS_DIR = DATA_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_REPORT = {
    "sections": list(REPORT_SECTIONS.keys()),
    "formats": ["pdf", "html"],
    "email_enabled": False,
    "email_to": "",
    "min_severity": "baixa",
}
DEFAULT_SETTINGS: dict[str, Any] = {
    "report": DEFAULT_REPORT,
    "smtp": {"host": "", "port": 587, "username": "", "password": "", "sender": "", "security": "starttls"},
    "flows": {},          # fluxos de procura criados pelo utilizador
    "default_flow": "completo",
    "organization": "",
}


def _read(path: Path, default: Any) -> Any:
    with _lock:
        if not path.exists():
            return json.loads(json.dumps(default))
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return json.loads(json.dumps(default))


def _write(path: Path, data: Any, private: bool = False) -> None:
    with _lock:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        if private:
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        tmp.replace(path)


# ---- definições -----------------------------------------------------------
def load_settings() -> dict[str, Any]:
    data = _read(SETTINGS_FILE, DEFAULT_SETTINGS)
    for key, value in DEFAULT_SETTINGS.items():
        if isinstance(value, dict):
            data[key] = {**value, **data.get(key, {})} if key in ("report", "smtp") else data.get(key, {})
        else:
            data.setdefault(key, value)
    # A palavra-passe SMTP pode vir do ambiente, para não ficar em disco.
    if os.environ.get("FOOTPRINT_SMTP_PASSWORD"):
        data["smtp"]["password"] = os.environ["FOOTPRINT_SMTP_PASSWORD"]
    return data


def save_settings(data: dict[str, Any]) -> None:
    _write(SETTINGS_FILE, data, private=True)


# ---- resultados -----------------------------------------------------------
def save_result(result: dict[str, Any]) -> Path:
    path = RESULTS_DIR / f"{result['scan_id']}.json"
    n = 1
    while path.exists():
        n += 1
        path = RESULTS_DIR / f"{result['scan_id']}-{n}.json"
    if n > 1:
        result["scan_id"] = path.stem
    _write(path, result)
    return path


def list_results() -> list[dict[str, Any]]:
    out = []
    for path in sorted(RESULTS_DIR.glob("*.json"), reverse=True):
        r = _read(path, None)
        if not r:
            continue
        out.append({
            "scan_id": r.get("scan_id", path.stem),
            "started_at": r.get("started_at"),
            "finished_at": r.get("finished_at"),
            "targets": [t.get("target") for t in r.get("targets", [])],
            "score": max((t.get("summary", {}).get("exposure_score", 0) for t in r.get("targets", [])), default=0),
            "findings": sum(len(t.get("summary", {}).get("findings", [])) for t in r.get("targets", [])),
            "schedule": r.get("schedule_name"),
            "reports": r.get("reports", {}),
            "email": r.get("email"),
        })
    return out


def load_result(scan_id: str) -> dict[str, Any] | None:
    path = RESULTS_DIR / f"{Path(scan_id).name}.json"
    return _read(path, None) if path.exists() else None


def update_result(result: dict[str, Any]) -> None:
    _write(RESULTS_DIR / f"{result['scan_id']}.json", result)


def delete_result(scan_id: str) -> bool:
    path = RESULTS_DIR / f"{Path(scan_id).name}.json"
    if not path.exists():
        return False
    path.unlink()
    for f in REPORTS_DIR.glob(f"{path.stem}.*"):
        f.unlink()
    return True


# ---- agendamentos ---------------------------------------------------------
def load_schedules() -> list[dict[str, Any]]:
    return _read(SCHEDULES_FILE, [])


def save_schedules(items: list[dict[str, Any]]) -> None:
    _write(SCHEDULES_FILE, items)


def upsert_schedule(item: dict[str, Any]) -> dict[str, Any]:
    with _lock:
        items = load_schedules()
        item.setdefault("id", uuid.uuid4().hex[:8])
        item.setdefault("enabled", True)
        items = [i for i in items if i["id"] != item["id"]] + [item]
        save_schedules(items)
        return item


def delete_schedule(schedule_id: str) -> bool:
    with _lock:
        items = load_schedules()
        kept = [i for i in items if i["id"] != schedule_id]
        save_schedules(kept)
        return len(kept) != len(items)
