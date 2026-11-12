"""Agendamento: análises a uma hora marcada e rotinas (diária, semanal, mensal)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger

from .. import storage
from ..pipeline import config_for, jobs

WEEKDAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
WEEKDAY_NAMES = ["segunda", "terca", "quarta", "quinta", "sexta", "sabado", "domingo"]
KINDS = ("once", "daily", "weekly", "monthly")


def validate(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza e valida um agendamento; levanta ValueError com mensagem clara."""
    targets = [t.strip() for t in item.get("targets", []) if t and t.strip()]
    if not targets:
        raise ValueError("Indique pelo menos um alvo.")
    kind = item.get("kind", "weekly")
    if kind not in KINDS:
        raise ValueError(f"Tipo de rotina inválido: {kind}")
    try:
        hour, minute = (int(x) for x in str(item.get("time", "")).split(":"))
        assert 0 <= hour < 24 and 0 <= minute < 60
    except (ValueError, AssertionError):
        raise ValueError("Hora inválida; use HH:MM, por exemplo 20:00.")
    clean: dict[str, Any] = {"name": (item.get("name") or ", ".join(targets))[:80], "targets": targets,
                             "flow": item.get("flow") or "completo", "kind": kind,
                             "time": f"{hour:02d}:{minute:02d}", "enabled": bool(item.get("enabled", True))}
    if item.get("id"):
        clean["id"] = item["id"]
    if kind == "weekly":
        days = sorted({int(d) for d in item.get("weekdays", [])})
        if not days or any(d < 0 or d > 6 for d in days):
            raise ValueError("Escolha pelo menos um dia da semana.")
        clean["weekdays"] = days
    elif kind == "monthly":
        day = int(item.get("day", 1))
        if not 1 <= day <= 28:
            raise ValueError("O dia do mês tem de estar entre 1 e 28.")
        clean["day"] = day
    elif kind == "once":
        try:
            when = datetime.strptime(f"{item.get('date', '')} {clean['time']}", "%Y-%m-%d %H:%M")
        except ValueError:
            raise ValueError("Data inválida; use AAAA-MM-DD.")
        clean["date"] = when.strftime("%Y-%m-%d")
    for key in ("last_run", "last_scan_job"):
        if item.get(key):
            clean[key] = item[key]
    return clean


def trigger_for(item: dict[str, Any]):
    hour, minute = (int(x) for x in item["time"].split(":"))
    if item["kind"] == "once":
        return DateTrigger(run_date=datetime.strptime(f"{item['date']} {item['time']}", "%Y-%m-%d %H:%M"))
    if item["kind"] == "daily":
        return CronTrigger(hour=hour, minute=minute)
    if item["kind"] == "weekly":
        return CronTrigger(day_of_week=",".join(WEEKDAYS[d] for d in item["weekdays"]), hour=hour, minute=minute)
    return CronTrigger(day=item["day"], hour=hour, minute=minute)


def describe(item: dict[str, Any]) -> str:
    if item["kind"] == "once":
        return f"uma vez, em {item['date']} às {item['time']}"
    if item["kind"] == "daily":
        return f"todos os dias às {item['time']}"
    if item["kind"] == "weekly":
        return "todas as semanas (" + ", ".join(WEEKDAY_NAMES[d] for d in item["weekdays"]) + f") às {item['time']}"
    return f"todos os meses, dia {item['day']} às {item['time']}"


def run_schedule(schedule_id: str) -> str | None:
    """Dispara a análise de um agendamento (chamado pelo agendador ou por 'correr agora')."""
    item = next((i for i in storage.load_schedules() if i["id"] == schedule_id), None)
    if item is None:
        return None
    job_id = jobs.start(config_for(item["targets"], item.get("flow")), schedule_name=item["name"])
    item["last_run"] = datetime.now().isoformat(timespec="seconds")
    item["last_scan_job"] = job_id
    storage.upsert_schedule(item)
    return job_id


class ScanScheduler:
    def __init__(self) -> None:
        self.scheduler = BackgroundScheduler()

    def start(self) -> None:
        if not self.scheduler.running:
            self.scheduler.start()
        self.reload()

    def reload(self) -> None:
        self.scheduler.remove_all_jobs()
        for item in storage.load_schedules():
            if not item.get("enabled", True):
                continue
            try:
                # Uma análise atrasada até 1 h (PC suspenso, por exemplo) ainda e executada.
                self.scheduler.add_job(run_schedule, trigger_for(item), args=[item["id"]], id=item["id"],
                                       misfire_grace_time=3600, coalesce=True)
            except Exception:
                continue

    def next_runs(self) -> dict[str, str | None]:
        out: dict[str, str | None] = {}
        for job in self.scheduler.get_jobs():
            nxt = getattr(job, "next_run_time", None)
            out[job.id] = nxt.strftime("%Y-%m-%d %H:%M") if nxt else None
        return out

    def shutdown(self) -> None:
        if self.scheduler.running:
            self.scheduler.shutdown(wait=False)


scheduler = ScanScheduler()
