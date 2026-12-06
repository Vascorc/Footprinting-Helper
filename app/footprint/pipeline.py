"""Pipeline completo: analisar -> guardar -> gerar relatório -> enviar por e-mail.

E usado da mesma forma pelo CLI, pela interface gráfica e pelo agendador.
"""
from __future__ import annotations

import asyncio
import threading
import uuid
from dataclasses import asdict
from datetime import datetime
from typing import Any, Callable

from . import storage
from .config import MODULES, PRESETS, PortScanOptions, ScanConfig
from .engine.port_scan import PortScanError, diff_scans, mode_label, scan_ips
from .engine.scan import run_scan
from .reports.builder import generate_reports
from .reports.builder import email_pdfs
from .reports.mailer import MailError, send_report


def all_flows() -> dict[str, dict[str, Any]]:
    """Fluxos predefinidos mais os criados pelo utilizador."""
    flows = {k: {**v, "builtin": True} for k, v in PRESETS.items()}
    for key, flow in storage.load_settings().get("flows", {}).items():
        flows[key] = {**flow, "builtin": False}
    return flows


def config_for(targets: list[str], flow: str | None = None, **overrides: Any) -> ScanConfig:
    flows = all_flows()
    flow = flow or storage.load_settings().get("default_flow", "completo")
    f = flows.get(flow) or flows["completo"]
    params = dict(targets=targets, preset=flow if flow in flows else "completo",
                  modules=[m for m in f.get("modules", []) if m in MODULES],
                  crawl_depth=int(f.get("crawl_depth", 2)), crawl_max_pages=int(f.get("crawl_max_pages", 40)),
                  render_js=bool(f.get("render_js", False)), port_scan=PortScanOptions.from_dict(f.get("port_scan")))
    params.update({k: v for k, v in overrides.items() if v is not None})
    if isinstance(params.get("port_scan"), dict):
        params["port_scan"] = PortScanOptions.from_dict(params["port_scan"])
    return ScanConfig(**params)


def _record_portscan(targets: list[str], options: PortScanOptions, result: dict[str, Any],
                     source_scan_id: str | None = None) -> dict[str, Any]:
    """Compara com o último varrimento aos mesmos IPs (se houver) e guarda este como histórico próprio."""
    previous = storage.latest_portscan_for(targets)
    diff = diff_scans(previous.get("result") if previous else None, result)
    if diff:
        result["diff"] = diff
    return storage.save_portscan({
        "targets": targets, "options": asdict(options), "result": result, "source_scan_id": source_scan_id,
        "started_at": datetime.now().isoformat(timespec="seconds"),
    })


async def run_port_scan(targets: list[str], options: PortScanOptions, source_scan_id: str | None = None,
                        progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Análise de IP isolada (não depende de uma análise de site): usada pelo CLI, pela GUI e pela web."""
    result = await scan_ips(targets, options, progress=progress)
    record = _record_portscan(result.get("targets", targets), options, result, source_scan_id)
    if source_scan_id:
        site = storage.load_result(source_scan_id)
        if site:
            for t in site.get("targets", []):
                if t.get("host") in result.get("targets", []) or any(ip in result.get("targets", []) for ip in
                                                                      (t.get("http", {}) or {}).get("server_ips", [])):
                    t["ports"] = result
            storage.update_result(site)
    return record


def execute(config: ScanConfig, report_options: dict[str, Any] | None = None,
            progress: Callable[[str, str], None] | None = None, schedule_name: str | None = None,
            out_dir=None) -> dict[str, Any]:
    settings = storage.load_settings()
    options = {**settings["report"], **(report_options or {})}
    result = asyncio.run(run_scan(config, progress))
    if schedule_name:
        result["schedule_name"] = schedule_name
    storage.save_result(result)
    for t in result.get("targets", []):
        if t.get("ports") and t["ports"].get("targets"):
            _record_portscan(t["ports"]["targets"], config.port_scan, t["ports"], result.get("scan_id"))

    if progress:
        progress("relatorio", "a gerar")
    result["reports"] = generate_reports(result, options, settings.get("organization", ""), out_dir)
    result["report_options"] = options

    if options.get("email_enabled"):
        if progress:
            progress("e-mail", "a enviar")
        try:
            org = settings.get("organization", "")
            pdfs = email_pdfs(result, options, org, out_dir)       # sempre os 3 PDF (2 detalhados + simplificado)
            sent = send_report(settings["smtp"], options.get("email_to", ""), result, pdfs, org)
            result["email"] = {"sent": True, "to": sent, "at": datetime.now().isoformat(timespec="seconds")}
        except MailError as exc:
            result["email"] = {"sent": False, "error": str(exc)}
    storage.update_result(result)
    return result


class JobManager:
    """Corre as análises em background e guarda o progresso para a interface consultar."""

    def __init__(self) -> None:
        self.jobs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def start(self, config: ScanConfig, report_options: dict[str, Any] | None = None,
              schedule_name: str | None = None) -> str:
        job_id = uuid.uuid4().hex[:8]
        job = {"id": job_id, "status": "a correr", "targets": config.targets, "flow": config.preset,
               "started_at": datetime.now().isoformat(timespec="seconds"), "progress": {}, "log": [],
               "scan_id": None, "error": None, "schedule": schedule_name}
        with self._lock:
            self.jobs[job_id] = job

        def on_progress(target: str, message: str) -> None:
            job["progress"][target] = message
            job["log"].append(f"{datetime.now():%H:%M:%S} {target}: {message}")
            del job["log"][:-200]

        def work() -> None:
            try:
                result = execute(config, report_options, on_progress, schedule_name)
                job.update(status="concluida", scan_id=result["scan_id"], email=result.get("email"))
            except Exception as exc:
                job.update(status="falhou", error=f"{type(exc).__name__}: {exc}")
            job["finished_at"] = datetime.now().isoformat(timespec="seconds")

        threading.Thread(target=work, name=f"scan-{job_id}", daemon=True).start()
        return job_id

    def start_port_scan(self, targets: list[str], options: PortScanOptions, source_scan_id: str | None = None) -> str:
        job_id = uuid.uuid4().hex[:8]
        job = {"id": job_id, "status": "a correr", "targets": targets, "flow": f"análise de IP ({mode_label(options.mode)})",
               "started_at": datetime.now().isoformat(timespec="seconds"), "progress": {}, "log": [],
               "scan_id": None, "portscan_id": None, "error": None, "schedule": None}
        with self._lock:
            self.jobs[job_id] = job

        def on_progress(message: str) -> None:
            job["progress"]["portas"] = message
            job["log"].append(f"{datetime.now():%H:%M:%S} {message}")
            del job["log"][:-200]

        def work() -> None:
            async def run() -> dict[str, Any]:
                return await run_port_scan(targets, options, source_scan_id, on_progress)
            try:
                record = asyncio.run(run())
                job.update(status="concluida", portscan_id=record["id"], scan_id=source_scan_id)
            except PortScanError as exc:
                job.update(status="falhou", error=str(exc))
            except Exception as exc:
                job.update(status="falhou", error=f"{type(exc).__name__}: {exc}")
            job["finished_at"] = datetime.now().isoformat(timespec="seconds")

        threading.Thread(target=work, name=f"ports-{job_id}", daemon=True).start()
        return job_id

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return sorted(self.jobs.values(), key=lambda j: j["started_at"], reverse=True)[:30]

    def wait(self, job_id: str, timeout: float = 3600) -> dict[str, Any]:
        import time
        end = time.time() + timeout
        while time.time() < end and self.jobs[job_id]["status"] == "a correr":
            time.sleep(0.2)
        return self.jobs[job_id]


jobs = JobManager()
