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
from .engine.scan import STEP_DONE, run_scan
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
                  render_js=bool(f.get("render_js", False)), port_scan=PortScanOptions.from_dict(f.get("port_scan")),
                  attack_probes=bool(f.get("attack_probes", False)))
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


async def import_vuln_report(path: str, into_id: str | None = None, vuln_lookup: bool = True,
                             include_info: bool = False, progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Importa um relatório do Nessus (.nessus) ou do OpenVAS (XML) para a análise de IP.

    Com ``into_id`` junta-o a um varrimento já guardado (ex.: o do nmap à mesma VM), senão cria um registo novo.
    Os CVE entram na mesma priorização (EPSS, CISA KEV, NVD) que os do nmap.
    """
    from .engine import scanner_import, vuln_intel
    imported = scanner_import.parse_file(path)
    base = storage.load_portscan(into_id) if into_id else None
    if into_id and not base:
        raise PortScanError(f"Análise de IP '{into_id}' não encontrada.")
    result = (base or {}).get("result") or {"engine": imported["format"], "hosts": [], "warnings": [], "commands": [],
                                             "output_files": []}
    scanner_import.merge_into(result, imported, include_info)
    result["targets"] = sorted({h["ip"] for h in result["hosts"]})
    if vuln_lookup and any(p.get("vulners") for h in result["hosts"] for p in h.get("ports", [])):
        try:
            vulns = await vuln_intel.analyze(result, progress)
            if vulns:
                result["vulns"] = vulns
        except Exception as exc:  # a priorização nunca impede a importação
            result.setdefault("warnings", []).append(f"Não foi possível priorizar os CVE: {type(exc).__name__}: {exc}")
    if base:
        base["result"] = result
        base["targets"] = result["targets"]
        return storage.save_portscan(base)
    return storage.save_portscan({"targets": result["targets"], "options": {}, "result": result, "source_scan_id": None,
                                  "started_at": datetime.now().isoformat(timespec="seconds"),
                                  "imported_from": imported["format"]})


def ip_report(record: dict[str, Any], formats: list[str] | None = None, out_dir: Any = None,
              organization: str | None = None) -> dict[str, str]:
    """Relatório da análise de IP (Etapa 3): descoberta, scanning, enumeração, vulnerabilidades e mitigação."""
    from .reports.ip_report import generate_ip_report
    settings = storage.load_settings()
    org = settings.get("organization", "") if organization is None else organization
    return generate_ip_report(record, formats or ["pdf"], org, out_dir)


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


# Peso de cada etapa na barra de progresso: o crawler e o varrimento de portas demoram muito mais do que um WHOIS.
STEP_WEIGHTS = {"http": 1, "tech": 3, "source": 1, "active": 2, "crawler": 5, "dns": 2, "whois": 1, "competitiva": 2,
                "rede": 2, "motores": 2, "urls": 1, "ports": 8, "relatorio": 2, "e-mail": 1}
STEP_ORDER = ["http", "dns", "whois", "tech", "source", "active", "crawler", "competitiva", "rede", "motores", "urls",
              "ports"]
RUNNING_CREDIT = 0.35          # uma etapa a correr conta um pouco, para a barra não parecer parada


def plan_steps(config: ScanConfig) -> list[str]:
    """As etapas que scan_target vai fazer a cada alvo, pela ordem em que costumam acontecer."""
    mods = set(config.modules) | {"http"}            # o pedido inicial corre sempre
    if "competitiva" in mods:
        mods.add("whois")                            # a informação competitiva usa o WHOIS
    if not config.port_scan.enabled:
        mods.discard("ports")
    return [m for m in STEP_ORDER if m in mods]


class StepTracker:
    """Transforma as mensagens de progresso ("dns: em curso", "dns: concluído") em etapas e numa percentagem."""

    def __init__(self, job: dict[str, Any], config: ScanConfig, email: bool) -> None:
        self.job = job
        plan = plan_steps(config)
        job["steps"] = {t: {m: "pendente" for m in plan} for t in config.targets}
        job["final_steps"] = {"relatorio": "pendente", **({"e-mail": "pendente"} if email else {})}
        job["percent"] = 0

    def update(self, target: str, message: str) -> None:
        job = self.job
        if target in job["final_steps"]:
            # O relatório só começa depois de todos os alvos; o e-mail depois do relatório.
            for steps in job["steps"].values():
                for m in steps:
                    steps[m] = "concluído"
            for key in job["final_steps"]:
                if key == target:
                    job["final_steps"][key] = "a correr"
                    break
                job["final_steps"][key] = "concluído"
        elif target in job["steps"]:
            steps = job["steps"][target]
            if message == STEP_DONE:                 # o alvo terminou (módulos sem resposta HTTP nunca chegam a correr)
                for m in steps:
                    steps[m] = "concluído"
            else:
                name, _, rest = message.partition(": ")
                if name in steps and steps[name] != "concluído":
                    steps[name] = "concluído" if rest == STEP_DONE else "a correr"
        job["percent"] = self.percent()

    def finish(self) -> None:
        for steps in [*self.job["steps"].values(), self.job["final_steps"]]:
            for m in steps:
                steps[m] = "concluído"
        self.job["percent"] = 100

    def percent(self) -> int:
        total = done = 0.0
        for steps in [*self.job["steps"].values(), self.job["final_steps"]]:
            for m, state in steps.items():
                w = STEP_WEIGHTS.get(m, 1)
                total += w
                done += w if state == "concluído" else w * RUNNING_CREDIT if state == "a correr" else 0
        return min(99, int(done * 100 / total)) if total else 0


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
        options = {**storage.load_settings().get("report", {}), **(report_options or {})}
        tracker = StepTracker(job, config, bool(options.get("email_enabled")))
        with self._lock:
            self.jobs[job_id] = job

        def on_progress(target: str, message: str) -> None:
            if message != STEP_DONE:
                job["progress"][target] = message
            job["log"].append(f"{datetime.now():%H:%M:%S} {target}: {message}")
            del job["log"][:-200]
            tracker.update(target, message)

        def work() -> None:
            try:
                result = execute(config, report_options, on_progress, schedule_name)
                tracker.finish()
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
