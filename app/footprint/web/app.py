"""Interface gráfica: servidor web local (só 127.0.0.1) com a aplicacao numa página."""
from __future__ import annotations

import os
import re
import threading
import webbrowser
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response

from .. import __version__, storage
from ..config import MODULES, PortScanOptions, REPORT_LEVELS, REPORT_SECTIONS, report_level
from .. import cmdlog
from ..engine import vuln_intel
from ..engine.email_analysis import analyze_email
from ..engine.port_scan import PORT_PRESETS, RAJADA_WARNING, TIMING_LABELS, capabilities as port_scan_capabilities, preview_command
from ..pipeline import all_flows, config_for, jobs
from ..reports import builder
from ..reports import mailer
from ..reports.mailer import MailError, send_report
from ..scheduler.scheduler import describe, run_schedule, scheduler, validate

INDEX = Path(__file__).parent / "templates" / "index.html"
MASK = "********"
ALLOWED_HOSTS = re.compile(r"^(127\.0\.0\.1|localhost)(:\d+)?$")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    scheduler.start()
    yield
    scheduler.shutdown()


app = FastAPI(title="Footprinting Helper", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)


@app.middleware("http")
async def local_only(request: Request, call_next):
    """A interface guarda credenciais SMTP e lanca análises: só aceita pedidos locais e da própria página."""
    if not ALLOWED_HOSTS.match(request.headers.get("host", "")):
        return PlainTextResponse("Host não permitido.", status_code=403)
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD") and origin and not ALLOWED_HOSTS.match(origin.split("://", 1)[-1]):
        return PlainTextResponse("Origem não permitida.", status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'self'"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _public_settings() -> dict[str, Any]:
    s = storage.load_settings()
    s["smtp"] = {**s["smtp"], "password": MASK if s["smtp"].get("password") else "",
                 "api_key": MASK if s["smtp"].get("api_key") else ""}
    s["mail_via"] = mailer.describe_sender(s["smtp"])
    vi = s.get("vuln_intel", {})
    s["vuln_intel"] = {**vi, "cvedetails_token": MASK if vi.get("cvedetails_token") else "",
                       "nvd_api_key": MASK if vi.get("nvd_api_key") else ""}
    return s


def _parse_targets(value: Any) -> list[str]:
    items = re.split(r"[\s,;]+", value) if isinstance(value, str) else list(value or [])
    targets = [t.strip() for t in items if t and t.strip()]
    if not targets:
        raise HTTPException(400, "Indique pelo menos um alvo.")
    if len(targets) > 50:
        raise HTTPException(400, "No máximo 50 alvos por análise.")
    return targets


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return INDEX.read_text(encoding="utf-8")


@app.get("/api/meta")
def meta() -> dict[str, Any]:
    return {"version": __version__, "modules": MODULES, "report_sections": REPORT_SECTIONS,
            "report_levels": {k: {"label": v[0], "audience": v[1], "description": v[2]} for k, v in REPORT_LEVELS.items()},
            "flows": all_flows(), "settings": _public_settings(),
            "vuln_help": {"site": vuln_intel.CVEDETAILS_SITE_URL, "docs": vuln_intel.CVEDETAILS_DOCS_URL,
                          "steps": vuln_intel.CVEDETAILS_INSTRUCTIONS, "false_positives": vuln_intel.FALSE_POSITIVE_NOTICE,
                          "notice_token": vuln_intel.NOTICE_CVEDETAILS, "notice_fp": vuln_intel.NOTICE_FALSE_POSITIVES,
                          "token_env": bool(os.environ.get("FOOTPRINT_CVEDETAILS_TOKEN"))},
            "command_output": {"dir": str(cmdlog.base_dir()), "phases": cmdlog.PHASES}}


# ---- análises -------------------------------------------------------------
@app.post("/api/scans")
def start_scan(payload: dict = Body(...)) -> dict[str, Any]:
    if not payload.get("authorized"):
        raise HTTPException(400, "Confirme que tem autorização para analisar estes alvos.")
    config = config_for(_parse_targets(payload.get("targets")), payload.get("flow"))
    return {"job_id": jobs.start(config)}


@app.get("/api/jobs")
def list_jobs() -> list[dict[str, Any]]:
    return jobs.list()


@app.get("/api/results")
def results() -> list[dict[str, Any]]:
    return storage.list_results()


@app.get("/api/results/{scan_id}")
def result(scan_id: str) -> dict[str, Any]:
    r = storage.load_result(scan_id)
    if not r:
        raise HTTPException(404, "Análise não encontrada.")
    return r


@app.delete("/api/results/{scan_id}")
def remove_result(scan_id: str) -> dict[str, bool]:
    return {"deleted": storage.delete_result(scan_id)}


@app.get("/api/results/{scan_id}/report.{fmt}")
def report(scan_id: str, fmt: str, download: int = 0, nivel: str = "", parte: str = ""):
    r = storage.load_result(scan_id)
    if not r:
        raise HTTPException(404, "Análise não encontrada.")
    settings = storage.load_settings()
    options = {**settings["report"], "level": report_level(nivel or settings["report"].get("level")),
               "part": parte or "falhas"}       # o detalhado tem 2 relatórios: falhas e configurações corretas
    org = settings.get("organization", "")
    name = f"{builder.report_stem(r, options, 'footprint-')}.{fmt}"
    disp = {"Content-Disposition": f'{"attachment" if download else "inline"}; filename="{name}"'}
    if fmt == "html":
        return HTMLResponse(builder.render_html(r, options, org), headers=disp if download else None)
    if fmt == "md":
        return PlainTextResponse(builder.render_markdown(r, options, org), headers=disp, media_type="text/markdown; charset=utf-8")
    if fmt == "json":
        return Response(builder.render_json(r, options), headers=disp, media_type="application/json")
    if fmt == "pdf":
        path = storage.REPORTS_DIR / f"{builder.report_stem(r, options)}.pdf"
        builder.render_pdf(r, options, path, org)
        return FileResponse(path, media_type="application/pdf", headers=disp)
    raise HTTPException(400, "Formato desconhecido.")


@app.post("/api/results/{scan_id}/email")
def email_result(scan_id: str, payload: dict = Body(default={})) -> dict[str, Any]:
    r = storage.load_result(scan_id)
    if not r:
        raise HTTPException(404, "Análise não encontrada.")
    settings = storage.load_settings()
    org = settings.get("organization", "")
    pdfs = builder.email_pdfs(r, settings["report"], org)      # sempre os 3 PDF: o nível não se escolhe aqui
    try:
        sent = send_report(settings["smtp"], payload.get("to") or settings["report"].get("email_to", ""), r, pdfs, org)
    except MailError as exc:
        raise HTTPException(400, str(exc))
    return {"sent": sent}


@app.get("/api/export")
def export_all() -> Response:
    import json
    data = {"results": [storage.load_result(r["scan_id"]) for r in storage.list_results()],
            "schedules": storage.load_schedules()}
    return Response(json.dumps(data, ensure_ascii=False), media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="footprint-export.json"'})


@app.post("/api/import")
def import_all(payload: dict = Body(...)) -> dict[str, int]:
    n = 0
    for r in payload.get("results", []):
        if isinstance(r, dict) and re.fullmatch(r"[\w-]{1,40}", str(r.get("scan_id", ""))) and isinstance(r.get("targets"), list):
            storage.update_result(r)
            n += 1
    return {"imported": n}


# ---- fluxos ---------------------------------------------------------------
@app.put("/api/flows/{key}")
def save_flow(key: str, payload: dict = Body(...)) -> dict[str, Any]:
    if not re.fullmatch(r"[a-z0-9-]{1,30}", key):
        raise HTTPException(400, "O identificador só pode ter letras minúsculas, números e hifens.")
    if all_flows().get(key, {}).get("builtin"):
        raise HTTPException(400, "Os fluxos de origem não podem ser alterados; guarde com outro nome.")
    modules = [m for m in payload.get("modules", []) if m in MODULES]
    if not modules:
        raise HTTPException(400, "Escolha pelo menos um passo.")
    s = storage.load_settings()
    s["flows"][key] = {"label": str(payload.get("label") or key)[:60], "description": str(payload.get("description", ""))[:200],
                       "modules": modules, "crawl_depth": max(0, min(5, int(payload.get("crawl_depth", 2)))),
                       "crawl_max_pages": max(1, min(500, int(payload.get("crawl_max_pages", 40)))),
                       "render_js": bool(payload.get("render_js")),
                       "port_scan": asdict(PortScanOptions.from_dict(payload.get("port_scan")))}
    storage.save_settings(s)
    return s["flows"][key]


@app.delete("/api/flows/{key}")
def delete_flow(key: str) -> dict[str, bool]:
    s = storage.load_settings()
    existed = s["flows"].pop(key, None) is not None
    if s.get("default_flow") == key:
        s["default_flow"] = "completo"
    storage.save_settings(s)
    return {"deleted": existed}


@app.post("/api/flows/{key}/default")
def set_default_flow(key: str) -> dict[str, str]:
    if key not in all_flows():
        raise HTTPException(404, "Fluxo não encontrado.")
    s = storage.load_settings()
    s["default_flow"] = key
    storage.save_settings(s)
    return {"default_flow": key}


# ---- análise de IP (varrimento de portas) ----------------------------------
def _ip_candidates(result: dict[str, Any]) -> dict[str, Any]:
    ips: list[str] = []
    notes: list[str] = []
    for t in result.get("targets", []):
        for ip in (t.get("http") or {}).get("server_ips") or []:
            if ip not in ips:
                ips.append(ip)
        for recs in (t.get("dns") or {}).get("records", {}).values():
            for ip in recs.get("A", []) + recs.get("AAAA", []):
                if ip not in ips:
                    ips.append(ip)
        if any("intermediário" in w for w in (t.get("tech") or {}).get("warnings", [])):
            notes.append("A deteção de tecnologias indica um CDN/proxy à frente do site: o IP pode não ser o "
                         "servidor de origem.")
    return {"ips": ips, "notes": notes}


@app.get("/api/port-scan/meta")
def port_scan_meta() -> dict[str, Any]:
    caps = port_scan_capabilities()
    return {"presets": PORT_PRESETS, "timing_labels": TIMING_LABELS, "capabilities": caps,
            "default_options": asdict(PortScanOptions()), "rajada_warning": RAJADA_WARNING}


@app.get("/api/results/{scan_id}/ip-candidates")
def ip_candidates(scan_id: str) -> dict[str, Any]:
    r = storage.load_result(scan_id)
    if not r:
        raise HTTPException(404, "Análise não encontrada.")
    return _ip_candidates(r)


def _parse_ips(value: Any) -> list[str]:
    items = re.split(r"[\s,;]+", value) if isinstance(value, str) else list(value or [])
    return [t.strip() for t in items if t and t.strip()]


@app.post("/api/port-scan/preview")
def port_scan_preview(payload: dict = Body(...)) -> dict[str, Any]:
    ips = _parse_ips(payload.get("ips"))
    if not ips:
        raise HTTPException(400, "Indique pelo menos um IP ou nome.")
    options = PortScanOptions.from_dict(payload.get("options"))
    caps = port_scan_capabilities()
    return {**preview_command(options, ips, caps["elevated"]), "nmap_capabilities": caps}


@app.post("/api/port-scan")
def start_port_scan(payload: dict = Body(...)) -> dict[str, Any]:
    if not payload.get("authorized"):
        raise HTTPException(400, "Confirme que tem autorização para analisar estes IPs.")
    ips = _parse_ips(payload.get("ips"))
    if not ips:
        raise HTTPException(400, "Indique pelo menos um IP ou nome.")
    if len(ips) > 64:
        raise HTTPException(400, "No máximo 64 alvos por varrimento.")
    options = PortScanOptions.from_dict({**(payload.get("options") or {}), "enabled": True})
    source_scan_id = payload.get("source_scan_id") or None
    if source_scan_id and not storage.load_result(source_scan_id):
        raise HTTPException(404, "Análise de origem não encontrada.")
    return {"job_id": jobs.start_port_scan(ips, options, source_scan_id)}


@app.get("/api/portscans")
def list_portscans() -> list[dict[str, Any]]:
    return storage.list_portscans()


@app.get("/api/portscans/{scan_id}")
def get_portscan(scan_id: str) -> dict[str, Any]:
    r = storage.load_portscan(scan_id)
    if not r:
        raise HTTPException(404, "Varrimento não encontrado.")
    return r


@app.delete("/api/portscans/{scan_id}")
def remove_portscan(scan_id: str) -> dict[str, bool]:
    return {"deleted": storage.delete_portscan(scan_id)}


# ---- agendamentos ---------------------------------------------------------
@app.get("/api/schedules")
def schedules() -> list[dict[str, Any]]:
    nxt = scheduler.next_runs()
    return [{**i, "description": describe(i), "next_run": nxt.get(i["id"])} for i in storage.load_schedules()]


@app.post("/api/schedules")
def save_schedule(payload: dict = Body(...)) -> dict[str, Any]:
    if not payload.get("authorized"):
        raise HTTPException(400, "Confirme que tem autorização para analisar estes alvos.")
    payload["targets"] = _parse_targets(payload.get("targets"))
    try:
        item = storage.upsert_schedule(validate(payload))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    scheduler.reload()
    return item


@app.post("/api/schedules/{schedule_id}/toggle")
def toggle_schedule(schedule_id: str) -> dict[str, Any]:
    item = next((i for i in storage.load_schedules() if i["id"] == schedule_id), None)
    if not item:
        raise HTTPException(404, "Rotina não encontrada.")
    item["enabled"] = not item.get("enabled", True)
    storage.upsert_schedule(item)
    scheduler.reload()
    return item


@app.post("/api/schedules/{schedule_id}/run")
def run_now(schedule_id: str) -> dict[str, Any]:
    job_id = run_schedule(schedule_id)
    if not job_id:
        raise HTTPException(404, "Rotina não encontrada.")
    return {"job_id": job_id}


@app.delete("/api/schedules/{schedule_id}")
def remove_schedule(schedule_id: str) -> dict[str, bool]:
    deleted = storage.delete_schedule(schedule_id)
    scheduler.reload()
    return {"deleted": deleted}


# ---- definições -----------------------------------------------------------
@app.put("/api/settings")
def save_settings(payload: dict = Body(...)) -> dict[str, Any]:
    s = storage.load_settings()
    if "report" in payload:
        rep = payload["report"]
        s["report"] = {
            "sections": [x for x in rep.get("sections", []) if x in REPORT_SECTIONS],
            "formats": [x for x in rep.get("formats", []) if x in ("pdf", "html", "md", "json")] or ["pdf"],
            "email_enabled": bool(rep.get("email_enabled")),
            "email_to": str(rep.get("email_to", ""))[:500],
            "min_severity": rep.get("min_severity") if rep.get("min_severity") in ("alta", "media", "baixa") else "baixa",
            "level": report_level(rep.get("level") or s["report"].get("level")),
            "ask_level": bool(rep.get("ask_level", s["report"].get("ask_level", True))),
        }
        if s["report"]["email_enabled"] and not s["report"]["email_to"].strip():
            raise HTTPException(400, "Indique o endereço para onde enviar o relatório.")
    if "smtp" in payload:
        new = payload["smtp"]
        password = new.get("password", "")
        api_key = str(new.get("api_key", "")).strip()
        s["smtp"] = {"mode": "brevo" if new.get("mode") == "brevo" else "pessoal",
                     "host": str(new.get("host", "")).strip(), "port": int(new.get("port") or 587),
                     "username": str(new.get("username", "")).strip(), "sender": str(new.get("sender", "")).strip(),
                     "security": new.get("security") if new.get("security") in ("starttls", "ssl", "none") else "starttls",
                     "password": s["smtp"].get("password", "") if password == MASK else password,
                     "api_key": s["smtp"].get("api_key", "") if api_key == MASK else api_key,
                     "sender_name": str(new.get("sender_name", "")).strip()[:120]}
    if "organization" in payload:
        s["organization"] = str(payload["organization"])[:120]
    if "output_dir" in payload:
        s["output_dir"] = str(payload.get("output_dir") or "").strip()[:400]
    if isinstance(payload.get("vuln_intel"), dict):
        new, cur = payload["vuln_intel"], s.get("vuln_intel", {})
        for key in ("cvedetails_token", "nvd_api_key"):
            if key in new:
                value = str(new.get(key) or "").strip()[:200]
                cur[key] = cur.get(key, "") if value == MASK else value
        s["vuln_intel"] = cur
    if payload.get("dismiss_notice") in (vuln_intel.NOTICE_CVEDETAILS, vuln_intel.NOTICE_FALSE_POSITIVES):
        s["dismissed_notices"] = sorted(set(s.get("dismissed_notices", [])) | {payload["dismiss_notice"]})
    storage.save_settings(s)
    return _public_settings()


@app.post("/api/settings/test-brevo")
def test_brevo(payload: dict = Body(default={})) -> dict[str, Any]:
    """Testa a chave e devolve os remetentes verificados da conta (e o que vai ser usado)."""
    smtp = storage.load_settings()["smtp"]
    key = str(payload.get("api_key") or "").strip()
    if not key or key == MASK:
        key = smtp.get("api_key", "")
    try:
        return mailer.test_brevo(key, str(payload.get("sender") or smtp.get("sender") or ""))
    except MailError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/settings/test-email")
def test_email(payload: dict = Body(default={})) -> dict[str, Any]:
    s = storage.load_settings()
    fake = {"scan_id": "teste", "started_at": "-", "finished_at": "-", "targets": []}
    try:
        return {"sent": send_report(s["smtp"], payload.get("to") or s["report"].get("email_to", ""), fake, [],
                                    s.get("organization", ""))}
    except MailError as exc:
        raise HTTPException(400, str(exc))


# ---- análise de e-mail ----------------------------------------------------
@app.post("/api/email-analysis")
async def email_analysis(request: Request) -> dict[str, Any]:
    geo = request.query_params.get("geo", "1") == "1"
    raw = await request.body()   # o browser le o .eml e envia o texto; nada e guardado no servidor
    if not raw or len(raw) > 25 * 1024 * 1024:
        raise HTTPException(400, "Cole o cabeçalho ou escolha um ficheiro .eml (até 25 MB).")
    return await analyze_email(raw, geo=geo)


@app.exception_handler(ValueError)
async def value_error(_request: Request, exc: ValueError):
    return JSONResponse({"detail": str(exc)}, status_code=400)


def serve(port: int = 8765, open_browser: bool = True) -> None:
    import uvicorn
    url = f"http://127.0.0.1:{port}"
    print(f"Footprinting Helper {__version__}: interface em {url}  (Ctrl+C para parar)")
    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
