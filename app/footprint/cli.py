"""Linha de comandos, no estilo do nmap:  footprint [opcoes] alvo [alvo ...]"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import __version__, storage
from .config import MODULES, PortScanOptions, REPORT_LEVELS, REPORT_SECTIONS, report_level

COMMANDS = {"gui", "web", "daemon", "schedule", "history", "report", "flows", "email", "lab", "ports", "import-vulns",
            "ip-report"}
COLORS = {"alta": "\033[91m", "media": "\033[93m", "baixa": "\033[92m", "dim": "\033[2m", "bold": "\033[1m", "end": "\033[0m"}
SEV_UP = {"alta": "ALTA", "media": "MÉDIA", "baixa": "BAIXA"}
NOTICE = ("Use esta ferramenta apenas em sistemas da sua organização ou para os quais tem autorização escrita.")
PORTS_NOTICE = ("O varrimento de portas manda pacotes diretamente aos IPs indicados: é mais intrusivo do que o "
                "resto desta ferramenta. " + NOTICE)


def c(text: str, color: str, enabled: bool) -> str:
    return f"{COLORS[color]}{text}{COLORS['end']}" if enabled else text


def scan_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="footprint", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Footprinting defensivo: descubra o que a sua organização expõe.\n" + NOTICE,
        epilog="""exemplos:
  footprint exemplo.pt                          análise completa (fluxo predefinido)
  footprint -f rápido exemplo.pt loja.exemplo.pt
  footprint -m http,tech,dns exemplo.pt         só alguns módulos
  footprint -iL alvos.txt -oA relatórios/semana45
  footprint exemplo.pt -oP relatório.pdf --email segurança@exemplo.pt

outros comandos:
  footprint gui                                 aplicação de janela (com agendador)
  footprint daemon                              só o agendador, sem interface
  footprint web [--port 8765]                   interface no browser (máquinas sem ambiente gráfico)
  footprint schedule add|list|remove|run        gerir rotinas
  footprint history | report ID [--nivel N] | flows   análises guardadas, relatórios e fluxos
  footprint email mensagem.eml                  analisar cabeçalhos de um e-mail
  footprint ports IP [IP...]                    análise de IP: varrimento de portas (ver 'footprint ports -h')
  footprint ports 10.1.1.0/24 --scan-type ping  descoberta de hosts numa rede (ping sweep)
  footprint ports IP --etapa3 --report          scanning, enumeração e vulnerabilidades + relatório PDF
  footprint import-vulns scan.nessus [--into ID] importar resultados do Nessus ou do OpenVAS (XML)
  footprint ip-report ID                        relatório PDF de uma análise de IP guardada
  footprint lab                                 site de laboratório para testar
  (use 'footprint COMANDO -h' para a ajuda de cada um)""")
    p.add_argument("targets", nargs="*", metavar="alvo", help="domínio ou URL (um ou mais)")
    p.add_argument("-iL", dest="input_list", metavar="FICHEIRO", help="lê os alvos de um ficheiro, um por linha")
    g = p.add_argument_group("fluxo de procura")
    g.add_argument("-f", "--flow", help="fluxo a usar (ver 'footprint flows'); por omissão o predefinido")
    g.add_argument("-m", "--modules", help="módulos separados por vírgulas: " + ",".join(MODULES))
    g.add_argument("--depth", type=int, help="profundidade do crawler")
    g.add_argument("--max-pages", type=int, help="máximo de páginas do crawler")
    g.add_argument("--render-js", action="store_true", default=None, help="renderizar JavaScript (requer Playwright)")
    g.add_argument("--timeout", type=float, help="timeout por pedido, em segundos")
    o = p.add_argument_group("saida")
    o.add_argument("-oP", dest="out_pdf", metavar="FICH", help="relatório em PDF")
    o.add_argument("-oH", dest="out_html", metavar="FICH", help="relatório em HTML")
    o.add_argument("-oM", dest="out_md", metavar="FICH", help="relatório em Markdown")
    o.add_argument("-oJ", dest="out_json", metavar="FICH", help="resultado em JSON")
    o.add_argument("-oA", dest="out_all", metavar="BASE", help="todos os formatos: BASE.pdf, .html, .md e .json (no detalhado, dois de cada: _falhas e _configuracoes-corretas)")
    o.add_argument("--sections", help="secções do relatório, separadas por vírgulas: " + ",".join(REPORT_SECTIONS))
    o.add_argument("--nivel", choices=list(REPORT_LEVELS), default=None,
                   help="tipo de relatório: detalhado (equipa de TI) ou simplificado (direção e RH); "
                        "por omissão o das definições")
    o.add_argument("--email", metavar="ENDERECO", help="envia por e-mail no fim os 3 PDF: detalhado (falhas e configurações corretas) e simplificado")
    o.add_argument("--no-save", action="store_true", help="não guarda a análise no histórico")
    o.add_argument("-q", "--quiet", action="store_true", help="só mostra o resumo final")
    o.add_argument("-v", "--verbose", action="store_true", help="mostra todos os achados, incluindo os de gravidade baixa")
    o.add_argument("--no-color", action="store_true", help="sem cores")
    p.add_argument("-V", "--version", action="version", version=f"footprint {__version__}")
    return p


def cmd_scan(argv: list[str]) -> int:
    from .engine.scan import run_scan
    from .pipeline import config_for
    from .reports import builder
    from .reports.mailer import MailError, send_report

    parser = scan_parser()
    a = parser.parse_args(argv)
    targets = list(a.targets)
    if a.input_list:
        try:
            targets += [l.strip() for l in Path(a.input_list).read_text(encoding="utf-8").splitlines()
                        if l.strip() and not l.startswith("#")]
        except OSError as exc:
            parser.error(f"não foi possível ler {a.input_list}: {exc}")
    if not targets:
        parser.print_help()
        return 2
    color = sys.stdout.isatty() and not a.no_color
    modules = None
    if a.modules:
        modules = [m.strip() for m in a.modules.split(",") if m.strip()]
        bad = [m for m in modules if m not in MODULES]
        if bad:
            parser.error(f"módulos desconhecidos: {', '.join(bad)}. Disponíveis: {', '.join(MODULES)}")
    settings = storage.load_settings()
    options = dict(settings["report"])
    if a.sections:
        options["sections"] = [s.strip() for s in a.sections.split(",") if s.strip()]
        bad = [s for s in options["sections"] if s not in REPORT_SECTIONS]
        if bad:
            parser.error(f"secções desconhecidas: {', '.join(bad)}. Disponíveis: {', '.join(REPORT_SECTIONS)}")
    options["level"] = report_level(a.nivel or options.get("level"))
    level = options["level"]

    config = config_for(targets, a.flow, modules=modules, crawl_depth=a.depth, crawl_max_pages=a.max_pages,
                        render_js=a.render_js, timeout=a.timeout)
    if not a.quiet:
        print(f"Footprinting Helper {__version__}  |  fluxo: {config.preset}  |  módulos: {','.join(config.modules)}")
        print(c(NOTICE, "dim", color))

    def progress(target: str, message: str) -> None:
        if not a.quiet:
            print(c(f"  [{target}] {message}", "dim", color), file=sys.stderr)

    result = asyncio.run(run_scan(config, progress))
    if not a.no_save:
        storage.save_result(result)

    for t in result["targets"]:
        s = t["summary"]
        print()
        print(c(f"Relatório de {t['target']}  ({t.get('url')})", "bold", color))
        for name, err in t.get("errors", {}).items():
            print(c(f"  ERRO em {name}: {err}", "alta", color))
        http = t.get("http") or {}
        if http.get("status"):
            print(f"  Estado HTTP {http['status']} {http.get('protocol', '')}  IP: {', '.join(http.get('server_ips') or ['-'])}")
        techs = (t.get("tech") or {}).get("technologies", [])
        if techs:
            print("  Tecnologias: " + ", ".join(f"{x['name']}{' ' + x['version'] if x['version'] else ''}" for x in techs[:14]))
        print(f"  {'GRAVIDADE':<10}{'ÁREA':<26}ACHADO")
        shown = [f for f in s["findings"] if a.verbose or f["severity"] != "baixa"]
        for f in shown:
            print("  " + c(f"{SEV_UP[f['severity']]:<10}", f["severity"], color) + f"{f['area']:<26}{f['text']}")
        hidden = len(s["findings"]) - len(shown)
        if hidden:
            print(c(f"  (+{hidden} de gravidade baixa; use -v para ver)", "dim", color))
        print("  Exposição: " + c(f"{s['exposure_score']}/100 ({s['exposure_level']})", s["exposure_level"], color) +
              f"   alta: {s['counts']['alta']}  média: {s['counts']['media']}  baixa: {s['counts']['baixa']}"
              f"   em {t.get('duration_seconds', '?')} s")

    org = settings.get("organization", "")
    outputs: dict[str, Path] = {}
    if a.out_all:
        base = Path(a.out_all)
        outputs = {fmt: base.with_name(f"{base.name}_{level}.{fmt}") for fmt in ("pdf", "html", "md", "json")}
    for fmt, value in (("pdf", a.out_pdf), ("html", a.out_html), ("md", a.out_md), ("json", a.out_json)):
        if value:
            outputs[fmt] = Path(value)
    # O detalhado gera dois relatórios: possíveis falhas e configurações corretas (o JSON sai uma vez).
    jobs: list[tuple[str, Path, dict]] = []
    for fmt, path in outputs.items():
        if level == "detalhado" and fmt != "json":
            jobs.append((fmt, path.with_name(f"{path.stem}_falhas{path.suffix}"), {**options, "part": "falhas"}))
            jobs.append((fmt, path.with_name(f"{path.stem}_configuracoes-corretas{path.suffix}"),
                         {**options, "part": "configuracoes"}))
        else:
            jobs.append((fmt, path, options))
    written = []
    for fmt, path, opts in jobs:
        path.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "pdf":
            builder.render_pdf(result, opts, path, org)
        elif fmt == "html":
            path.write_text(builder.render_html(result, opts, org), encoding="utf-8")
        elif fmt == "md":
            path.write_text(builder.render_markdown(result, opts, org), encoding="utf-8")
        else:
            path.write_text(builder.render_json(result, opts), encoding="utf-8")
        written.append(str(path))
    if written:
        print(f"\nRelatórios ({level}): " + ", ".join(written))
    if a.email:
        try:
            pdfs = builder.email_pdfs(result, options, org)   # os 3 PDF: 2 detalhados + simplificado
            sent = send_report(settings["smtp"], a.email, result, pdfs, org)
            print("Relatório enviado para " + ", ".join(sent))
        except MailError as exc:
            print(c(f"E-mail não enviado: {exc}", "alta", color), file=sys.stderr)
            return 1
    if not a.no_save and not a.quiet:
        print(c(f"\nAnalise guardada como {result['scan_id']} (ver 'footprint history').", "dim", color))
    return 0 if all(not t.get("errors", {}).get("http") for t in result["targets"]) else 1


def cmd_gui(argv: list[str]) -> int:
    argparse.ArgumentParser(prog="footprint gui", description="Abre a aplicação de janela.").parse_args(argv)
    try:
        from .desktop.app import main as desktop_main
    except ImportError as exc:
        print(f"Não foi possível abrir a interface gráfica ({exc}).\n"
              "Instale o Qt com:  pip install PySide6-Essentials\n"
              "Em Linux pode faltar:  sudo apt install libegl1 libxkbcommon-x11-0 libxcb-cursor0", file=sys.stderr)
        return 1
    return desktop_main()


def cmd_web(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="footprint web", description="Interface no browser, para máquinas sem ambiente gráfico.")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-browser", action="store_true", help="não abrir o browser automaticamente")
    a = p.parse_args(argv)
    from .web.app import serve
    serve(a.port, open_browser=not a.no_browser)
    return 0


def cmd_daemon(argv: list[str]) -> int:
    argparse.ArgumentParser(prog="footprint daemon", description="Corre só o agendador, até Ctrl+C.").parse_args(argv)
    import time
    from .scheduler.scheduler import describe, scheduler
    scheduler.start()
    items = [i for i in storage.load_schedules() if i.get("enabled", True)]
    print(f"Agendador ativo com {len(items)} rotinas. Ctrl+C para parar.")
    for i in items:
        print(f"  {i['id']}  {i['name']}: {describe(i)}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        scheduler.shutdown()
    return 0


def cmd_schedule(argv: list[str]) -> int:
    from .scheduler.scheduler import WEEKDAY_NAMES, describe, run_schedule, validate
    p = argparse.ArgumentParser(prog="footprint schedule", description="Gerir análises agendadas.")
    sub = p.add_subparsers(dest="action", required=True)
    add = sub.add_parser("add", help="criar uma rotina",
                         epilog="exemplo: footprint schedule add exemplo.pt --weekly seg --at 20:00")
    add.add_argument("targets", nargs="+")
    add.add_argument("--name")
    add.add_argument("-f", "--flow", default=None)
    add.add_argument("--at", required=True, metavar="HH:MM")
    kind = add.add_mutually_exclusive_group(required=True)
    kind.add_argument("--once", metavar="AAAA-MM-DD", help="uma única vez, nesta data")
    kind.add_argument("--daily", action="store_true", help="todos os dias")
    kind.add_argument("--weekly", metavar="DIAS", help="dias separados por vírgulas: seg,ter,qua,qui,sex,sab,dom")
    kind.add_argument("--monthly", type=int, metavar="DIA", help="dia do mês (1 a 28)")
    sub.add_parser("list", help="listar rotinas")
    for name, hlp in (("remove", "apagar uma rotina"), ("run", "correr uma rotina agora")):
        sp = sub.add_parser(name, help=hlp)
        sp.add_argument("id")
    a = p.parse_args(argv)

    if a.action == "add":
        item = {"targets": a.targets, "name": a.name, "flow": a.flow, "time": a.at}
        if a.once:
            item.update(kind="once", date=a.once)
        elif a.daily:
            item.update(kind="daily")
        elif a.weekly:
            short = [n[:3] for n in WEEKDAY_NAMES]
            try:
                item.update(kind="weekly", weekdays=[short.index(d.strip().lower()[:3]) for d in a.weekly.split(",")])
            except ValueError:
                p.error("dias inválidos; use seg,ter,qua,qui,sex,sab,dom")
        else:
            item.update(kind="monthly", day=a.monthly)
        try:
            saved = storage.upsert_schedule(validate(item))
        except ValueError as exc:
            p.error(str(exc))
        print(f"Rotina {saved['id']} criada: {saved['name']}, {describe(saved)}.")
        print("As rotinas correm enquanto a aplicação ('footprint gui') ou 'footprint daemon' estiver aberto.")
    elif a.action == "list":
        items = storage.load_schedules()
        if not items:
            print("Sem rotinas.")
        for i in items:
            state = "ativa" if i.get("enabled", True) else "pausada"
            print(f"{i['id']}  [{state}]  {i['name']}: {describe(i)}  fluxo={i.get('flow')}  ultima={i.get('last_run', '-')}")
    elif a.action == "remove":
        print("Rotina apagada." if storage.delete_schedule(a.id) else "Rotina não encontrada.")
    elif a.action == "run":
        from .pipeline import jobs
        job_id = run_schedule(a.id)
        if not job_id:
            print("Rotina não encontrada.")
            return 1
        print("A correr...")
        job = jobs.wait(job_id)
        print(f"Estado: {job['status']}  análise: {job.get('scan_id')}  {job.get('error') or ''}")
        return 0 if job["status"] == "concluida" else 1
    return 0


def cmd_history(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="footprint history", description="Análises guardadas.")
    p.add_argument("--delete", metavar="ID")
    a = p.parse_args(argv)
    if a.delete:
        print("Apagada." if storage.delete_result(a.delete) else "Não encontrada.")
        return 0
    rows = storage.list_results()
    if not rows:
        print("Sem análises guardadas.")
    for r in rows:
        print(f"{r['scan_id']}  exposição {r['score']:>3}/100  {r['findings']:>3} achados  {', '.join(r['targets'])}")
    return 0


def cmd_report(argv: list[str]) -> int:
    from .reports.builder import generate_reports
    p = argparse.ArgumentParser(prog="footprint report", description="Gera relatórios de uma análise guardada.")
    p.add_argument("id")
    p.add_argument("--formats", default="pdf", help="pdf,html,md,json")
    p.add_argument("--sections", help=",".join(REPORT_SECTIONS))
    p.add_argument("--nivel", choices=list(REPORT_LEVELS), default=None,
                   help="detalhado (equipa de TI) ou simplificado (direção e RH); por omissão o das definições")
    p.add_argument("-o", "--out-dir", default=".")
    a = p.parse_args(argv)
    result = storage.load_result(a.id)
    if not result:
        print("Análise não encontrada.")
        return 1
    settings = storage.load_settings()
    options = {**settings["report"], "formats": a.formats.split(",")}
    options["level"] = report_level(a.nivel or options.get("level"))
    if a.sections:
        options["sections"] = a.sections.split(",")
    for fmt, path in generate_reports(result, options, settings.get("organization", ""), Path(a.out_dir)).items():
        print(f"{fmt}: {path}")
    return 0


def cmd_flows(argv: list[str]) -> int:
    argparse.ArgumentParser(prog="footprint flows", description="Lista os fluxos de procura.").parse_args(argv)
    from .pipeline import all_flows
    default = storage.load_settings().get("default_flow")
    for key, f in all_flows().items():
        mark = " (predefinido)" if key == default else ""
        print(f"{key}{mark}: {f.get('label', key)}\n    módulos: {','.join(f['modules'])}  "
              f"profundidade={f.get('crawl_depth')} paginas={f.get('crawl_max_pages')}")
    print("\nModulos:")
    for key, desc in MODULES.items():
        print(f"  {key:<8} {desc}")
    return 0


def cmd_email(argv: list[str]) -> int:
    from .engine.email_analysis import analyze_email
    p = argparse.ArgumentParser(prog="footprint email", description="Analisa os cabeçalhos de um e-mail (.eml ou texto).")
    p.add_argument("file", help="ficheiro .eml ou de texto; '-' para ler do stdin")
    p.add_argument("--no-geo", action="store_true", help="não consultar o ipwho.is para geolocalizar o IP")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    raw = sys.stdin.buffer.read() if a.file == "-" else Path(a.file).read_bytes()
    r = asyncio.run(analyze_email(raw, geo=not a.no_geo))
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print(f"De: {r['from']['name']} <{r['from']['address']}>\nAssunto: {r['subject']}\nData: {r['date']}")
    print(f"Return-Path: {r['return_path'] or '-'}   Reply-To: {r['reply_to'] or '-'}")
    print(f"IP de origem: {r['origin_ip'] or '-'}   {r['geolocation'] or ''}")
    print(f"SPF: {r['spf'] or '-'}   DKIM: {r['dkim'] or '-'}   DMARC: {r['dmarc'] or '-'}   Software: {r['sending_software'] or '-'}")
    print("Percurso:")
    for i, h in enumerate(r["hops"], 1):
        print(f"  {i}. {h['from'] or '?'} -> {h['by'] or '?'}  {h['time'] or ''}  "
              f"{'+' + str(h['delay_seconds']) + ' s' if h['delay_seconds'] is not None else ''}")
    tr = r["tracking"]
    print(f"Tracking: {len(tr['pixels'])} pixels, {len(tr['redirect_links'])} links de redirecionamento, "
          f"servicos: {', '.join(tr['services']) or '-'}")
    for al in r["alerts"]:
        print(f"  [{al['severity'].upper()}] {al['text']}")
    return 0


def ports_parser() -> argparse.ArgumentParser:
    from .engine.port_scan import PORT_PRESETS, SCRIPT_LABELS, SCRIPT_SETS, SCAN_TYPES
    p = argparse.ArgumentParser(
        prog="footprint ports", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Análise de IP: varrimento de portas (nmap, com um scanner interno como alternativa).\n" + PORTS_NOTICE,
        epilog="""exemplos:
  footprint ports 192.0.2.10                     portas de serviços conhecidos, modo conservador (por omissão)
  footprint ports 192.0.2.10 --mode rajada        nmap básico e rápido (top 1000 portas)
  footprint ports 192.0.2.10 --preset todas -y    todas as portas, autorização já confirmada
  footprint ports --from-result 20260101-120000   usa os IPs encontrados nessa análise guardada
  footprint ports 192.0.2.10 --dry-run            só mostra o comando, não executa nada
  footprint ports 10.1.1.0/24 --scan-type ping    descoberta de hosts (nmap -sn -PE) numa rede ou intervalo
  footprint ports 10.1.1.15 --etapa3 --report     Etapa 3: SYN, versões, SO, traceroute, enumeração e vulnerabilidades
  footprint ports 10.1.1.15 --scan-type xmas      outras técnicas: null, fin, xmas, ack, idle (--zombie IP)
presets de portas: """ + ", ".join(PORT_PRESETS) + """
scripts: """ + "; ".join(f"{k} = {v}" for k, v in SCRIPT_LABELS.items()))
    p.add_argument("ips", nargs="*", help="IPs ou nomes a analisar")
    p.add_argument("--from-result", metavar="ID", help="usa os IPs de uma análise guardada (ver 'footprint history')")
    g = p.add_argument_group("portas e modo")
    g.add_argument("--mode", choices=["conservador", "rajada", "furtivo"], default="conservador",
                   help="conservador: portas conhecidas, sondas espaçadas, para não disparar alarmes (por omissão). "
                        "rajada: tudo de seguida, rápido, mais probabilidade de soar alarmes. "
                        "('furtivo' é o nome antigo de 'conservador'.)")
    g.add_argument("--preset", choices=list(PORT_PRESETS), help="conjunto de portas; por omissão depende do --mode")
    g.add_argument("--ports", dest="custom_ports", metavar="LISTA", help="lista própria, ex.: 22,80,8000-8100")
    g.add_argument("--protocol", choices=["tcp", "udp", "ambos"], default="tcp")
    g.add_argument("--scan-type", choices=list(SCAN_TYPES), default="auto",
                   help="; ".join(f"{k}: {v[1]}" for k, v in SCAN_TYPES.items()))
    g.add_argument("--zombie", metavar="IP", help="anfitrião zombie para --scan-type idle (nmap -sI)")
    g.add_argument("--timing", metavar="T0-T5", help="perfil de tempo do nmap; por omissão segue o --mode")
    g.add_argument("--scan-delay", type=int, metavar="MS", help="intervalo mínimo entre sondas")
    g.add_argument("--max-rate", type=int, metavar="N", help="pacotes por segundo no máximo (só com nmap)")
    g.add_argument("--host-timeout", type=int, metavar="S", help="desiste de um alvo depois de N segundos")
    g.add_argument("--sequential-ports", action="store_true", help="não misturar a ordem das portas")
    g.add_argument("--no-randomize-hosts", action="store_true")
    d = p.add_argument_group("deteção")
    d.add_argument("--no-service-version", action="store_true", help="não identificar a versão dos serviços")
    d.add_argument("--os-detection", action="store_true", help="tentar identificar o SO (precisa de admin/root)")
    d.add_argument("--traceroute", action="store_true", help="caminho de rede até ao alvo (precisa de admin/root)")
    d.add_argument("--scripts", choices=list(SCRIPT_SETS), default="vulners",
                   help="scripts NSE do nmap (ver a lista no fim); por omissão 'vulners' (CVE e exploits públicos "
                        "conhecidos para as versões detetadas, priorizados com EPSS/KEV/NVD)")
    d.add_argument("--etapa3", action="store_true",
                   help="atalho para a Etapa 3: portas de enumeração (TCP e UDP), SYN, versões, SO, traceroute e "
                        "scripts 'auditoria' (-sC, banners, enumeração, vulners e vuln seguros)")
    d.add_argument("--no-vuln-lookup", action="store_true",
                   help="não consultar EPSS/CISA KEV/NVD/cvedetails para priorizar os CVE do vulners")
    r = p.add_argument_group("simulação de rede para red/blue team (só com nmap e privilégios de administrador/root)")
    r.add_argument("--source-port", type=int, metavar="PORTA")
    r.add_argument("--spoof-mac", metavar="original|random|MAC", default="none")
    r.add_argument("--decoy", action="append", default=[], dest="decoys", metavar="IP|RND:N|ME", help="repetível")
    r.add_argument("--fragment", action="store_true")
    r.add_argument("--mtu", type=int, metavar="N")
    r.add_argument("--spoof-ip", metavar="IP",
                   help="IP de origem falsificado; não traz resultados reais, serve para testar o próprio IDS/IPS")
    r.add_argument("--interface", metavar="NOME", help="interface de rede para --spoof-ip/--spoof-mac")
    o = p.add_argument_group("alvos e segurança")
    o.add_argument("--exclude", action="append", default=[], metavar="IP", help="IPs a nunca analisar (repetível)")
    o.add_argument("--max-targets", type=int, default=5)
    o.add_argument("-y", "--yes", action="store_true", help="confirma a autorização sem perguntar (necessário em scripts)")
    o.add_argument("--dry-run", action="store_true", help="só mostra o comando que seria executado")
    o.add_argument("--json", action="store_true")
    o.add_argument("--no-color", action="store_true")
    o.add_argument("--report", nargs="?", const="pdf", metavar="FORMATOS",
                   help="gera o relatório da análise de IP (por omissão PDF; ex.: pdf,html,md)")
    o.add_argument("--out-dir", metavar="PASTA", help="pasta do relatório (por omissão a pasta de relatórios)")
    return p


def cmd_ports(argv: list[str]) -> int:
    from .config import PortScanOptions
    from .engine.port_scan import RISKY_PORTS, PortScanError, capabilities, preview_command
    from .pipeline import run_port_scan

    parser = ports_parser()
    a = parser.parse_args(argv)
    targets = list(a.ips)
    if a.from_result:
        res = storage.load_result(a.from_result)
        if not res:
            parser.error(f"análise '{a.from_result}' não encontrada.")
        for t in res.get("targets", []):
            targets += (t.get("http") or {}).get("server_ips") or []
            for recs in (t.get("dns") or {}).get("records", {}).values():
                targets += recs.get("A", []) + recs.get("AAAA", [])
        targets = list(dict.fromkeys(targets))
    if not targets:
        parser.print_help()
        return 2

    if a.mode == "conservador":
        a.mode = "furtivo"   # identificador interno
    preset = a.preset or ("top1000" if a.mode == "rajada" else "conhecidas")
    if a.etapa3:
        preset = a.preset or "enumeracao"
        a.protocol = "ambos" if a.protocol == "tcp" else a.protocol
        a.scan_type = "syn" if a.scan_type == "auto" else a.scan_type
        a.os_detection = a.traceroute = True
        a.scripts = "auditoria" if a.scripts == "vulners" else a.scripts
    if a.custom_ports:
        preset = "personalizado"
    options = PortScanOptions(
        enabled=True, mode=a.mode, preset=preset, custom_ports=a.custom_ports or "", protocol=a.protocol,
        scan_type=a.scan_type, timing_override=a.timing or "", scan_delay_ms=a.scan_delay or 0,
        max_rate=a.max_rate or 0, host_timeout=a.host_timeout or 0, randomize_hosts=not a.no_randomize_hosts,
        randomize_ports=not a.sequential_ports, service_version=not a.no_service_version,
        os_detection=a.os_detection, traceroute=a.traceroute, idle_zombie=a.zombie or "", scripts=a.scripts, vuln_lookup=not a.no_vuln_lookup, source_port=a.source_port or 0, spoof_mac=a.spoof_mac,
        decoys=a.decoys, fragment_packets=a.fragment, mtu=a.mtu or 0, spoof_ip=a.spoof_ip or "",
        interface=a.interface or "", exclude_ips=a.exclude, max_targets=a.max_targets)

    color = sys.stdout.isatty() and not a.no_color
    caps = capabilities()
    preview = preview_command(options, targets, caps["elevated"])
    print(c(PORTS_NOTICE, "dim", color))
    print("Comando: " + preview["command_text"])
    for w in preview["warnings"]:
        print(c("Aviso: " + w, "media", color))
    if not caps["nmap_installed"]:
        print(c("O nmap não está instalado nesta máquina; vai ser usado um scanner TCP interno, mais limitado "
                "(sem UDP, SYN, deteção de SO, MAC/IP falsificados, decoys nem fragmentação).", "media", color))
    if a.dry_run:
        return 0
    if not a.yes:
        try:
            resp = input(f"Confirma que tem autorização para analisar {', '.join(targets)}? [s/N] ").strip().lower()
        except EOFError:
            resp = ""
        if resp not in ("s", "sim", "y", "yes"):
            print("Cancelado: autorização não confirmada.")
            return 1

    try:
        record = asyncio.run(run_port_scan(
            targets, options, progress=lambda m: print(c("  " + m, "dim", color), file=sys.stderr)))
    except PortScanError as exc:
        print(c(f"Erro: {exc}", "alta", color), file=sys.stderr)
        return 1
    result = record["result"]
    if a.json:
        print(json.dumps(record, ensure_ascii=False, indent=2))
        return 0

    print(f"\nMotor: {result['engine']}  ·  alvos: {', '.join(result['targets'][:20])}"
          + (f" e mais {len(result['targets']) - 20}" if len(result["targets"]) > 20 else ""))
    if result.get("discovery"):
        up = result["discovery"]["hosts_up"]
        print(c(f"\nDescoberta de hosts: {len(up)} ativo(s) em {result['discovery']['addresses']} endereços", "bold", color))
        for h in result["hosts"]:
            if h.get("status") == "up":
                extra = " ".join(x for x in (h.get("mac"), f"({h['vendor']})" if h.get("vendor") else "",
                                             ", ".join(h.get("hostnames", []))) if x)
                print(f"  {h['ip']:<16} {extra}")
    for h in ([] if result.get("discovery") else result["hosts"]):
        open_ports = sorted((p for p in h["ports"] if p["state"] == "open"), key=lambda x: x["port"])
        print(f"\n{h['ip']}  ({h['status']}){'  MAC ' + h['mac'] if h.get('mac') else ''}")
        if not open_ports:
            print(c("  Nenhuma porta aberta nas portas testadas.", "baixa", color))
        for pr in open_ports:
            extra = " ".join(x for x in (pr.get("product"), pr.get("version")) if x)
            risky = pr["port"] in RISKY_PORTS
            print(c(f"  {pr['port']:>6}/{pr['protocol']:<3} {pr.get('service') or '?':<18} {extra}",
                   "media" if risky else "baixa", color))
        for g in h.get("os_guesses", []):
            print(f"  SO provável: {g['name']} ({g['accuracy']}%)")
    enum = result.get("enumeration") or {}
    for host in enum.get("hosts", []):
        if host.get("identity"):
            print(c(f"\nEnumeração de {host['ip']}: " + "; ".join(f"{k}: {v}" for k, v in host["identity"].items()),
                    "bold", color))
        print(c("  Protocolos enumerados: " + ", ".join(host["sections"]), "dim", color))
    if enum.get("findings"):
        print(c("\nAchados da enumeração e vulnerabilidades confirmadas (nmap NSE):", "bold", color))
        for f in enum["findings"]:
            print(c(f"  [{SEV_UP.get(f['severity'], f['severity'])}] {f['ip']}:{f['port']} {f['text']}", f["severity"], color))
    vr = result.get("vulns") or {}
    if vr.get("vulns") or vr.get("exploit_services"):
        print(f"\nVulnerabilidades (CVE) por prioridade — {len(vr.get('vulns', []))} candidatas:")
        for v in vr.get("vulns", [])[:25]:
            epss = f"EPSS {v['epss']['epss']:.1%}" if v.get("epss") else "EPSS -"
            cvss = "-" if v.get("cvss") is None else f"{v['cvss']:g}"
            flags = " ".join(x for x in ("KEV" if v.get("kev") else "", "EXPLOIT" if v.get("exploit_public") else "") if x)
            print(c(f"  {v['priority_label'].split(' ')[0]}  {v['cve']:<16} CVSS {cvss:<4} {epss:<10} {v['ease']:<9} "
                    f"{flags}  {', '.join(v['affected'][:2])}", v["severity"], color))
            print(c(f"        {v['links']['nvd']}  ·  {v['links']['cvedetails']}", "dim", color))
            for u in (v.get("patch_refs") or [])[:2]:
                print(c(f"        correção: {u}", "dim", color))
            for u in (v.get("exploit_refs") or [])[:2]:
                print(c(f"        exploit/PoC: {u}", "dim", color))
        for svc in vr.get("exploit_services", []):
            print(c(f"  {svc['ip']}:{svc['port']} {svc['product']}: {svc['exploits_total']} exploits públicos, ex.: "
                    f"{svc['exploits'][0]['url']}", "alta", color))
        if vr.get("note"):
            print(c("  " + vr["note"], "dim", color))
    if result.get("diff"):
        print("\nDesde o último varrimento a estes mesmos IPs:")
        for n in result["diff"]:
            print(c("  - " + n, "media" if "ficou aberta" in n else "dim", color))
    if result.get("warnings"):
        print("\nAvisos:")
        for w in result["warnings"]:
            print(c("  - " + w, "media", color))
    print(f"\nGuardado como {record['id']} (histórico próprio de varrimentos de portas).")
    for f in result.get("output_files", []):
        print(c(f"Output: {f}", "dim", color))
    if a.report:
        from .pipeline import ip_report
        for fmt, path in ip_report(record, [x.strip() for x in a.report.split(",") if x.strip()], a.out_dir).items():
            print(f"Relatório {fmt.upper()}: {path}")
    return 0


def cmd_import_vulns(argv: list[str]) -> int:
    from .engine.port_scan import PortScanError
    from .engine.scanner_import import ImportErrorFormat
    from .pipeline import import_vuln_report, ip_report
    p = argparse.ArgumentParser(prog="footprint import-vulns",
                                description="Importa um relatório do Nessus (.nessus) ou do OpenVAS/GVM (XML) para a "
                                            "análise de IP, junta-o (opcional) ao varrimento do nmap da mesma máquina e "
                                            "prioriza os CVE (CVSS, EPSS, CISA KEV).")
    p.add_argument("files", nargs="+", metavar="FICHEIRO")
    p.add_argument("--into", metavar="ID", help="análise de IP onde juntar (ver o ID no fim de 'footprint ports')")
    p.add_argument("--include-info", action="store_true", help="incluir os achados informativos (severidade 0/Log)")
    p.add_argument("--no-vuln-lookup", action="store_true", help="não consultar EPSS/KEV/NVD")
    p.add_argument("--report", nargs="?", const="pdf", metavar="FORMATOS", help="gera também o relatório (pdf,html,md)")
    p.add_argument("--out-dir", metavar="PASTA")
    a = p.parse_args(argv)
    into = a.into
    record = None
    for f in a.files:
        try:
            record = asyncio.run(import_vuln_report(f, into, not a.no_vuln_lookup, a.include_info,
                                                    progress=lambda m: print("  " + m, file=sys.stderr)))
        except (ImportErrorFormat, PortScanError) as exc:
            print(f"Erro em {f}: {exc}", file=sys.stderr)
            return 1
        into = record["id"]
        imp = record["result"]["imports"][-1]
        print(f"{f}: {imp['format']} com {len(imp['items'])} achado(s) -> análise de IP {record['id']}")
    if record and a.report:
        for fmt, path in ip_report(record, [x.strip() for x in a.report.split(",") if x.strip()], a.out_dir).items():
            print(f"Relatório {fmt.upper()}: {path}")
    return 0


def cmd_ip_report(argv: list[str]) -> int:
    from .pipeline import ip_report
    p = argparse.ArgumentParser(prog="footprint ip-report", description="Relatório de uma análise de IP guardada "
                                "(Etapa 3: descoberta, scanning, enumeração, vulnerabilidades e mitigação).")
    p.add_argument("id", nargs="?", help="ID da análise de IP (sem ID, lista as guardadas)")
    p.add_argument("--formats", default="pdf", help="pdf,html,md,json")
    p.add_argument("--out-dir", metavar="PASTA")
    a = p.parse_args(argv)
    if not a.id:
        for r in storage.list_portscans()[:30]:
            print(f"{r.get('id')}  {r.get('started_at', '')}  {', '.join(r.get('targets', [])[:6])}")
        return 0
    record = storage.load_portscan(a.id)
    if not record:
        print(f"Análise de IP '{a.id}' não encontrada.", file=sys.stderr)
        return 1
    for fmt, path in ip_report(record, [x.strip() for x in a.formats.split(",") if x.strip()], a.out_dir).items():
        print(f"Relatório {fmt.upper()}: {path}")
    return 0


def cmd_lab(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="footprint lab", description="Arranca o site de laboratório local.")
    p.add_argument("--port", type=int, default=8099)
    a = p.parse_args(argv)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lab"))
    import lab_server
    print(f"Site de laboratório em http://127.0.0.1:{a.port}  (Ctrl+C para parar)")
    try:
        lab_server.serve(a.port).serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in COMMANDS:
        return globals()[f"cmd_{argv[0].replace('-', '_')}"](argv[1:])
    return cmd_scan(argv)


if __name__ == "__main__":
    sys.exit(main())
