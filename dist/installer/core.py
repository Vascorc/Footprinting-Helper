"""Lógica do instalador do Footprinting Helper.

Só usa a biblioteca padrão, porque corre antes de existir qualquer dependência instalada.
É usada pelo instalador gráfico (setup.pyw) e pelo modo de texto (setup.pyw --cli).
"""
from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

DIST = Path(__file__).resolve().parent.parent         # a pasta dist/ (instalar, desinstalar, linha de comandos)
APP = DIST.parent / "app"                             # o projeto Python (pyproject.toml, footprint/, tests/)
IS_WIN = os.name == "nt"
IS_MAC = sys.platform == "darwin"
MIN_PYTHON = (3, 10)
VENV = APP / ".venv"
ASSETS = APP / "footprint" / "assets"
ICON_ICO = ASSETS / "app.ico"
ICON_PNG = ASSETS / "logo-512.png"
LAUNCHERS = ("install.sh", "uninstall.sh", "footprint.sh")
# Verifica se as bibliotecas já instaladas no ambiente estão inteiras: cada pacote tem o seu RECORD e os
# principais importam-se. Sai com erro (e o instalador recria o ambiente) se algum estiver danificado.
VENV_PROBE = """
import importlib, importlib.metadata as md, sys
names = set()
for d in md.distributions():
    name = (d.metadata.get("Name") or "?").lower()
    if d.files is None:
        sys.exit("pacote sem RECORD: " + name)
    names.add(name)
for dist, module in (("httpx", "httpx"), ("beautifulsoup4", "bs4"), ("dnspython", "dns.asyncresolver"),
                     ("reportlab", "reportlab"), ("fastapi", "fastapi"), ("pyside6-essentials", "PySide6.QtCore"),
                     ("truststore", "truststore")):
    if dist in names:
        try:
            importlib.import_module(module)
        except Exception as exc:
            sys.exit(f"{dist} danificado: {exc}")
"""
PACKAGES_EXPECTED = 34         # nº aproximado de "Collecting" numa instalação limpa
CANCEL = threading.Event()

Emit = Callable[[dict[str, Any]], None]


class InstallError(Exception):
    """Falha com uma mensagem que se pode mostrar ao utilizador."""

    def __init__(self, message: str, details: str = "") -> None:
        super().__init__(message)
        self.details = details


@dataclass
class Options:
    desktop_shortcut: bool = True
    menu_shortcut: bool = True
    js_support: bool = False
    install_nmap: bool = True
    run_tests: bool = True


@dataclass
class Stage:
    key: str
    label: str
    weight: float


@dataclass
class Result:
    warnings: list[str] = field(default_factory=list)
    shortcuts: list[str] = field(default_factory=list)
    tests: str = ""


def plan(opts: Options) -> list[Stage]:
    stages = [Stage("python", "Verificar o Python", 2), Stage("venv", "Criar o ambiente isolado", 8),
              Stage("pip", "Atualizar o instalador de pacotes", 6), Stage("deps", "Instalar as bibliotecas", 54),
              Stage("app", "Instalar o Footprinting Helper", 8)]
    if opts.js_support:
        stages.append(Stage("js", "Suporte para JavaScript (Chromium)", 30))
    if opts.install_nmap:
        stages.append(Stage("nmap", "Verificar o nmap (análise de IP)", 10))
    stages.append(Stage("shortcuts", "Criar atalhos", 4))
    stages.append(Stage("verify", "Verificar a instalação", 14 if opts.run_tests else 6))
    return stages


# --------------------------------------------------------------------------- caminhos
def venv_python(gui: bool = False) -> Path:
    if IS_WIN:
        return VENV / "Scripts" / ("pythonw.exe" if gui else "python.exe")
    return VENV / "bin" / "python"


def base_python() -> str:
    """O interpretador que corre o instalador, sempre na versão com consola.

    Com pythonw (sem consola) os processos filhos têm de ser lançados sem janela; para isso é
    preciso o python.exe e a flag CREATE_NO_WINDOW (ver Runner).
    """
    exe = Path(sys.executable)
    if IS_WIN and exe.name.lower() == "pythonw.exe" and exe.with_name("python.exe").exists():
        return str(exe.with_name("python.exe"))
    return str(exe)


# --------------------------------------------------------------------------- texto
def pip_status(line: str) -> str | None:
    """Traduz uma linha do pip para uma frase curta."""
    m = re.match(r"Collecting ([A-Za-z0-9_.\-]+)", line)
    if m:
        return f"A obter {m.group(1)}"
    m = re.match(r"Downloading (\S+?)(?:-\d\S*)?\.(?:whl|tar\.gz)(?: \(([\d.]+ \w+)\))?", line)
    if m:
        return f"A descarregar {m.group(1)}" + (f" ({m.group(2)})" if m.group(2) else "")
    if line.startswith("Installing collected packages"):
        return "A instalar os pacotes…"
    if line.startswith("Successfully installed"):
        return "Bibliotecas instaladas"
    if line.startswith("Building editable") or line.startswith("Preparing editable"):
        return "A preparar o Footprinting Helper…"
    return None


def friendly_error(tail: list[str], what: str) -> str:
    text = "\n".join(tail).lower()
    if "ensurepip" in text or "python3-venv" in text or "no module named venv" in text:
        return ("Falta o módulo venv do Python. Em Debian/Ubuntu instale-o com: sudo apt install python3-venv")
    if any(s in text for s in ("could not find a version", "connection", "getaddrinfo", "temporary failure", "timed out",
                               "name or service not known", "proxyerror", "ssl")):
        return f"{what} falhou: não foi possível descarregar pacotes. Verifique a ligação à Internet e tente outra vez."
    if "no space left" in text or "not enough space" in text:
        return f"{what} falhou: o disco está cheio."
    if "permission denied" in text or "access is denied" in text:
        return f"{what} falhou: sem permissão para escrever nesta pasta. Mova o Footprinting Helper para uma pasta sua."
    return f"{what} falhou. Veja os detalhes para saber porquê."


# --------------------------------------------------------------------------- execução
class Runner:
    """Corre comandos sem abrir janelas de consola e devolve as linhas à medida que saem."""

    def __init__(self) -> None:
        self.proc: subprocess.Popen | None = None

    def run(self, cmd: list[str], on_line: Callable[[str], None], env_extra: dict[str, str] | None = None) -> tuple[int, list[str]]:
        env = dict(os.environ, PIP_DISABLE_PIP_VERSION_CHECK="1", PYTHONUTF8="1", PYTHONIOENCODING="utf-8",
                   PIP_NO_INPUT="1", QT_QPA_PLATFORM=os.environ.get("QT_QPA_PLATFORM", "offscreen"))
        env.update(env_extra or {})
        flags = subprocess.CREATE_NO_WINDOW if IS_WIN else 0
        self.proc = subprocess.Popen(cmd, cwd=APP, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, encoding="utf-8", errors="replace", env=env, creationflags=flags)
        tail: deque[str] = deque(maxlen=30)
        assert self.proc.stdout is not None
        for raw in self.proc.stdout:
            line = raw.rstrip()
            if not line:
                continue
            tail.append(line)
            on_line(line)
            if CANCEL.is_set():
                self.proc.terminate()
                break
        code = self.proc.wait()
        if CANCEL.is_set():
            raise InstallError("Instalação cancelada.")
        return code, list(tail)


# --------------------------------------------------------------------------- atalhos
def powershell_encoded(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def windows_shortcut_script(target: str, workdir: str, icon: str, desktop: bool, menu: bool) -> str:
    q = lambda s: "'" + s.replace("'", "''") + "'"       # aspas simples do PowerShell
    lines = ["$ErrorActionPreference = 'Stop'", "$sh = New-Object -ComObject WScript.Shell", "$made = @()",
             "function Make($path) {",
             "  $s = $sh.CreateShortcut($path)",
             f"  $s.TargetPath = {q(target)}", "  $s.Arguments = '-m footprint gui'",
             f"  $s.WorkingDirectory = {q(workdir)}", f"  $s.IconLocation = {q(icon)}",
             "  $s.Description = 'Footprinting Helper: footprinting defensivo'", "  $s.Save()", "  $script:made += $path", "}"]
    if desktop:
        lines.append("Make (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Footprinting Helper.lnk')")
    if menu:
        lines.append("Make (Join-Path ([Environment]::GetFolderPath('Programs')) 'Footprinting Helper.lnk')")
    lines.append("$made | ForEach-Object { Write-Output $_ }")
    return "\n".join(lines)


def desktop_entry_text(python: str, workdir: str, icon: str) -> str:
    return ("[Desktop Entry]\nType=Application\nName=Footprinting Helper\nComment=Footprinting defensivo\n"
            f"Exec=\"{python}\" -m footprint gui\nPath={workdir}\nIcon={icon}\nTerminal=false\n"
            "Categories=Network;Security;\nStartupWMClass=footprint\n")


def make_shortcuts(opts: Options, runner: Runner, log: Callable[[str], None]) -> list[str]:
    made: list[str] = []
    if not (opts.desktop_shortcut or opts.menu_shortcut):
        return made
    if IS_WIN:
        script = windows_shortcut_script(str(venv_python(gui=True)), str(APP), str(ICON_ICO), opts.desktop_shortcut, opts.menu_shortcut)
        cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", powershell_encoded(script)]
        out: list[str] = []
        code, tail = runner.run(cmd, lambda l: (out.append(l), log(l)))
        if code != 0:
            raise InstallError("Não foi possível criar os atalhos.", "\n".join(tail))
        made = [l for l in out if l.lower().endswith(".lnk")]
    elif IS_MAC:
        app = Path.home() / "Applications" / "Footprinting Helper.app"
        (app / "Contents" / "MacOS").mkdir(parents=True, exist_ok=True)
        (app / "Contents" / "Resources").mkdir(parents=True, exist_ok=True)
        launcher = app / "Contents" / "MacOS" / "footprint"
        launcher.write_text(f'#!/bin/bash\ncd "{APP}"\nexec "{venv_python()}" -m footprint gui\n', encoding="utf-8")
        launcher.chmod(0o755)
        icon_name = ""
        code, _ = runner.run([str(venv_python()), "-c",
                              f"from PIL import Image; Image.open(r'{ICON_PNG}').save(r'{app / 'Contents' / 'Resources' / 'footprint.icns'}')"], log)
        if code == 0:
            icon_name = "footprint"
        (app / "Contents" / "Info.plist").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>'
            '<key>CFBundleName</key><string>Footprinting Helper</string><key>CFBundleExecutable</key><string>footprint</string>'
            '<key>CFBundleIdentifier</key><string>pt.footprint.defensivo</string>'
            f'<key>CFBundleIconFile</key><string>{icon_name}</string><key>CFBundlePackageType</key><string>APPL</string>'
            '</dict></plist>\n', encoding="utf-8")
        made.append(str(app))
    else:
        text = desktop_entry_text(str(venv_python()), str(APP), str(ICON_PNG))
        targets = []
        if opts.menu_shortcut:
            targets.append(Path.home() / ".local" / "share" / "applications" / "footprint.desktop")
        desktop = Path.home() / "Desktop"
        if opts.desktop_shortcut and desktop.is_dir():
            targets.append(desktop / "Footprinting Helper.desktop")
        for t in targets:
            t.parent.mkdir(parents=True, exist_ok=True)
            t.write_text(text, encoding="utf-8")
            t.chmod(0o755)
            made.append(str(t))
    for m in made:
        log(f"Atalho criado: {m}")
    return made


# --------------------------------------------------------------------------- nmap (análise de IP)
def _nmap_installed() -> bool:
    """Deteção autónoma (o instalador corre antes de haver qualquer dependência instalada)."""
    if shutil.which("nmap"):
        return True
    if IS_WIN:
        return any(Path(c).exists() for c in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"))
    return False


def install_nmap(runner: Runner, log: Callable[[str], None]) -> str | None:
    """Tenta instalar o nmap (opcional: o varrimento de portas funciona sem ele, com um scanner interno mais
    limitado). Nunca levanta InstallError: uma falha aqui fica só como aviso no fim da instalação."""
    if _nmap_installed():
        log("nmap já está instalado.")
        return None
    if IS_WIN:
        # Não existe pacote "Npcap" no winget (verificado: só "Insecure.Nmap" existe); o instalador oficial do
        # nmap já traz o Npcap embutido e instala-o em modo silencioso, por isso basta este pacote.
        if not shutil.which("winget"):
            return ("O nmap não foi instalado automaticamente (sem o winget nesta máquina). Instale-o de "
                    "https://nmap.org/download.html (inclui o Npcap) para poder usar o varrimento de portas "
                    "(funciona sem ele, com um scanner interno mais limitado).")
        log("A instalar o nmap com o winget (inclui o Npcap)…")
        code, tail = runner.run(["winget", "install", "--id", "Insecure.Nmap", "-e", "--silent",
                                 "--accept-package-agreements", "--accept-source-agreements"], log)
        if _nmap_installed():
            return None
        if code != 0:
            return ("Não foi possível instalar o nmap com o winget (veja os detalhes). Instale-o de "
                    "https://nmap.org/download.html para usar o varrimento de portas.")
        return ("O winget terminou sem erro mas o nmap não ficou acessível. Pode ser preciso reiniciar a sessão, "
                "ou instalá-lo de https://nmap.org/download.html. Se o varrimento de portas não conseguir usar "
                "SYN/deteção de SO/MAC-IP falsificados, instale também o Npcap em https://npcap.com/#download.")
    if IS_MAC:
        if not shutil.which("brew"):
            return ("O nmap não foi instalado automaticamente (sem o Homebrew nesta máquina). Instale-o com "
                    "'brew install nmap' (ver https://brew.sh) para usar o varrimento de portas.")
        log("A instalar o nmap com o Homebrew…")
        code, tail = runner.run(["brew", "install", "nmap"], log)
        return None if code == 0 or _nmap_installed() else "Não foi possível instalar o nmap com o Homebrew (veja os detalhes)."
    # Linux: só funciona sem pedir a password se já se correr como root (ex.: dentro de um contentor); senão
    # dizemos ao utilizador o comando exato a correr, porque não há forma de pedir a password sem um terminal.
    managers = (("apt-get", ["apt-get", "install", "-y", "nmap"], "sudo apt install nmap"),
                ("dnf", ["dnf", "install", "-y", "nmap"], "sudo dnf install nmap"),
                ("yum", ["yum", "install", "-y", "nmap"], "sudo yum install nmap"),
                ("pacman", ["pacman", "-S", "--noconfirm", "nmap"], "sudo pacman -S nmap"),
                ("zypper", ["zypper", "install", "-y", "nmap"], "sudo zypper install nmap"))
    for binname, cmd, hint in managers:
        if shutil.which(binname):
            log(f"A tentar instalar o nmap com {binname}…")
            code, tail = runner.run(cmd, log)
            if code == 0 or _nmap_installed():
                return None
            return (f"Não foi possível instalar o nmap automaticamente (precisa de privilégios de root). Corra "
                    f"'{hint}' num terminal para usar o varrimento de portas; sem ele funciona com um scanner "
                    "interno mais limitado.")
    return ("O nmap não está instalado e não foi possível detetar o gestor de pacotes. Instale-o com o gestor da "
            "sua distribuição (ex.: 'sudo apt install nmap') para usar o varrimento de portas.")


# --------------------------------------------------------------------------- instalação
def install(opts: Options, emit: Emit) -> Result:
    """Faz a instalação inteira. Levanta InstallError se algo falhar."""
    stages = plan(opts)
    total = sum(s.weight for s in stages)
    offsets, acc = {}, 0.0
    for s in stages:
        offsets[s.key] = acc / total
        acc += s.weight
    index = {s.key: i for i, s in enumerate(stages)}
    span = {s.key: s.weight / total for s in stages}
    result = Result()
    runner = Runner()
    py = venv_python()

    def start(key: str) -> None:
        emit({"stage": index[key], "progress": offsets[key], "status": stages[index[key]].label + "…"})

    def part(key: str, fraction: float, status: str | None = None) -> None:
        ev: dict[str, Any] = {"progress": offsets[key] + span[key] * min(max(fraction, 0.0), 1.0)}
        if status:
            ev["status"] = status
        emit(ev)

    log = lambda line: emit({"log": line})

    def checked(cmd: list[str], key: str, what: str, on_line: Callable[[str], None] | None = None) -> None:
        def handle(line: str) -> None:
            log(line)
            if on_line:
                on_line(line)
        code, tail = runner.run(cmd, handle)
        if code != 0:
            raise InstallError(friendly_error(tail, what), "\n".join(tail))

    # 1. Python
    start("python")
    if sys.version_info < MIN_PYTHON:
        raise InstallError(f"É preciso o Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} ou superior; tem o {sys.version.split()[0]}.")
    log(f"Python {sys.version.split()[0]} em {sys.executable}")
    log(f"Pasta da aplicação: {APP}")
    part("python", 1)

    # 2. ambiente virtual
    start("venv")
    healthy = False
    if py.exists():
        code, _ = runner.run([str(py), "--version"], log)
        healthy = code == 0
        if healthy:
            # Um ambiente pode arrancar o Python e ter as bibliotecas danificadas (pastas vazias, sem RECORD),
            # e aí o pip falha ao reinstalar. Nesse caso recria-se o ambiente do zero.
            code, tail = runner.run([str(py), "-c", VENV_PROBE], log)
            if code != 0:
                healthy = False
                log("O ambiente isolado está danificado (" + (tail[-1] if tail else "?") + "); a recriar do zero.")
    if healthy:
        log("O ambiente isolado já existe; a reutilizar.")
    else:
        checked([base_python(), "-m", "venv", "--clear", str(VENV)], "venv", "A criação do ambiente isolado")
    part("venv", 1)

    # 3. pip
    start("pip")
    code, tail = runner.run([str(py), "-m", "pip", "install", "--upgrade", "pip"], log)
    if code != 0:
        result.warnings.append("Não foi possível atualizar o pip; segui com a versão existente.")
    part("pip", 1)

    # 4. dependências
    start("deps")
    seen = [0]

    def on_pip(line: str) -> None:
        status = pip_status(line)
        if line.startswith("Collecting"):
            seen[0] += 1
        if status:
            part("deps", min(0.92, seen[0] / PACKAGES_EXPECTED), status)

    # As dependências vêm só do pyproject.toml (uma única lista). Primeiro instalam-se as bibliotecas…
    checked([str(py), "-m", "pip", "install", "--progress-bar", "off", "-e", "."], "deps",
            "A instalação das bibliotecas", on_pip)
    part("deps", 1)

    # 5. …e confirma-se que o próprio Footprinting Helper ficou registado (modo editável: ligado a esta pasta).
    start("app")
    checked([str(py), "-m", "pip", "show", "footprint-defensivo"], "app", "O registo do Footprinting Helper",
            lambda l: part("app", 0.6))
    part("app", 1)

    # 5b. opcional: Chromium para renderizar JavaScript
    if opts.js_support:
        start("js")
        checked([str(py), "-m", "pip", "install", "--progress-bar", "off", "playwright"], "js", "A instalação do Playwright")
        part("js", 0.25, "A descarregar o Chromium (cerca de 150 MB)…")

        def on_chromium(line: str) -> None:
            m = re.search(r"(\d{1,3})%", line)
            if m:
                part("js", 0.25 + 0.75 * int(m.group(1)) / 100, f"A descarregar o Chromium… {m.group(1)}%")

        code, tail = runner.run([str(py), "-m", "playwright", "install", "chromium"], lambda l: (log(l), on_chromium(l)))
        if code != 0:
            result.warnings.append("Não foi possível instalar o Chromium; o crawler funciona, mas sem renderizar JavaScript.")
        part("js", 1)

    # 5c. opcional: nmap, para o varrimento de portas (módulo "Análise de IP"); nunca é fatal
    if opts.install_nmap:
        start("nmap")
        try:
            warning = install_nmap(runner, log)
            if warning:
                result.warnings.append(warning)
        except Exception as exc:
            result.warnings.append(f"Não foi possível verificar/instalar o nmap: {exc}")
        part("nmap", 1)

    # 6. atalhos
    start("shortcuts")
    if not IS_WIN:
        for name in LAUNCHERS:
            f = DIST / name
            if f.exists():
                f.chmod(0o755)
    try:
        result.shortcuts = make_shortcuts(opts, runner, log)
    except InstallError as exc:
        if str(exc) == "Instalação cancelada.":
            raise
        result.warnings.append(str(exc))
    part("shortcuts", 1)

    # 7. verificação
    start("verify")
    code, tail = runner.run([str(py), "-c", "import footprint, httpx, bs4, lxml, dns.resolver, apscheduler, reportlab, pypdf, fastapi"], log)
    if code != 0:
        raise InstallError("A instalação terminou mas faltam bibliotecas. Veja os detalhes.", "\n".join(tail))
    part("verify", 0.3, "A verificar a interface…")
    code, tail = runner.run([str(py), "-c", "import PySide6.QtWidgets"], log)
    if code != 0:
        hint = (" Em Linux instale: sudo apt install libegl1 libxkbcommon-x11-0 libxcb-cursor0 libfontconfig1."
                if sys.platform.startswith("linux") else "")
        result.warnings.append("A janela da aplicação não arrancou nesta máquina." + hint + " A linha de comandos funciona na mesma.")
    if opts.run_tests and (APP / "tests").is_dir():
        part("verify", 0.5, "A correr os testes de validação…")
        code, tail = runner.run([str(py), "-m", "unittest", "discover", "-s", "tests"], log)
        summary = next((l for l in reversed(tail) if l.startswith("Ran ")), "")
        result.tests = f"{summary}: {'OK' if code == 0 else 'com falhas'}" if summary else ""
        if code != 0:
            result.warnings.append("Alguns testes de validação falharam. A aplicação ficou instalada; veja os detalhes.")
    part("verify", 1, "Instalação concluída")
    emit({"progress": 1.0})
    return result


# --------------------------------------------------------------------------- desinstalação
def _rmtree(path: Path) -> None:
    def onerror(func, p, exc):  # ficheiros só de leitura (Windows)
        os.chmod(p, 0o700)
        func(p)
    shutil.rmtree(path, onerror=onerror)


def windows_unshortcut_script(target: str) -> str:
    q = "'" + target.replace("'", "''") + "'"
    return "\n".join([
        "$sh = New-Object -ComObject WScript.Shell",
        "foreach ($d in @('Desktop','Programs')) { foreach ($n in @('Footprinting Helper.lnk','Footprint.lnk')) {",
        "  $p = Join-Path ([Environment]::GetFolderPath($d)) $n",
        "  if (Test-Path $p) {",
        f"    if ($sh.CreateShortcut($p).TargetPath -eq {q}) {{ Remove-Item -LiteralPath $p -Force; Write-Output $p }}",
        "  }", "} }"])


DATA_ITEMS = ("settings.json", "results", "reports", "portscans", "ui", "footprint.lock")   # o que a aplicação grava em dados


def data_paths() -> list[Path]:
    """Tudo o que a aplicação guarda do utilizador: definições (incluindo a palavra-passe SMTP),
    resultados, relatórios e rotinas. Normalmente é a pasta app/data inteira."""
    paths = [APP / "data"]
    custom = os.environ.get("FOOTPRINT_DATA")        # pasta de dados escolhida pelo utilizador
    if custom and Path(custom).resolve() != (APP / "data").resolve():
        base = Path(custom)
        paths += [base / name for name in DATA_ITEMS]      # só o que é da aplicação, nunca a pasta toda
    return paths


def _running_pids_under(root: Path) -> list[int]:
    """PIDs cujo executável está dentro de `root` — normalmente o próprio Footprinting Helper (ou um terminal
    com o ambiente isolado ativo) ainda aberto, a causa mais comum de "Acesso negado" ao desinstalar."""
    if not IS_WIN:
        return []
    try:
        q = lambda s: "'" + s.replace("'", "''") + "'"
        script = ("Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and "
                  f"$_.ExecutablePath.ToLower().StartsWith({q(str(root).lower())}) }} | "
                  "Select-Object -ExpandProperty ProcessId")
        out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                             "-EncodedCommand", powershell_encoded(script)], capture_output=True, text=True,
                             creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.DEVNULL, timeout=15)
        return [int(line) for line in out.stdout.split() if line.strip().isdigit()]
    except Exception:
        return []


def _kill_pids(pids: list[int], log: Callable[[str], None]) -> None:
    for pid in pids:
        try:
            if IS_WIN:
                subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, text=True,
                               creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.DEVNULL, timeout=10)
            else:
                os.kill(pid, 9)
            log(f"Fechado o processo {pid} (ainda tinha ficheiros do ambiente isolado abertos).")
        except Exception as exc:
            log(f"Não consegui fechar o processo {pid}: {exc}")


def uninstall(remove_data: bool = True, log: Callable[[str], None] = lambda _l: None) -> tuple[list[str], list[str]]:
    """Remove o ambiente isolado, os atalhos e, por omissão, todos os dados do utilizador.

    Devolve (removido, avisos). Nunca apaga o código da aplicação. Depois de apagar, confirma que
    nada ficou: se algo ficar (ficheiro em uso), devolve um aviso em vez de fingir que correu bem.
    """
    removed: list[str] = []
    warnings: list[str] = []

    def drop(path: Path, kill_root: Path | None = None) -> None:
        for attempt in range(3):
            try:
                if path.is_dir() and not path.is_symlink():
                    _rmtree(path)
                elif path.exists() or path.is_symlink():
                    path.unlink()
                else:
                    return
                removed.append(str(path))
                log(f"Removido: {path}")
                return
            except OSError as exc:
                if attempt < 2 and kill_root is not None:
                    pids = _running_pids_under(kill_root)
                    if pids:
                        log(f"{path} está em uso; a fechar {len(pids)} processo(s) do Footprinting Helper…")
                        _kill_pids(pids, log)
                        time.sleep(1.0)
                        continue
                warnings.append(f"Não consegui remover {path}: {exc}. Feche o Footprinting Helper — verifique "
                                "também o ícone na bandeja do sistema, junto ao relógio, pois a aplicação pode "
                                "continuar lá a correr mesmo depois de fechar a janela — e tente desinstalar outra vez.")
                return

    # atalhos (só os que apontam para esta instalação)
    try:
        if IS_WIN:
            script = windows_unshortcut_script(str(venv_python(gui=True)))
            out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                                  "-EncodedCommand", powershell_encoded(script)], capture_output=True, text=True,
                                 creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.DEVNULL)
            for line in out.stdout.splitlines():
                if line.strip():
                    removed.append(line.strip())
                    log(f"Removido: {line.strip()}")
        elif IS_MAC:
            for name in ("Footprinting Helper.app", "Footprint.app"):
                app = Path.home() / "Applications" / name
                launcher = app / "Contents" / "MacOS" / "footprint"
                if launcher.exists() and str(APP) in launcher.read_text(encoding="utf-8", errors="ignore"):
                    drop(app)
        else:
            for f in (Path.home() / ".local" / "share" / "applications" / "footprint.desktop",
                      Path.home() / "Desktop" / "Footprinting Helper.desktop",
                      Path.home() / "Desktop" / "Footprint.desktop"):
                if f.exists() and str(APP) in f.read_text(encoding="utf-8", errors="ignore"):
                    drop(f)
    except Exception as exc:
        warnings.append(f"Não consegui remover os atalhos: {exc}")

    drop(VENV, kill_root=VENV)
    for egg in APP.glob("*.egg-info"):
        drop(egg)
    if remove_data:
        for path in data_paths():
            drop(path)
        left = [str(p) for p in data_paths() if p.exists()]
        for path in left:
            if not any(path in w for w in warnings):
                warnings.append(f"Os dados em {path} não foram todos apagados.")
    return removed, warnings


def launch_app() -> None:
    """Abre a aplicação já instalada, sem consola."""
    if IS_WIN:
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen([str(venv_python(gui=True)), "-m", "footprint", "gui"], cwd=APP, creationflags=flags,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.Popen([str(venv_python()), "-m", "footprint", "gui"], cwd=APP, start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_cli(opts: Options) -> int:
    """Instalação em texto, para servidores sem ecrã."""
    def emit(ev: dict[str, Any]) -> None:
        if "status" in ev:
            pct = f"{ev.get('progress', 0) * 100:3.0f}%" if "progress" in ev else "    "
            print(f"[{pct}] {ev['status']}", flush=True)

    try:
        result = install(opts, emit)
    except InstallError as exc:
        print(f"\nERRO: {exc}", file=sys.stderr)
        if exc.details:
            print(exc.details, file=sys.stderr)
        return 1
    print("\nInstalação concluída.")
    for w in result.warnings:
        print(f"AVISO: {w}")
    if result.tests:
        print(f"Testes: {result.tests}")
    launcher = DIST / ("footprint.bat" if IS_WIN else "footprint.sh")
    print(f"Abrir a aplicação: pelo atalho criado, ou com  {launcher} gui")
    print(f"Linha de comandos:  {launcher} --help")
    return 0
