#!/usr/bin/env bash
# Instala o Footprinting Helper em Linux e macOS.   Uso: dist/install.sh [--js] [--no-nmap] [--no-tests] [--cli] [--auto]
# Abre o assistente gráfico; sem ecrã (ou sem Tk) instala em modo texto. Voltar a correr repara a instalação.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"

PY=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
        PY="$candidate"
        break
    fi
done
if [ -z "$PY" ]; then
    echo "[ERRO] É preciso o Python 3.10 ou superior."
    echo "  Debian/Ubuntu: sudo apt install python3 python3-venv python3-tk"
    echo "  Fedora:        sudo dnf install python3 python3-tkinter"
    echo "  macOS:         brew install python python-tk   (ou https://www.python.org/downloads/)"
    exit 1
fi

MODE=""
if ! "$PY" -c 'import tkinter' 2>/dev/null; then
    MODE="--cli"
    echo "(Para o instalador gráfico falta o Tk: sudo apt install python3-tk  |  brew install python-tk)"
elif [ "$(uname)" = "Linux" ] && [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    MODE="--cli"
fi

exec "$PY" "$HERE/installer/setup.pyw" $MODE "$@"
