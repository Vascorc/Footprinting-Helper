#!/usr/bin/env bash
# Instalador do Footprinting Helper para Linux e macOS.  Uso: scripts/build.sh [--cli] [--js] [--no-tests]
# Abre o assistente grafico; sem ecra (ou sem Tk) faz a instalacao em texto.
set -u
cd "$(dirname "$0")/../app"

PY=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
        PY="$candidate"
        break
    fi
done
if [ -z "$PY" ]; then
    echo "[ERRO] E preciso o Python 3.10 ou superior."
    echo "  Debian/Ubuntu: sudo apt install python3 python3-venv python3-tk"
    echo "  Fedora:        sudo dnf install python3 python3-tkinter"
    echo "  macOS:         brew install python python-tk   (ou https://www.python.org/downloads/)"
    exit 1
fi

MODE=""
if ! "$PY" -c 'import tkinter' 2>/dev/null; then
    MODE="--cli"
    echo "(Para o instalador grafico falta o Tk: sudo apt install python3-tk  |  brew install python-tk)"
elif [ "$(uname)" = "Linux" ] && [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    MODE="--cli"
fi

exec "$PY" installer/setup.pyw $MODE "$@"
