#!/usr/bin/env bash
# Desinstala o Footprinting Helper em Linux e macOS.   Uso: dist/uninstall.sh [--cli] [--yes] [--keep-data]
# Remove o ambiente (app/.venv), os atalhos e todos os dados do utilizador (app/data); o código fica.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"

PY=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
        PY="$candidate"
        break
    fi
done
if [ -z "$PY" ]; then
    echo "[ERRO] Não encontrei o Python. Para desinstalar à mão apague app/.venv, app/data e os atalhos"
    echo "  ~/.local/share/applications/footprint.desktop  ou  ~/Applications/Footprinting Helper.app"
    exit 1
fi

MODE=""
if ! "$PY" -c 'import tkinter' 2>/dev/null; then
    MODE="--cli"
elif [ "$(uname)" = "Linux" ] && [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    MODE="--cli"
fi

exec "$PY" "$HERE/installer/uninstall.pyw" $MODE "$@"
