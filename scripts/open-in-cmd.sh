#!/usr/bin/env bash
# Linha de comandos do Footprinting Helper. Exemplo: scripts/open-in-cmd.sh exemplo.pt -oA relatorio
DIR="$(cd "$(dirname "$0")/../app" && pwd)"
if [ ! -x "$DIR/.venv/bin/python" ]; then
    echo "Corra primeiro o scripts/build.sh"
    exit 1
fi
PYTHONPATH="$DIR${PYTHONPATH:+:$PYTHONPATH}" exec "$DIR/.venv/bin/python" -m footprint "$@"
