#!/usr/bin/env bash
# Linha de comandos do Footprinting Helper.   Ex.: dist/footprint.sh exemplo.pt -oA relatorio
#                                                  dist/footprint.sh gui   (abre a aplicação)
DIR="$(cd "$(dirname "$0")/../app" && pwd)"
if [ ! -x "$DIR/.venv/bin/python" ]; then
    echo "O Footprinting Helper ainda não está instalado. Corra primeiro dist/install.sh"
    exit 1
fi
exec "$DIR/.venv/bin/python" -m footprint "$@"
