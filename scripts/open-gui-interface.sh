#!/usr/bin/env bash
# Abre a interface grafica do Footprinting Helper no browser. Ctrl+C para parar.
exec "$(cd "$(dirname "$0")" && pwd)/open-in-cmd.sh" gui "$@"
