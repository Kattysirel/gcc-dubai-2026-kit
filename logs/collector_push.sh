#!/usr/bin/env bash
# Corre en la máquina CENTRAL (Monitoreo/Análisis). Jala logs del vulnbox cada pocos
# segundos y los deja espejados en logs/central/, listos para que las otras 4 los sincronicen.
#
# Uso:
#   ./collector_push.sh user@vulnbox-ip /var/log/servicio1.log /var/log/servicio2.log ...
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Uso: $0 user@host /ruta/log1 [/ruta/log2 ...]" >&2
  exit 1
fi

REMOTE="$1"
shift
PATHS=("$@")
OUTDIR="$(dirname "$0")/central"
INTERVAL="${INTERVAL:-5}"

mkdir -p "$OUTDIR"
echo "[*] Jalando ${#PATHS[@]} log(s) de $REMOTE cada ${INTERVAL}s hacia $OUTDIR/ (Ctrl+C para detener)"

while true; do
  for remote_path in "${PATHS[@]}"; do
    name="$(basename "$remote_path")"
    scp -q "${REMOTE}:${remote_path}" "$OUTDIR/$name" 2>/dev/null \
      && echo "$(date +%H:%M:%S) sincronizado $name" \
      || echo "$(date +%H:%M:%S) no se pudo sincronizar $name (¿vulnbox caído? sigo intentando)"
  done
  sleep "$INTERVAL"
done
