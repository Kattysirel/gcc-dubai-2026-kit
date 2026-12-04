#!/usr/bin/env bash
# Corre en cualquiera de las otras 4 máquinas (ataque x2, flag farm, defensa). Se sincroniza
# contra logs/central/ de la máquina de Monitoreo/Análisis cada pocos segundos, para tener
# los mismos logs localmente sin tocar el vulnbox.
#
# Uso:
#   ./pull_from_central.sh team@ip-de-la-central
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Uso: $0 team@ip-de-la-central" >&2
  exit 1
fi

REMOTE="$1"
OUTDIR="$(dirname "$0")/central"
INTERVAL="${INTERVAL:-5}"
mkdir -p "$OUTDIR"

echo "[*] Sincronizando con $REMOTE:gcc-dubai-2026-kit/logs/central/ cada ${INTERVAL}s (Ctrl+C para detener)"

while true; do
  if command -v rsync >/dev/null 2>&1; then
    rsync -az "${REMOTE}:gcc-dubai-2026-kit/logs/central/" "$OUTDIR/" 2>/dev/null \
      && echo "$(date +%H:%M:%S) sincronizado (rsync)" \
      || echo "$(date +%H:%M:%S) no se pudo sincronizar (¿central caída? sigo intentando)"
  else
    scp -rq "${REMOTE}:gcc-dubai-2026-kit/logs/central/*" "$OUTDIR/" 2>/dev/null \
      && echo "$(date +%H:%M:%S) sincronizado (scp)" \
      || echo "$(date +%H:%M:%S) no se pudo sincronizar (¿central caída? sigo intentando)"
  fi
  sleep "$INTERVAL"
done
