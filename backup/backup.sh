#!/usr/bin/env bash
# Backup rápido del vulnbox antes de tocar algo riesgoso (parche, reinicio, deploy).
#
# Uso:
#   ./backup.sh user@vulnbox-ip /ruta/remota/a/respaldar
#
# Guarda un tar.gz con timestamp en ./backups/ (local, en tu propia máquina, NO en el vulnbox).
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Uso: $0 user@host /ruta/a/respaldar [carpeta_local_backups]" >&2
  exit 1
fi

REMOTE="$1"
REMOTE_PATH="$2"
LOCAL_DIR="${3:-$(dirname "$0")/backups}"
STAMP="$(date +%Y%m%d_%H%M%S)"
LABEL="$(echo "$REMOTE_PATH" | tr '/' '_')"
OUT="$LOCAL_DIR/backup_${LABEL}_${STAMP}.tar.gz"

mkdir -p "$LOCAL_DIR"

echo "[*] Empaquetando $REMOTE:$REMOTE_PATH ..."
# shellcheck disable=SC2029
ssh "$REMOTE" "tar czf - -C \"$(dirname "$REMOTE_PATH")\" \"$(basename "$REMOTE_PATH")\"" > "$OUT"

echo "[+] Backup guardado en $OUT"
ls -lh "$OUT"
