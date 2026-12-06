#!/usr/bin/env bash
# Deshace el último parche: toma el backup más reciente de backup/backups/ que corresponda
# a esa ruta remota y lo restaura. Para cuando un parche rompió el servicio y no hay tiempo
# de depurarlo en vivo — mejor volver a lo último que funcionaba y reintentar con calma.
#
# Uso:
#   ./rollback.sh user@vulnbox /ruta/remota/del/archivo
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Uso: $0 user@host /ruta/remota/del/archivo" >&2
  exit 1
fi

REMOTE="$1"
REMOTE_PATH="$2"
DIR="$(dirname "$0")"
LABEL="$(echo "$REMOTE_PATH" | tr '/' '_')"
BACKUP_DIR="$DIR/../backup/backups"

LATEST="$(ls -t "$BACKUP_DIR"/backup_${LABEL}_*.tar.gz 2>/dev/null | head -n1 || true)"
if [ -z "$LATEST" ]; then
  echo "No hay backups para $REMOTE_PATH en $BACKUP_DIR" >&2
  exit 1
fi

echo "[*] Último backup encontrado: $LATEST"
bash "$DIR/../backup/restore.sh" "$LATEST" "$REMOTE" "$(dirname "$REMOTE_PATH")"
