#!/usr/bin/env bash
# Restaura un backup hecho con backup.sh. Úsenlo si un parche rompe el servicio y no hay
# tiempo de depurarlo en vivo: mejor volver a la última versión que funcionaba y reintentar.
#
# Uso:
#   ./restore.sh ./backups/backup_xxx.tar.gz user@vulnbox-ip /ruta/remota/destino
set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "Uso: $0 archivo.tar.gz user@host /ruta/remota/destino" >&2
  exit 1
fi

ARCHIVE="$1"
REMOTE="$2"
REMOTE_DEST="$3"

if [ ! -f "$ARCHIVE" ]; then
  echo "No existe $ARCHIVE" >&2
  exit 1
fi

echo "[*] ¿Confirmas restaurar $ARCHIVE sobre $REMOTE:$REMOTE_DEST ? (puede costar una ronda si reinicia el servicio)"
read -r -p "Escribe 'si' para continuar: " CONFIRM
if [ "$CONFIRM" != "si" ]; then
  echo "Cancelado."
  exit 0
fi

echo "[*] Restaurando..."
# shellcheck disable=SC2029
cat "$ARCHIVE" | ssh "$REMOTE" "mkdir -p \"$REMOTE_DEST\" && tar xzf - -C \"$REMOTE_DEST\""

echo "[+] Restaurado. Verifica el servicio con monitoring/sla_monitor.py antes de avisar que ya está OK."
