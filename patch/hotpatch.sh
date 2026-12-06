#!/usr/bin/env bash
# Reemplaza un archivo/binario del servicio EN CALIENTE, sin reiniciar el proceso que
# escucha el puerto. Funciona cuando el servicio spawnea un proceso nuevo por conexión
# (xinetd, systemd con Accept=yes, socat, etc.): la próxima conexión ya usa el archivo
# nuevo porque el reemplazo es atómico (mv), el listener nunca se cae.
#
# NO usar esto si el servicio es un único proceso persistente que mantiene el puerto
# abierto él mismo (ahí hace falta reload/SIGHUP o, en el peor caso, un restart real).
#
# Uso:
#   ./hotpatch.sh user@vulnbox /ruta/remota/del/binario ./binario_parchado_local
#
# Qué hace:
#   1. Backup del archivo viejo (vía backup.sh) antes de tocar nada.
#   2. Sube el archivo nuevo a una ruta temporal en el remoto.
#   3. Lo reemplaza con `mv` (atómico: no hay instante en que el archivo no exista).
#   4. Imprime el resultado para que lo confirmen con monitoring/sla_monitor.py.
set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "Uso: $0 user@host /ruta/remota/del/archivo ./archivo_local_parchado" >&2
  exit 1
fi

REMOTE="$1"
REMOTE_PATH="$2"
LOCAL_FILE="$3"
DIR="$(dirname "$0")"

if [ ! -f "$LOCAL_FILE" ]; then
  echo "No existe $LOCAL_FILE" >&2
  exit 1
fi

echo "[*] Backup del archivo actual antes de parchar..."
bash "$DIR/../backup/backup.sh" "$REMOTE" "$REMOTE_PATH" || echo "  (backup falló o es un archivo suelto, sigo igual)"

TMP_REMOTE="${REMOTE_PATH}.new.$$"
echo "[*] Subiendo $LOCAL_FILE -> $REMOTE:$TMP_REMOTE ..."
scp -q "$LOCAL_FILE" "${REMOTE}:${TMP_REMOTE}"

echo "[*] Reemplazando atómicamente (mv, sin downtime si el servicio spawnea por conexión)..."
# chmod conserva permisos/ejecutable del original; mv es atómico en el mismo filesystem
ssh "$REMOTE" "chmod --reference='$REMOTE_PATH' '$TMP_REMOTE' 2>/dev/null || chmod +x '$TMP_REMOTE'; mv -f '$TMP_REMOTE' '$REMOTE_PATH'"

echo "[+] Parchado. Verifica con: python monitoring/sla_monitor.py --once"
