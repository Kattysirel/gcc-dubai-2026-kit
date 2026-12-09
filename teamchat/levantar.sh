#!/usr/bin/env bash
# Levanta el chat IRC del equipo en ESTE portatil (el que hace de "servidor").
# Los demas se conectan con un cliente IRC (HexChat) a la IP que se imprime abajo.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v ngircd >/dev/null 2>&1; then
  echo "[X] Falta ngircd (el servidor del chat). Instalalo con:"
  echo "      sudo apt install -y ngircd"
  exit 1
fi

echo "[*] IPs de este portatil (comparte con el equipo la de la red del juego/hotel):"
hostname -I 2>/dev/null || ip -4 addr show | grep -oP 'inet \K[0-9.]+'
echo
echo "[*] Levantando el chat en el puerto 6667. Canal: #gcc"
echo "    Los demas abren HexChat -> servidor: <IP de arriba>  puerto: 6667"
echo "    -> y escriben:  /join #gcc"
echo "    Ctrl+C para apagarlo."
echo
exec ngircd --nodaemon --config ./ngircd.conf
