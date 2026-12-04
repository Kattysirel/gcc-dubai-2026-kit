#!/usr/bin/env bash
# Captura tráfico de la interfaz de la vulnbox en archivos rotados de 5 minutos, para
# analizar después con flag_sniffer.py.
#
# IMPORTANTE: solo capturar dentro del rango autorizado del juego. Está prohibido escanear
# o capturar redes del hotel/sede que no sean la red de juego oficial.
#
# Uso:
#   sudo ./capture.sh eth0
set -euo pipefail

IFACE="${1:-eth0}"
OUTDIR="$(dirname "$0")/captures"
mkdir -p "$OUTDIR"

echo "[*] Capturando en $IFACE, archivos de 300s en $OUTDIR/ (Ctrl+C para detener)"
tcpdump -i "$IFACE" -w "$OUTDIR/cap_%Y%m%d_%H%M%S.pcap" -G 300 -Z "$(whoami)"
