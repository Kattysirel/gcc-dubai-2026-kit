#!/usr/bin/env bash
# Instala todas las dependencias del kit de una vez.
set -euo pipefail
cd "$(dirname "$0")"

PY=${PYTHON:-python3}
echo "[*] Instalando dependencias con $PY ..."
"$PY" -m pip install -r flagfarm/requirements.txt -r monitoring/requirements.txt -r traffic/requirements.txt

echo "[+] Listo. Copia los *.example.yaml a su nombre real antes de usar:"
echo "    flagfarm/config.example.yaml      -> flagfarm/config.yaml"
echo "    monitoring/services.example.yaml  -> monitoring/services.yaml"
