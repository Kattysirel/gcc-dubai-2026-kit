#!/usr/bin/env bash
# Triage automático de un vulnbox — para las máquinas de Ataque, al abrir la red o al
# recibir un servicio nuevo. NO busca el exploit por ustedes: les ahorra los primeros 10-15
# minutos de "por dónde empiezo" señalando dónde está la flag, qué funciones peligrosas
# existen y qué binarios tienen qué protecciones. De ahí para adelante, ojo humano.
#
# Uso:
#   ./recon.sh user@vulnbox-ip                  # todo el triage
#   ./recon.sh user@vulnbox-ip /ruta/del/servicio   # limitar a una carpeta
#
# Requiere: acceso SSH al vulnbox con permiso de lectura sobre el código/binarios
# (normal en la fase "antes del inicio", cuando todavía es SU PROPIO vulnbox).
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Uso: $0 user@host [/ruta/a/limitar]" >&2
  exit 1
fi

REMOTE="$1"
SEARCH_PATH="${2:-/}"

echo "=============================================="
echo " TRIAGE: $REMOTE  (ruta: $SEARCH_PATH)"
echo "=============================================="

echo
echo "### 1. Puertos abiertos (qué servicios están realmente escuchando) ###"
ssh "$REMOTE" "(ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null) | grep LISTEN" || echo "(no se pudo listar puertos, revisar permisos)"

echo
echo "### 2. Dónde está la flag (la función que la toca es su objetivo #1) ###"
ssh "$REMOTE" "grep -rniI --include='*.py' --include='*.php' --include='*.js' --include='*.rb' --include='*.go' --include='*.c' --include='*.cpp' --include='*.java' -l 'flag' '$SEARCH_PATH' 2>/dev/null | head -30" || true

echo
echo "### 3. Funciones/patrones peligrosos en el código fuente ###"
ssh "$REMOTE" "grep -rniI --include='*.py' --include='*.php' --include='*.js' --include='*.rb' --include='*.go' --include='*.c' --include='*.cpp' --include='*.java' \
  -E 'strcpy|sprintf\(|[^f]gets\(|system\(|eval\(|pickle\.loads|yaml\.load\(|unserialize\(|exec\(|subprocess.*shell\s*=\s*True|\.\./' \
  '$SEARCH_PATH' 2>/dev/null | head -60" || true

echo
echo "### 4. Binarios ejecutables y sus protecciones ###"
ssh "$REMOTE" "find '$SEARCH_PATH' -maxdepth 6 -type f -executable 2>/dev/null | while read -r f; do file \"\$f\" | grep -q ELF && echo \"-- \$f --\" && (checksec --file=\"\$f\" 2>/dev/null || readelf -h -d \"\$f\" 2>/dev/null | grep -E 'Type:|BIND_NOW|GNU_RELRO' ) && strings \"\$f\" 2>/dev/null | grep -i flag | head -3; done" || true

echo
echo "### 5. Credenciales/secrets hardcodeados (grep rápido) ###"
ssh "$REMOTE" "grep -rniI --include='*.py' --include='*.php' --include='*.js' --include='*.rb' --include='*.go' --include='*.c' --include='*.cpp' --include='*.java' --include='*.yaml' --include='*.yml' --include='*.json' \
  -E 'password\s*=|secret\s*=|api_key|token\s*=' '$SEARCH_PATH' 2>/dev/null | head -30" || true

echo
echo "=============================================="
echo " Fin del triage. Esto NO reemplaza leer el código — solo les dice por dónde empezar."
echo "=============================================="
