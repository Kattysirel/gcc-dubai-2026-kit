"""
Mini-checker de ejemplo para sla_monitor.py (type: script).

Hace lo mismo que el checker del jurado, a escala chica:
  1. GUARDA un dato nuevo y aleatorio en el servicio (como el jurado pone una flag).
  2. LO LEE de vuelta en el mismo chequeo          -> si no vuelve igual: MUMBLE.
  3. RELEE datos guardados en chequeos ANTERIORES  -> si alguno se perdió: CORRUPT.

El paso 3 es el que detecta que un parche (o un rival) borró/rompió los datos viejos, que el
jurado castiga como CORRUPT aunque el servicio "funcione".

Este ejemplo habla un protocolo de líneas inventado:
    SET <clave> <valor>   ->  OK
    GET <clave>           ->  <valor>
Para cada servicio real, copien este archivo (p.ej. checkers/portal.py) y cambien SOLO las
funciones guardar() y leer() por lo que hace ese servicio: registrarse, crear una nota,
subir un archivo, etc. Lo demás (estados, datos viejos) ya está resuelto.

Reglas:
  - Solo contra NUESTRO vulnbox.
  - Poco tráfico: un guardado por chequeo y unos pocos datos viejos releídos.
  - Lanzar excepciones de conexión es correcto: sla_monitor las convierte en DOWN.
"""
from __future__ import annotations

import secrets
import socket

GUARDAR_HASTA = 10      # cuántos datos viejos recordar para releer
RELEER_POR_CHEQUEO = 3  # cuántos viejos releer en cada chequeo (los más antiguos primero)


# ---- Adaptar estas dos funciones a cada servicio -------------------------------------------
def _hablar(host: str, port: int, linea: str, timeout: float) -> str:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((linea + "\n").encode())
        return s.makefile("r", encoding="utf-8", errors="replace").readline().strip()


def guardar(host: str, port: int, clave: str, valor: str, timeout: float) -> bool:
    return _hablar(host, port, f"SET {clave} {valor}", timeout) == "OK"


def leer(host: str, port: int, clave: str, timeout: float) -> str | None:
    respuesta = _hablar(host, port, f"GET {clave}", timeout)
    return respuesta or None
# ---------------------------------------------------------------------------------------------


def check(host: str, port: int, estado: dict, timeout: float) -> tuple[str, str]:
    """Lo llama sla_monitor.py en cada pasada. `estado` se conserva entre pasadas."""
    guardados: list[tuple[str, str]] = estado.setdefault("guardados", [])

    clave, valor = "chk" + secrets.token_hex(6), secrets.token_hex(12)
    if not guardar(host, port, clave, valor, timeout):
        return "MUMBLE", "no aceptó guardar un dato nuevo"
    if leer(host, port, clave, timeout) != valor:
        return "MUMBLE", "guardó, pero al leerlo no devolvió lo mismo"

    perdidos = []
    for viejo_clave, viejo_valor in guardados[:RELEER_POR_CHEQUEO]:
        if leer(host, port, viejo_clave, timeout) != viejo_valor:
            perdidos.append(viejo_clave)

    guardados.append((clave, valor))
    del guardados[:-GUARDAR_HASTA]
    if perdidos:
        # Olvidarlos para no repetir la misma alerta para siempre; la alerta ya salió.
        estado["guardados"] = [g for g in guardados if g[0] not in perdidos]
        return "CORRUPT", f"se perdieron {len(perdidos)} dato(s) guardados antes: {', '.join(perdidos)}"
    return "OK", f"guardar/leer bien, {min(len(guardados) - 1, RELEER_POR_CHEQUEO)} viejo(s) intactos"
