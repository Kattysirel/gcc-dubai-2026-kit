#!/usr/bin/env python3
"""
Bus de alertas entre las 5 laptops del equipo, por UDP broadcast en la red local.

Problema que resuelve: la máquina de Monitoreo/Análisis detecta que un servicio cayó o que
alguien nos está atacando con cierto patrón, pero la máquina de Defensa no está mirando esa
pantalla. Esto manda un mensaje corto a todas las laptops del equipo en la misma red, al
instante, sin depender de ningún servidor externo ni de internet.

Seguridad: los mensajes van firmados con HMAC-SHA256 usando un secreto compartido
(secret.txt, NO se sube al repo). Así, si hay otros equipos en la misma red/venue, no pueden
inyectar alertas falsas ("¡reinicien el servicio ya!") para hacerles perder puntos — un
mensaje sin firma válida simplemente se ignora.

Uso:
    # en la máquina de Defensa (y Ataque, si quieren verlas también), dejar corriendo:
    python alerts.py listen --secret-file secret.txt

    # en la máquina de Monitoreo, para mandar una alerta puntual:
    python alerts.py send "servicio_2 paso a DOWN en ronda 14" --secret-file secret.txt

    # integración desde otro script Python:
    from alerts import AlertBus
    bus = AlertBus(secret=open("secret.txt").read().strip())
    bus.send("servicio_3 MUMBLE")
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import socket
import threading
import time
from collections import deque

DEFAULT_PORT = 44544
MAGIC = b"GCCKIT1"  # para descartar basura/broadcast ajeno de un vistazo

# UDP broadcast no garantiza entrega (por wifi se pierden paquetes, en pruebas 1 de cada ~30
# incluso en la misma máquina). Cada alerta se manda COPIAS veces con un id; el que escucha
# descarta las copias repetidas. Así una alerta perdida es muy improbable.
COPIAS = 3


LATIDO = "LATIDO|"  # mensajes "sigo vivo" de los vigías (ver latidos.py); no son alertas


class AlertBus:
    def __init__(self, secret: str, port: int = DEFAULT_PORT):
        self.key = secret.encode("utf-8")
        self.port = port
        self.ciegos: dict[str, str] = {}  # por qué el vigía está vivo pero sin poder mirar

    # ---------- latido (item 10: vigilar al propio monitoreo) ----------
    def latir(self, nombre: str, intervalo: float = 10.0):
        """Manda "sigo vivo" cada `intervalo` segundos en segundo plano, con el estado
        (ok, o ciego + motivo). latidos.py avisa si un vigía deja de latir."""
        host, pid = socket.gethostname(), os.getpid()

        def bucle():
            while True:
                estado = "ok" if not self.ciegos else "ciego: " + "; ".join(self.ciegos.values())
                self.send(f"{LATIDO}{nombre}|{host}|{pid}|{intervalo:g}|{estado}"[:400])
                time.sleep(intervalo)

        threading.Thread(target=bucle, daemon=True).start()

    def ciego(self, clave: str, motivo: str):
        self.ciegos[clave] = motivo[:150]

    def ve(self, clave: str):
        self.ciegos.pop(clave, None)

    def _sign(self, payload: bytes) -> bytes:
        return hmac.new(self.key, payload, hashlib.sha256).digest()

    def send(self, message: str, broadcast_addr: str = "255.255.255.255"):
        payload = os.urandom(4).hex().encode() + b" " + message.encode("utf-8")
        packet = MAGIC + self._sign(payload) + b"|" + payload
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            for i in range(COPIAS):
                sock.sendto(packet, (broadcast_addr, self.port))
                if i < COPIAS - 1:
                    time.sleep(0.005)
        except OSError:
            pass  # sin red: la alerta igual quedó impresa en la terminal de quien la mandó
        finally:
            sock.close()

    def listen(self, latidos: bool = False):
        """Generador: produce (timestamp, mensaje, ip) por cada alerta válida recibida.
        Los latidos de los vigías se saltan, salvo con latidos=True (latidos.py)."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", self.port))
        vistos: deque[bytes] = deque(maxlen=500)
        while True:
            data, addr = sock.recvfrom(4096)
            if not data.startswith(MAGIC):
                continue
            rest = data[len(MAGIC):]
            # la firma son 32 bytes binarios y PUEDE contener el byte "|": no partir con
            # split (eso descartaba ~1 de cada 8 alertas válidas), cortar por largo fijo.
            sig, sep, payload = rest[:32], rest[32:33], rest[33:]
            if sep != b"|":
                continue
            expected = self._sign(payload)
            if not hmac.compare_digest(sig, expected):
                continue  # firma inválida: no es de nuestro equipo, se ignora
            mid, _, texto = payload.partition(b" ")
            if mid in vistos:
                continue  # copia repetida de una alerta que ya mostramos
            vistos.append(mid)
            payload = texto
            if not latidos and payload.startswith(LATIDO.encode()):
                continue
            yield time.strftime("%H:%M:%S"), payload.decode("utf-8", errors="replace"), addr[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["send", "listen"])
    parser.add_argument("message", nargs="?", help="texto de la alerta (solo para send)")
    parser.add_argument("--secret-file", default="secret.txt")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()

    with open(args.secret_file, "r", encoding="utf-8") as f:
        secret = f.read().strip()
    bus = AlertBus(secret, port=args.port)

    if args.action == "send":
        if not args.message:
            parser.error("send necesita un mensaje")
        bus.send(args.message)
        print(f"[enviado] {args.message}")
    else:
        print(f"[*] Escuchando alertas del equipo en el puerto {args.port}... (Ctrl+C para salir)")
        for ts, msg, src_ip in bus.listen():
            print(f"{ts} [{src_ip}] {msg}")


if __name__ == "__main__":
    main()
