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
    python alerts.py listen --secret-file secret.txt --minimo CRITICA   # solo lo urgente

    Colores por gravedad (🚨 crítica suena y saca notificación del escritorio si hay
    notify-send), las repetidas se juntan en una línea por minuto, y todo queda en
    alertas_log.jsonl (lo lee dashboard.py).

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
# "la DEFENSA va a escribir/borrar este archivo": CAMBIO|contenedor|sha256 o borrado|laptop|ruta
# (contenedor vacío = el host). fim.py los usa para no tomar como ataque un cambio nuestro.
CAMBIO = "CAMBIO|"
# resumen periódico de la defensa para el dashboard: ESTADO|defensa|{json}
ESTADO = "ESTADO|"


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

    def listen(self, latidos: bool = False, cambios: bool = False, estados: bool = False):
        """Generador: produce (timestamp, mensaje, ip) por cada alerta válida recibida.
        Los latidos de los vigías se saltan, salvo con latidos=True (latidos.py), y los
        anuncios de cambios de la defensa, salvo con cambios=True (fim.py), y los resúmenes de
        estado de la defensa, salvo con estados=True (dashboard.py)."""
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
            if not cambios and payload.startswith(CAMBIO.encode()):
                continue
            if not estados and payload.startswith(ESTADO.encode()):
                continue
            yield time.strftime("%H:%M:%S"), payload.decode("utf-8", errors="replace"), addr[0]


# ---------- item 11: recibir alertas de forma útil (gravedad, sonido, repetidas, historial) ----------
CRITICA, AVISO, OK, INFO = "CRITICA", "AVISO", "OK", "INFO"
NIVEL = {CRITICA: 3, AVISO: 2, OK: 1, INFO: 0}
COLOR = {CRITICA: "\033[1;31m", AVISO: "\033[1;33m", OK: "\033[1;32m", INFO: "\033[2m"}
ICONO = {CRITICA: "🚨", AVISO: "🟡", OK: "✅", INFO: "·"}

_PALABRAS_OK = ("RECUPERÓ", "volvió", "otra vez", "vuelve a", "arrancó por fin")
_PALABRAS_CRITICA = ("NOS ESTÁN EXPLOTANDO", "flag(s) perdidas", "flags perdidas", "DOWN", "MUMBLE",
                     "CORRUPT", "NO PUEDO", "DEJÓ DE", "TRAMPA")


def clasificar(msg: str) -> tuple[str, str]:
    """(gravedad, origen) de una alerta. Los vigías ponen el ícono al principio; para los
    mensajes sin ícono (sla_monitor, scoreboard_monitor, los mandados a mano) se usan
    palabras clave."""
    t = msg.lstrip()
    gravedad = None
    if t.startswith("EQUIPO "):  # a mano: "EQUIPO laptop5: 🚨 texto" (el ícono es opcional)
        quien, _, resto = t.partition(": ")
        g, _ = clasificar(resto)
        return g, "EQUIPO"
    for icono, g in (("🚨", CRITICA), ("✅", OK), ("🟢", OK), ("🔄", AVISO), ("🟡", AVISO), ("⚠", AVISO)):
        if t.startswith(icono):
            gravedad = g
            t = t[len(icono):].lstrip("️ ").lstrip()
            break
    palabra = t.split(" ", 1)[0].rstrip(":")
    if palabra in ("FIM", "DOCKER", "TRAMPA", "FLAGWATCH", "PROCESOS", "RED", "RECURSOS", "LOGS",
                   "SLA", "JURADO", "VIGÍA", "EQUIPO", "DEFENSA", "ATAQUE"):
        origen = palabra
    elif "scoreboard" in t.lower() or "flag(s)" in t or "EXPLOTANDO" in t:
        origen = "JURADO"
    elif "flagwatch" in t:
        origen = "FLAGWATCH"
    else:
        origen = "OTRO"
    if gravedad is None:
        if any(k in t for k in _PALABRAS_OK):
            gravedad = OK
        elif any(k in t for k in _PALABRAS_CRITICA):
            gravedad = CRITICA
        else:
            gravedad = AVISO
    return gravedad, origen


def cuerpo(msg: str) -> str:
    """El texto sin el ícono ni la palabra de origen del principio (ya se muestran aparte)."""
    t = msg.lstrip()
    for icono in ("🚨", "✅", "🟢", "🔄", "🟡", "⚠"):
        if t.startswith(icono):
            t = t[len(icono):].lstrip("\ufe0f ").lstrip()
            break
    palabra, _, resto = t.partition(" ")
    if palabra.rstrip(":") in ("FIM", "DOCKER", "TRAMPA", "FLAGWATCH", "PROCESOS", "RED", "RECURSOS",
                               "LOGS", "EQUIPO", "DEFENSA", "ATAQUE") and resto:
        return resto
    return t


def _forma(msg: str) -> str:
    """Mensaje sin números (pids, puertos, horas, conteos): dos alertas con la misma forma
    son "la misma alerta repetida"."""
    import re
    return re.sub(r"\d+", "#", msg)[:120]


class Receptor:
    """Muestra alertas con color por gravedad, suena con las críticas, junta las repetidas
    (misma forma en VENTANA s) en una sola línea de resumen y guarda todo en un .jsonl."""
    VENTANA = 60.0

    def __init__(self, minimo: str = INFO, sonido: bool = True, log: str | None = None,
                 color: bool = True):
        import shutil
        self.minimo = NIVEL[minimo]
        self.sonido = sonido
        self.color = color
        self.notify = shutil.which("notify-send") if sonido else None
        self.log = open(log, "a", encoding="utf-8") if log else None
        self.repes: dict[str, list] = {}  # forma -> [primera_vez, repeticiones calladas, gravedad, origen, último msg]
        self.lock = threading.Lock()

    def recibir(self, ts: str, msg: str, ip: str) -> dict:
        import json
        import subprocess
        gravedad, origen = clasificar(msg)
        ahora = time.time()
        d = {"t": ahora, "hora": ts, "ip": ip, "gravedad": gravedad, "origen": origen, "msg": msg}
        if self.log:
            self.log.write(json.dumps(d, ensure_ascii=False) + "\n")
            self.log.flush()
        with self.lock:
            self._vaciar(ahora)
            forma = _forma(msg)
            r = self.repes.get(forma)
            if r is not None:
                r[1] += 1
                r[4] = msg
                d["repetida"] = True
                return d
            self.repes[forma] = [ahora, 0, gravedad, origen, msg]
        if NIVEL[gravedad] >= self.minimo:
            self._mostrar(ts, ip, gravedad, origen, msg)
            if gravedad == CRITICA and self.sonido:
                print("\a", end="", flush=True)
                if self.notify:
                    try:
                        subprocess.Popen([self.notify, "-u", "critical", f"🚨 {origen}", msg[:200]],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    except OSError:
                        pass
        return d

    def _vaciar(self, ahora: float):
        for forma, (t0, n, g, o, ult) in list(self.repes.items()):
            if ahora - t0 >= self.VENTANA:
                del self.repes[forma]
                if n and NIVEL[g] >= self.minimo:
                    self._mostrar(time.strftime("%H:%M:%S"), "", g, o,
                                  f"(+{n} {'repetida' if n == 1 else 'repetidas'} en {self.VENTANA:.0f}s; "
                                  f"la última: {cuerpo(ult)[:150]})")

    def tic(self):
        with self.lock:
            self._vaciar(time.time())

    def _mostrar(self, ts, ip, gravedad, origen, msg):
        linea = f"{ts} {ICONO[gravedad]} {origen:<9} {cuerpo(msg)}" + (f"  [{ip}]" if ip else "")
        if self.color:
            linea = COLOR[gravedad] + linea + "\033[0m"
        print(linea, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["send", "listen"])
    parser.add_argument("message", nargs="?", help="texto de la alerta (solo para send)")
    parser.add_argument("--secret-file", default="secret.txt")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--minimo", choices=[INFO, OK, AVISO, CRITICA], default=INFO,
                        help="listen: mostrar solo desde esta gravedad (p.ej. CRITICA para Ataque)")
    parser.add_argument("--sin-sonido", action="store_true", help="listen: no sonar con las críticas")
    parser.add_argument("--log", default="alertas_log.jsonl",
                        help="listen: historial de todas las alertas recibidas; '' para no guardar")
    args = parser.parse_args()

    with open(args.secret_file, "r", encoding="utf-8") as f:
        secret = f.read().strip()
    bus = AlertBus(secret, port=args.port)

    if args.action == "send":
        if not args.message:
            parser.error("send necesita un mensaje")
        # los mensajes a mano van marcados como del equipo y de qué laptop salieron
        bus.send(f"EQUIPO {socket.gethostname()}: {args.message}")
        print(f"[enviado] {args.message}")
    else:
        import sys
        sys.stdout.reconfigure(line_buffering=True)
        rec = Receptor(minimo=args.minimo, sonido=not args.sin_sonido, log=args.log or None,
                       color=sys.stdout.isatty())

        def reloj():
            while True:
                time.sleep(5)
                rec.tic()

        threading.Thread(target=reloj, daemon=True).start()
        print(f"[*] Escuchando alertas del equipo en el puerto {args.port} "
              f"(desde {args.minimo}; repetidas se juntan cada {Receptor.VENTANA:.0f}s). Ctrl+C para salir.")
        try:
            for ts, msg, src_ip in bus.listen():
                rec.recibir(ts, msg, src_ip)
        except KeyboardInterrupt:
            rec.tic()


if __name__ == "__main__":
    main()
