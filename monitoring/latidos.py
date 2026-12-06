#!/usr/bin/env python3
"""
Vigila al propio monitoreo (item 10): cada vigía (fim, procwatch, netwatch, dockerwatch,
recursowatch, trampas, logs, flagwatch, sla, scoreboard) corrido con --alert-secret manda
"sigo vivo" cada ~10 s por el bus. Esto avisa cuando:

  🚨 un vigía deja de latir (se cerró, se colgó, se apagó esa laptop, se cayó la red)
  🚨 un vigía sigue vivo pero CIEGO (se cortó el SSH, sin logs, sin tráfico, scoreboard ilegible)
  🔄 un vigía se reinició (cambió de pid)
  🚨 un vigía esperado (--esperados) nunca arrancó
  ✅ cuando cada cosa vuelve

Solo escucha; no reinicia nada. Sus avisos salen también por el bus (los ve alerts.py listen).

Uso:
    python latidos.py --secret-file secret.txt
    python latidos.py --secret-file secret.txt --esperados fim procwatch netwatch dockerwatch
"""
from __future__ import annotations

import argparse
import sys
import threading
import time

from alerts import DEFAULT_PORT, LATIDO, AlertBus

MIN_SILENCIO = 30.0   # segundos sin latido antes de avisar (o 3 latidos perdidos, lo que sea más)
GRACIA_ESPERADOS = 60.0


def hora() -> str:
    return time.strftime("%H:%M:%S")


class Latidos:
    def __init__(self, bus: AlertBus, esperados: list[str]):
        self.bus = bus
        self.vigias: dict[tuple[str, str], dict] = {}
        self.esperados = esperados
        self.inicio = time.time()
        self.faltan_avisados: set[str] = set()
        self.lock = threading.Lock()

    def avisar(self, msg: str):
        print(f"{hora()} {msg}")
        self.bus.send(msg[:300])

    def latido(self, texto: str, ip: str):
        try:
            nombre, host, pid, intervalo, estado = texto[len(LATIDO):].split("|", 4)
            intervalo = float(intervalo)
        except ValueError:
            return
        clave = (nombre, host)
        with self.lock:
            v = self.vigias.get(clave)
            if v is None:
                self.vigias[clave] = {"pid": pid, "visto": time.time(), "intervalo": intervalo,
                                      "estado": estado, "ip": ip, "mudo": False}
                print(f"{hora()} + {nombre} @ {host} ({ip}) late — {estado}")
                if self._es_esperado(nombre) in self.faltan_avisados:
                    self.faltan_avisados.discard(self._es_esperado(nombre))
                    self.avisar(f"✅ VIGÍA {nombre} @ {host} arrancó por fin")
                return
            if v["mudo"]:
                self.avisar(f"✅ VIGÍA {nombre} @ {host} late otra vez "
                            f"(estuvo mudo {time.time() - v['visto']:.0f}s)")
                v["mudo"] = False
            if pid != v["pid"]:
                self.avisar(f"🔄 VIGÍA {nombre} @ {host} se reinició (pid {v['pid']} -> {pid})")
            if estado != v["estado"]:
                if estado == "ok":
                    self.avisar(f"✅ VIGÍA {nombre} @ {host} ve otra vez")
                else:
                    self.avisar(f"🚨 VIGÍA {nombre} @ {host} vivo pero CIEGO — {estado.removeprefix('ciego: ')}")
            v.update(pid=pid, visto=time.time(), intervalo=intervalo, estado=estado, ip=ip)

    def _es_esperado(self, nombre: str) -> str | None:
        for e in self.esperados:
            if nombre == e or nombre.startswith(e + " "):
                return e
        return None

    def revisar(self):
        ahora = time.time()
        with self.lock:
            for (nombre, host), v in self.vigias.items():
                limite = max(MIN_SILENCIO, 3 * v["intervalo"])
                if not v["mudo"] and ahora - v["visto"] > limite:
                    v["mudo"] = True
                    self.avisar(f"🚨 VIGÍA {nombre} @ {host} DEJÓ DE LATIR hace "
                                f"{ahora - v['visto']:.0f}s (¿se cerró, se colgó, se cayó esa laptop?)")
            if ahora - self.inicio > GRACIA_ESPERADOS:
                vivos = {self._es_esperado(n) for (n, _h) in self.vigias}
                for e in self.esperados:
                    if e not in vivos and e not in self.faltan_avisados:
                        self.faltan_avisados.add(e)
                        self.avisar(f"🚨 VIGÍA {e} no está corriendo en ninguna máquina "
                                    f"(no ha latido en {GRACIA_ESPERADOS:.0f}s)")

    def tabla(self):
        with self.lock:
            if not self.vigias:
                print(f"{hora()} (ningún vigía ha latido todavía)")
                return
            print(f"--- {hora()} vigías ---")
            for (nombre, host), v in sorted(self.vigias.items()):
                hace = time.time() - v["visto"]
                marca = "MUDO " if v["mudo"] else ("CIEGO" if v["estado"] != "ok" else "ok   ")
                extra = "" if v["estado"] == "ok" else f"  {v['estado']}"
                print(f"  {marca} {nombre:<28} {host:<16} pid {v['pid']:<7} hace {hace:4.0f}s{extra}")


def main():
    p = argparse.ArgumentParser(description="Avisa si un vigía del monitoreo deja de latir o queda ciego.")
    p.add_argument("--secret-file", default="secret.txt")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--esperados", nargs="*", default=[],
                   help="vigías que tienen que estar corriendo (p.ej. fim procwatch dockerwatch)")
    p.add_argument("--tabla-cada", type=float, default=60, help="segundos entre tablas; 0 = nunca")
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    with open(args.secret_file, "r", encoding="utf-8") as f:
        bus = AlertBus(f.read().strip(), port=args.port)
    lat = Latidos(bus, args.esperados)

    def revisor():
        ultima_tabla = time.time()
        while True:
            time.sleep(2)
            lat.revisar()
            if args.tabla_cada and time.time() - ultima_tabla >= args.tabla_cada:
                ultima_tabla = time.time()
                lat.tabla()

    threading.Thread(target=revisor, daemon=True).start()
    print(f"[*] Escuchando latidos de los vigías en el puerto {args.port} (solo escucha). Ctrl+C para salir.")
    try:
        for _ts, msg, ip in bus.listen(latidos=True):
            if msg.startswith(LATIDO):
                lat.latido(msg, ip)
    except KeyboardInterrupt:
        lat.tabla()


if __name__ == "__main__":
    main()
