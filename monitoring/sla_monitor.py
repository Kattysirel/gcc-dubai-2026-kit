#!/usr/bin/env python3
"""
Monitor de disponibilidad (SLA) de nuestros propios servicios — item 1 del monitoreo.

No reemplaza al checker oficial del jurado (ese decide los puntos reales), pero nos avisa
en segundos si un servicio quedó DOWN, MUMBLE o CORRUPT después de un parche, para no
enterarnos rondas después por la tabla. Las rondas duran ~1 minuto: por eso revisa cada
10 s por defecto y los 5 servicios EN PARALELO.

Solo mira: nunca reinicia, bloquea ni toca nada del vulnbox.

Correrlo desde la laptop de Monitoreo contra la IP del vulnbox en la red de juego (así ve lo
mismo que ve el checker), no contra 127.0.0.1 dentro del vulnbox.

Uso:
    python sla_monitor.py --config services.yaml
    python sla_monitor.py --config services.yaml --alert-secret secret.txt
    python sla_monitor.py --config services.yaml --once          # una sola pasada

Tipos de chequeo en services.yaml (ver services.example.yaml):

    http    GET a una URL. Opcional: expect_status, expect_contains, expect_regex.
    tcp     Conecta al puerto. Opcional: send (texto a mandar) + expect (texto o regex que
            debe venir en la respuesta) — así se detecta un servicio que acepta la conexión
            pero ya no habla su protocolo (MUMBLE).
    script  Un mini-checker en Python escrito por el equipo para ESE servicio, que hace lo
            mismo que el checker del jurado: guardar un dato y volver a leerlo (ver
            checkers/ejemplo_checker.py). Es lo único que detecta CORRUPT.

Estados (los mismos del jurado): OK, MUMBLE (responde mal), CORRUPT (perdió datos viejos),
DOWN (no responde). Además avisa LENTO si la respuesta tarda más que slow_ms, porque un
servicio lento termina en DOWN para el checker.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

USER_AGENT = "gcc-selfcheck/1.0"  # para reconocer (e ignorar) nuestro tráfico en los pcaps

OK, MUMBLE, CORRUPT, DOWN = "OK", "MUMBLE", "CORRUPT", "DOWN"
ICONO = {OK: "✅", MUMBLE: "🟡", CORRUPT: "🟠", DOWN: "🔴"}


@dataclass
class Resultado:
    nombre: str
    estado: str
    detalle: str
    ms: int | None = None


# --------------------------------------------------------------------------------------
# Tipos de chequeo
# --------------------------------------------------------------------------------------
def check_http(svc: dict, timeout: float, estado_svc: dict) -> tuple[str, str]:
    req = urllib.request.Request(svc["url"], headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            cuerpo = resp.read(1_000_000).decode("utf-8", errors="replace")
            codigo = resp.status
    except urllib.error.HTTPError as e:
        codigo, cuerpo = e.code, ""
        if not svc.get("expect_status") or e.code != svc["expect_status"]:
            return MUMBLE, f"HTTP {e.code}"
    esperado = svc.get("expect_status")
    if esperado and codigo != esperado:
        return MUMBLE, f"HTTP {codigo}, se esperaba {esperado}"
    if svc.get("expect_contains") and svc["expect_contains"] not in cuerpo:
        return MUMBLE, f"no aparece {svc['expect_contains']!r} en la respuesta"
    if svc.get("expect_regex") and not re.search(svc["expect_regex"], cuerpo):
        return MUMBLE, f"la respuesta no coincide con {svc['expect_regex']!r}"
    return OK, f"HTTP {codigo}"


def check_tcp(svc: dict, timeout: float, estado_svc: dict) -> tuple[str, str]:
    with socket.create_connection((svc["host"], int(svc["port"])), timeout=timeout) as s:
        if not svc.get("send") and not svc.get("expect"):
            return OK, "conecta"
        s.settimeout(timeout)
        if svc.get("send"):
            s.sendall(svc["send"].encode("utf-8"))  # en el YAML usar comillas dobles: "HELP\n"
        datos = b""
        patron = svc.get("expect")
        fin = time.monotonic() + timeout
        while time.monotonic() < fin and len(datos) < 65536:
            try:
                trozo = s.recv(4096)
            except socket.timeout:
                break
            if not trozo:
                break
            datos += trozo
            if patron and re.search(patron, datos.decode("utf-8", "replace")):
                return OK, "responde lo esperado"
        if patron:
            muestra = datos[:60].decode("utf-8", "replace").replace("\n", "\\n")
            return MUMBLE, f"no respondió {patron!r} (llegó: {muestra!r})"
        return OK, "conecta y responde"


_modulos_script: dict[str, object] = {}


def check_script(svc: dict, timeout: float, estado_svc: dict) -> tuple[str, str]:
    ruta = svc["script"]
    if ruta not in _modulos_script:
        p = Path(ruta)
        if not p.is_absolute():
            p = Path(__file__).resolve().parent / p
        spec = importlib.util.spec_from_file_location(f"checker_{svc['name']}", p)
        modulo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(modulo)
        _modulos_script[ruta] = modulo
    estado, detalle = _modulos_script[ruta].check(svc["host"], int(svc["port"]), estado_svc,
                                                  timeout)
    if estado not in ICONO:
        return MUMBLE, f"el checker devolvió un estado inválido: {estado!r}"
    return estado, detalle


TIPOS = {"http": check_http, "tcp": check_tcp, "script": check_script}


def chequear(svc: dict, timeout: float, estado_svc: dict) -> Resultado:
    funcion = TIPOS.get(svc.get("type", "tcp"))
    if not funcion:
        return Resultado(svc["name"], MUMBLE, f"tipo desconocido en services.yaml: {svc.get('type')}")
    inicio = time.monotonic()
    try:
        estado, detalle = funcion(svc, timeout, estado_svc)
    except (ConnectionError, socket.timeout, TimeoutError, urllib.error.URLError, OSError) as e:
        estado, detalle = DOWN, f"{type(e).__name__}: {e}"
    except Exception as e:  # noqa: BLE001 — un error del checker no debe tumbar el monitor
        estado, detalle = MUMBLE, f"error en el chequeo: {type(e).__name__}: {e}"
    ms = int((time.monotonic() - inicio) * 1000)
    return Resultado(svc["name"], estado, detalle, ms)


# --------------------------------------------------------------------------------------
# Bucle principal
# --------------------------------------------------------------------------------------
class Monitor:
    def __init__(self, cfg: dict, bus=None, log_path: str | None = None, color: bool = True):
        self.servicios = cfg["services"]
        self.intervalo = cfg.get("check_interval_seconds", 10)
        self.timeout = float(cfg.get("timeout_seconds", 5))
        self.slow_ms = int(cfg.get("slow_ms", 2000))
        self.ventana = int(cfg.get("sla_window", 30))  # chequeos para el "SLA reciente"
        self.bus = bus
        self.log = open(log_path, "a", encoding="utf-8") if log_path else None
        self.color = color
        self.pool = ThreadPoolExecutor(max_workers=max(4, len(self.servicios)))
        self.en_curso: dict[str, Future] = {}
        self.estado_svc: dict[str, dict] = {s["name"]: {} for s in self.servicios}
        self.historial: dict[str, list[str]] = {s["name"]: [] for s in self.servicios}
        self.ultimo: dict[str, str] = {}
        self.lento: dict[str, bool] = {}

    def pasada(self) -> list[Resultado]:
        """Lanza los chequeos en paralelo y espera como mucho timeout + 1 s."""
        lanzados: dict[str, Future] = {}
        resultados: list[Resultado] = []
        for svc in self.servicios:
            nombre = svc["name"]
            previo = self.en_curso.get(nombre)
            if previo and not previo.done():
                # el chequeo anterior sigue colgado: el servicio no responde
                resultados.append(Resultado(nombre, DOWN, "el chequeo anterior sigue sin responder"))
                continue
            fut = self.pool.submit(chequear, svc, self.timeout, self.estado_svc[nombre])
            self.en_curso[nombre] = fut
            lanzados[nombre] = fut
        limite = time.monotonic() + self.timeout + 1
        for nombre, fut in lanzados.items():
            try:
                resultados.append(fut.result(timeout=max(0.0, limite - time.monotonic())))
            except Exception:  # noqa: BLE001 — se pasó del tiempo
                resultados.append(Resultado(nombre, DOWN, f"sin respuesta en {self.timeout:.0f}s"))
        orden = [s["name"] for s in self.servicios]
        resultados.sort(key=lambda r: orden.index(r.nombre))
        return resultados

    def registrar(self, resultados: list[Resultado]):
        hora = time.strftime("%H:%M:%S")
        partes, avisos = [], []
        for r in resultados:
            h = self.historial[r.nombre]
            h.append(r.estado)
            sla_total = sum(1 for s in h if s == OK) / len(h)
            recientes = h[-self.ventana:]
            sla_reciente = sum(1 for s in recientes if s == OK) / len(recientes)
            lento = r.estado == OK and r.ms is not None and r.ms > self.slow_ms
            ms = f" {r.ms}ms" if r.ms is not None else ""
            partes.append(f"{r.nombre} {ICONO[r.estado]}{ms}{' LENTO' if lento else ''}")

            if r.estado != OK or lento:
                estado_txt = "LENTO" if lento else r.estado
                avisos.append(f"    └ {r.nombre}: {estado_txt} — {r.detalle}  "
                              f"(SLA total {sla_total:.0%}, últimos {len(recientes)}: {sla_reciente:.0%})")

            # Alertas al equipo solo cuando CAMBIA algo, no en cada pasada.
            previo = self.ultimo.get(r.nombre)
            if previo is not None and previo != r.estado:
                if r.estado == OK:
                    self._alertar(f"SLA {r.nombre} se RECUPERÓ: {previo} -> OK")
                else:
                    self._alertar(f"SLA {r.nombre} {previo} -> {r.estado}: {r.detalle}")
            elif previo is None and r.estado != OK:
                self._alertar(f"SLA {r.nombre} arrancó en {r.estado}: {r.detalle}")
            if lento and not self.lento.get(r.nombre):
                self._alertar(f"SLA {r.nombre} LENTO: {r.ms}ms (límite {self.slow_ms}ms)")
            self.ultimo[r.nombre] = r.estado
            self.lento[r.nombre] = lento

            if self.log:
                self.log.write(json.dumps({
                    "ts": time.time(), "hora": hora, "servicio": r.nombre, "estado": r.estado,
                    "ms": r.ms, "lento": lento, "detalle": r.detalle,
                }, ensure_ascii=False) + "\n")
        if self.log:
            self.log.flush()

        todo_ok = not avisos
        linea = f"{hora} {'TODO OK ' if todo_ok else 'REVISAR '}| " + " | ".join(partes)
        if self.color:
            linea = ("\033[32m" if todo_ok else "\033[1;31m") + linea + "\033[0m"
        print(linea)
        for a in avisos:
            print(a)
        sys.stdout.flush()

    def _alertar(self, mensaje: str):
        print(f"    ⚠️  ALERTA: {mensaje}")
        if self.bus:
            try:
                self.bus.send(mensaje[:400])
            except OSError as e:
                print(f"    (no se pudo mandar la alerta al equipo: {e})")

    def correr(self, una_vez: bool = False):
        print(f"[*] Vigilando {len(self.servicios)} servicio(s) cada {self.intervalo}s "
              f"(timeout {self.timeout:.0f}s, lento > {self.slow_ms}ms). Ctrl+C para salir.")
        while True:
            inicio = time.monotonic()
            self.registrar(self.pasada())
            if una_vez:
                return
            time.sleep(max(0.0, self.intervalo - (time.monotonic() - inicio)))


def main():
    parser = argparse.ArgumentParser(description="Monitor de SLA de nuestros servicios.")
    parser.add_argument("--config", default="services.yaml")
    parser.add_argument("--once", action="store_true", help="una sola pasada y salir")
    parser.add_argument("--alert-secret", help="secret.txt para avisar al equipo por el bus")
    parser.add_argument("--log", default="sla_log.jsonl",
                        help="historial en JSON por línea (para el dashboard); '' para no guardar")
    parser.add_argument("--sin-color", action="store_true")
    args = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)  # que se vea al instante aunque vaya a un archivo

    import yaml  # pip install pyyaml

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        with open(args.alert_secret, "r", encoding="utf-8") as f:
            bus = AlertBus(f.read().strip())
        bus.latir("sla")

    monitor = Monitor(cfg, bus=bus, log_path=args.log or None,
                      color=not args.sin_color and sys.stdout.isatty())
    try:
        monitor.correr(una_vez=args.once)
    except KeyboardInterrupt:
        print("\n[*] Detenido.")
    finally:
        monitor.pool.shutdown(wait=False, cancel_futures=True)


if __name__ == "__main__":
    main()
