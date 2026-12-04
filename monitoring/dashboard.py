#!/usr/bin/env python3
"""
Pantalla única para la máquina de Monitoreo/Análisis: estado y SLA de los 5 servicios +
últimas alertas del equipo (propias de sla_monitor.py, de log_analyzer.py, de traffic/, o
mandadas a mano desde cualquier laptop con `python alerts.py send "..."`).

No sustituye a sla_monitor.py ni a log_analyzer.py — este dashboard SOLO MUESTRA lo que esos
dos (y cualquier otro script) manden por el bus de alertas. Corran sla_monitor.py y
log_analyzer.py en otras terminales de la misma máquina con --alert-secret, y aquí ven todo
junto.

Uso:
    python dashboard.py --secret-file secret.txt
"""
from __future__ import annotations

import argparse
import threading
import time
from collections import deque

from alerts import AlertBus

MAX_ALERTS_SHOWN = 20


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--secret-file", default="secret.txt")
    args = parser.parse_args()

    with open(args.secret_file, "r", encoding="utf-8") as f:
        secret = f.read().strip()
    bus = AlertBus(secret)

    alerts: deque[str] = deque(maxlen=MAX_ALERTS_SHOWN)
    lock = threading.Lock()

    def listener():
        for ts, msg, src_ip in bus.listen():
            with lock:
                alerts.appendleft(f"{ts} [{src_ip}] {msg}")

    threading.Thread(target=listener, daemon=True).start()

    print("[*] Dashboard del equipo — Ctrl+C para salir")
    print("[*] Mandando y escuchando alertas por la red local (ver monitoring/alerts.py)\n")

    try:
        while True:
            with lock:
                snapshot = list(alerts)
            print("\033[2J\033[H", end="")  # limpia pantalla (ANSI; funciona en terminales modernas)
            print(f"=== GCC Dubai 2026 — Dashboard de equipo === {time.strftime('%H:%M:%S')}\n")
            print("Últimas alertas (más reciente arriba):")
            if not snapshot:
                print("  (sin alertas todavía)")
            for line in snapshot:
                print(f"  {line}")
            time.sleep(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
