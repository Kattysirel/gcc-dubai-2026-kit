#!/usr/bin/env python3
"""
Monitor de disponibilidad (SLA) de nuestros propios servicios.

No reemplaza al checker oficial del jurado (ese decide los puntos reales), pero nos avisa
rápido si un servicio se cayó o quedó MUMBLE/CORRUPT después de un deploy o un parche,
para no enterarnos varias rondas después por la tabla.

Si se le da --alert-secret, avisa por monitoring/alerts.py a toda máquina del equipo que
esté escuchando (típicamente la de Defensa) SOLO cuando un servicio CAMBIA de estado — no
en cada chequeo, para no saturar.

Uso:
    python sla_monitor.py --config services.yaml
    python sla_monitor.py --config services.yaml --alert-secret secret.txt

Formato de services.yaml:

    check_interval_seconds: 20
    services:
      - name: portal
        type: http
        url: "http://127.0.0.1:8080/health"
        expect_status: 200
        expect_contains: "ok"
      - name: archivos
        type: tcp
        host: "127.0.0.1"
        port: 2121
"""
from __future__ import annotations

import argparse
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass
class CheckResult:
    name: str
    status: str  # OK | MUMBLE | CORRUPT | DOWN
    detail: str


def check_http(svc: dict, timeout: float) -> CheckResult:
    try:
        with urllib.request.urlopen(svc["url"], timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            expect_status = svc.get("expect_status")
            expect_contains = svc.get("expect_contains")
            if expect_status and resp.status != expect_status:
                return CheckResult(svc["name"], "MUMBLE", f"status {resp.status} != {expect_status}")
            if expect_contains and expect_contains not in body:
                return CheckResult(svc["name"], "MUMBLE", "contenido esperado no encontrado")
            return CheckResult(svc["name"], "OK", f"status {resp.status}")
    except urllib.error.HTTPError as e:
        return CheckResult(svc["name"], "MUMBLE", f"HTTP {e.code}")
    except Exception as e:  # noqa: BLE001
        return CheckResult(svc["name"], "DOWN", str(e))


def check_tcp(svc: dict, timeout: float) -> CheckResult:
    try:
        with socket.create_connection((svc["host"], svc["port"]), timeout=timeout):
            return CheckResult(svc["name"], "OK", "conectó")
    except Exception as e:  # noqa: BLE001
        return CheckResult(svc["name"], "DOWN", str(e))


CHECKERS = {"http": check_http, "tcp": check_tcp}


def run_once(services: list[dict], timeout: float) -> list[CheckResult]:
    results = []
    for svc in services:
        checker = CHECKERS.get(svc.get("type", "tcp"))
        if not checker:
            results.append(CheckResult(svc["name"], "DOWN", f"tipo desconocido: {svc.get('type')}"))
            continue
        results.append(checker(svc, timeout))
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="services.yaml")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--alert-secret", help="secret.txt para avisar a Defensa cuando cambia el estado")
    args = parser.parse_args()

    import yaml  # pip install pyyaml

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        with open(args.alert_secret, "r", encoding="utf-8") as f:
            bus = AlertBus(f.read().strip())

    interval = cfg.get("check_interval_seconds", 20)
    history: dict[str, list[str]] = {svc["name"]: [] for svc in cfg["services"]}
    last_status: dict[str, str] = {}

    while True:
        results = run_once(cfg["services"], timeout=5.0)
        ts = time.strftime("%H:%M:%S")
        for r in results:
            history[r.name].append(r.status)
            ok_count = sum(1 for s in history[r.name] if s == "OK")
            sla = ok_count / len(history[r.name])
            marker = "✅" if r.status == "OK" else "⚠️" if r.status in ("MUMBLE", "CORRUPT") else "🔴"
            print(f"{ts} {marker} {r.name:<15} {r.status:<8} SLA={sla:.0%}  ({r.detail})")

            if bus and last_status.get(r.name) != r.status:
                bus.send(f"{r.name} paso a {r.status} ({r.detail})")
            last_status[r.name] = r.status

        if args.once:
            break
        time.sleep(interval)


if __name__ == "__main__":
    main()
