#!/usr/bin/env python3
"""
FIM — File Integrity Monitor. Responde la pregunta: "¿alguien me creó, modificó o borró un
archivo que yo no toqué?" Útil para detectar que un rival logró ejecución de código en uno
de nuestros servicios (p.ej. subió un webshell, modificó un binario) ANTES de que se note
por otro lado.

Corre SIEMPRE desde la laptop de Monitoreo, nunca dentro del vulnbox: le pide al vulnbox los
hashes (sha256sum) por SSH, sin copiar archivos, y compara acá. Así las alertas salen desde
la red del equipo (el broadcast UDP de alerts.py no cruza la VPN del juego si corriera desde
el vulnbox).

Cómo funciona:
  1. `baseline`: pide por SSH el hash SHA-256 de cada archivo en las rutas dadas y lo guarda
     en un .json local. Corran esto justo después de aplicar un parche intencional (para que
     el parche no salga como "alerta falsa").
  2. `check`: vuelve a pedir los hashes y compara contra el baseline. Reporta archivos
     nuevos, modificados o borrados que no esperaban.
  3. `watch`: repite `check` cada N segundos y manda alertas por el bus del equipo
     (monitoring/alerts.py) cuando detecta un cambio.

Uso:
    # primera vez, o justo después de aplicar un parche a propósito:
    python fim.py baseline --remote user@vulnbox /ruta/servicio1 /ruta/servicio2 --out baseline.json

    # una sola revisión:
    python fim.py check --remote user@vulnbox --baseline baseline.json

    # vigilancia continua con alertas al equipo:
    python fim.py watch --remote user@vulnbox --baseline baseline.json --interval 20 --alert-secret secret.txt

Requiere: cliente SSH (ya lo usan en todo el kit) y que `sha256sum` exista en el vulnbox
(viene en casi cualquier Linux; si no, usar `shasum -a 256` cambiando REMOTE_HASH_CMD abajo).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import time

REMOTE_HASH_CMD = "sha256sum"


def remote_snapshot(remote: str, paths: list[str]) -> dict[str, str]:
    """Pide al vulnbox el hash de cada archivo bajo `paths`, en una sola conexión SSH."""
    quoted_paths = " ".join(f"'{p}'" for p in paths)
    remote_cmd = (
        f"find {quoted_paths} -type f -exec {REMOTE_HASH_CMD} {{}} \\; 2>/dev/null"
    )
    result = subprocess.run(
        ["ssh", remote, remote_cmd],
        capture_output=True,
        text=True,
        timeout=120,
    )
    files: dict[str, str] = {}
    for line in result.stdout.splitlines():
        # formato de sha256sum: "<hash>  <ruta>"
        parts = line.split(None, 1)
        if len(parts) == 2:
            file_hash, path = parts
            files[path.strip()] = file_hash.strip()
    return files


def cmd_baseline(args):
    data = remote_snapshot(args.remote, args.paths)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"remote": args.remote, "paths": args.paths, "files": data}, f, indent=2)
    print(f"[+] Baseline guardado en {args.out} ({len(data)} archivos, vía {args.remote})")


def diff_once(baseline_path: str) -> list[str]:
    with open(baseline_path, "r", encoding="utf-8") as f:
        saved = json.load(f)

    old_files: dict[str, str] = saved["files"]
    new_files = remote_snapshot(saved["remote"], saved["paths"])

    alerts = []
    for path, old_hash in old_files.items():
        if path not in new_files:
            alerts.append(f"BORRADO: {path}")
        elif new_files[path] != old_hash:
            alerts.append(f"MODIFICADO: {path}")
    for path in new_files:
        if path not in old_files:
            alerts.append(f"NUEVO: {path}")
    return alerts


def cmd_check(args):
    alerts = diff_once(args.baseline)
    if not alerts:
        print("[*] Sin cambios respecto al baseline.")
    for a in alerts:
        print(f"⚠️  {a}")


def cmd_watch(args):
    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        with open(args.alert_secret, "r", encoding="utf-8") as f:
            bus = AlertBus(f.read().strip())

    print(f"[*] FIM vigilando cada {args.interval}s contra {args.baseline} (Ctrl+C para salir)")
    while True:
        try:
            alerts = diff_once(args.baseline)
        except Exception as e:  # noqa: BLE001
            print(f"{time.strftime('%H:%M:%S')} (no se pudo chequear: {e})")
            time.sleep(args.interval)
            continue

        ts = time.strftime("%H:%M:%S")
        for a in alerts:
            msg = f"FIM {a}"
            print(f"{ts} ⚠️  {msg}")
            if bus:
                bus.send(msg[:200])
        if not alerts:
            print(f"{ts} (sin cambios)")
        time.sleep(args.interval)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    p_baseline = sub.add_parser("baseline", help="tomar la foto inicial")
    p_baseline.add_argument("--remote", required=True, help="user@vulnbox")
    p_baseline.add_argument("paths", nargs="+", help="rutas remotas a vigilar")
    p_baseline.add_argument("--out", default="baseline.json")
    p_baseline.set_defaults(func=cmd_baseline)

    p_check = sub.add_parser("check", help="comparar una sola vez contra el baseline")
    p_check.add_argument("--baseline", default="baseline.json")
    p_check.set_defaults(func=cmd_check)

    p_watch = sub.add_parser("watch", help="vigilar en bucle y alertar al equipo")
    p_watch.add_argument("--baseline", default="baseline.json")
    p_watch.add_argument("--interval", type=int, default=20)
    p_watch.add_argument("--alert-secret")
    p_watch.set_defaults(func=cmd_watch)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
