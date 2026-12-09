#!/usr/bin/env python3
"""
probar.py — probar UN exploit a mano antes de dejarlo en la granja.

Mientras desarrollas un exploit, con esto lo lanzas contra un rival (o contra
todos los de config.yaml) y ves si saca flags, sin tocar la granja.

Uso:
    python3 probar.py exploits/portal_sqli.py 10.10.1.1     # contra un rival
    python3 probar.py exploits/portal_sqli.py               # contra todos (config.yaml)

Cuando saque flags, dejalo en exploits/ con nombre SIN "_" y el runner lo correra
cada ronda contra todos.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

AQUI = Path(__file__).parent


def cargar(ruta: Path):
    spec = importlib.util.spec_from_file_location(ruta.stem, ruta)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    if not hasattr(mod, "run"):
        sys.exit(f"[X] {ruta} no tiene funcion run(target, timeout)")
    return mod.run


def targets_de_config() -> list[str]:
    cfg = AQUI / "config.yaml"
    if not cfg.exists():
        sys.exit("[X] No hay config.yaml y no diste un target. Uso: probar.py EXPLOIT [target]")
    try:
        import yaml
    except Exception:
        sys.exit("[X] Falta pyyaml (pip install pyyaml) para leer config.yaml")
    return yaml.safe_load(cfg.read_text(encoding="utf-8")).get("targets", [])


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit("Uso: python3 probar.py exploits/mi_exploit.py [target]")
    ruta = Path(sys.argv[1])
    if not ruta.is_absolute():
        ruta = (AQUI / ruta).resolve() if not ruta.exists() else ruta
    if not ruta.exists():
        sys.exit(f"[X] No existe: {ruta}")

    run = cargar(ruta)
    targets = [sys.argv[2]] if len(sys.argv) > 2 else targets_de_config()

    print(f"[*] Probando {ruta.name} contra {len(targets)} objetivo(s)...\n")
    total = 0
    for t in targets:
        try:
            flags = run(t, 5.0) or []
        except Exception as e:  # noqa: BLE001
            print(f"  {t:18}  ERROR: {e}")
            continue
        if flags:
            total += len(flags)
            print(f"  {t:18}  {len(flags)} flag(s): {flags}")
        else:
            print(f"  {t:18}  (nada)")
    print(f"\n[+] Total: {total} flag(s). "
          + ("Listo para la granja (quitale el '_' y dejalo en exploits/)." if total
             else "No saco flags: revisa URL/parametro/payload."))


if __name__ == "__main__":
    main()
