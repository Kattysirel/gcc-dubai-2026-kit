#!/usr/bin/env python3
"""
Runner de ataque automático — "flag farm".

Cada ronda:
  1. Importa todos los exploits de exploits/*.py (función run(target, timeout)).
  2. Ejecuta cada exploit contra cada target de config.yaml, en paralelo.
  3. Junta las flags nuevas (deduplicadas contra lo ya enviado).
  4. Las envía al jurado en lotes vía submitter.Submitter.
  5. Registra todo en flagfarm.log para poder revisar qué pasó.

Uso:
    python attack_runner.py --config config.yaml
    python attack_runner.py --config config.yaml --once   # una sola ronda, para probar

Requiere: pyyaml  (pip install pyyaml)
"""
from __future__ import annotations

import argparse
import importlib.util
import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from submitter import Submitter

EXPLOITS_DIR = Path(__file__).parent / "exploits"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[
        logging.FileHandler(Path(__file__).parent / "flagfarm.log", encoding="utf-8"),
        logging.StreamHandler(),
    ],
)
log = logging.getLogger("flagfarm")


def load_config(path: str) -> dict:
    import yaml  # pip install pyyaml

    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_exploits() -> dict[str, callable]:
    exploits = {}
    for py_file in sorted(EXPLOITS_DIR.glob("*.py")):
        if py_file.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(py_file.stem, py_file)
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)  # type: ignore[union-attr]
        except Exception as e:  # noqa: BLE001
            log.error("No se pudo cargar %s: %s", py_file.name, e)
            continue
        if hasattr(module, "run"):
            exploits[py_file.stem] = module.run
        else:
            log.warning("%s no tiene función run(target, timeout), se ignora", py_file.name)
    return exploits


def run_round(exploits: dict[str, callable], targets: list[str], timeout: float,
              avisar=None) -> list[str]:
    found: list[str] = []
    with ThreadPoolExecutor(max_workers=max(4, len(targets))) as pool:
        futures = {}
        for name, fn in exploits.items():
            for target in targets:
                fut = pool.submit(fn, target, timeout)
                futures[fut] = (name, target)
        for fut in as_completed(futures):
            name, target = futures[fut]
            try:
                flags = fut.result() or []
            except Exception as e:  # noqa: BLE001
                log.error("Exploit %s contra %s falló: %s", name, target, e)
                continue
            if flags:
                log.info("Exploit %s contra %s: %d flag(s)", name, target, len(flags))
                found.extend(flags)
                if avisar:
                    avisar(name)  # mismo bug => defensa debe parcharlo en nuestro vulnbox
    return found


def _abrir_bus(cfg: dict):
    """Bus de alertas hacia defensa/monitoreo (el mismo secret.txt del equipo).
    Si no está configurado o falla, devuelve None y el ataque sigue igual."""
    ruta = cfg.get("alert_secret")
    if not ruta:
        return None
    import sys
    p = Path(ruta)
    if not p.is_absolute():
        p = (Path(__file__).parent / p).resolve()
    try:
        sys.path.insert(0, str((Path(__file__).parent.parent / "monitoring").resolve()))
        from alerts import AlertBus
        return AlertBus(p.read_text(encoding="utf-8").strip())
    except Exception as e:  # noqa: BLE001
        log.warning("No se pudo abrir el bus hacia defensa (%s); el ataque sigue sin avisar.", e)
        return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--once", action="store_true", help="correr una sola ronda y salir")
    args = parser.parse_args()

    cfg = load_config(args.config)
    targets = cfg["targets"]
    round_seconds = cfg.get("round_seconds", 60)
    batch_size = cfg.get("batch_size", 50)

    submitter = Submitter(cfg["submit"])
    seen: set[str] = set()

    # Aviso a defensa: si un exploit funciona contra un rival, el MISMO bug lo tenemos
    # nosotros (vulnbox idénticos) -> hay que parchar ese servicio. Se avisa una vez por
    # exploit, por el bus del equipo, y sale en el tablero como alerta ATAQUE (roja).
    bus = _abrir_bus(cfg)
    reportados: set[str] = set()

    def avisar(nombre: str) -> None:
        if not bus or nombre in reportados:
            return
        reportados.add(nombre)
        bus.send(f"🚨 ATAQUE '{nombre}' funciona contra rivales -> PARCHAR ese servicio "
                 f"en nuestro vulnbox (mismo bug)"[:400])

    if bus:
        log.info("Avisos a defensa: ACTIVOS (al explotar, se avisa por el bus del equipo).")

    log.info("Flag farm iniciado | %d targets | ronda=%ss", len(targets), round_seconds)

    while True:
        exploits = load_exploits()  # recarga por si agregaron un exploit nuevo en caliente
        if not exploits:
            log.warning("No hay exploits en %s todavía.", EXPLOITS_DIR)

        t0 = time.monotonic()
        flags = run_round(exploits, targets, timeout=min(10.0, round_seconds / 3), avisar=avisar)
        new_flags = [f for f in flags if f not in seen]
        seen.update(new_flags)

        if new_flags:
            log.info("Enviando %d flag(s) nueva(s) al jurado...", len(new_flags))
            for i in range(0, len(new_flags), batch_size):
                batch = new_flags[i : i + batch_size]
                for result in submitter.submit_batch(batch):
                    level = log.info if result.ok else log.warning
                    level("submit %s -> ok=%s detail=%s", result.flag[:12] + "...", result.ok, result.detail)

        if args.once:
            break

        elapsed = time.monotonic() - t0
        time.sleep(max(0.0, round_seconds - elapsed))


if __name__ == "__main__":
    main()
