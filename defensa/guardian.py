#!/usr/bin/env python3
"""
guardian.py — devuelve a su sitio lo que un rival toca para quedarse en el vulnbox.

El monitoreo (fim.py, procwatch.py) AVISA de los cambios; guardian los DESHACE. Cuida los
archivos de acceso: authorized_keys, crontabs, sudoers, ld.so.preload, passwd/shadow/group.
Nunca toca los servicios del juego ni sus archivos, ni nada del organizador.

Subcomandos:
  foto                   guarda la versión BUENA de esos archivos (con el vulnbox limpio)
  vigilar [--cada 10]    cada N s compara con la foto y devuelve a la versión buena lo que
                         cambió (y borra los archivos nuevos que aparecieron, p.ej. un
                         /etc/cron.d/x). Avisa al equipo cada vez que deshace algo.
                         --solo-mostrar: no deshace, solo dice qué deshacería.
  aceptar RUTA           el cambio fue nuestro: la versión actual pasa a ser la buena
  matar PID [--arbol]    mata un proceso del rival (muestra antes quién es). Se niega si es
                         del organizador o si escucha un puerto de servicio (eso tumbaría
                         el servicio -> DOWN), salvo --forzar.
  inmutable on|off RUTA  chattr +i / -i: ni root puede cambiar el archivo sin quitarlo antes.
                         Se niega dentro de la carpeta de un servicio (el servicio podría
                         necesitar escribirlo) salvo --forzar.

Uso:
    python3 defensa/guardian.py foto
    python3 defensa/guardian.py vigilar --cada 10
    python3 defensa/guardian.py matar 4242 --arbol
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comun import (ARCHIVOS_ACCESO, DATOS, SIEMPRE, aviso, avisar_equipo, bitacora, capturar,  # noqa: E402
                   cargar_config, conectar, confirmar, error, guardar_foto, info, leer_foto, ok, q,
                   sha256)

BUENO = DATOS / "guardian" / "bueno"


def patrones(cfg: dict) -> list[str]:
    return (cfg.get("guardian") or {}).get("archivos") or ARCHIVOS_ACCESO


def es_organizador(texto: str, cfg: dict) -> bool:
    t = texto.lower()
    return any(m.lower() in t for m in cfg.get("organizador", []) if m)


def cmd_foto(cfg, vb, a):
    foto = capturar(vb, patrones(cfg))
    guardar_foto(BUENO, foto)
    ok(f"Foto buena: {sum(v is not None for v in foto.values())} archivo(s) en {BUENO}")
    bitacora("guardian_foto", archivos=sorted(foto))


def diferencias(vb, cfg) -> tuple[dict, list[tuple[str, bytes | None, bytes | None]]]:
    bueno = leer_foto(BUENO)
    actual = capturar(vb, patrones(cfg))
    difs = []
    for ruta in sorted(set(bueno) | set(actual)):
        b, x = bueno.get(ruta), actual.get(ruta)
        if (b is None) != (x is None) or (b is not None and sha256(b) != sha256(x)):
            if b is None and ruta not in bueno and x is not None and ruta in SIEMPRE:
                continue
            difs.append((ruta, b, x))
    return bueno, difs


def resumen(b: bytes | None, x: bytes | None) -> str:
    if b is None:
        return "archivo NUEVO: " + (x or b"")[:120].decode("utf-8", "replace").replace("\n", " | ")
    if x is None:
        return "lo BORRARON"
    vb_, vx = set(b.decode("utf-8", "replace").splitlines()), set(x.decode("utf-8", "replace").splitlines())
    mas = [l for l in vx - vb_ if l.strip()]
    menos = [l for l in vb_ - vx if l.strip()]
    partes = []
    if mas:
        partes.append("+ " + " | ".join(l[:70] for l in mas[:3]))
    if menos:
        partes.append("- " + " | ".join(l[:70] for l in menos[:3]))
    return "; ".join(partes) or "cambió (mismo contenido por líneas, otro orden o espacios)"


def deshacer(vb, ruta: str, bueno: bytes | None) -> tuple[bool, str]:
    if bueno is None:
        rc, _, err = vb.correr(f"chattr -i {q(ruta)} 2>/dev/null; rm -f {q(ruta)}")
        return rc == 0, err.strip()
    vb.correr(f"chattr -i {q(ruta)} 2>/dev/null; mkdir -p {q(ruta.rsplit('/', 1)[0])}")
    return vb.escribir_atomico(ruta, bueno)


def cmd_vigilar(cfg, vb, a):
    if not (BUENO / "manifiesto.json").exists():
        sys.exit("[X] No hay foto buena. Primero: guardian.py foto (con el vulnbox limpio)")
    if not a.una_vez:
        info(f"Vigilando {len(leer_foto(BUENO))} archivo(s) de acceso cada {a.cada}s "
             f"({'solo mostrar' if a.solo_mostrar else 'deshaciendo cambios'})")
    while True:
        try:
            _, difs = diferencias(vb, cfg)
        except Exception as e:  # SSH cortado: reintentar, nunca morir
            aviso(f"no pude leer el vulnbox ({e}); reintento")
            time.sleep(a.cada)
            continue
        for ruta, b, x in difs:
            texto = resumen(b, x)
            if a.solo_mostrar:
                aviso(f"{ruta}: {texto}  (no deshecho: --solo-mostrar)")
                continue
            listo, err = deshacer(vb, ruta, b)
            if listo:
                ok(f"DESHECHO {ruta}: {texto}")
                bitacora("guardian_deshizo", ruta=ruta, cambio=texto)
                avisar_equipo(cfg, f"🚨 guardian: alguien cambió {ruta} ({texto[:150]}); devuelto a la versión buena")
            else:
                error(f"No pude deshacer {ruta}: {err}")
        if a.una_vez:
            return
        time.sleep(a.cada)


def cmd_aceptar(cfg, vb, a):
    foto = leer_foto(BUENO)
    actual = vb.leer(a.ruta) if vb.existe(a.ruta) else None
    foto[a.ruta] = actual
    guardar_foto(BUENO, foto)
    ok(f"{a.ruta}: la versión actual es ahora la buena")
    bitacora("guardian_aceptar", ruta=a.ruta)


def cmd_matar(cfg, vb, a):
    pid = str(int(a.pid))
    rc, out, _ = vb.correr(f"ps -o user=,ppid=,lstart=,cmd= -p {pid}; echo '--exe'; readlink /proc/{pid}/exe; "
                           f"echo '--cwd'; readlink /proc/{pid}/cwd; echo '--hijos'; pgrep -P {pid}; "
                           f"echo '--puertos'; ss -Hltnup 2>/dev/null | grep 'pid={pid},'")
    if "--exe" not in out or not out.split("--exe")[0].strip():
        sys.exit(f"[X] No existe el proceso {pid}")
    print(out)
    if es_organizador(out, cfg) and not a.forzar:
        sys.exit("[X] Parece del ORGANIZADOR: no lo toco (--forzar si estás segura de que no)")
    puertos = out.split("--puertos")[1].strip()
    if puertos and not a.forzar:
        sys.exit("[X] Ese proceso ESCUCHA un puerto: si es un servicio, matarlo = DOWN.\n"
                 "    Si de verdad es del rival (un bind shell), repite con --forzar.")
    hijos = [h for h in out.split("--hijos")[1].split("--puertos")[0].split() if h.isdigit()]
    objetivo = [pid] + (hijos if a.arbol else [])
    if not confirmar(f"¿Matar {' '.join(objetivo)}?", a.si):
        return
    # primero se congela (STOP) para que no se reproduzca, luego se mata
    rc, _, err = vb.correr(f"kill -STOP {' '.join(objetivo)} 2>/dev/null; kill -9 {' '.join(objetivo)}")
    (ok if rc == 0 else error)("Proceso(s) muerto(s)" if rc == 0 else err.strip())
    bitacora("guardian_matar", pids=objetivo, info=out[:500])
    avisar_equipo(cfg, f"🔄 guardian: proceso del rival {pid} matado")
    aviso("Buscar por dónde entró: los cambios de archivos (respaldo.py historial) y el tráfico.")


def cmd_inmutable(cfg, vb, a):
    rutas_svc = [s["ruta"].rstrip("/") + "/" for s in cfg["servicios"]]
    if a.estado == "on" and any(a.ruta.startswith(r) for r in rutas_svc) and not a.forzar:
        sys.exit("[X] Está dentro de la carpeta de un servicio: si el servicio lo escribe, falla "
                 "(MUMBLE). --forzar solo si sabes que el servicio nunca lo escribe.")
    signo = "+i" if a.estado == "on" else "-i"
    rc, _, err = vb.correr(f"chattr {signo} {q(a.ruta)} && lsattr -d {q(a.ruta)}")
    (ok if rc == 0 else error)(f"chattr {signo} {a.ruta}" if rc == 0 else err.strip())
    if rc == 0:
        bitacora("guardian_inmutable", ruta=a.ruta, estado=a.estado)


def main():
    ap = argparse.ArgumentParser(description="Deshace lo que un rival toca para quedarse en el vulnbox.")
    ap.add_argument("--config")
    ap.add_argument("--vulnbox")
    ap.add_argument("--local", action="store_true", help="el 'vulnbox' es esta máquina (pruebas)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("foto")
    p = sub.add_parser("vigilar")
    p.add_argument("--cada", type=float, default=10)
    p.add_argument("--solo-mostrar", action="store_true")
    p.add_argument("--una-vez", action="store_true")
    p = sub.add_parser("aceptar")
    p.add_argument("ruta")
    p = sub.add_parser("matar")
    p.add_argument("pid")
    p.add_argument("--arbol", action="store_true", help="también sus hijos")
    p.add_argument("--forzar", action="store_true")
    p.add_argument("--si", action="store_true")
    p = sub.add_parser("inmutable")
    p.add_argument("estado", choices=["on", "off"])
    p.add_argument("ruta")
    p.add_argument("--forzar", action="store_true")
    a = ap.parse_args()
    cfg = cargar_config(a.config)
    vb = conectar(cfg, a.vulnbox, a.local)
    try:
        {"foto": cmd_foto, "vigilar": cmd_vigilar, "aceptar": cmd_aceptar, "matar": cmd_matar,
         "inmutable": cmd_inmutable}[a.cmd](cfg, vb, a)
    except KeyboardInterrupt:
        pass
    finally:
        vb.cerrar()


if __name__ == "__main__":
    main()
