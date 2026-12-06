#!/usr/bin/env python3
"""
respaldo.py — punto 2 de la defensa: respaldos completos, de la base de datos y versiones.

Todo se guarda en NUESTRA laptop (defensa/datos/), nunca en el vulnbox (un rival con acceso
lo borraría, y llenaría el disco del vulnbox). Lo pesado corre con nice/ionice para no
quitarle CPU ni disco a los servicios. Nada de esto reinicia servicios.

Subcomandos:
  completo           A las 11:00, antes de tocar nada. Por servicio: tar del código +
                     volcado en caliente de la BD + lista de hashes. Más los `extra` de la
                     config (docker-compose, units de systemd...).
  bd [SERVICIO]      Solo el volcado en caliente de las bases de datos. Con --cada 300 lo
                     repite cada 5 min (para no perder flags viejas si algo borra la BD).
  espejo [SERVICIO]  Trae el código a defensa/datos/espejo/<servicio>/ y hace commit en un
                     git local: historial de versiones (nuestras y de cualquiera que toque el
                     código). Esa copia es también donde se lee y prepara cada parche.
                     Con --cada 120 lo repite. No alerta (eso lo hace fim.py del monitoreo).
  historial SERVICIO Versiones del espejo y qué archivos cambiaron en cada una.
  restaurar SERVICIO [ARCHIVO] [--version V | --tar T]
                     Devuelve un archivo (o todo el código del servicio) a una versión buena,
                     archivo por archivo con mv atómico, y recarga el servicio según su
                     `recarga`. Por defecto usa la última versión del espejo.
  restaurar-bd SERVICIO [--volcado V]
                     Carga un volcado de BD. Pierde lo guardado después de ese volcado:
                     solo si la BD fue borrada o destruida.
  lista              Respaldos guardados.

Uso:
    python3 defensa/respaldo.py completo
    python3 defensa/respaldo.py bd --cada 300
    python3 defensa/respaldo.py espejo --cada 120
    python3 defensa/respaldo.py restaurar servicio_1 app/views.py --aplicar
"""
from __future__ import annotations

import argparse
import io
import json
import subprocess
import sys
import tarfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comun import (DATOS, aviso, avisar_equipo, bitacora, cargar_config, conectar, confirmar,  # noqa: E402
                   error, info, ok, q, recargar, sello, servicio, sha256)

RESP = DATOS / "respaldos"
ESPEJO = DATOS / "espejo"
BAJA = "nice -n 15 ionice -c3 "   # prioridad mínima: el servicio primero
# Lo que no vale la pena traer al espejo (pesado y no es código).
EXCLUIR = ["node_modules", ".venv", "venv", "__pycache__", "*.pyc", ".cache", "*.log"]


def _tar_remoto(vb, svc: dict, excluir: list[str] | None = None) -> bytes | None:
    ruta = svc["ruta"].rstrip("/")
    padre, base = ruta.rsplit("/", 1) if "/" in ruta[1:] else ("/", ruta.lstrip("/"))
    ex = " ".join(f"--exclude={q(e)}" for e in (excluir or []))
    baja = BAJA if not svc.get("contenedor") else ""  # ionice puede no existir en el contenedor
    rc, out, err = vb.correr(f"{baja}tar czf - {ex} -C {q(padre or '/')} {q(base)}", binario=True,
                             contenedor=svc.get("contenedor"), timeout=600)
    if rc not in (0, 1) or not out:  # 1 = "un archivo cambió mientras lo leía": es normal
        error(f"{svc['nombre']}: tar falló: {err.strip()[:200]}")
        return None
    return out


def volcar_bd(vb, bd: dict) -> tuple[bytes | None, str]:
    """Volcado en caliente, sin parar la BD. Devuelve (datos, extensión)."""
    tipo, cont = bd.get("tipo"), bd.get("contenedor")
    if tipo == "sqlite":
        r = q(bd["ruta"])
        tmp = "/tmp/.defensa_bd.sqlite3"
        vb.anunciar(tmp, None, cont, temporal=True)  # fim (docker diff) lo vería en el contenedor
        cmd = (f"rm -f {tmp}; if command -v sqlite3 >/dev/null; then sqlite3 {r} \".backup {tmp}\"; "
               f"elif command -v python3 >/dev/null; then python3 -c \"import sqlite3,sys;"
               f"a=sqlite3.connect(sys.argv[1]);b=sqlite3.connect(sys.argv[2]);a.backup(b);b.close()\" {r} {tmp}; "
               f"else cp {r} {tmp}; fi && cat {tmp}; rm -f {tmp}")
        ext = "sqlite3"
    elif tipo == "mysql":
        clave = f"-p{q(str(bd['clave']))}" if bd.get("clave") else ""
        base = q(bd["base"]) if bd.get("base") else "--all-databases"
        cmd = (f"(command -v mysqldump >/dev/null && D=mysqldump || D=mariadb-dump; "
               f"$D --single-transaction --quick -u {q(bd.get('usuario', 'root'))} {clave} {base})")
        ext = "sql"
    elif tipo == "postgres":
        base = q(bd.get("base", "postgres"))
        cmd = f"pg_dump -U {q(bd.get('usuario', 'postgres'))} {base}"
        ext = "sql"
    else:
        return None, f"tipo de BD desconocido: {tipo!r}"
    rc, out, err = vb.correr(cmd, binario=True, contenedor=cont, timeout=300)
    if rc != 0 or not out:
        return None, err.strip()[:200]
    return out, ext


def cmd_completo(cfg, vb, a):
    carpeta = RESP / f"completo_{sello()}"
    carpeta.mkdir(parents=True, exist_ok=True)
    resumen = {}
    for svc in cfg["servicios"]:
        n = svc["nombre"]
        datos = _tar_remoto(vb, svc)
        if datos:
            (carpeta / f"{n}.tar.gz").write_bytes(datos)
            ok(f"{n}: código {len(datos) // 1024} KB")
        rc, hashes, _ = vb.correr(f"{BAJA if not svc.get('contenedor') else ''}find {q(svc['ruta'])} "
                                  "-type f -exec sha256sum {} + 2>/dev/null", contenedor=svc.get("contenedor"),
                                  timeout=300)
        (carpeta / f"{n}.sha256").write_text(hashes)
        resumen[n] = {"tar": bool(datos), "archivos": len(hashes.splitlines())}
        if svc.get("bd"):
            bd, ext = volcar_bd(vb, svc["bd"])
            if bd:
                (carpeta / f"{n}.bd.{ext}").write_bytes(bd)
                ok(f"{n}: base de datos {len(bd) // 1024} KB")
            else:
                error(f"{n}: no se pudo volcar la BD: {ext}")
            resumen[n]["bd"] = bool(bd)
    for extra in cfg.get("extra", []):
        rc, out, _ = vb.correr(f"{BAJA}tar czf - {q(extra)}", binario=True, timeout=300)
        if out:
            nombre = extra.strip("/").replace("/", "__") + ".tar.gz"
            (carpeta / nombre).write_bytes(out)
            ok(f"extra {extra}")
    (carpeta / "resumen.json").write_text(json.dumps(resumen, indent=1))
    bitacora("respaldo_completo", carpeta=str(carpeta), resumen=resumen)
    ok(f"Respaldo completo en {carpeta}")
    # el espejo arranca con la misma foto: primera versión del historial
    cmd_espejo(cfg, vb, a)


def cmd_bd(cfg, vb, a):
    while True:
        for svc in cfg["servicios"]:
            if not svc.get("bd") or (a.servicio and svc["nombre"] != a.servicio):
                continue
            datos, ext = volcar_bd(vb, svc["bd"])
            if not datos:
                error(f"{svc['nombre']}: volcado falló: {ext}")
                continue
            d = RESP / "bd" / svc["nombre"]
            d.mkdir(parents=True, exist_ok=True)
            archivo = d / f"{sello()}.{ext}"
            archivo.write_bytes(datos)
            viejos = sorted(d.glob(f"*.{ext}"))[:-a.guardar]  # quedarse con los últimos N
            for v in viejos:
                v.unlink()
            ok(f"{svc['nombre']}: BD volcada ({len(datos) // 1024} KB) -> {archivo.name}")
        if not a.cada:
            return
        time.sleep(a.cada)


def _git(carpeta: Path, *args) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(carpeta), *args], capture_output=True, text=True)


def cmd_espejo(cfg, vb, a):
    while True:
        for svc in cfg["servicios"]:
            if getattr(a, "servicio", None) and svc["nombre"] != a.servicio:
                continue
            d = ESPEJO / svc["nombre"]
            datos = _tar_remoto(vb, svc, EXCLUIR + svc.get("excluir", []))
            if not datos:
                continue
            if not (d / ".git").exists():
                d.mkdir(parents=True, exist_ok=True)
                _git(d, "init", "-q")
                _git(d, "config", "user.name", "defensa")
                _git(d, "config", "user.email", "defensa@local")
            # reemplazar el contenido (menos .git) por lo que hay ahora en el vulnbox
            for p in d.iterdir():
                if p.name != ".git":
                    subprocess.run(["rm", "-rf", str(p)])
            with tarfile.open(fileobj=io.BytesIO(datos), mode="r:gz") as t:
                t.extractall(d, filter="data")
            _git(d, "add", "-A")
            if _git(d, "diff", "--cached", "--quiet").returncode == 0:
                if not getattr(a, "cada", None) and not getattr(a, "silencioso", False):
                    info(f"{svc['nombre']}: sin cambios")
                continue
            cambios = _git(d, "diff", "--cached", "--name-status").stdout.strip().splitlines()
            _git(d, "commit", "-q", "-m", f"{sello()} espejo")
            ok(f"{svc['nombre']}: nueva versión ({len(cambios)} archivo(s)) " + ", ".join(cambios[:5]))
        if not getattr(a, "cada", None):
            return
        time.sleep(a.cada)


def cmd_historial(cfg, vb, a):
    d = ESPEJO / a.servicio
    print(_git(d, "log", "--name-status", "--format=%n== %h  %s").stdout or "sin historial")


def _base_espejo(svc) -> str:
    return svc["ruta"].rstrip("/").rsplit("/", 1)[-1]


def cmd_restaurar(cfg, vb, a):
    svc = servicio(cfg, a.servicio)
    ruta = svc["ruta"].rstrip("/")
    archivos: dict[str, bytes] = {}
    exec_bit: set[str] = set()
    if a.tar:
        with tarfile.open(a.tar, "r:gz") as t:
            for m in t.getmembers():
                if m.isfile():
                    rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
                    archivos[rel] = t.extractfile(m).read()
                    if m.mode & 0o100:
                        exec_bit.add(rel)
    else:
        d = ESPEJO / svc["nombre"]
        version = a.version or "HEAD"
        filas = _git(d, "ls-tree", "-r", version).stdout.splitlines()
        lista = [f.split("\t", 1)[1] for f in filas]
        ejecutables = {f.split("\t", 1)[1] for f in filas if f.startswith("100755")}
        base = _base_espejo(svc) + "/"
        for rel in lista:
            r = subprocess.run(["git", "-C", str(d), "show", f"{version}:{rel}"], capture_output=True)
            archivos[rel[len(base):] if rel.startswith(base) else rel] = r.stdout
            if rel in ejecutables:
                exec_bit.add(rel[len(base):] if rel.startswith(base) else rel)
    if a.archivo:
        archivos = {k: v for k, v in archivos.items() if k == a.archivo.lstrip("/")}
        if not archivos:
            sys.exit(f"[X] {a.archivo} no está en esa versión")
    # solo los que de verdad son distintos de lo que hay ahora
    cambiar = []
    for rel, datos in archivos.items():
        actual = vb.leer(f"{ruta}/{rel}", contenedor=svc.get("contenedor"))
        if actual is None or sha256(actual) != sha256(datos):
            cambiar.append(rel)
    if not cambiar:
        ok("Todo ya coincide con esa versión: nada que restaurar")
        return
    info(f"Restaurar {len(cambiar)} archivo(s): " + ", ".join(cambiar[:10]) + (" ..." if len(cambiar) > 10 else ""))
    if not a.aplicar:
        info("SIMULACRO. Para hacerlo: --aplicar")
        return
    if not confirmar("¿Restaurar?", a.si):
        return
    fallos = 0
    for rel in cambiar:
        destino = f"{ruta}/{rel}"
        vb.correr(f"mkdir -p {q(destino.rsplit('/', 1)[0])}", contenedor=svc.get("contenedor"))
        listo, err = vb.escribir_atomico(destino, archivos[rel], contenedor=svc.get("contenedor"))
        if not listo:
            fallos += 1
            error(f"{rel}: {err}")
        elif rel in exec_bit:
            vb.correr(f"chmod +x {q(destino)}", contenedor=svc.get("contenedor"))
    r_ok, r_msg = recargar(vb, svc, a.si)
    (ok if r_ok else aviso)(r_msg)
    bitacora("restaurar", servicio=svc["nombre"], archivos=cambiar, fallos=fallos, recarga=r_msg)
    avisar_equipo(cfg, f"🔄 {svc['nombre']}: restaurados {len(cambiar) - fallos} archivo(s)")
    ok(f"Restaurado. Confirmar con: python3 defensa/parchar.py probar {svc['nombre']}")
    aviso("Si esa versión es anterior a nuestros parches, volver a ponerlos: python3 defensa/parchar.py reaplicar")


def cmd_restaurar_bd(cfg, vb, a):
    svc = servicio(cfg, a.servicio)
    bd = svc.get("bd") or sys.exit("[X] Ese servicio no tiene `bd` en la config")
    volcado = Path(a.volcado) if a.volcado else max((RESP / "bd" / svc["nombre"]).glob("*"), default=None)
    if not volcado:
        sys.exit("[X] No hay volcados. Primero: respaldo.py bd")
    aviso(f"Cargar {volcado.name}: se PIERDE todo lo guardado después (flags nuevas -> CORRUPT).")
    aviso("Solo si la BD fue borrada o destruida.")
    if not a.aplicar:
        info("SIMULACRO. Para hacerlo: --aplicar")
        return
    if not confirmar("¿Seguro?", a.si):
        return
    tipo, cont = bd["tipo"], bd.get("contenedor")
    if tipo == "sqlite":
        tmp = "/tmp/.defensa_restore.sqlite3"
        cmd = (f"cat > {tmp} && if command -v sqlite3 >/dev/null; then sqlite3 {q(bd['ruta'])} \".restore {tmp}\"; "
               f"else cat {tmp} > {q(bd['ruta'])}; fi; rm -f {tmp}")
    elif tipo == "mysql":
        clave = f"-p{q(str(bd['clave']))}" if bd.get("clave") else ""
        cmd = f"(command -v mysql >/dev/null && M=mysql || M=mariadb; $M -u {q(bd.get('usuario', 'root'))} {clave} {q(bd.get('base', ''))})"
    else:
        cmd = f"psql -q -U {q(bd.get('usuario', 'postgres'))} {q(bd.get('base', 'postgres'))}"
    rc, _, err = vb.correr(cmd, entrada=volcado.read_bytes(), contenedor=cont, timeout=300)
    (ok if rc == 0 else error)("BD restaurada" if rc == 0 else err.strip()[:300])
    bitacora("restaurar_bd", servicio=svc["nombre"], volcado=str(volcado), rc=rc)


def cmd_lista(cfg, vb, a):
    for p in sorted(RESP.glob("completo_*")):
        print(p.name, json.loads((p / "resumen.json").read_text()) if (p / "resumen.json").exists() else "")
    for d in sorted((RESP / "bd").glob("*")):
        vols = sorted(d.iterdir())
        print(f"bd {d.name}: {len(vols)} volcado(s), último {vols[-1].name if vols else '-'}")
    for d in sorted(ESPEJO.glob("*")):
        n = _git(d, "rev-list", "--count", "HEAD").stdout.strip()
        print(f"espejo {d.name}: {n} versión(es)")


def main():
    ap = argparse.ArgumentParser(description="Respaldos de la defensa (punto 2).")
    ap.add_argument("--config")
    ap.add_argument("--vulnbox")
    ap.add_argument("--local", action="store_true", help="el 'vulnbox' es esta máquina (pruebas)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("completo")
    p = sub.add_parser("bd")
    p.add_argument("servicio", nargs="?")
    p.add_argument("--cada", type=int, help="repetir cada N segundos")
    p.add_argument("--guardar", type=int, default=50, help="cuántos volcados guardar por servicio")
    p = sub.add_parser("espejo")
    p.add_argument("servicio", nargs="?")
    p.add_argument("--cada", type=int)
    p = sub.add_parser("historial")
    p.add_argument("servicio")
    p = sub.add_parser("restaurar")
    p.add_argument("servicio")
    p.add_argument("archivo", nargs="?", help="ruta relativa a la carpeta del servicio")
    p.add_argument("--version", help="commit del espejo (ver `historial`)")
    p.add_argument("--tar", help="usar un tar de `completo` en vez del espejo")
    p.add_argument("--aplicar", action="store_true")
    p.add_argument("--si", action="store_true")
    p = sub.add_parser("restaurar-bd")
    p.add_argument("servicio")
    p.add_argument("--volcado")
    p.add_argument("--aplicar", action="store_true")
    p.add_argument("--si", action="store_true")
    sub.add_parser("lista")
    a = ap.parse_args()
    cfg = cargar_config(a.config)
    if a.cmd in ("lista", "historial"):
        return {"lista": cmd_lista, "historial": cmd_historial}[a.cmd](cfg, None, a)
    vb = conectar(cfg, a.vulnbox, a.local)
    try:
        {"completo": cmd_completo, "bd": cmd_bd, "espejo": cmd_espejo, "restaurar": cmd_restaurar,
         "restaurar-bd": cmd_restaurar_bd}[a.cmd](cfg, vb, a)
    except KeyboardInterrupt:
        pass
    finally:
        vb.cerrar()


if __name__ == "__main__":
    main()
