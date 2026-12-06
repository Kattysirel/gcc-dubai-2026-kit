#!/usr/bin/env python3
"""
parchar.py — parcheo seguro: que un parche NUNCA nos cueste el SLA.

Cada parche pasa por el mismo flujo, sin saltarse pasos:
  1. Checker ANTES: el servicio tiene que estar OK (si no, se avisa y no hay rollback solo).
  2. Guarda el archivo original en nuestra laptop (defensa/datos/parches/<id>/).
  3. Sube el archivo nuevo a un temporal y lo VALIDA en el vulnbox con su mismo intérprete
     (python, php, node, ruby, bash, json; en binarios: que sea ELF de la misma arquitectura).
     Si no pasa, no se toca nada.
  4. Reemplazo atómico (mv): nunca existe un instante con el archivo a medias.
  5. Recarga SIN reiniciar, según `recarga` del servicio en defensa.yaml (ninguna, SIGHUP al
     maestro, comando suave). Reiniciar solo con confirmación explícita.
  6. Checker DESPUÉS, varias veces (guardar y releer datos, como el jurado; ve MUMBLE y CORRUPT).
  7. Si después no sale OK: ROLLBACK AUTOMÁTICO (vuelve el original, recarga, re-chequea).
  8. Todo queda en el registro (defensa/datos/parches/registro.jsonl) y se avisa al equipo.

El checker es el del monitoreo: el mismo `name` en monitoring/services.yaml (type script con
un checker de monitoring/checkers/ es lo mejor: guarda y relee como el jurado).

Subcomandos:
  editar SERVICIO RUTA [--nota N]   LO MÁS FÁCIL: baja el archivo, abre el editor y al cerrar
                                    lo aplica con todo el flujo seguro
  traer SERVICIO RUTA [RUTA...]     baja archivos a defensa/datos/trabajo/<servicio>/ para editarlos
  aplicar SERVICIO RUTA=LOCAL [...] aplica uno o varios archivos como UN parche (todo o nada)
  probar SERVICIO [--veces N]       solo corre el checker
  lista                             parches del registro y si siguen puestos en el vulnbox
  deshacer ID                       vuelve a poner los originales de ese parche
  reaplicar                         tras un reset del vulnbox: vuelve a poner los parches
                                    activos que ya no estén (avisa si alguien cambió el archivo)

RUTA es relativa a la carpeta `ruta` del servicio (o absoluta).

Ejemplo:
    python3 defensa/parchar.py traer notes app/views.py
    (editar defensa/datos/trabajo/notes/app/views.py)
    python3 defensa/parchar.py aplicar notes app/views.py=defensa/datos/trabajo/notes/app/views.py \\
        --nota "SQLi en /search: query parametrizada"
"""
from __future__ import annotations

import argparse
import os
import difflib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comun import (DATOS, aviso, avisar_equipo, bitacora, c, cargar_config, conectar,  # noqa: E402
                   confirmar, error, info, ok, q, recargar, ruta_kit, sello, servicio, sha256,
                   ROJO, VERDE, AMARILLO)

PARCHES = DATOS / "parches"
REGISTRO = PARCHES / "registro.jsonl"
TRABAJO = DATOS / "trabajo"

# Validador por extensión: corre en el vulnbox/contenedor con SU intérprete. {f} = temporal.
VALIDADORES = {
    ".py": "python3 -c 'import ast,sys; ast.parse(open(sys.argv[1],\"rb\").read())' {f}",
    ".php": "php -l {f}", ".phtml": "php -l {f}",
    ".js": "node --check {f}", ".mjs": "node --check {f}", ".cjs": "node --check {f}",
    ".rb": "ruby -c {f}", ".sh": "bash -n {f}", ".pl": "perl -c {f}",
    ".json": "python3 -c 'import json,sys; json.load(open(sys.argv[1]))' {f}",
}


# --------------------------------------------------------------------------------------
# Checker (el del monitoreo)
# --------------------------------------------------------------------------------------
class Checker:
    def __init__(self, cfg: dict, nombre: str):
        import yaml
        import sla_monitor  # monitoring/ ya está en sys.path (comun.py)
        self.sla = sla_monitor
        ruta = ruta_kit(cfg, cfg.get("services_yaml", "../monitoring/services.yaml"))
        if not ruta or not ruta.exists():
            sys.exit(f"[X] No existe {ruta}: sin checker no se parcha (es lo que evita perder SLA).")
        scfg = yaml.safe_load(ruta.read_text(encoding="utf-8")) or {}
        self.timeout = float(scfg.get("timeout_seconds", 5))
        svcs = [s for s in scfg.get("services", []) if s.get("name") == nombre]
        if not svcs:
            sys.exit(f"[X] '{nombre}' no está en {ruta}. Agrégalo (mismo nombre) para poder parchar.")
        self.svc = dict(svcs[0])
        if self.svc.get("type") == "script" and not Path(self.svc["script"]).is_absolute():
            self.svc["script"] = str((Path(sla_monitor.__file__).resolve().parent / self.svc["script"]).resolve())
        self.estado: dict = {}  # se conserva: lo guardado ANTES se relee DESPUÉS (ve CORRUPT)

    def una(self):
        return self.sla.chequear(self.svc, self.timeout, self.estado)

    def varias(self, veces: int, espera: float, mostrar: bool = True) -> list[str]:
        estados = []
        for i in range(veces):
            if i:
                time.sleep(espera)
            r = self.una()
            estados.append(r.estado)
            if mostrar:
                color = VERDE if r.estado == "OK" else ROJO
                print(f"      checker {i + 1}/{veces}: {c(color, r.estado)} {r.ms}ms  {r.detalle[:100]}")
        return estados


# --------------------------------------------------------------------------------------
# Registro
# --------------------------------------------------------------------------------------
def leer_registro() -> list[dict]:
    if not REGISTRO.exists():
        return []
    ultimos: dict[str, dict] = {}
    for l in REGISTRO.read_text(encoding="utf-8").splitlines():
        if l.strip():
            r = json.loads(l)
            ultimos[r["id"]] = r  # la última línea de cada id manda
    return list(ultimos.values())


def escribir_registro(reg: dict):
    PARCHES.mkdir(parents=True, exist_ok=True)
    with open(REGISTRO, "a", encoding="utf-8") as f:
        f.write(json.dumps(reg, ensure_ascii=False) + "\n")


def absoluta(svc: dict, rel: str) -> str:
    return rel if rel.startswith("/") else f"{svc['ruta'].rstrip('/')}/{rel}"


def validador(ruta: str, original: bytes | None, nuevo: bytes) -> str | None:
    if nuevo[:4] == b"\x7fELF" or (original or b"")[:4] == b"\x7fELF":
        return None  # binarios: se validan aquí (ver validar_elf)
    return VALIDADORES.get(Path(ruta).suffix.lower())


def validar_elf(original: bytes | None, nuevo: bytes) -> str | None:
    if not original or original[:4] != b"\x7fELF":
        return None
    if nuevo[:4] != b"\x7fELF":
        return "el original es un binario ELF y el nuevo NO"
    if original[4:6] != nuevo[4:6] or original[18:20] != nuevo[18:20]:
        return "el binario nuevo es de otra arquitectura/bits que el original"
    return None


def mostrar_diff(ruta: str, a: bytes | None, b: bytes):
    if a is not None and (b"\x00" in a[:8000] or b"\x00" in b[:8000]):
        dif = sum(x != y for x, y in zip(a, b)) + abs(len(a) - len(b))
        info(f"{ruta}: binario, {dif} byte(s) distintos ({len(a)} -> {len(b)} bytes)")
        return
    viejo = (a or b"").decode("utf-8", "replace").splitlines()
    nuevo = b.decode("utf-8", "replace").splitlines()
    lineas = list(difflib.unified_diff(viejo, nuevo, f"vulnbox:{ruta}", "parche", lineterm="", n=2))
    if a is None:
        info(f"{ruta}: archivo NUEVO ({len(nuevo)} líneas)")
        return
    for l in lineas[:80]:
        color = VERDE if l.startswith("+") else ROJO if l.startswith("-") else None
        print("      " + (c(color, l) if color else l))
    if len(lineas) > 80:
        print(f"      ... ({len(lineas) - 80} líneas más)")


# --------------------------------------------------------------------------------------
# Poner archivos (con validación) y volver atrás
# --------------------------------------------------------------------------------------
def poner(vb, svc, archivos: dict[str, bytes | None], originales: dict[str, bytes | None],
          validar: bool = True) -> tuple[list[str], str | None]:
    """Escribe cada archivo de forma atómica. None = borrar (era un archivo nuevo).
    Devuelve (los que se escribieron, error). Si uno falla, deshace los ya escritos."""
    cont = svc.get("contenedor")
    hechos = []
    for ruta, datos in archivos.items():
        if datos is None:
            rc, _, err = vb.correr(f"rm -f {q(ruta)}", contenedor=cont)
            listo = rc == 0
        else:
            problema = validar_elf(originales.get(ruta), datos) if validar else None
            if problema:
                listo, err = False, problema
            else:
                vb.correr(f"mkdir -p {q(ruta.rsplit('/', 1)[0] or '/')}", contenedor=cont)
                v = validador(ruta, originales.get(ruta), datos) if validar else None
                listo, err = vb.escribir_atomico(ruta, datos, contenedor=cont, validar=v)
        if not listo:
            for r in hechos:  # todo o nada
                vb.escribir_atomico(r, originales[r], contenedor=cont) if originales[r] is not None \
                    else vb.correr(f"rm -f {q(r)}", contenedor=cont)
            return [], f"{ruta}: {err}"
        hechos.append(ruta)
    return hechos, None


def cmd_aplicar(cfg, vb, a):
    svc = servicio(cfg, a.servicio)
    cont = svc.get("contenedor")
    pares = {}
    for p in a.pares:
        if "=" not in p:
            sys.exit(f"[X] '{p}': usa RUTA_EN_VULNBOX=ARCHIVO_LOCAL")
        rel, local = p.split("=", 1)
        pares[absoluta(svc, rel)] = Path(local).read_bytes()
    originales = {r: vb.leer(r, contenedor=cont) if vb.existe(r, contenedor=cont) else None for r in pares}
    pares = {r: d for r, d in pares.items() if originales[r] is None or sha256(originales[r]) != sha256(d)}
    if not pares:
        ok("El vulnbox ya tiene exactamente esos archivos: nada que hacer")
        return
    for r, d in pares.items():
        mostrar_diff(r, originales[r], d)
    if not confirmar(f"¿Aplicar el parche a {svc['nombre']}?", a.si):
        return

    chk = Checker(cfg, svc["nombre"])
    info("Checker ANTES:")
    antes = chk.varias(1, 0)
    estaba_ok = antes == ["OK"]
    if not estaba_ok:
        aviso(f"El servicio ya estaba {antes[0]} ANTES del parche: no habrá rollback automático.")
        if not confirmar("¿Seguir igual?", a.si):
            return

    pid = f"{sello()}_{svc['nombre']}_{os.urandom(2).hex()}"
    carpeta = PARCHES / pid
    for i, (r, d) in enumerate(pares.items()):
        (carpeta / "original").mkdir(parents=True, exist_ok=True)
        (carpeta / "nuevo").mkdir(parents=True, exist_ok=True)
        if originales[r] is not None:
            (carpeta / "original" / f"{i}").write_bytes(originales[r])
        (carpeta / "nuevo" / f"{i}").write_bytes(d)
    reg = {"id": pid, "servicio": svc["nombre"], "nota": a.nota or "", "ts": sello(),
           "archivos": [{"ruta": r, "i": i, "sha_original": sha256(originales[r]) if originales[r] is not None else None,
                         "sha_nuevo": sha256(d)} for i, (r, d) in enumerate(pares.items())]}

    hechos, err = poner(vb, svc, pares, originales)
    if err:
        error(err)
        reg["estado"] = "rechazado"
        escribir_registro(reg)
        return
    r_ok, r_msg = recargar(vb, svc, a.si)
    (ok if r_ok else aviso)(r_msg)

    info(f"Checker DESPUÉS ({a.pruebas} veces, cada {a.espera:g}s):")
    time.sleep(a.espera_inicial)
    despues = chk.varias(a.pruebas, a.espera)
    if all(e == "OK" for e in despues):
        reg["estado"] = "aplicado"
        escribir_registro(reg)
        bitacora("parche", id=pid, servicio=svc["nombre"], nota=a.nota, recarga=r_msg)
        ok(c(VERDE, f"PARCHE {pid} APLICADO y el checker sigue OK"))
        avisar_equipo(cfg, f"✅ parche {svc['nombre']}: {a.nota or ', '.join(pares)} (checker OK)")
        return reg

    if despues[-1] == "OK" and despues.count("OK") >= len(despues) - 1:
        info("Un solo fallo suelto: confirmo con 3 pruebas más antes de decidir")
        despues += chk.varias(3, a.espera)
    if despues[-3:] == ["OK"] * 3:
        reg["estado"] = "aplicado"
        escribir_registro(reg)
        bitacora("parche", id=pid, servicio=svc["nombre"], nota=a.nota, recarga=r_msg, checker=despues)
        ok(c(VERDE, f"PARCHE {pid} APLICADO (hubo un fallo suelto, luego OK seguido)"))
        avisar_equipo(cfg, f"✅ parche {svc['nombre']}: {a.nota or ', '.join(pares)} (checker OK)")
        return reg
    error(f"El checker NO sale OK después del parche: {despues}")
    if not estaba_ok or a.sin_rollback:
        reg["estado"] = "aplicado_con_fallas"
        escribir_registro(reg)
        aviso(f"Sin rollback automático. Para deshacer: python3 defensa/parchar.py deshacer {pid}")
        avisar_equipo(cfg, f"🚨 parche {svc['nombre']} dejó el checker en {despues[-1]}; NO se deshizo")
        return
    aviso("ROLLBACK automático: vuelven los originales")
    deshacer_archivos(vb, svc, pares, originales)
    rec = chk.varias(2, a.espera)
    reg["estado"] = "deshecho_auto"
    escribir_registro(reg)
    bitacora("parche_rollback", id=pid, servicio=svc["nombre"], despues=despues, tras_rollback=rec)
    (ok if rec[-1] == "OK" else error)(f"Tras el rollback el checker dice {rec[-1]}")
    avisar_equipo(cfg, f"🟡 parche {svc['nombre']} rompía el checker ({despues[-1]}): deshecho solo, "
                       f"ahora {rec[-1]}")


def deshacer_archivos(vb, svc, nuevos: dict, originales: dict):
    _, err = poner(vb, svc, {r: originales[r] for r in nuevos}, {r: nuevos[r] for r in nuevos}, validar=False)
    if err:
        error(f"El rollback falló: {err}")
    r_ok, r_msg = recargar(vb, svc, si_auto=False)
    (ok if r_ok else aviso)(r_msg)


def _datos_parche(reg: dict) -> tuple[dict, dict]:
    carpeta = PARCHES / reg["id"]
    nuevos, originales = {}, {}
    for f in reg["archivos"]:
        nuevos[f["ruta"]] = (carpeta / "nuevo" / str(f["i"])).read_bytes()
        p = carpeta / "original" / str(f["i"])
        originales[f["ruta"]] = p.read_bytes() if p.exists() else None
    return nuevos, originales


def cmd_deshacer(cfg, vb, a):
    reg = next((r for r in leer_registro() if r["id"] == a.id), None) or sys.exit(f"[X] No existe el parche {a.id}")
    svc = servicio(cfg, reg["servicio"])
    nuevos, originales = _datos_parche(reg)
    if not confirmar(f"¿Deshacer {a.id} ({reg.get('nota', '')})? El servicio vuelve a ser VULNERABLE", a.si):
        return
    deshacer_archivos(vb, svc, nuevos, originales)
    Checker(cfg, svc["nombre"]).varias(2, 3)
    reg["estado"] = "deshecho"
    escribir_registro(reg)
    bitacora("parche_deshecho", id=a.id)
    avisar_equipo(cfg, f"🔄 parche {a.id} deshecho a mano: {svc['nombre']} vuelve a ser vulnerable")


def estado_en_vulnbox(vb, cfg, reg) -> str:
    svc = servicio(cfg, reg["servicio"])
    estados = set()
    for f in reg["archivos"]:
        d = vb.leer(f["ruta"], contenedor=svc.get("contenedor"))
        h = sha256(d) if d is not None else None
        estados.add("puesto" if h == f["sha_nuevo"] else "original" if h == f["sha_original"] else "otro")
    return estados.pop() if len(estados) == 1 else "mezcla"


def cmd_lista(cfg, vb, a):
    regs = leer_registro()
    if not regs:
        info("No hay parches registrados")
    for r in regs:
        en_vb = estado_en_vulnbox(vb, cfg, r)
        color = VERDE if (r["estado"] == "aplicado") == (en_vb == "puesto") else AMARILLO
        print(f"{r['id']:34} {r['estado']:18} vulnbox: {c(color, en_vb):18}  {r.get('nota', '')}")


def cmd_reaplicar(cfg, vb, a):
    activos = [r for r in leer_registro() if r["estado"] in ("aplicado", "aplicado_con_fallas")]
    for reg in activos:
        en_vb = estado_en_vulnbox(vb, cfg, reg)
        if en_vb == "puesto":
            ok(f"{reg['id']}: sigue puesto")
            continue
        if en_vb != "original":
            aviso(f"{reg['id']}: el archivo en el vulnbox no es ni el original ni el parche ({en_vb}). "
                  "Alguien lo cambió: revisar a mano con `respaldo.py historial`.")
            continue
        info(f"{reg['id']}: se perdió (el vulnbox volvió al original). Reaplicando...")
        svc = servicio(cfg, reg["servicio"])
        nuevos, originales = _datos_parche(reg)
        tmp = TRABAJO / "_reaplicar" / reg["id"]
        pares = []
        for i, (r, d) in enumerate(nuevos.items()):
            (tmp / str(i)).parent.mkdir(parents=True, exist_ok=True)
            (tmp / str(i)).write_bytes(d)
            pares.append(f"{r}={tmp / str(i)}")
        sub = argparse.Namespace(servicio=svc["nombre"], pares=pares, nota="reaplicado: "
                                 + reg.get("nota", "").removeprefix("reaplicado: "), si=a.si, sin_rollback=False, pruebas=3, espera=3,
                                 espera_inicial=1)
        nuevo = cmd_aplicar(cfg, vb, sub)
        # el viejo queda reemplazado (así no hay dos "aplicado" iguales) o perdido: si reaplicarlo
        # rompía el checker, no se reintenta en bucle
        reg["estado"] = f"reemplazado por {nuevo['id']}" if nuevo else "perdido (reaplicar falló)"
        escribir_registro(reg)
        if not nuevo:
            avisar_equipo(cfg, f"🚨 no se pudo reaplicar el parche {reg['id']} de {reg['servicio']}: revisar a mano")


def cmd_traer(cfg, vb, a):
    svc = servicio(cfg, a.servicio)
    for rel in a.rutas:
        ruta = absoluta(svc, rel)
        d = vb.leer(ruta, contenedor=svc.get("contenedor"))
        if d is None:
            error(f"No pude leer {ruta}")
            continue
        destino = TRABAJO / svc["nombre"] / rel.lstrip("/")
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_bytes(d)
        (destino.parent / (destino.name + ".orig")).write_bytes(d)
        ok(f"{ruta} -> {destino}  (copia intacta: {destino.name}.orig)")


def cmd_editar(cfg, vb, a):
    """traer + abrir el editor + aplicar, en un paso."""
    import os
    import shutil
    import subprocess
    svc = servicio(cfg, a.servicio)
    ruta = absoluta(svc, a.ruta)
    d = vb.leer(ruta, contenedor=svc.get("contenedor"))
    if d is None:
        sys.exit(f"[X] No pude leer {ruta}")
    if b"\x00" in d[:8000]:
        sys.exit("[X] Es un binario: usa binparche.py (ver DEFENSA.md, 'Parchar binarios')")
    local = TRABAJO / svc["nombre"] / a.ruta.lstrip("/")
    local.parent.mkdir(parents=True, exist_ok=True)
    if not local.exists() or a.desde_cero:
        local.write_bytes(d)
        (local.parent / (local.name + ".orig")).write_bytes(d)
    editor = os.environ.get("EDITOR") or next((e for e in ("nano", "vim", "vi") if shutil.which(e)), "vi")
    info(f"Abriendo {local} con {editor}. Guarda y cierra para aplicar.")
    subprocess.call([editor, str(local)])
    if local.read_bytes() == d:
        info("Sin cambios: no se aplica nada")
        return
    sub = argparse.Namespace(servicio=svc["nombre"], pares=[f"{ruta}={local}"], nota=a.nota, si=False,
                             sin_rollback=False, pruebas=3, espera=3, espera_inicial=1)
    cmd_aplicar(cfg, vb, sub)


def cmd_probar(cfg, vb, a):
    estados = Checker(cfg, a.servicio).varias(a.veces, a.espera)
    sys.exit(0 if all(e == "OK" for e in estados) else 1)


def main():
    ap = argparse.ArgumentParser(description="Parcheo seguro (backup, validar, aplicar sin reiniciar, "
                                             "checker, rollback automático).")
    ap.add_argument("--config")
    ap.add_argument("--vulnbox")
    ap.add_argument("--local", action="store_true", help="el 'vulnbox' es esta máquina (pruebas)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("traer")
    p.add_argument("servicio")
    p.add_argument("rutas", nargs="+")
    p = sub.add_parser("aplicar")
    p.add_argument("servicio")
    p.add_argument("pares", nargs="+", metavar="RUTA=LOCAL")
    p.add_argument("--nota", help="qué arregla (queda en el registro y se avisa al equipo)")
    p.add_argument("--si", action="store_true", help="no preguntar")
    p.add_argument("--sin-rollback", action="store_true", help="no deshacer solo si el checker falla")
    p.add_argument("--pruebas", type=int, default=3, help="veces que corre el checker después")
    p.add_argument("--espera", type=float, default=3, help="segundos entre pruebas")
    p.add_argument("--espera-inicial", type=float, default=1, help="segundos antes de la 1ª prueba")
    p = sub.add_parser("editar", help="traer + editor + aplicar en un paso")
    p.add_argument("servicio")
    p.add_argument("ruta")
    p.add_argument("--nota")
    p.add_argument("--desde-cero", action="store_true", help="descartar la copia de trabajo anterior")
    p = sub.add_parser("probar")
    p.add_argument("servicio")
    p.add_argument("--veces", type=int, default=3)
    p.add_argument("--espera", type=float, default=2)
    sub.add_parser("lista")
    p = sub.add_parser("deshacer")
    p.add_argument("id")
    p.add_argument("--si", action="store_true")
    p = sub.add_parser("reaplicar")
    p.add_argument("--si", action="store_true")
    a = ap.parse_args()
    cfg = cargar_config(a.config)
    if a.cmd == "probar":
        return cmd_probar(cfg, None, a)
    vb = conectar(cfg, a.vulnbox, a.local)
    try:
        {"traer": cmd_traer, "aplicar": cmd_aplicar, "editar": cmd_editar, "lista": cmd_lista, "deshacer": cmd_deshacer,
         "reaplicar": cmd_reaplicar}[a.cmd](cfg, vb, a)
    finally:
        vb.cerrar()


if __name__ == "__main__":
    main()
