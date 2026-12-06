"""Grupo BIN — binarios ELF de nuestros servicios: protecciones y funciones peligrosas.

Los binarios se copian a resultados/.../binarios/ (le sirven también a Ataque, porque los 20
vulnbox son iguales) y se analizan aquí con un lector de ELF propio: no hace falta checksec,
readelf ni pwntools.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path

from checks_codigo import _corto, _find, carpetas_codigo
from nucleo import AMARILLO, GRIS, ROJO, VERDE, Ejecutor, Hallazgo

MAX_BINARIOS = 40
PELIGROSAS = {"gets": ROJO, "strcpy": AMARILLO, "strcat": AMARILLO, "sprintf": AMARILLO, "vsprintf": AMARILLO,
              "system": AMARILLO, "popen": AMARILLO, "execve": AMARILLO, "execl": AMARILLO, "execlp": AMARILLO,
              "execvp": AMARILLO, "scanf": AMARILLO, "__isoc99_scanf": AMARILLO, "__isoc23_scanf": AMARILLO,
              "memcpy": None, "read": None}
ARQ = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS", 243: "RISC-V"}

PT_DYNAMIC, PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO = 2, 3, 0x6474E551, 0x6474E552
DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 24, 30, 0x6FFFFFFB


def analizar_elf(b: bytes) -> dict | None:
    """NX, PIE, canary, RELRO, estático o no, y nombres de símbolos importados/definidos."""
    if len(b) < 64 or b[:4] != b"\x7fELF":
        return None
    es64, end = b[4] == 2, "<" if b[5] == 1 else ">"
    u = lambda fmt, off: struct.unpack_from(end + fmt, b, off)[0]  # noqa: E731
    try:
        e_type, e_machine = u("H", 16), u("H", 18)
        if es64:
            phoff, shoff = u("Q", 32), u("Q", 40)
            phentsize, phnum, shentsize, shnum = u("H", 54), u("H", 56), u("H", 58), u("H", 60)
        else:
            phoff, shoff = u("I", 28), u("I", 32)
            phentsize, phnum, shentsize, shnum = u("H", 42), u("H", 44), u("H", 46), u("H", 48)
        segs = []
        for i in range(phnum):
            o = phoff + i * phentsize
            if es64:
                segs.append((u("I", o), u("I", o + 4), u("Q", o + 8), u("Q", o + 32)))
            else:
                segs.append((u("I", o), u("I", o + 24), u("I", o + 4), u("I", o + 16)))
        tipos = {s[0] for s in segs}
        pila = [s for s in segs if s[0] == PT_GNU_STACK]
        nx = bool(pila) and not (pila[0][1] & 1)
        bind_now, pie_flag = False, False
        for t, _f, off, size in segs:
            if t != PT_DYNAMIC:
                continue
            paso = 16 if es64 else 8
            for o in range(off, min(off + size, len(b)) - paso + 1, paso):
                tag = u("q" if es64 else "i", o)
                val = u("Q" if es64 else "I", o + paso // 2)
                if tag == 0:
                    break
                if tag == DT_BIND_NOW or (tag == DT_FLAGS and val & 8) or (tag == DT_FLAGS_1 and val & 1):
                    bind_now = True
                if tag == DT_FLAGS_1 and val & 0x08000000:
                    pie_flag = True
        estatico = PT_INTERP not in tipos and PT_DYNAMIC not in tipos
        pie = e_type == 3 and (PT_INTERP in tipos or pie_flag)
        relro = "completo" if PT_GNU_RELRO in tipos and bind_now else "parcial" if PT_GNU_RELRO in tipos else "no"
        # símbolos: .dynsym y .symtab con sus tablas de nombres
        nombres: set[str] = set()
        secs = []
        for i in range(shnum if shoff and shoff < len(b) else 0):
            o = shoff + i * shentsize
            if es64:
                secs.append((u("I", o + 4), u("Q", o + 24), u("Q", o + 32), u("I", o + 40), u("Q", o + 56)))
            else:
                secs.append((u("I", o + 4), u("I", o + 16), u("I", o + 20), u("I", o + 24), u("I", o + 36)))
        for tipo, off, size, link, ent in secs:
            if tipo not in (2, 11) or not ent or link >= len(secs):
                continue
            _t, soff, ssize, _l, _e = secs[link]
            tabla = b[soff:soff + ssize]
            for o in range(off, min(off + size, len(b)) - ent + 1, ent):
                idx = u("I", o)
                fin = tabla.find(b"\x00", idx)
                if 0 < idx < len(tabla) and fin > idx:
                    nombres.add(tabla[idx:fin].decode("ascii", "replace").split("@")[0])
        if not nombres:  # sin tabla de secciones: buscar los nombres a lo bruto
            for n in list(PELIGROSAS) + ["__stack_chk_fail"]:
                if b"\x00" + n.encode() + b"\x00" in b:
                    nombres.add(n)
        canary = "__stack_chk_fail" in nombres or "__stack_chk_guard" in nombres
        fortify = any(n.endswith("_chk") and n != "__stack_chk_fail" for n in nombres)
        return {"arq": ARQ.get(e_machine, str(e_machine)), "bits": 64 if es64 else 32, "nx": nx, "pie": pie,
                "canary": canary, "relro": relro, "estatico": estatico, "fortify": fortify,
                "sin_simbolos": not secs, "funciones": sorted(n for n in nombres if n in PELIGROSAS
                                                                and PELIGROSAS[n])}
    except struct.error:
        return None


def check_bin(ej: Ejecutor, extra: list[str], carpeta_salida: Path) -> list[Hallazgo]:
    dirs = carpetas_codigo(ej, extra)
    if not dirs:
        return [Hallazgo("BIN-01", GRIS, "No hay carpetas de código donde buscar binarios")]
    cmd = (_find(ej, dirs, "-type f -perm /111 -size -20M",
                 "-exec sh -c 'for f; do h=$(head -c 4 \"$f\" | od -An -tx1 | tr -d \" \\n\"); "
                 "[ \"$h\" = 7f454c46 ] && echo \"$f\"; done' sh {} +") + f" | head -n {MAX_BINARIOS}")
    rc, out, _ = ej.correr("bin_lista", cmd, timeout=180)
    rutas = [l for l in out.splitlines() if l.strip()]
    if not rutas:
        return [Hallazgo("BIN-01", VERDE, "No hay binarios ELF en las carpetas de los servicios")]
    destino = carpeta_salida / "binarios"
    destino.mkdir(exist_ok=True)
    hs: list[Hallazgo] = []
    resumen = []
    for ruta in rutas:
        datos = ej.leer_binario(ruta)
        corto = _corto(ruta, dirs)
        if not datos:
            hs.append(Hallazgo("BIN-01", GRIS, f"No se pudo copiar {corto}"))
            continue
        copia = destino / re.sub(r"[^\w.-]+", "_", corto.strip("/"))[-120:]
        copia.write_bytes(datos)
        a = analizar_elf(datos)
        if not a:
            continue
        resumen.append({"ruta": ruta, **a})
        faltan = [x for x, ok in (("PIE", a["pie"]), ("canary", a["canary"]), ("RELRO completo", a["relro"] == "completo"))
                  if not ok]
        linea = (f"{a['arq']} {'estático' if a['estatico'] else 'dinámico'} · NX {'sí' if a['nx'] else 'NO'} · "
                 f"PIE {'sí' if a['pie'] else 'no'} · canary {'sí' if a['canary'] else 'no'} · RELRO {a['relro']}"
                 + (" · FORTIFY" if a["fortify"] else "") + (" · sin símbolos" if a["sin_simbolos"] else ""))
        nivel = ROJO if not a["nx"] else AMARILLO if faltan else VERDE
        hs.append(Hallazgo("BIN-01", nivel, f"{corto}: " + ("SIN NX (pila ejecutable)" if not a["nx"] else
                                                            "falta " + ", ".join(faltan) if faltan else "protecciones completas"),
                           evidencia=[linea, f"copia: {copia}"],
                           detalle=("Sin NX: shellcode directo en la pila. Sin PIE/canary/RELRO: ROP, desbordes y "
                                    "sobrescribir la GOT son más fáciles." if nivel != VERDE else ""),
                           que_hacer=("Ataque: este mismo binario corre en los 19 rivales. Defensa: parchar el bug "
                                      "en el código; recompilar con -fstack-protector-strong -D_FORTIFY_SOURCE=2 "
                                      "-pie -Wl,-z,relro,-z,now solo si el servicio lo permite." if nivel != VERDE else "")))
        if a["funciones"]:
            peor = ROJO if any(PELIGROSAS[f] == ROJO for f in a["funciones"]) else AMARILLO
            hs.append(Hallazgo("BIN-02", peor, f"{corto} usa: {', '.join(a['funciones'])}",
                               detalle="gets() siempre desborda; strcpy/sprintf/scanf(%s) sin límite y system/popen "
                                       "son los primeros lugares donde buscar el bug.",
                               evidencia=[f"copia: {copia}"],
                               como_verlo=f"objdump -d {copia.name} | grep -B5 'call.*<gets@plt>'"))
    ej.datos["binarios"] = resumen
    if len(rutas) >= MAX_BINARIOS:
        hs.append(Hallazgo("BIN-01", GRIS, f"Solo se revisaron los primeros {MAX_BINARIOS} binarios"))
    return hs
