#!/usr/bin/env python3
"""
binparche.py — parchar binarios ELF sin el código fuente y sin recompilar.

Trabaja sobre una COPIA local (la que baja `parchar.py traer`). El original nunca se toca: el
resultado va a otro archivo, y ese se aplica con `parchar.py aplicar` (que valida que siga
siendo ELF de la misma arquitectura, prueba con el checker y deshace solo si rompe algo).

Subcomandos:
  info BIN                          arquitectura, protecciones (NX, PIE, canary, RELRO) y
                                    funciones peligrosas que importa (gets, strcpy, printf...)
  llamadas BIN FUNC                 dónde se llama a FUNC (p.ej. gets, printf, read): dirección y
                                    las instrucciones de antes (ahí están los argumentos)
  ver BIN DIR [--largo N]           desensambla N bytes desde la dirección DIR
  buscar BIN HEX                    busca bytes (?? = cualquiera). Ej: "ba 00 02 00 00"
  bytes BIN DIR --viejo HEX --nuevo HEX|--asm "INSTR; INSTR" [-o SALIDA]
                                    cambia bytes en DIR. Exige que ahí estén --viejo (así nunca se
                                    parcha en el lugar equivocado). --asm ensambla con `as` (x86/x64).
                                    Si el código nuevo es más corto, rellena con NOP.
  nop BIN DIR --largo N [-o SALIDA] borra N bytes de instrucciones con NOP (x86/x64)

DIR: dirección virtual como la muestra objdump (0x401196) o desplazamiento en el archivo
(off:0x1196).

Recetas típicas (ver PARCHES.md):
  - read(0, buf, 0x200) con buf de 0x40 -> en `llamadas BIN read`, cambiar el `mov edx,0x200`
    por `mov edx,0x40`.
  - printf(buf) (format string) -> cambiar la llamada a printf por puts (si importa puts):
    mismo tamaño de instrucción, otra dirección PLT. O cambiar el formato a uno fijo.
  - gets(buf) -> si importa fgets/read, hay que armar los argumentos: usar `ver` para ver el
    espacio disponible; si no cabe, mejor `read` con tamaño fijo.

Uso:
    python3 defensa/binparche.py info servicio
    python3 defensa/binparche.py llamadas servicio read
    python3 defensa/binparche.py bytes servicio 0x4011a2 --viejo "ba 00 02 00 00" --asm "mov edx, 0x40" -o servicio.parchado
"""
from __future__ import annotations

import argparse
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT / "selfscan"))

NOP = {62: b"\x90", 3: b"\x90"}  # x86-64, x86


def cabecera(b: bytes) -> dict:
    if b[:4] != b"\x7fELF":
        sys.exit("[X] No es un binario ELF")
    es64, end = b[4] == 2, "<" if b[5] == 1 else ">"
    u = lambda f, o: struct.unpack_from(end + f, b, o)[0]  # noqa: E731
    maquina = u("H", 18)
    if es64:
        phoff, phentsize, phnum = u("Q", 32), u("H", 54), u("H", 56)
    else:
        phoff, phentsize, phnum = u("I", 28), u("H", 42), u("H", 44)
    cargas = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if u("I", o) != 1:  # PT_LOAD
            continue
        if es64:
            off, vaddr, filesz, flags = u("Q", o + 8), u("Q", o + 16), u("Q", o + 32), u("I", o + 4)
        else:
            off, vaddr, filesz, flags = u("I", o + 4), u("I", o + 8), u("I", o + 16), u("I", o + 24)
        cargas.append((off, vaddr, filesz, flags))
    return {"es64": es64, "maquina": maquina, "cargas": cargas}


def a_offset(cab: dict, dir_: str) -> int:
    if dir_.startswith("off:"):
        return int(dir_[4:], 0)
    v = int(dir_, 16) if not dir_.startswith("0x") else int(dir_, 0)
    for off, vaddr, filesz, _ in cab["cargas"]:
        if vaddr <= v < vaddr + filesz:
            return v - vaddr + off
    sys.exit(f"[X] La dirección {dir_} no está en ningún segmento cargado del archivo")


def a_vaddr(cab: dict, off: int) -> int | None:
    for o, vaddr, filesz, _ in cab["cargas"]:
        if o <= off < o + filesz:
            return off - o + vaddr
    return None


def hexa(s: str) -> bytes:
    return bytes.fromhex(re.sub(r"\s+", "", s))


def ensamblar(cab: dict, asm: str) -> bytes:
    if cab["maquina"] not in (62, 3):
        sys.exit("[X] --asm solo para x86/x64; en otra arquitectura usa --nuevo HEX")
    if not shutil.which("as") or not shutil.which("objcopy"):
        sys.exit("[X] Falta binutils (as, objcopy)")
    with tempfile.TemporaryDirectory() as d:
        src, obj, out = Path(d, "p.s"), Path(d, "p.o"), Path(d, "p.bin")
        cuerpo = "\n".join(i.strip() for i in asm.split(";") if i.strip())
        src.write_text(f".intel_syntax noprefix\n{'.code32' if cab['maquina'] == 3 else ''}\n{cuerpo}\n")
        r = subprocess.run(["as", "--32" if cab["maquina"] == 3 else "--64", "-o", str(obj), str(src)],
                           capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"[X] No se pudo ensamblar:\n{r.stderr}")
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", str(obj), str(out)], check=True)
        return out.read_bytes()


def objdump(binario: str, *extra: str) -> str:
    if not shutil.which("objdump"):
        sys.exit("[X] Falta objdump (binutils)")
    r = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", *extra, binario],
                       capture_output=True, text=True)
    return r.stdout


def cmd_info(a):
    from checks_binarios import analizar_elf  # el lector ELF del autoescaneo
    b = Path(a.bin).read_bytes()
    r = analizar_elf(b)
    if not r:
        sys.exit("[X] No es un ELF válido")
    si = lambda x: "sí" if x else "NO"  # noqa: E731
    print(f"{a.bin}: {r['arq']} {r['bits']} bits, {'estático' if r['estatico'] else 'dinámico'}"
          f"{', sin símbolos' if r['sin_simbolos'] else ''}")
    print(f"  NX {si(r['nx'])} | PIE {si(r['pie'])} | canary {si(r['canary'])} | RELRO {r['relro']}"
          f" | FORTIFY {si(r['fortify'])}")
    if r["funciones"]:
        print("  Funciones peligrosas importadas: " + ", ".join(r["funciones"]))
        print("  -> ver dónde se usan:  binparche.py llamadas " + a.bin + " " + r["funciones"][0])
    for off, vaddr, filesz, flags in cabecera(b)["cargas"]:
        p = ("r" if flags & 4 else "-") + ("w" if flags & 2 else "-") + ("x" if flags & 1 else "-")
        print(f"  segmento {p} vaddr {vaddr:#x} off {off:#x} tamaño {filesz:#x}")


def cmd_llamadas(a):
    lineas = objdump(a.bin).splitlines()
    patron = re.compile(rf"\bcall\s+\S+\s+<{re.escape(a.func)}(@plt)?(@@\S+)?>")
    funcion_actual = "?"
    n = 0
    for i, l in enumerate(lineas):
        m = re.match(r"^[0-9a-f]+ <(.+)>:", l)
        if m:
            funcion_actual = m.group(1)
        if patron.search(l):
            n += 1
            print(f"\n== llamada a {a.func} dentro de <{funcion_actual}>")
            for prev in lineas[max(0, i - a.antes):i + 1]:
                if prev.strip() and not prev.endswith(">:"):
                    print("   " + prev.strip())
    if not n:
        print(f"No encontré llamadas a {a.func} (¿binario sin símbolos? usa `ver` y `buscar`).")


def cmd_ver(a):
    b = Path(a.bin).read_bytes()
    cab = cabecera(b)
    off = a_offset(cab, a.dir)
    v = a_vaddr(cab, off)
    print(objdump(a.bin, f"--start-address={v:#x}", f"--stop-address={v + a.largo:#x}"))


def cmd_buscar(a):
    b = Path(a.bin).read_bytes()
    cab = cabecera(b)
    partes = a.hex.split()
    if len(partes) == 1:
        partes = re.findall("..", partes[0])
    rx = re.compile(b"".join(b"." if p == "??" else re.escape(bytes.fromhex(p)) for p in partes), re.S)
    hallados = [m.start() for m in rx.finditer(b)]
    for o in hallados[:50]:
        v = a_vaddr(cab, o)
        print(f"off {o:#x}  vaddr {v:#x}" if v is not None else f"off {o:#x}  (fuera de segmentos)")
    print(f"{len(hallados)} coincidencia(s)")


def _escribir(a, b: bytearray, cambios: list[tuple[int, bytes, bytes]]):
    salida = Path(a.o or (a.bin + ".parchado"))
    if salida.resolve() == Path(a.bin).resolve():
        sys.exit("[X] La salida no puede ser el mismo archivo (el original se guarda intacto)")
    for off, viejo, nuevo in cambios:
        b[off:off + len(nuevo)] = nuevo
        print(f"  off {off:#x}: {viejo.hex(' ')}  ->  {nuevo.hex(' ')}")
    salida.write_bytes(bytes(b))
    salida.chmod(Path(a.bin).stat().st_mode & 0o7777)
    print(f"[+] Guardado en {salida}. Revisar con: binparche.py ver {salida} <dir>")
    print(f"    Aplicar con: parchar.py aplicar SERVICIO RUTA={salida} --nota '...'")


def cmd_bytes(a):
    b = bytearray(Path(a.bin).read_bytes())
    cab = cabecera(bytes(b))
    off = a_offset(cab, a.dir)
    viejo = hexa(a.viejo)
    if bytes(b[off:off + len(viejo)]) != viejo:
        sys.exit(f"[X] En {a.dir} no están los bytes esperados.\n    Hay:      {b[off:off + len(viejo)].hex(' ')}"
                 f"\n    Esperaba: {viejo.hex(' ')}")
    nuevo = ensamblar(cab, a.asm) if a.asm else hexa(a.nuevo)
    if len(nuevo) > len(viejo):
        sys.exit(f"[X] El código nuevo ({len(nuevo)} bytes) no cabe en los {len(viejo)} bytes de --viejo. "
                 "Amplía --viejo con las instrucciones siguientes (y reescríbelas) o usa otro enfoque.")
    if len(nuevo) < len(viejo):
        relleno = NOP.get(cab["maquina"])
        if not relleno:
            sys.exit("[X] El nuevo es más corto y no sé el NOP de esta arquitectura: dalo del mismo largo")
        nuevo += relleno * (len(viejo) - len(nuevo))
    _escribir(a, b, [(off, viejo, nuevo)])


def cmd_nop(a):
    b = bytearray(Path(a.bin).read_bytes())
    cab = cabecera(bytes(b))
    relleno = NOP.get(cab["maquina"]) or sys.exit("[X] nop solo para x86/x64")
    off = a_offset(cab, a.dir)
    _escribir(a, b, [(off, bytes(b[off:off + a.largo]), relleno * a.largo)])


def main():
    ap = argparse.ArgumentParser(description="Parchar binarios ELF sin recompilar (sobre una copia).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("info")
    p.add_argument("bin")
    p = sub.add_parser("llamadas")
    p.add_argument("bin")
    p.add_argument("func")
    p.add_argument("--antes", type=int, default=6, help="instrucciones a mostrar antes de cada llamada")
    p = sub.add_parser("ver")
    p.add_argument("bin")
    p.add_argument("dir")
    p.add_argument("--largo", type=lambda x: int(x, 0), default=0x40)
    p = sub.add_parser("buscar")
    p.add_argument("bin")
    p.add_argument("hex")
    p = sub.add_parser("bytes")
    p.add_argument("bin")
    p.add_argument("dir")
    p.add_argument("--viejo", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--nuevo")
    g.add_argument("--asm")
    p.add_argument("-o")
    p = sub.add_parser("nop")
    p.add_argument("bin")
    p.add_argument("dir")
    p.add_argument("--largo", type=int, required=True)
    p.add_argument("-o")
    a = ap.parse_args()
    {"info": cmd_info, "llamadas": cmd_llamadas, "ver": cmd_ver, "buscar": cmd_buscar,
     "bytes": cmd_bytes, "nop": cmd_nop}[a.cmd](a)


if __name__ == "__main__":
    main()
