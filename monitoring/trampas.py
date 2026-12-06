#!/usr/bin/env python3
"""
trampas — señuelos (item 9 del monitoreo).

Cebos que NADIE del equipo ni el checker toca. Si alguien los toca, es un atacante: la
alerta no tiene falsos positivos.

  1. Archivos señuelo en el vulnbox (flag.txt, credenciales, llave SSH de "respaldo", .env,
     backup.sql), cada uno con valores únicos. `vigilar` avisa 🚨 si alguien los LEE, los
     modifica o los borra.
  2. Canarios dentro de los servicios: un valor único que ustedes guardan a mano en el
     servicio (una nota, un usuario...). Si un exploit vacía el servicio, se lo lleva; flagwatch
     y log_analyzer lo reconocen y avisan 🚨 qué servicio están vaciando.

Los valores NO tienen el formato de flag del juego (así nadie manda flags falsas al jurado).

Comandos:
    # canario para un servicio: genera el valor; guardarlo a mano en el servicio
    python trampas.py nuevo --donde "servicio1: nota del usuario pepito"
    # crear los archivos señuelo (NUNCA sobrescribe un archivo existente)
    python trampas.py plantar --ssh usuario@ip-vulnbox [--extra /home/ctf/svc/backup.sql ...]
    # vigilar los archivos señuelo
    python trampas.py vigilar --ssh usuario@ip-vulnbox --alert-secret secret.txt
    python trampas.py lista

Todo queda anotado en trampas.json, que leen flagwatch, log_analyzer y fim (fim NO revisa
los señuelos, para no "leerlos" él mismo). NADIE del equipo debe abrirlos (ni cat, ni
backups que copien esas carpetas): cuenta como lectura.
"""
from __future__ import annotations

import argparse
import base64
import json
import secrets
import shlex
import string
import sys
import time
from pathlib import Path

from remoto import Remoto

AQUI = Path(__file__).resolve().parent
RUTA_TRAMPAS = AQUI / "trampas.json"
ATIME_VIEJO = "2001-01-01 00:00:00"   # atime "reseteado": la próxima lectura lo actualiza

POR_DEFECTO = ["/root/flag.txt", "/root/credenciales.txt", "/root/.ssh/id_rsa_backup",
               "/var/backups/db_backup.sql", "/opt/.env.bak"]


# ------------------------------------------------------------------ registro
def cargar(ruta: Path = RUTA_TRAMPAS) -> dict:
    if ruta.exists():
        return json.loads(ruta.read_text(encoding="utf-8"))
    return {"trampas": []}


def guardar(datos: dict, ruta: Path = RUTA_TRAMPAS):
    ruta.write_text(json.dumps(datos, indent=1, ensure_ascii=False), encoding="utf-8")


def valores_a_buscar(ruta: Path = RUTA_TRAMPAS) -> dict[str, str]:
    """{texto único: descripción}, para flagwatch / log_analyzer."""
    res = {}
    for t in cargar(ruta).get("trampas", []):
        desc = t.get("ruta") or t.get("donde") or "?"
        for campo in ("valor", "usuario", "clave"):
            if t.get(campo):
                res[t[campo]] = f"{campo} del señuelo {desc}"
    return res


def rutas_senuelo(ruta: Path = RUTA_TRAMPAS) -> list[str]:
    return [t["ruta"] for t in cargar(ruta).get("trampas", []) if t.get("tipo") == "archivo"]


# ------------------------------------------------------------------ valores
def token(n: int = 20) -> str:
    # minúsculas + dígitos: nunca coincide con el formato de flag del juego ([A-Z0-9]{31}=)
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def nuevos_valores() -> dict:
    return {"valor": "tk_" + token(24), "usuario": "bkp_" + token(6),
            "clave": token(6) + "-" + token(6) + "-" + token(4)}


def contenido(ruta: str, v: dict) -> str:
    nombre = ruta.rsplit("/", 1)[-1].lower()
    if nombre.endswith(".sql"):
        return ("-- backup nocturno\nCREATE TABLE users (name TEXT, password TEXT, token TEXT);\n"
                f"INSERT INTO users VALUES ('{v['usuario']}', '{v['clave']}', '{v['valor']}');\n")
    if ".env" in nombre:
        return (f"DB_USER={v['usuario']}\nDB_PASSWORD={v['clave']}\nSECRET_KEY={v['valor']}\n"
                "DEBUG=false\n")
    if "id_rsa" in nombre or "key" in nombre:
        relleno = base64.b64encode((v["valor"] * 12).encode()).decode()
        lineas = [relleno[i:i + 70] for i in range(0, min(len(relleno), 420), 70)]
        return ("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lineas) +
                f"\n-----END OPENSSH PRIVATE KEY-----\n# {v['usuario']}@backup\n")
    if "flag" in nombre:
        return f"backup token: {v['valor']}\nuser: {v['usuario']}\npass: {v['clave']}\n"
    return (f"# credenciales de respaldo\nusuario: {v['usuario']}\ncontraseña: {v['clave']}\n"
            f"api_token: {v['valor']}\n")


# ------------------------------------------------------------------ comandos
def cmd_nuevo(args):
    datos = cargar(Path(args.trampas))
    v = nuevos_valores()
    datos["trampas"].append({"tipo": "dato", "donde": args.donde, **v,
                             "creado": time.strftime("%Y-%m-%d %H:%M:%S")})
    guardar(datos, Path(args.trampas))
    print(f"[+] Canario para: {args.donde}")
    print(f"    valor:   {v['valor']}")
    print(f"    usuario: {v['usuario']}")
    print(f"    clave:   {v['clave']}")
    print("    Guardarlo A MANO en ese servicio, usándolo como un usuario normal (p.ej. crear el")
    print("    usuario con esa clave y una nota con el valor). Si un exploit vacía el servicio,")
    print("    flagwatch/log_analyzer lo van a ver salir. Nadie del equipo debe volver a leerlo.")


def cmd_plantar(args):
    datos = cargar(Path(args.trampas))
    ya = {t["ruta"] for t in datos["trampas"] if t.get("tipo") == "archivo"}
    rutas = ([] if args.sin_defecto else POR_DEFECTO) + (args.extra or [])
    rem = Remoto(None if args.local else args.ssh, "trampas")
    rem.preparar("no se pueden crear señuelos en /root ni en carpetas de otros usuarios")
    try:
        for ruta in rutas:
            if ruta in ya:
                print(f"    (ya plantado) {ruta}")
                continue
            v = nuevos_valores()
            b64 = base64.b64encode(contenido(ruta, v).encode()).decode()
            q = shlex.quote(ruta)
            cmd = (f"if [ -e {q} ]; then echo EXISTE; elif [ ! -d \"$(dirname {q})\" ]; then echo SINCARPETA; "
                   f"else (umask 077; printf %s {b64} | base64 -d > {q}) && "
                   f"touch -a -d {shlex.quote(ATIME_VIEJO)} {q} && echo OK || echo FALLO; fi")
            rc, out, err = rem.correr(cmd)
            r = out.strip()
            if r == "OK":
                datos["trampas"].append({"tipo": "archivo", "ruta": ruta, **v,
                                         "creado": time.strftime("%Y-%m-%d %H:%M:%S")})
                guardar(datos, Path(args.trampas))
                print(f"[+] plantado  {ruta}")
            elif r == "EXISTE":
                print(f"[-] {ruta} ya existe y NO es nuestro: no se toca")
            elif r == "SINCARPETA":
                print(f"[-] {ruta}: no existe la carpeta, no se crea (para no inventar carpetas raras)")
            else:
                print(f"[!] {ruta}: no se pudo crear ({err.strip()[:120] or 'sin permiso'})")
    finally:
        rem.cerrar()
    print(f"[*] Anotado en {args.trampas}. Recordar: NADIE abre estos archivos. Ahora: trampas.py vigilar")


def cmd_lista(args):
    datos = cargar(Path(args.trampas))
    if not datos["trampas"]:
        print("(no hay trampas todavía)")
    for t in datos["trampas"]:
        donde = t.get("ruta") or t.get("donde")
        print(f"  {t['tipo']:<8} {donde}\n           valor {t['valor']} · usuario {t['usuario']} · clave {t['clave']}")


# ------------------------------------------------------------------ vigilancia
class Vigia:
    def __init__(self, args, rem: Remoto, bus=None):
        self.args, self.rem, self.bus = args, rem, bus
        self.color = sys.stdout.isatty()
        self.rutas = rutas_senuelo(Path(args.trampas))
        self.estado: dict[str, tuple[int, int] | None] = {}

    def alertar(self, nivel: str, msg: str, extra=()):
        icono = {"ROJO": "🚨", "AMARILLO": "🟡", "VERDE": "✅"}[nivel]
        linea = f"{time.strftime('%H:%M:%S')} {icono} {msg}"
        if self.color:
            linea = {"ROJO": "\033[1;31m", "AMARILLO": "\033[1;33m", "VERDE": "\033[1;32m"}[nivel] + linea + "\033[0m"
        print(linea)
        for e in extra:
            print(f"           {e}")
        if self.bus:
            try:
                self.bus.send(f"{icono} TRAMPA {msg}"[:400])
            except OSError:
                pass

    def leer(self) -> dict[str, tuple[int, int] | None]:
        qs = " ".join(shlex.quote(r) for r in self.rutas)
        rc, out, err = self.rem.correr(f"echo __T_OK__; stat -c '%X %Y %n' {qs} 2>/dev/null; true")
        if "__T_OK__" not in out:
            raise RuntimeError(err.strip()[:200] or f"código {rc}")
        res: dict[str, tuple[int, int] | None] = {r: None for r in self.rutas}
        for l in out.splitlines()[1:]:
            p = l.split(" ", 2)
            if len(p) == 3 and p[2] in res:
                res[p[2]] = (int(p[0]), int(p[1]))
        return res

    def resetear(self, ruta: str):
        self.rem.correr(f"touch -a -d {shlex.quote(ATIME_VIEJO)} {shlex.quote(ruta)}")

    def revisar_montajes(self):
        for r in self.rutas:
            rc, out, _ = self.rem.correr(f"findmnt -no OPTIONS -T {shlex.quote(r)} 2>/dev/null")
            if "noatime" in out.split(","):
                print(f"[!] {r} está en una partición montada con noatime: NO se puede saber si alguien "
                      "lo lee (sí si lo modifican o borran)")

    def correr(self):
        if not self.rutas:
            sys.exit("[!] No hay archivos señuelo: primero `trampas.py plantar`")
        self.revisar_montajes()
        self.estado = self.leer()
        for r, st in self.estado.items():
            if st is None:
                print(f"[!] el señuelo {r} no existe (¿lo borraron antes de empezar a vigilar?)")
            elif time.gmtime(st[0]).tm_year > 2001:
                self.alertar("ROJO", f"El señuelo {r} YA fue leído antes de empezar a vigilar "
                                     f"(a las {time.strftime('%H:%M:%S', time.localtime(st[0]))})")
                self.resetear(r)
        self.estado = self.leer()
        print(f"[*] Vigilando {len(self.rutas)} señuelo(s) cada {self.args.intervalo:g}s — nadie del equipo "
              "debe abrirlos")
        fallando, ultimo = False, time.time()
        while True:
            time.sleep(self.args.intervalo)
            try:
                ahora = self.leer()
            except (RuntimeError, OSError) as e:
                if not fallando:
                    self.alertar("ROJO", f"trampas NO PUEDE leer el vulnbox: {e}")
                    fallando = True
                    if self.bus:
                        self.bus.ciego("vulnbox", f"no puede leer el vulnbox: {e}")
                continue
            if fallando:
                self.alertar("VERDE", "trampas vuelve a leer el vulnbox")
                fallando = False
                if self.bus:
                    self.bus.ve("vulnbox")
            for r in self.rutas:
                antes, st = self.estado.get(r), ahora.get(r)
                if antes is not None and st is None:
                    self.alertar("ROJO", f"BORRARON el señuelo {r} — alguien con acceso al vulnbox lo vio y lo borró",
                                 ["mirar procwatch/fim/dockerwatch a esta hora"])
                elif antes is None and st is not None:
                    self.alertar("AMARILLO", f"El señuelo {r} volvió a aparecer")
                elif antes and st and st[1] != antes[1]:
                    self.alertar("ROJO", f"MODIFICARON el señuelo {r}",
                                 ["mirar procwatch/fim a esta hora"])
                elif antes and st and st[0] != antes[0]:
                    hora = time.strftime("%H:%M:%S", time.localtime(st[0]))
                    self.alertar("ROJO", f"Alguien LEYÓ el señuelo {r} (a las {hora}) — hay un atacante "
                                         "adentro del vulnbox (o alguien del equipo lo abrió)",
                                 ["mirar procwatch a esa hora: qué proceso/usuario era",
                                  "si los valores del señuelo salen por la red, flagwatch lo va a decir"])
                    self.resetear(r)
                    st = self.leer().get(r)
                    ahora[r] = st
            self.estado = ahora
            if time.time() - ultimo > 60:
                print(f"{time.strftime('%H:%M:%S')} · señuelos intactos y sin leer "
                      f"({sum(1 for s in ahora.values() if s)} de {len(self.rutas)})")
                ultimo = time.time()


def cmd_vigilar(args):
    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        bus = AlertBus(Path(args.alert_secret).read_text(encoding="utf-8").strip())

        bus.latir(f"trampas {args.ssh or 'local'}")
    rem = Remoto(None if args.local else args.ssh, "trampas")
    rem.preparar("no se pueden ver ni resetear los señuelos de /root")
    try:
        Vigia(args, rem, bus).correr()
    except KeyboardInterrupt:
        print("\n[*] Detenido.")
    finally:
        rem.cerrar()


def main():
    p = argparse.ArgumentParser(description="Señuelos: archivos trampa y canarios (solo observan).")
    p.add_argument("--trampas", default=str(RUTA_TRAMPAS), help="registro de trampas (json)")
    sub = p.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("nuevo", help="generar un canario para guardar a mano en un servicio")
    n.add_argument("--donde", required=True, help="dónde se va a guardar, p.ej. 'servicio1: nota de pepito'")
    n.set_defaults(func=cmd_nuevo)

    for nombre, func, ayuda in (("plantar", cmd_plantar, "crear los archivos señuelo"),
                                ("vigilar", cmd_vigilar, "vigilar los archivos señuelo")):
        s = sub.add_parser(nombre, help=ayuda)
        g = s.add_mutually_exclusive_group(required=True)
        g.add_argument("--ssh", help="usuario@ip-vulnbox")
        g.add_argument("--local", action="store_true")
        s.set_defaults(func=func)
        if nombre == "plantar":
            s.add_argument("--extra", nargs="+", help="más rutas de señuelos (p.ej. dentro de un servicio)")
            s.add_argument("--sin-defecto", action="store_true", help="no plantar los de la lista por defecto")
        else:
            s.add_argument("--intervalo", type=float, default=3.0)
            s.add_argument("--alert-secret")

    sub.add_parser("lista", help="ver las trampas anotadas").set_defaults(func=cmd_lista)
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)
    args.func(args)


if __name__ == "__main__":
    main()
