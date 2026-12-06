#!/usr/bin/env python3
"""
fim — vigía de archivos del vulnbox (item 6 del monitoreo: integridad).

Responde: "¿alguien creó, cambió o borró un archivo que nosotros no tocamos?". Es la señal
de que un rival ya tiene ejecución de código: subió una webshell, cambió un binario, dejó una
llave SSH o una tarea programada para volver a entrar. Cada N segundos le pide al vulnbox
(por SSH, solo lectura) tres cosas y las compara con la foto inicial:

  1. Las carpetas de NUESTROS SERVICIOS (--rutas): hash SHA-256 + permisos + dueño de cada
     archivo.
       🚨 archivo NUEVO / MODIFICADO / BORRADO
       🚨 un archivo se volvió ejecutable o SETUID (mismo contenido, otros permisos)
       🟡 cambió el dueño u otros permisos
  2. Los lugares donde un atacante se queda a vivir (siempre, sin configurar nada):
     authorized_keys, passwd/shadow/sudoers, cron, servicios de systemd, ld.so.preload,
     .bashrc/.profile, sshd_config, pam... Cualquier cambio ahí es 🚨.
  3. ADENTRO de cada contenedor Docker, con `docker diff` (qué cambió respecto a la imagen).
     Lo que el host no ve: una webshell subida dentro del contenedor.
       🚨 aparece un script/binario, o algo en /tmp, /dev/shm...
       🟡 cualquier otro archivo nuevo, cambiado o borrado

Cada cambio se avisa UNA vez (y se vuelve a avisar si cambia otra vez); si el archivo vuelve
a como estaba, también se avisa. Lo que sea normal (la base de datos del servicio, un log)
se marca una vez en fim_normales.txt, con comodines:   docker web /var/lib/mysql/*

Solo observa: NUNCA restaura ni borra nada. La alerta dice cómo mirar el cambio; restaurar
(patch/rollback.sh) lo decide una persona.

Uso:
    # primera vez: las carpetas de los servicios EN el vulnbox (quedan guardadas en la foto)
    python fim.py --ssh usuario@ip-vulnbox --rutas /home/ctf/servicio1 /opt/servicio2 --alert-secret secret.txt
    # las siguientes veces basta:
    python fim.py --ssh usuario@ip-vulnbox --alert-secret secret.txt
    # después de aplicar NOSOTROS un parche, rehacer la foto para que no salga como alerta:
    python fim.py --ssh usuario@ip-vulnbox --nueva-baseline
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import shlex
import sys
import time
from pathlib import Path

from remoto import Remoto

AQUI = Path(__file__).resolve().parent

# Lugares de persistencia: rutas fijas (los comodines de /home los expande el shell remoto).
SISTEMA = [
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
    "/etc/sudoers", "/etc/sudoers.d",
    "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
    "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron",
    "/etc/systemd/system", "/etc/init.d", "/etc/rc.local",
    "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
    "/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/environment",
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/etc/pam.d", "/etc/hosts",
    "/root/.ssh", "/root/.bashrc", "/root/.profile", "/root/.bash_profile",
    "/home/*/.ssh", "/home/*/.bashrc", "/home/*/.profile", "/home/*/.bash_profile",
]

# Qué significa un cambio en cada lugar de persistencia (para que la alerta se entienda sola).
PISTAS = [
    ("authorized_keys", "¿una llave SSH del atacante para volver a entrar?"),
    ("/.ssh", "cambio en llaves SSH"),
    ("passwd", "¿usuario nuevo o cambiado?"),
    ("shadow", "¿contraseña cambiada?"),
    ("sudoers", "¿alguien se dio permisos de root?"),
    ("cron", "¿tarea programada para volver a entrar?"),
    ("systemd", "¿servicio plantado que arranca solo?"),
    ("init.d", "¿servicio plantado que arranca solo?"),
    ("rc.local", "¿comando que corre al arrancar?"),
    ("ld.so", "¿biblioteca inyectada en todos los programas?"),
    ("pam.d", "¿puerta trasera en el login?"),
    ("sshd_config", "¿cambiaron la configuración de SSH?"),
    ("hosts", "¿redirigen nombres a otra IP?"),
    ("bashrc", "¿comando que corre al abrir una terminal?"),
    ("profile", "¿comando que corre al iniciar sesión?"),
    ("environment", "¿variables inyectadas (LD_PRELOAD...)?"),
]

# Dentro de contenedores: qué se considera "sospechoso de verdad" (🚨) entre lo nuevo.
EXT_EJECUTABLES = (".php", ".phtml", ".phar", ".jsp", ".jspx", ".asp", ".aspx", ".sh",
                   ".py", ".pl", ".rb", ".cgi", ".so", ".elf", ".bin", ".exe")
CARPETAS_TEMP = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")


def foto_cmd(rutas: list[str]) -> str:
    svc = " ".join(shlex.quote(r) for r in rutas)
    sis = " ".join(SISTEMA)  # sin comillas a propósito: /home/* lo expande el shell
    meta = r"\( -type f -o -type l \) -printf '%m %U %G %s %y\t%p\t%l\n' 2>/dev/null"
    partes = ["echo __FIM_OK__"]
    for zona, lista in (("svc", svc), ("sis", sis)):
        if not lista:
            continue
        partes += [f"echo '##META {zona}'", f"find {lista} {meta}",
                   f"echo '##HASH {zona}'", f"find {lista} -type f -exec sha256sum {{}} + 2>/dev/null"]
    partes.append(
        "if command -v docker >/dev/null 2>&1; then "
        "for c in $(docker ps --format '{{.Names}}' 2>/dev/null); do "
        "echo \"##DOCKER $c\"; docker diff \"$c\" 2>/dev/null; done; fi")
    return "; ".join(partes)


def tomar_foto(rem: Remoto, rutas: list[str]) -> dict:
    rc, out, err = rem.correr(foto_cmd(rutas), timeout=120)
    if "__FIM_OK__" not in out:
        raise RuntimeError(f"no se pudo leer el vulnbox: {err.strip()[:200] or f'código {rc}'}")
    foto: dict = {"svc": {}, "sis": {}, "docker": {}}
    seccion, zona = None, None
    for linea in out.splitlines():
        if linea.startswith("##META "):
            seccion, zona = "meta", linea.split()[1]
            continue
        if linea.startswith("##HASH "):
            seccion, zona = "hash", linea.split()[1]
            continue
        if linea.startswith("##DOCKER "):
            seccion, zona = "docker", linea.split(None, 1)[1].strip()
            foto["docker"][zona] = []
            continue
        if seccion == "meta":
            campos = linea.split("\t")
            if len(campos) < 3:
                continue
            m = campos[0].split()
            if len(m) != 5:
                continue
            foto[zona][campos[1]] = {"modo": m[0], "uid": m[1], "gid": m[2], "tam": m[3],
                                     "tipo": m[4], "enlace": campos[2], "hash": None}
        elif seccion == "hash":
            h, _, ruta = linea.partition("  ")
            if ruta in foto[zona]:
                foto[zona][ruta]["hash"] = h
        elif seccion == "docker" and len(linea) > 2 and linea[1] == " ":
            foto["docker"][zona].append(linea)
    return foto


def modo_int(m: str) -> int:
    try:
        return int(m, 8)
    except ValueError:
        return 0


def permisos_peligrosos(antes: str | None, ahora: str) -> str | None:
    """¿El cambio de permisos da algo que antes no había? (ejecutable, setuid, setgid)."""
    a, b = modo_int(antes or "0"), modo_int(ahora)
    if b & 0o4000 and not a & 0o4000:
        return "SETUID (corre como su dueño, posible escalada a root)"
    if b & 0o2000 and not a & 0o2000:
        return "SETGID"
    if b & 0o111 and not a & 0o111:
        return "se volvió EJECUTABLE"
    if b & 0o002 and not a & 0o002:
        return "escribible por CUALQUIERA"
    return None


def pista(ruta: str) -> str:
    for patron, texto in PISTAS:
        if patron in ruta:
            return texto
    return "lugar de persistencia"


def docker_limpio(lineas: list[str]) -> dict[str, str]:
    """{ruta: tipo A/C/D}, sin las carpetas 'C' que solo cambiaron porque algo adentro cambió."""
    cambios = {l[2:]: l[0] for l in lineas}
    rutas = list(cambios)
    for r, t in list(cambios.items()):
        if t == "C" and any(o != r and o.startswith(r.rstrip("/") + "/") for o in rutas):
            del cambios[r]
    return cambios


def sospechoso_en_contenedor(ruta: str) -> bool:
    r = ruta.lower()
    return r.endswith(EXT_EJECUTABLES) or any(r.startswith(c) or c in r for c in CARPETAS_TEMP)


class FimWatch:
    def __init__(self, args, rem: Remoto, bus=None):
        self.args = args
        self.rem = rem
        self.bus = bus
        self.color = sys.stdout.isatty()
        self.ruta_base = Path(args.baseline)
        self.ruta_normales = Path(args.normales)
        self.base: dict = {}
        self.rutas: list[str] = []
        self.normales: list[str] = []
        self.ya_avisado: set[str] = set()   # clave|estado ya avisados
        self.activos: dict[str, str] = {}   # clave -> descripción del cambio vigente

    # ---------- salida ----------
    def alertar(self, nivel: str, msg: str, extra=(), clave: str | None = None) -> bool:
        clave = clave or msg
        if clave in self.ya_avisado:
            return False
        self.ya_avisado.add(clave)
        icono = {"ROJO": "🚨", "AMARILLO": "🟡", "VERDE": "✅"}[nivel]
        linea = f"{time.strftime('%H:%M:%S')} {icono} {msg}"
        if self.color:
            linea = {"ROJO": "\033[1;31m", "AMARILLO": "\033[1;33m", "VERDE": "\033[1;32m"}[nivel] \
                + linea + "\033[0m"
        print(linea)
        for e in extra:
            print(f"           {e}")
        if self.bus:
            try:
                self.bus.send(f"FIM {msg}"[:400])
            except OSError:
                pass
        return True

    def _normal(self, clave: str) -> str:
        return f"si es normal, marcarlo:  echo {shlex.quote(clave)} >> {self.ruta_normales}"

    def _ver(self, comando: str) -> str:
        if self.rem.destino:
            return f"ver:  ssh {self.rem.destino} {shlex.quote('sudo ' + comando)}"
        return f"ver:  sudo {comando}"

    def es_normal(self, clave: str) -> bool:
        return any(fnmatch.fnmatchcase(clave, p) for p in self.normales)

    # ---------- baseline ----------
    def cargar_o_crear_baseline(self):
        guardada = None
        if self.ruta_base.exists():
            guardada = json.loads(self.ruta_base.read_text(encoding="utf-8"))
        rutas_pedidas = self.args.rutas
        if guardada and not self.args.nueva_baseline and \
                (rutas_pedidas is None or sorted(rutas_pedidas) == sorted(guardada["rutas"])):
            self.base, self.rutas = guardada, guardada["rutas"]
            print(f"[*] Usando la foto inicial guardada ({self.ruta_base}, {guardada['fecha']}): "
                  f"{len(self.base['svc'])} archivos de servicios, {len(self.base['sis'])} de sistema, "
                  f"{len(self.base['docker'])} contenedores. Para rehacerla: --nueva-baseline")
            return
        if rutas_pedidas is None:
            if guardada:
                rutas_pedidas = guardada["rutas"]
            else:
                print("[!] Sin --rutas: solo se vigilan los lugares de persistencia y los contenedores.")
                rutas_pedidas = []
        elif guardada and sorted(rutas_pedidas) != sorted(guardada["rutas"]):
            print("[*] Las --rutas cambiaron respecto a la foto guardada: se toma una foto nueva.")
        self.rutas = rutas_pedidas
        foto = tomar_foto(self.rem, self.rutas)
        self.base = {"fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "destino": self.rem.destino,
                     "rutas": self.rutas, **foto}
        self.guardar_baseline()
        print(f"[*] Foto inicial NUEVA guardada en {self.ruta_base}: {len(foto['svc'])} archivos "
              f"de servicios, {len(foto['sis'])} de sistema, {len(foto['docker'])} contenedores.")
        if self.rutas and not foto["svc"]:
            print(f"[!] No se encontró NINGÚN archivo en {self.rutas}: ¿rutas correctas en el vulnbox?")
        sin_hash = sum(1 for z in ("svc", "sis") for a in foto[z].values()
                       if a["tipo"] == "f" and a["hash"] is None)
        if sin_hash:
            print(f"[!] {sin_hash} archivo(s) sin permiso de lectura (sin sudo): de esos solo se "
                  "vigilan permisos, dueño y tamaño.")
        for c, lineas in foto["docker"].items():
            if lineas:
                print(f"    (ya había) contenedor {c}: {len(docker_limpio(lineas))} cambio(s) "
                      "respecto a su imagen, se consideran normales")

    def guardar_baseline(self):
        self.ruta_base.write_text(json.dumps(self.base, indent=1), encoding="utf-8")

    # ---------- reglas ----------
    def marcar(self, clave: str, estado: str) -> bool:
        """Registra que `clave` está cambiada con este `estado`. True si es novedad."""
        nuevo = self.activos.get(clave) != estado
        self.activos[clave] = estado
        return nuevo

    def revisar_archivos(self, zona: str, actual: dict, vistos: set[str]):
        base = self.base[zona]
        es_sis = zona == "sis"
        lugar = "SISTEMA" if es_sis else "servicio"
        for ruta in sorted(set(base) | set(actual)):
            clave = f"host {ruta}"
            if self.es_normal(clave):
                continue
            a, b = base.get(ruta), actual.get(ruta)
            if a == b or (a and b and {k: v for k, v in a.items() if k != "tam"} ==
                          {k: v for k, v in b.items() if k != "tam"} and a["hash"]):
                continue  # igual (si hay hash, el tamaño no aporta nada)
            vistos.add(clave)
            extra_sis = [f"pista: {pista(ruta)}"] if es_sis else []
            if a and not b:
                if self.marcar(clave, "borrado"):
                    self.alertar("ROJO", f"BORRADO ({lugar}): {ruta}",
                                 extra_sis + [self._normal(clave)], clave=f"{clave}|borrado")
                continue
            if b and not a:
                estado = f"nuevo {b['hash']} {b['modo']}"
                if self.marcar(clave, estado):
                    peligro = permisos_peligrosos(None, b["modo"]) if b["tipo"] == "f" else None
                    detalle = f" — {peligro}" if peligro else ""
                    if b["tipo"] == "l":
                        detalle = f" — enlace a {b['enlace']}"
                    self.alertar("ROJO", f"NUEVO ({lugar}): {ruta}{detalle}",
                                 extra_sis + [f"permisos {b['modo']}, dueño uid {b['uid']}, "
                                              f"{b['tam']} bytes",
                                              self._ver(f"{'ls -l' if b['tipo'] == 'l' else 'cat'} "
                                                        f"{shlex.quote(ruta)}"),
                                              self._normal(clave)],
                                 clave=f"{clave}|{estado}")
                continue
            # existía y existe: ¿contenido o permisos?
            contenido = (a["hash"] != b["hash"] and (a["hash"] or b["hash"])) or \
                a["enlace"] != b["enlace"] or a["tipo"] != b["tipo"] or \
                (not a["hash"] and not b["hash"] and a["tam"] != b["tam"])
            if contenido:
                estado = f"mod {b['hash']} {b['enlace']} {b['tam']}"
                if self.marcar(clave, estado):
                    extra = [f"tamaño {a['tam']} → {b['tam']} bytes"]
                    if a["enlace"] != b["enlace"]:
                        extra = [f"enlace: {a['enlace'] or '(no era enlace)'} → {b['enlace'] or '(ya no es enlace)'}"]
                    self.alertar("ROJO", f"MODIFICADO ({lugar}): {ruta}",
                                 extra_sis + extra + [self._ver(f"cat {shlex.quote(ruta)}"),
                                                      self._normal(clave)],
                                 clave=f"{clave}|{estado}")
            if (a["modo"], a["uid"], a["gid"]) != (b["modo"], b["uid"], b["gid"]):
                estado = f"perm {b['modo']} {b['uid']} {b['gid']}"
                if self.marcar(clave + "#perm", estado):
                    peligro = permisos_peligrosos(a["modo"], b["modo"])
                    cambio = []
                    if a["modo"] != b["modo"]:
                        cambio.append(f"permisos {a['modo']} → {b['modo']}")
                    if (a["uid"], a["gid"]) != (b["uid"], b["gid"]):
                        cambio.append(f"dueño uid/gid {a['uid']}/{a['gid']} → {b['uid']}/{b['gid']}")
                    nivel = "ROJO" if peligro or es_sis else "AMARILLO"
                    self.alertar(nivel, f"PERMISOS ({lugar}): {ruta}"
                                        f"{' — ' + peligro if peligro else ''}",
                                 extra_sis + ["; ".join(cambio), self._normal(clave)],
                                 clave=f"{clave}#perm|{estado}")
                vistos.add(clave + "#perm")

    def revisar_docker(self, actual: dict, vistos: set[str]):
        for nombre, lineas in actual.items():
            if nombre not in self.base["docker"]:
                self.base["docker"][nombre] = lineas
                self.guardar_baseline()
                self.alertar("AMARILLO", f"Contenedor {nombre} no estaba en la foto inicial: se toma "
                                         "su estado actual como normal (¿lo levantamos nosotros?)",
                             clave=f"cont-nuevo {nombre}")
                continue
            antes = docker_limpio(self.base["docker"][nombre])
            ahora = docker_limpio(lineas)
            for ruta, tipo in sorted(ahora.items()):
                if antes.get(ruta) == tipo or (tipo == "C" and ruta in antes):
                    continue
                clave = f"docker {nombre} {ruta}"
                if self.es_normal(clave):
                    continue
                vistos.add(clave)
                if not self.marcar(clave, tipo):
                    continue
                que = {"A": "NUEVO", "C": "CAMBIADO", "D": "BORRADO"}[tipo]
                rojo = tipo == "A" and sospechoso_en_contenedor(ruta)
                ver = (self._ver(f"docker cp {nombre}:{ruta} - | tar -xO")
                       if tipo != "D" else self._ver(f"docker diff {nombre}"))
                self.alertar("ROJO" if rojo else "AMARILLO",
                             f"{que} dentro del contenedor {nombre}: {ruta}"
                             f"{' — script/binario o carpeta temporal: ¿webshell o herramienta?' if rojo else ''}",
                             [ver, self._normal(clave)], clave=f"{clave}|{tipo}")
        for nombre in self.base["docker"]:
            if nombre not in actual:
                vistos.add(f"cont-fuera {nombre}")
                if self.marcar(f"cont-fuera {nombre}", "fuera"):
                    self.alertar("AMARILLO", f"El contenedor {nombre} ya no está corriendo "
                                             "(mirar el SLA)", clave=f"cont-fuera {nombre}|{time.time()}")

    def analizar(self, foto: dict):
        if self.ruta_normales.exists():
            self.normales = [l.strip() for l in self.ruta_normales.read_text(
                encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
        vistos: set[str] = set()
        self.revisar_archivos("svc", foto["svc"], vistos)
        self.revisar_archivos("sis", foto["sis"], vistos)
        self.revisar_docker(foto["docker"], vistos)
        for clave in list(self.activos):
            if clave not in vistos:
                del self.activos[clave]
                que = clave.split("#")[0].replace("host ", "").replace("docker ", "contenedor ")
                if self.es_normal(clave.split("#")[0]):
                    print(f"{time.strftime('%H:%M:%S')} ·  marcado como normal: {que}")
                elif clave.startswith("cont-fuera "):
                    self.alertar("VERDE", f"El contenedor {clave[11:]} volvió a correr",
                                 clave=f"ok {clave} {time.time()}")
                else:
                    self.alertar("VERDE", f"Volvió a como estaba en la foto inicial: {que}",
                                 clave=f"ok {clave} {time.time()}")
                # si vuelve a cambiar, que se avise de nuevo
                self.ya_avisado = {k for k in self.ya_avisado if not k.startswith(clave + "|")}

    # ---------- bucle ----------
    def correr(self):
        self.cargar_o_crear_baseline()
        ultimo, fallando = 0.0, False
        while True:
            try:
                foto = tomar_foto(self.rem, self.rutas)
                if fallando:
                    self.alertar("VERDE", "fim vuelve a leer el vulnbox", clave=f"ok:{time.time()}")
                    fallando = False
                self.analizar(foto)
                if time.time() - ultimo > 60:
                    pend = f", {len(self.activos)} cambio(s) ya avisado(s)" if self.activos else ""
                    print(f"{time.strftime('%H:%M:%S')} · sin novedad nueva ({len(foto['svc'])} archivos "
                          f"de servicios, {len(foto['sis'])} de sistema, {len(foto['docker'])} "
                          f"contenedores{pend})")
                    ultimo = time.time()
            except (RuntimeError, OSError) as e:
                if not fallando:
                    self.alertar("ROJO", f"fim NO PUEDE leer el vulnbox (esto NO significa que haya "
                                         f"cambios): {e}", clave=f"f:{time.time()}")
                    fallando = True
            time.sleep(self.args.intervalo)


def main():
    p = argparse.ArgumentParser(description="Vigía de archivos del vulnbox (solo observa).")
    fuente = p.add_mutually_exclusive_group(required=True)
    fuente.add_argument("--ssh", help="usuario@ip-vulnbox")
    fuente.add_argument("--local", action="store_true", help="vigilar esta máquina")
    p.add_argument("--rutas", nargs="+", help="carpetas de los servicios EN el vulnbox "
                                              "(se guardan en la foto; no hace falta repetirlas)")
    p.add_argument("--intervalo", type=float, default=20.0)
    p.add_argument("--baseline", default=str(AQUI / "fim_baseline.json"))
    p.add_argument("--nueva-baseline", action="store_true",
                   help="rehacer la foto (p.ej. después de aplicar un parche nuestro)")
    p.add_argument("--normales", default=str(AQUI / "fim_normales.txt"))
    p.add_argument("--alert-secret")
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        bus = AlertBus(Path(args.alert_secret).read_text(encoding="utf-8").strip())

    rem = Remoto(None if args.local else args.ssh, "fim")
    rem.preparar("no se leen archivos de root (shadow, sudoers...) ni los contenedores")
    print(f"[*] fim vigilando {'esta máquina' if args.local else args.ssh} cada "
          f"{args.intervalo:g}s — solo observa, nunca restaura ni borra nada")
    try:
        FimWatch(args, rem, bus).correr()
    except KeyboardInterrupt:
        print("\n[*] Detenido.")
    finally:
        rem.cerrar()


if __name__ == "__main__":
    main()
