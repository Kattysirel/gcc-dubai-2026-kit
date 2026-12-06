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
  3. Las carpetas de DATOS de los servicios (--datos: notas, uploads, la base de datos).
     Ahí el checker escribe cada ronda, así que NO se avisa cada cambio: solo si aparece
     algo que se puede ejecutar (.php/.sh/..., permisos de ejecución, o que empieza con
     #!, <?php, ELF...) o si un archivo gana permisos peligrosos. Eso es 🚨.
  4. ADENTRO de cada contenedor Docker, con `docker diff` (qué cambió respecto a la imagen).
     Lo que el host no ve: una webshell subida dentro del contenedor.
       🚨 aparece un script/binario, o algo en /tmp, /dev/shm...
       🟡 cualquier otro archivo nuevo, cambiado o borrado

Cada cambio se avisa UNA vez (y se vuelve a avisar si cambia otra vez); si el archivo vuelve
a como estaba, también se avisa. Lo que sea normal (la base de datos del servicio, un log)
se marca una vez en fim_normales.txt, con comodines:   docker web /var/lib/mysql/*

Evidencia: al tomar la foto se guarda en la laptop una copia de cada archivo chico
(fim_copias/). Cuando algo cambia, la alerta muestra QUÉ líneas cambiaron y deja en
fim_evidencia/<hora>_<archivo>/ el antes, el después y el diff — aunque el atacante lo borre
un minuto después. La copia de "antes" sirve para restaurar a mano.

Solo observa: NUNCA restaura ni borra nada. La alerta dice cómo mirar el cambio; restaurar
(patch/rollback.sh) lo decide una persona.

Cambios de NUESTRA defensa (defensa/: parches, restaurar, guardian): con --alert-secret, fim
escucha en el bus los anuncios firmados que la defensa manda ANTES de escribir o borrar. Si el
archivo quedó exactamente con el contenido anunciado (mismo sha256), no es 🚨: sale
"✅ cambio de la DEFENSA" y la foto se actualiza sola (ya no hace falta --nueva-baseline
después de un parche). Dentro de contenedores (docker diff no da hash) basta con que la ruta
se haya anunciado en los últimos 10 min. Si el anuncio se pierde, sale la alerta normal.

Uso:
    # primera vez: las carpetas de los servicios EN el vulnbox (quedan guardadas en la foto)
    python fim.py --ssh usuario@ip-vulnbox --rutas /home/ctf/servicio1 /opt/servicio2 \
                   --datos /home/ctf/servicio1/uploads /opt/servicio2/data --alert-secret secret.txt
    # las siguientes veces basta:
    python fim.py --ssh usuario@ip-vulnbox --alert-secret secret.txt
    # después de aplicar NOSOTROS un parche, rehacer la foto para que no salga como alerta:
    python fim.py --ssh usuario@ip-vulnbox --nueva-baseline
"""
from __future__ import annotations

import argparse
import base64
import difflib
import fnmatch
import hashlib
import io
import json
import re
import shlex
import sys
import tarfile
import threading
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

# Cómo empieza un archivo que se puede ejecutar (para las carpetas de datos).
FIRMAS_EJECUTABLES = [(b"#!", "script (#!)"), (b"\x7fELF", "binario ELF"), (b"<?php", "PHP"),
                      (b"<?=", "PHP"), (b"<%", "JSP/ASP"), (b"MZ", "ejecutable Windows"),
                      (b"\xca\xfe\xba\xbe", "clase Java")]

# Anuncios de la defensa (ver alerts.CAMBIO): cuánto valen y los temporales de su escritura.
VENTANA_DEFENSA = 600            # s: anuncios sin hash (contenedores, temporales) valen esto
TMP_DEFENSA = re.compile(r"\.defensa\d+\.tmp$")   # temporal de escribir_atomico (dura < 1 s)

TAM_COPIA = 256 * 1024          # copias de "antes" de archivos hasta este tamaño
TAM_EVIDENCIA = 5 * 1024 * 1024  # evidencia del "después" hasta este tamaño
MAX_COPIAS_TOTAL = 100 * 1024 * 1024
MAX_OLFATEO = 200               # archivos nuevos de datos a revisar por vuelta


def foto_cmd(rutas: list[str], datos: list[str] | None = None, excluir: list[str] | None = None) -> str:
    datos = datos or []
    excluir = excluir or []  # señuelos de trampas.py: leerlos (sha256sum) los "dispararía"
    svc = " ".join(shlex.quote(r) for r in rutas)
    sis = " ".join(SISTEMA)  # sin comillas a propósito: /home/* lo expande el shell
    dat = " ".join(shlex.quote(r) for r in datos)
    # las carpetas de datos se saltan al recorrer las de servicios (si están adentro)
    def poda_de(lista: list[str]) -> str:
        if not lista:
            return ""
        return r"\( " + " -o ".join(f"-path {shlex.quote(d.rstrip('/'))}" for d in lista) + r" \) -prune -o "
    meta = r"\( -type f -o -type l \) -printf '%m %U %G %s %y\t%p\t%l\n'"
    partes = ["echo __FIM_OK__"]
    for zona, lista, con_hash in (("svc", svc, True), ("sis", sis, True), ("dat", dat, False)):
        if not lista:
            continue
        p = poda_de(datos + excluir) if zona == "svc" else poda_de(excluir)
        partes += [f"echo '##META {zona}'", f"find {lista} {p}{meta} 2>/dev/null"]
        if con_hash:
            partes += [f"echo '##HASH {zona}'",
                       f"find {lista} {p}-type f -exec sha256sum {{}} + 2>/dev/null"]
    partes.append(
        "if command -v docker >/dev/null 2>&1; then "
        "for c in $(docker ps --format '{{.Names}}' 2>/dev/null); do "
        "echo \"##DOCKER $c\"; docker diff \"$c\" 2>/dev/null; done; fi")
    return "; ".join(partes)


def leer_archivos(rem: Remoto, rutas: list[str], tam_max: int, primeros: int = 0) -> dict[str, bytes]:
    """Trae del vulnbox el contenido de varios archivos (solo lectura), de a tandas.
    Con `primeros` > 0 trae solo esa cantidad de bytes del principio de cada uno."""
    leidos: dict[str, bytes] = {}
    lector = f"head -c {primeros} \"$f\"" if primeros else "cat \"$f\""
    for i in range(0, len(rutas), 100):
        tanda = " ".join(shlex.quote(r) for r in rutas[i:i + 100])
        cmd = (f"for f in {tanda}; do [ -f \"$f\" ] || continue; "
               f"[ \"$(stat -c %s \"$f\" 2>/dev/null || echo 0)\" -le {tam_max} ] || [ {primeros} -gt 0 ] || continue; "
               f"printf '##F %s\\n' \"$f\"; {lector} 2>/dev/null | base64 -w0; echo; done")
        rc, out, err = rem.correr(cmd, timeout=120)
        lineas = out.split("\n")
        for j, l in enumerate(lineas):
            if l.startswith("##F ") and j + 1 < len(lineas):
                try:
                    leidos[l[4:]] = base64.b64decode(lineas[j + 1])
                except ValueError:
                    pass
    return leidos


def leer_de_contenedor(rem: Remoto, nombre: str, ruta: str) -> bytes | None:
    """Copia (solo lectura) un archivo de adentro de un contenedor con `docker cp ... -`."""
    rc, out, _ = rem.correr(f"docker cp {shlex.quote(nombre + ':' + ruta)} - 2>/dev/null "
                            f"| head -c {TAM_EVIDENCIA + 4096} | base64 -w0", timeout=60)
    try:
        crudo = base64.b64decode(out.strip())
        with tarfile.open(fileobj=io.BytesIO(crudo)) as t:
            for m in t.getmembers():
                if m.isfile():
                    f = t.extractfile(m)
                    return f.read() if f else None
    except (ValueError, tarfile.TarError, EOFError):
        pass
    return None


def es_texto(datos: bytes) -> bool:
    return b"\0" not in datos[:8192]


def firma_ejecutable(cabeza: bytes) -> str | None:
    for magia, que in FIRMAS_EJECUTABLES:
        if cabeza.startswith(magia):
            return que
    return None


def senuelos(ruta_trampas: str | None) -> list[str]:
    if not ruta_trampas:
        return []
    try:
        from trampas import rutas_senuelo
        return rutas_senuelo(Path(ruta_trampas))
    except (OSError, ValueError, ImportError):
        return []


def tomar_foto(rem: Remoto, rutas: list[str], datos: list[str] | None = None,
               ruta_trampas: str | None = None) -> dict:
    rc, out, err = rem.correr(foto_cmd(rutas, datos, senuelos(ruta_trampas)), timeout=120)
    if "__FIM_OK__" not in out:
        raise RuntimeError(f"no se pudo leer el vulnbox: {err.strip()[:200] or f'código {rc}'}")
    foto: dict = {"svc": {}, "sis": {}, "dat": {}, "docker": {}}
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
        self.datos: list[str] = []
        self.dir_copias = Path(args.copias)
        self.dir_evid = Path(args.evidencia)
        self.dat_cambio = False
        self.dat_guardado = 0.0
        self.normales: list[str] = []
        self.ya_avisado: set[str] = set()   # clave|estado ya avisados
        self.activos: dict[str, str] = {}   # clave -> descripción del cambio vigente
        # anuncios de la defensa: (contenedor o "", ruta) -> (sha256|borrado|temporal, laptop, t)
        self.propios: dict[tuple[str, str], tuple[str, str, float]] = {}
        self.propios_hash: dict[str, tuple[str, str, float]] = {}  # sha256 -> (laptop, ruta, t)

    # ---------- cambios de nuestra defensa ----------
    def escuchar_defensa(self):
        """Hilo: guarda los anuncios CAMBIO|... que la defensa manda antes de tocar un archivo."""
        from alerts import CAMBIO
        for _ts, msg, _ip in self.bus.listen(cambios=True):
            if not msg.startswith(CAMBIO):
                continue
            try:
                cont, h, quien, ruta = msg[len(CAMBIO):].split("|", 3)
            except ValueError:
                continue
            ahora = time.time()
            self.propios[(cont, ruta)] = (h, quien, ahora)
            if len(h) == 64:
                self.propios_hash[h] = (quien, ruta, ahora)

    def propio_host(self, ruta: str, b: dict | None) -> tuple[str, bool] | None:
        """(laptop, es_temporal) si el estado actual de `ruta` en el host es obra de la defensa."""
        ahora = time.time()
        sin_tmp = TMP_DEFENSA.sub("", ruta)
        if sin_tmp != ruta:  # temporal de escribir_atomico, anunciado con su archivo final
            p = next((v for (c, r), v in list(self.propios.items()) if r == sin_tmp), None)
            return (p[1], True) if p and ahora - p[2] < VENTANA_DEFENSA else None
        p = self.propios.get(("", ruta))
        if p:
            h, quien, t = p
            if h == "temporal":
                return (quien, True) if ahora - t < VENTANA_DEFENSA else None
            if b is None:
                return (quien, False) if h == "borrado" else None
            if b.get("hash") == h:
                return quien, False
        # servicio en contenedor con la carpeta montada: la defensa anunció la ruta de ADENTRO
        # y fim ve la del host. Vale si coincide el contenido y el nombre del archivo.
        ph = self.propios_hash.get(b["hash"]) if b and b.get("hash") else None
        if ph:
            quien, r, t = ph
            if r.rsplit("/", 1)[-1] == ruta.rsplit("/", 1)[-1] and ahora - t < VENTANA_DEFENSA:
                return quien, False
        return None

    def propio_docker(self, nombre: str, ruta: str, tipo: str) -> tuple[str, bool] | None:
        """(laptop, silencioso) si el cambio en el contenedor lo anunció la defensa hace poco.
        silencioso: carpetas que cambiaron porque cambió algo adentro, y temporales."""
        ahora = time.time()
        sin_tmp = TMP_DEFENSA.sub("", ruta)
        for (c, r), (h, quien, t) in list(self.propios.items()):  # el hilo del bus agrega
            if c != nombre or ahora - t > VENTANA_DEFENSA:
                continue
            if r == ruta:
                if h == "temporal":
                    return quien, True
                if (tipo == "D") == (h == "borrado"):
                    return quien, False
            elif r == sin_tmp:
                return quien, True
            elif tipo in ("A", "C") and r.startswith(ruta.rstrip("/") + "/"):
                return quien, True
        return None

    def olvidar_aviso(self, clave: str):
        """El cambio vigente de `clave` ya no cuenta: si vuelve a cambiar, se avisa de nuevo."""
        for k in (clave, clave + "#perm"):
            self.activos.pop(k, None)
            self.ya_avisado = {a for a in self.ya_avisado if not a.startswith(k + "|")}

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
                self.bus.send(f"{icono} FIM {msg}"[:400])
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

    # ---------- copias y evidencia ----------
    def copia(self, h: str | None) -> bytes | None:
        if not h:
            return None
        f = self.dir_copias / h
        return f.read_bytes() if f.exists() else None

    def guardar_copias(self, foto: dict):
        """Copia a la laptop los archivos chicos de la foto (para el diff y para restaurar)."""
        self.dir_copias.mkdir(parents=True, exist_ok=True)
        faltan, total = [], 0
        for zona in ("svc", "sis"):
            for ruta, a in foto[zona].items():
                if a["tipo"] != "f" or not a["hash"] or int(a["tam"]) > TAM_COPIA:
                    continue
                if (self.dir_copias / a["hash"]).exists():
                    continue
                total += int(a["tam"])
                if total > MAX_COPIAS_TOTAL:
                    print(f"[!] Las copias superan {MAX_COPIAS_TOTAL // 2**20} MB: se guardan solo las primeras.")
                    break
                faltan.append((ruta, a["hash"]))
        if not faltan:
            return
        leidos = leer_archivos(self.rem, [r for r, _ in faltan], TAM_COPIA)
        n = 0
        for ruta, h in faltan:
            datos = leidos.get(ruta)
            if datos is not None and hashlib.sha256(datos).hexdigest() == h:
                (self.dir_copias / h).write_bytes(datos)
                n += 1
        print(f"[*] Copia de {n} archivo(s) chicos guardada en {self.dir_copias} (para ver diffs y restaurar).")

    def evidencia(self, que: str, ruta: str, despues: bytes | None, hash_antes: str | None,
                  no_traido: bool = False) -> list[str]:
        """Guarda antes/después/diff en fim_evidencia/ y devuelve líneas para mostrar."""
        antes = self.copia(hash_antes)
        nombre = re.sub(r"[^A-Za-z0-9._-]+", "_", "_".join(ruta.strip("/").split("/")[-3:]))[:60] or "raiz"
        carpeta = self.dir_evid / f"{time.strftime('%Y%m%d_%H%M%S')}_{nombre}"
        carpeta.mkdir(parents=True, exist_ok=True)
        (carpeta / "info.txt").write_text(f"{que}\nruta: {ruta}\nhora: {time.strftime('%Y-%m-%d %H:%M:%S')}\n",
                                          encoding="utf-8")
        lineas: list[str] = []
        if antes is not None:
            (carpeta / "antes").write_bytes(antes)
        if despues is not None:
            (carpeta / "despues").write_bytes(despues)
        if antes is not None and despues is not None and es_texto(antes) and es_texto(despues):
            diff = list(difflib.unified_diff(
                antes.decode("utf-8", "replace").splitlines(),
                despues.decode("utf-8", "replace").splitlines(),
                f"antes {ruta}", f"después {ruta}", lineterm=""))
            (carpeta / "cambio.diff").write_text("\n".join(diff) + "\n", encoding="utf-8")
            cambios = [l for l in diff[2:] if l[:1] in "+-"]
            lineas.append(f"qué cambió ({len(cambios)} línea(s)):")
            lineas += [f"  {l[:150]}" for l in cambios[:12]]
            if len(cambios) > 12:
                lineas.append(f"  ... ({len(cambios) - 12} más en cambio.diff)")
        elif despues is not None and es_texto(despues):
            texto = despues.decode("utf-8", "replace").splitlines()
            lineas.append(f"contenido ({len(texto)} línea(s)):")
            lineas += [f"  | {l[:150]}" for l in texto[:8]]
            if len(texto) > 8:
                lineas.append(f"  | ... ({len(texto) - 8} más en {carpeta}/despues)")
        elif despues is not None:
            lineas.append(f"binario de {len(despues)} bytes (sha256 {hashlib.sha256(despues).hexdigest()[:16]}...)")
        elif no_traido:
            lineas.append("(muy grande o sin permiso: no se trajo copia del archivo actual)")
        if antes is not None and despues is None:
            lineas.append(f"copia de cómo era: {carpeta}/antes")
        lineas.append(f"evidencia: {carpeta}/")
        return lineas

    def traer(self, ruta: str) -> bytes | None:
        try:
            return leer_archivos(self.rem, [ruta], TAM_EVIDENCIA).get(ruta)
        except (OSError, Exception):  # noqa: BLE001 — la alerta sale igual sin evidencia
            return None

    # ---------- baseline ----------
    def cargar_o_crear_baseline(self):
        guardada = None
        if self.ruta_base.exists():
            guardada = json.loads(self.ruta_base.read_text(encoding="utf-8"))
        rutas_pedidas = self.args.rutas
        if guardada:
            guardada.setdefault("datos", [])
            guardada.setdefault("dat", {})
        datos_pedidos = self.args.datos
        if guardada and not self.args.nueva_baseline and \
                (rutas_pedidas is None or sorted(rutas_pedidas) == sorted(guardada["rutas"])) and \
                (datos_pedidos is None or sorted(datos_pedidos) == sorted(guardada["datos"])):
            self.base, self.rutas, self.datos = guardada, guardada["rutas"], guardada["datos"]
            self.guardar_copias(self.base)
            print(f"[*] Usando la foto inicial guardada ({self.ruta_base}, {guardada['fecha']}): "
                  f"{len(self.base['svc'])} archivos de servicios, {len(self.base['sis'])} de sistema, "
                  f"{len(self.base['dat'])} de datos, {len(self.base['docker'])} contenedores. "
                  "Para rehacerla: --nueva-baseline")
            return
        if rutas_pedidas is None:
            if guardada:
                rutas_pedidas = guardada["rutas"]
            else:
                print("[!] Sin --rutas: solo se vigilan los lugares de persistencia y los contenedores.")
                rutas_pedidas = []
        elif guardada and sorted(rutas_pedidas) != sorted(guardada["rutas"]):
            print("[*] Las --rutas cambiaron respecto a la foto guardada: se toma una foto nueva.")
        if datos_pedidos is None:
            datos_pedidos = guardada["datos"] if guardada else []
        self.rutas, self.datos = rutas_pedidas, datos_pedidos
        foto = tomar_foto(self.rem, self.rutas, self.datos, self.args.trampas)
        self.base = {"fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "destino": self.rem.destino,
                     "rutas": self.rutas, "datos": self.datos, **foto}
        self.guardar_baseline()
        print(f"[*] Foto inicial NUEVA guardada en {self.ruta_base}: {len(foto['svc'])} archivos "
              f"de servicios, {len(foto['sis'])} de sistema, {len(foto['dat'])} de datos, "
              f"{len(foto['docker'])} contenedores.")
        if not self.datos:
            print("[!] Sin --datos: si un servicio guarda archivos (notas, uploads, base de datos) "
                  "dentro de --rutas, cada ronda del checker va a saltar como alerta.")
        self.guardar_copias(foto)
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
            propio = self.propio_host(ruta, b)
            if propio:
                quien, temporal = propio
                if not temporal:  # la foto pasa a ser lo que dejó la defensa
                    if b is None:
                        base.pop(ruta, None)
                    else:
                        base[ruta] = b
                        self.guardar_copias({"svc": {}, "sis": {}, zona: {ruta: b}})
                    self.guardar_baseline()
                    self.olvidar_aviso(clave)
                    que = "borró" if b is None else ("creó" if a is None else "cambió")
                    self.alertar("VERDE", f"Cambio de la DEFENSA ({quien}) — {que} {ruta}; foto "
                                          "actualizada", clave=f"defensa {clave} {time.time()}")
                continue
            vistos.add(clave)
            extra_sis = [f"pista: {pista(ruta)}"] if es_sis else []
            if a and not b:
                if self.marcar(clave, "borrado"):
                    ev = self.evidencia(f"BORRADO ({lugar})", ruta, None, a["hash"])
                    self.alertar("ROJO", f"BORRADO ({lugar}): {ruta}",
                                 extra_sis + ev + [self._normal(clave)], clave=f"{clave}|borrado")
                continue
            if b and not a:
                estado = f"nuevo {b['hash']} {b['modo']}"
                if self.marcar(clave, estado):
                    peligro = permisos_peligrosos(None, b["modo"]) if b["tipo"] == "f" else None
                    detalle = f" — {peligro}" if peligro else ""
                    ev = []
                    if b["tipo"] == "l":
                        detalle = f" — enlace a {b['enlace']}"
                    else:
                        ev = self.evidencia(f"NUEVO ({lugar})", ruta, self.traer(ruta), None, True)
                    self.alertar("ROJO", f"NUEVO ({lugar}): {ruta}{detalle}",
                                 extra_sis + [f"permisos {b['modo']}, dueño uid {b['uid']}, "
                                              f"{b['tam']} bytes"] + ev + [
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
                    elif b["tipo"] == "f":
                        extra += self.evidencia(f"MODIFICADO ({lugar})", ruta, self.traer(ruta),
                                                a["hash"], True)
                    self.alertar("ROJO", f"MODIFICADO ({lugar}): {ruta}",
                                 extra_sis + extra + [self._normal(clave)],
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

    def revisar_datos(self, actual: dict):
        """Carpetas de datos: solo importa si aparece algo EJECUTABLE o con permisos peligrosos."""
        conocidos = self.base["dat"]
        for ruta in [r for r in conocidos if r not in actual]:
            del conocidos[ruta]          # borrados: normal en datos (el checker limpia)
            self.dat_cambio = True
        nuevos, olfatear = [], []
        for ruta, b in actual.items():
            a = conocidos.get(ruta)
            if a is None:
                nuevos.append(ruta)
                continue
            if a["modo"] != b["modo"]:
                peligro = permisos_peligrosos(a["modo"], b["modo"])
                if peligro and not self.es_normal(f"datos {ruta}"):
                    self.alertar("ROJO", f"PERMISOS en carpeta de DATOS: {ruta} — {peligro}",
                                 [f"permisos {a['modo']} → {b['modo']}",
                                  self._normal(f"datos {ruta}")],
                                 clave=f"datos {ruta}|perm {b['modo']}")
            if a != b:
                conocidos[ruta] = b
                self.dat_cambio = True
        motivos: dict[str, str] = {}
        for ruta in nuevos:
            b = actual[ruta]
            if b["tipo"] == "l":
                motivos[ruta] = f"enlace simbólico a {b['enlace']} (¿para leer la flag u otro archivo?)"
            elif ruta.lower().endswith(EXT_EJECUTABLES):
                motivos[ruta] = "extensión de script/binario"
            elif permisos_peligrosos(None, b["modo"]):
                motivos[ruta] = f"permisos {b['modo']}: {permisos_peligrosos(None, b['modo'])}"
            elif len(olfatear) < MAX_OLFATEO:
                olfatear.append(ruta)
            else:
                continue  # demasiados esta vuelta: se revisa en la próxima
            conocidos[ruta] = b
            self.dat_cambio = True
        if olfatear:
            cabezas = leer_archivos(self.rem, olfatear, 0, primeros=16)
            for ruta in olfatear:
                que = firma_ejecutable(cabezas.get(ruta, b""))
                if que:
                    motivos[ruta] = f"el contenido es {que}"
        for ruta in motivos:
            # lo sospechoso NO pasa a "conocido": si se reinicia fim, se vuelve a avisar
            # (las alertas no se repiten mientras fim siga corriendo)
            conocidos.pop(ruta, None)
        for ruta, motivo in sorted(motivos.items()):
            clave = f"datos {ruta}"
            if self.es_normal(clave):
                continue
            ev = [] if actual[ruta]["tipo"] == "l" else \
                self.evidencia("EJECUTABLE en carpeta de DATOS", ruta, self.traer(ruta), None, True)
            self.alertar("ROJO", f"Apareció algo EJECUTABLE en carpeta de DATOS: {ruta} — {motivo}",
                         ev + [self._normal(clave)], clave=f"{clave}|{actual[ruta]['tam']}")
        if self.dat_cambio and time.time() - self.dat_guardado > 60:
            self.guardar_baseline()
            self.dat_cambio, self.dat_guardado = False, time.time()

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
                propio = self.propio_docker(nombre, ruta, tipo)
                if propio:  # la foto del contenedor pasa a incluir este cambio
                    quien, silencioso = propio
                    lineas_base = [l for l in self.base["docker"][nombre] if l[2:] != ruta]
                    self.base["docker"][nombre] = lineas_base + [f"{tipo} {ruta}"]
                    self.guardar_baseline()
                    self.olvidar_aviso(clave)
                    if not silencioso:
                        que = {"A": "creó", "C": "cambió", "D": "borró"}[tipo]
                        self.alertar("VERDE", f"Cambio de la DEFENSA ({quien}) — {que} {ruta} dentro "
                                              f"del contenedor {nombre}; foto actualizada",
                                     clave=f"defensa {clave} {time.time()}")
                    continue
                vistos.add(clave)
                if not self.marcar(clave, tipo):
                    continue
                que = {"A": "NUEVO", "C": "CAMBIADO", "D": "BORRADO"}[tipo]
                rojo = tipo == "A" and sospechoso_en_contenedor(ruta)
                ver = (self._ver(f"docker cp {nombre}:{ruta} - | tar -xO")
                       if tipo != "D" else self._ver(f"docker diff {nombre}"))
                ev = []
                if rojo:
                    ev = self.evidencia(f"NUEVO dentro del contenedor {nombre}", f"{nombre}{ruta}",
                                        leer_de_contenedor(self.rem, nombre, ruta), None, True)
                self.alertar("ROJO" if rojo else "AMARILLO",
                             f"{que} dentro del contenedor {nombre}: {ruta}"
                             f"{' — script/binario o carpeta temporal: ¿webshell o herramienta?' if rojo else ''}",
                             ev + [ver, self._normal(clave)], clave=f"{clave}|{tipo}")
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
        self.revisar_datos(foto["dat"])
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
        if self.bus:
            threading.Thread(target=self.escuchar_defensa, daemon=True).start()
        ultimo, fallando = 0.0, False
        while True:
            try:
                foto = tomar_foto(self.rem, self.rutas, self.datos, self.args.trampas)
                if fallando:
                    self.alertar("VERDE", "fim vuelve a leer el vulnbox", clave=f"ok:{time.time()}")
                    fallando = False
                    if self.bus:
                        self.bus.ve("vulnbox")
                self.analizar(foto)
                if time.time() - ultimo > 60:
                    pend = f", {len(self.activos)} cambio(s) ya avisado(s)" if self.activos else ""
                    print(f"{time.strftime('%H:%M:%S')} · sin novedad nueva ({len(foto['svc'])} archivos "
                          f"de servicios, {len(foto['sis'])} de sistema, {len(foto['dat'])} de datos, "
                          f"{len(foto['docker'])} contenedores{pend})")
                    ultimo = time.time()
            except (RuntimeError, OSError) as e:
                if not fallando:
                    self.alertar("ROJO", f"fim NO PUEDE leer el vulnbox (esto NO significa que haya "
                                         f"cambios): {e}", clave=f"f:{time.time()}")
                    fallando = True
                    if self.bus:
                        self.bus.ciego("vulnbox", f"no puede leer el vulnbox: {e}")
            time.sleep(self.args.intervalo)


def main():
    p = argparse.ArgumentParser(description="Vigía de archivos del vulnbox (solo observa).")
    fuente = p.add_mutually_exclusive_group(required=True)
    fuente.add_argument("--ssh", help="usuario@ip-vulnbox")
    fuente.add_argument("--local", action="store_true", help="vigilar esta máquina")
    p.add_argument("--rutas", nargs="+", help="carpetas de los servicios EN el vulnbox "
                                              "(se guardan en la foto; no hace falta repetirlas)")
    p.add_argument("--datos", nargs="+", help="carpetas de DATOS de los servicios (notas, uploads, "
                                              "base de datos): solo se avisa si aparece algo ejecutable")
    p.add_argument("--intervalo", type=float, default=20.0)
    p.add_argument("--baseline", default=str(AQUI / "fim_baseline.json"))
    p.add_argument("--nueva-baseline", action="store_true",
                   help="rehacer la foto (p.ej. después de aplicar un parche nuestro)")
    p.add_argument("--normales", default=str(AQUI / "fim_normales.txt"))
    p.add_argument("--copias", default=str(AQUI / "fim_copias"),
                   help="copias de los archivos de la foto (para diffs y restaurar)")
    p.add_argument("--evidencia", default=str(AQUI / "fim_evidencia"))
    p.add_argument("--trampas", default=str(AQUI / "trampas.json"),
                   help="señuelos de trampas.py: fim no los lee (si no, los dispararía)")
    p.add_argument("--alert-secret")
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        bus = AlertBus(Path(args.alert_secret).read_text(encoding="utf-8").strip())

        bus.latir(f"fim {args.ssh or 'local'}")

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
