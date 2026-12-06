"""
Lo común a todas las herramientas de DEFENSA: conexión al vulnbox, config, bitácora y avisos.

La defensa ACTÚA (acceso, respaldos, parches, restaurar). Detectar y alertar es trabajo del
monitoreo (monitoring/, selfscan/, traffic/): aquí no se repite nada de eso.

Reglas que cumplen todas las herramientas de esta carpeta:
  - Nunca reinician un servicio del juego por su cuenta. Si un cambio necesitara reinicio, lo
    dicen y piden confirmación explícita.
  - Nunca ponen firewall ni bloquean tráfico (prohibido en el evento y corta al checker).
  - Nunca tocan cuentas, llaves ni procesos del organizador.
  - Por defecto SIMULAN (muestran lo que harían); solo cambian algo con --aplicar.
  - Todo lo que cambian queda en la bitácora (defensa/datos/bitacora.jsonl) con respaldo previo.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import shlex
import socket
import subprocess
import sys
from pathlib import Path

DEFENSA_DIR = Path(__file__).resolve().parent
KIT_DIR = DEFENSA_DIR.parent
DATOS = Path(os.environ.get("DEFENSA_DATOS", DEFENSA_DIR / "datos"))  # datos del juego (fuera del repo)
sys.path.insert(0, str(KIT_DIR / "monitoring"))

from remoto import Remoto  # noqa: E402  (conexión SSH multiplexada del monitoreo)

ROJO, AMARILLO, VERDE, GRIS, RESET = "\033[1;31m", "\033[1;33m", "\033[1;32m", "\033[1;37m", "\033[0m"
_COLOR = sys.stdout.isatty()


def c(color: str, texto: str) -> str:
    return f"{color}{texto}{RESET}" if _COLOR else texto


def ok(t: str):
    print(c(VERDE, "[+] ") + t, flush=True)


def info(t: str):
    print("[*] " + t, flush=True)


def aviso(t: str):
    print(c(AMARILLO, "[!] ") + t, flush=True)


def error(t: str):
    print(c(ROJO, "[X] ") + t, flush=True)


def ahora() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def sello() -> str:
    return _dt.datetime.now().strftime("%Y%m%d_%H%M%S")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def q(s: str) -> str:
    return shlex.quote(s)


# --------------------------------------------------------------------------------------
# Config (defensa/defensa.yaml)
# --------------------------------------------------------------------------------------
def cargar_config(ruta: str | None = None) -> dict:
    p = Path(ruta) if ruta else DEFENSA_DIR / "defensa.yaml"
    if not p.exists():
        sys.exit(f"[X] No existe {p}. Copia defensa/defensa.example.yaml a defensa/defensa.yaml "
                 "y llénalo con los datos del vulnbox.")
    import yaml
    cfg = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    cfg.setdefault("servicios", [])
    cfg["_ruta"] = str(p)
    return cfg


def servicio(cfg: dict, nombre: str) -> dict:
    for s in cfg["servicios"]:
        if s["nombre"] == nombre:
            return s
    nombres = ", ".join(s["nombre"] for s in cfg["servicios"]) or "(ninguno)"
    sys.exit(f"[X] No hay servicio '{nombre}' en defensa.yaml. Hay: {nombres}")


def ruta_kit(cfg: dict, valor: str | None) -> Path | None:
    """Rutas de la config relativas a la carpeta defensa/."""
    if not valor:
        return None
    p = Path(valor)
    return p if p.is_absolute() else (DEFENSA_DIR / p).resolve()


# --------------------------------------------------------------------------------------
# Conexión: comandos en el vulnbox (o dentro de un contenedor del vulnbox)
# --------------------------------------------------------------------------------------
class Vulnbox(Remoto):
    """Remoto del monitoreo + escribir archivos por stdin + comandos dentro de contenedores.

    destino=None corre todo en esta máquina (solo para pruebas)."""

    def __init__(self, destino: str | None, nombre: str = "defensa"):
        super().__init__(destino, nombre)
        self.bus = None  # bus del monitoreo (conectar lo pone): para anunciar cambios a fim

    def anunciar(self, ruta: str, datos: bytes | None, contenedor: str | None = None,
                 temporal: bool = False):
        """Avisa a fim.py (por el bus firmado) que la DEFENSA va a dejar `ruta` con este
        contenido (None = borrado; temporal = existe un rato y se borra), para que no lo tome
        como ataque y actualice su foto.
        Se manda ANTES de tocar el archivo: así fim nunca ve el cambio sin el anuncio."""
        if not self.bus:
            return
        h = "temporal" if temporal else \
            hashlib.sha256(datos).hexdigest() if datos is not None else "borrado"
        try:
            self.bus.send(f"CAMBIO|{contenedor or ''}|{h}|{socket.gethostname()}|{ruta}"[:1000])
        except Exception as e:  # el anuncio nunca debe frenar la defensa
            aviso(f"no se pudo anunciar el cambio a fim: {e}")

    def borrar(self, ruta: str, contenedor: str | None = None):
        """rm -f (quitando antes chattr +i), anunciado a fim."""
        self.anunciar(ruta, None, contenedor)
        return self.correr(f"chattr -i {q(ruta)} 2>/dev/null; rm -f {q(ruta)}", contenedor=contenedor)

    def correr(self, comando: str, timeout: float = 30, binario: bool = False,
               entrada: bytes | None = None, contenedor: str | None = None):
        if contenedor:
            comando = f"docker exec -i {q(contenedor)} sh -c {q(comando)}"
        envuelto = f"LC_ALL=C {self.sudo}sh -c {q(comando)}"
        argv = self.base + [envuelto] if self.destino else ["sh", "-c", envuelto]
        r = subprocess.run(argv, input=entrada, capture_output=True, timeout=timeout)
        out = r.stdout if binario else r.stdout.decode("utf-8", "replace")
        return r.returncode, out, r.stderr.decode("utf-8", "replace")

    def leer(self, ruta: str, contenedor: str | None = None) -> bytes | None:
        rc, out, _ = self.correr(f"cat -- {q(ruta)}", binario=True, contenedor=contenedor, timeout=120)
        return out if rc == 0 else None

    def existe(self, ruta: str, contenedor: str | None = None) -> bool:
        return self.correr(f"test -e {q(ruta)}", contenedor=contenedor)[0] == 0

    def escribir_atomico(self, ruta: str, datos: bytes, contenedor: str | None = None,
                         modo_de: str | None = None, validar: str | None = None) -> tuple[bool, str]:
        """Escribe `datos` en `ruta` sin que exista un instante con el archivo a medias:
        sube a un temporal en la MISMA carpeta, copia dueño y permisos, y hace `mv` (atómico).
        `modo_de`: archivo del que copiar dueño/permisos (por defecto, el mismo `ruta`).
        `validar`: comando con {f} (el temporal) que debe salir 0 antes del mv; si falla, el
        archivo original queda intacto. Salida 127 (no existe el validador) no bloquea."""
        ref = modo_de or ruta
        tmp = f"{ruta}.defensa{os.getpid()}.tmp"
        chequeo = ""
        if validar:
            v = validar.replace("{f}", q(tmp))
            chequeo = (f"val=$( {{ {v}; }} 2>&1 ); r=$?; "
                       f"if [ $r -ne 0 ] && [ $r -ne 127 ]; then printf '%s\\n' \"$val\" >&2; "
                       f"rm -f {q(tmp)}; exit 3; fi; ")
        cmd = (f"cat > {q(tmp)} || exit 1; {chequeo}"
               f"if [ -e {q(ref)} ]; then chown --reference={q(ref)} {q(tmp)} 2>/dev/null; "
               f"chmod --reference={q(ref)} {q(tmp)} 2>/dev/null; fi; "
               f"mv -f {q(tmp)} {q(ruta)} || {{ rm -f {q(tmp)}; exit 1; }}")
        self.anunciar(ruta, datos, contenedor)
        rc, _, err = self.correr(cmd, entrada=datos, contenedor=contenedor, timeout=120)
        if rc == 3:
            return False, "el archivo nuevo NO pasó la validación (no se tocó nada):\n" + err.strip()[-1500:]
        return rc == 0, err.strip()


def conectar(cfg: dict, destino: str | None = None, local: bool = False) -> Vulnbox:
    d = None if local else (destino or cfg.get("vulnbox"))
    if not local and not d:
        sys.exit("[X] Falta `vulnbox: usuario@ip` en defensa.yaml (o --vulnbox).")
    vb = Vulnbox(d)
    try:
        vb.bus = bus_equipo(cfg)
    except Exception as e:  # sin bus la defensa funciona igual (fim avisará de nuestros cambios)
        aviso(f"sin bus del monitoreo: {e}")
    vb.preparar("sin root la defensa no puede cambiar casi nada")
    return vb


# --------------------------------------------------------------------------------------
# Archivos de acceso: los que un rival toca para quedarse (llaves, cuentas, cron, sudo)
# --------------------------------------------------------------------------------------
ARCHIVOS_ACCESO = [
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/*",
    "/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*",
    "/etc/ld.so.preload", "/etc/ssh/sshd_config", "/root/.ssh/authorized_keys",
    "/home/*/.ssh/authorized_keys",
]
# Archivos que deben existir siempre (si faltan es raro); el resto puede no existir.
SIEMPRE = {"/etc/passwd", "/etc/shadow", "/etc/group"}


def expandir(vb: Vulnbox, patrones: list[str]) -> list[str]:
    """Expande los comodines en el vulnbox. Las rutas sin comodín se devuelven siempre
    (aunque no existan: que NO existan también es un estado que cuidar, p.ej. ld.so.preload)."""
    fijas = [p for p in patrones if "*" not in p]
    con_comodin = [p for p in patrones if "*" in p]
    rutas = list(fijas)
    if con_comodin:
        cmd = "for f in " + " ".join(con_comodin) + "; do [ -f \"$f\" ] && echo \"$f\"; done; true"
        _, out, _ = vb.correr(cmd)
        rutas += [l for l in out.splitlines() if l.strip()]
    return sorted(set(rutas))


def capturar(vb: Vulnbox, patrones: list[str]) -> dict[str, bytes | None]:
    """Contenido actual de cada archivo (None = no existe), en UN solo viaje por SSH."""
    import base64
    rutas = expandir(vb, patrones)
    if not rutas:
        return {}
    cmd = "for f in " + " ".join(q(r) for r in rutas) + \
          "; do if [ -f \"$f\" ]; then echo \"@@ $f\"; base64 \"$f\" | tr -d '\\n'; echo; " \
          "else echo \"@- $f\"; fi; done"
    rc, out, err = vb.correr(cmd, timeout=60)
    if rc != 0 and "@" not in out:
        raise RuntimeError(f"no pude leer los archivos: {err.strip()[:200]}")
    foto: dict[str, bytes | None] = {r: None for r in rutas}
    lineas = out.splitlines()
    for i, l in enumerate(lineas):
        if l.startswith("@@ "):
            foto[l[3:]] = base64.b64decode(lineas[i + 1]) if i + 1 < len(lineas) else b""
    return foto


def guardar_foto(carpeta: Path, foto: dict[str, bytes | None]) -> Path:
    """Guarda una foto de archivos: copia de cada uno + manifiesto con hashes."""
    carpeta.mkdir(parents=True, exist_ok=True)
    os.chmod(carpeta, 0o700)
    manifiesto = {}
    for ruta, datos in foto.items():
        if datos is None:
            manifiesto[ruta] = None
            continue
        nombre = ruta.strip("/").replace("/", "__")
        (carpeta / nombre).write_bytes(datos)
        os.chmod(carpeta / nombre, 0o600)
        manifiesto[ruta] = {"sha256": sha256(datos), "copia": nombre}
    (carpeta / "manifiesto.json").write_text(json.dumps(manifiesto, indent=1), encoding="utf-8")
    return carpeta


def leer_foto(carpeta: Path) -> dict[str, bytes | None]:
    man = json.loads((carpeta / "manifiesto.json").read_text(encoding="utf-8"))
    return {r: None if m is None else (carpeta / m["copia"]).read_bytes() for r, m in man.items()}


# --------------------------------------------------------------------------------------
# Recargar un servicio para que tome un cambio, SIN reiniciarlo
# --------------------------------------------------------------------------------------
def recargar(vb: Vulnbox, svc: dict, si_auto: bool = False) -> tuple[bool, str]:
    """Aplica el método `recarga` del servicio. Nunca reinicia sin confirmación explícita."""
    metodo = str(svc.get("recarga", "ninguna")).strip()
    tipo, _, arg = metodo.partition(":")
    if tipo == "ninguna":
        return True, "sin recarga (el archivo nuevo se usa en la próxima conexión)"
    if tipo == "hup":
        # -o: el proceso MÁS VIEJO que coincide = el maestro (gunicorn, uwsgi, nginx, php-fpm).
        # pkill desde el host también alcanza procesos de contenedores.
        rc, _, err = vb.correr(f"pkill -HUP -o -f {q(arg)}")
        return rc == 0, f"SIGHUP al maestro '{arg}'" if rc == 0 else f"no encontré proceso '{arg}' ({err.strip()})"
    if tipo == "comando":
        rc, out, err = vb.correr(arg, timeout=60)
        return rc == 0, f"recarga: {arg}" if rc == 0 else f"falló '{arg}': {(err or out).strip()[:200]}"
    if tipo == "reinicio":
        aviso(f"Este servicio solo toma cambios REINICIANDO ({arg}). Puede costar una ronda.")
        aviso("Mejor momento: justo después de que el checker pase (mirar sla_monitor).")
        if not confirmar("¿Reiniciar ahora?", si_auto):
            return False, "reinicio cancelado: el cambio está en disco pero el servicio NO lo tomó"
        rc, out, err = vb.correr(arg, timeout=120)
        return rc == 0, f"reiniciado: {arg}" if rc == 0 else f"falló '{arg}': {(err or out).strip()[:200]}"
    return False, f"método de recarga desconocido: {metodo!r}"


# --------------------------------------------------------------------------------------
# Bitácora y avisos al equipo
# --------------------------------------------------------------------------------------
def bitacora(accion: str, **datos):
    DATOS.mkdir(parents=True, exist_ok=True)
    reg = {"ts": ahora(), "quien": socket.gethostname(), "accion": accion, **datos}
    with open(DATOS / "bitacora.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(reg, ensure_ascii=False) + "\n")


_bus = None
ICONOS = ("🚨", "✅", "🟢", "🔄", "🟡", "⚠")


def bus_equipo(cfg: dict):
    """El bus de alertas del monitoreo (uno por proceso), o None si no hay secret.txt."""
    global _bus
    if _bus is None:
        ruta = ruta_kit(cfg, cfg.get("alert_secret"))
        if not ruta or not ruta.exists():
            return None
        from alerts import AlertBus
        _bus = AlertBus(secret=ruta.read_text().strip())
    return _bus


def avisar_equipo(cfg: dict, mensaje: str):
    """Manda el mensaje por el bus de alertas del monitoreo (si hay secret.txt). Va con la
    palabra DEFENSA al principio: alerts.py y el dashboard la muestran con ese origen."""
    try:
        bus = bus_equipo(cfg)
        if bus:
            # "🚨 DEFENSA laptop: texto": ícono primero (gravedad), luego el origen
            icono = next((i for i in ICONOS if mensaje.startswith(i)), "")
            texto = mensaje[len(icono):].lstrip("\ufe0f ").lstrip()
            bus.send(f"{icono + ' ' if icono else ''}DEFENSA {socket.gethostname()}: {texto}"[:400])
    except Exception as e:  # el aviso nunca debe tumbar la acción de defensa
        aviso(f"no se pudo avisar al equipo: {e}")


def confirmar(pregunta: str, si_auto: bool = False) -> bool:
    if si_auto:
        return True
    try:
        return input(f"{pregunta} [escribe 'si']: ").strip().lower() == "si"
    except EOFError:
        return False
