#!/usr/bin/env python3
"""
procwatch — vigía de procesos del vulnbox (item 4 del monitoreo).

Responde: "¿alguien consiguió ejecutar comandos dentro de nuestro vulnbox?". Cada pocos
segundos le pide al vulnbox, por SSH, la lista de procesos (leyendo /proc: no instala nada
allá) y la compara contra la FOTO INICIAL. Avisa de:

  🚨 Shell o herramienta de red (sh, bash, nc, socat, curl, wget...) lanzada por un SERVICIO
     (no por una sesión SSH del equipo): típico de una inyección de comandos o un exploit.
  🚨 Reverse shell: una shell con la entrada/salida conectadas a un socket de red.
  🚨 Programa corriendo desde /tmp, /dev/shm, /var/tmp, o cuyo archivo fue BORRADO, o sin
     archivo (memfd): así se esconden los implantes.
  🚨 Proceso disfrazado de hilo del kernel ("[kworker]") que en realidad es un programa.
  🟡 docker exec (alguien abrió una shell dentro de un contenedor: ¿fue alguien del equipo?).
  🟡 Intérprete (python, perl, php...) nuevo lanzado por otro programa.
  🟡 Proceso de larga vida que no estaba en la foto inicial (posible puerta trasera nueva).
  🟡 Proceso de la foto inicial que desapareció (¿mataron un servicio?).

Con --pspy además detecta comandos de vida cortísima (un `cat /flag` que dura 5 ms y que
el sondeo cada 3 s no alcanza a ver), si se sube pspy64 al vulnbox.

NUNCA mata ni toca procesos (pueden ser del organizador, y matar al equivocado tumba el
SLA). Para cada 🚨 guarda evidencia (línea de comandos, conexiones, binario) en la laptop,
para que una persona decida.

La foto inicial se guarda en procs_baseline.json y se REUSA si el script se reinicia (si no,
una intrusión ya presente se volvería "normal"). Para rehacerla: --nueva-baseline.

Uso:
    python procwatch.py --ssh usuario@ip-vulnbox --alert-secret secret.txt
    python procwatch.py --ssh usuario@ip-vulnbox --pspy /root/pspy64
    python procwatch.py --local                       # vigilar esta misma máquina

Lo que es normal y no debe alertar (p.ej. un servicio que de verdad usa system()) se marca
copiando la línea que sugiere la alerta a procs_normales.txt.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

AQUI = Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI))
from remoto import Remoto  # noqa: E402

SHELLS = {"sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "busybox", "fish"}
HERRAMIENTAS = {"nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "socat", "telnet",
                "curl", "wget", "openssl", "base64", "xxd", "mkfifo", "script", "nohup"}
INTERPRETES_RE = re.compile(r"^(python[\d.]*|perl[\d.]*|ruby[\d.]*|php[\d.]*|lua[\d.]*|node|nodejs)$")
RAICES_EQUIPO = {"sshd", "sshd-session", "tmux: server", "tmux", "screen", "SCREEN"}
RUTAS_SOSPECHOSAS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/", "/dev/mqueue/")
SHIMS = ("containerd-shim", "containerd-shim-runc-v2", "docker-containerd-shim")
VIDA_LARGA_S = 20  # un proceso nuevo que vive más que esto se reporta aunque no sea shell

# Comandos peligrosos para el modo pspy (comandos de vida corta)
PATRONES_PSPY = [
    (re.compile(r"/dev/(tcp|udp)/"), "reverse shell con /dev/tcp"),
    (re.compile(r"\b(nc|ncat|netcat)\b.*\s-(e|c)\b"), "netcat con -e/-c (shell remota)"),
    (re.compile(r"\bsocat\b.*\bexec:", re.I), "socat ejecutando un programa"),
    (re.compile(r"\b(bash|sh)\s+-i\b"), "shell interactiva"),
    (re.compile(r"pty\.spawn|os\.dup2"), "shell con pty desde un intérprete"),
    (re.compile(r"\b(curl|wget)\b.*\|\s*(ba)?sh"), "descarga y ejecuta"),
    (re.compile(r"\bbase64\s+(-d|--decode)\b"), "decodifica base64 (payload escondido)"),
    (re.compile(r"\bchmod\s+\+?[0-7]*x?\s+/(tmp|dev/shm|var/tmp)/"), "hace ejecutable algo en /tmp"),
    (re.compile(r"\b(cat|head|tail|less|more|strings|xxd)\b[^|;]*\bflag", re.I), "lee un archivo de flags"),
    (re.compile(r"\b(rm\s+-rf|mkfs|dd\s+if=)"), "borrado o destrucción"),
    (re.compile(r"authorized_keys|/etc/(passwd|shadow|sudoers)"), "toca cuentas o llaves"),
    (re.compile(r"\bcrontab\b|/etc/cron"), "toca cron (persistencia)"),
    (re.compile(r"\b(kill|pkill|killall)\b"), "mata procesos"),
]


@dataclass
class Proc:
    pid: int
    ppid: int
    uid: int
    comm: str
    args: str
    exe: str          # destino de /proc/PID/exe ("" si no se pudo leer; "-" si no tiene: hilo del kernel)
    fd0: str
    fd1: str
    edad: float       # segundos desde que arrancó
    estado: str = "?"  # R/S/D/Z... (Z = zombi: ya terminó)

    @property
    def es_kernel(self) -> bool:
        """Hilos del kernel: hijos de kthreadd (pid 2) y sin línea de comandos."""
        return self.pid == 2 or (self.ppid == 2 and not self.args)


# Todo en UNA llamada: unos pocos comandos sin un fork por proceso (barato para el vulnbox).
FOTO_CMD = r"""
cat /proc/uptime; getconf CLK_TCK 2>/dev/null || echo 100
echo @@STAT; cat /proc/[0-9]*/stat 2>/dev/null
echo @@UID; stat -c '%u %n' /proc/[0-9]* 2>/dev/null
echo @@LINKS; ls -l /proc/[0-9]*/exe /proc/[0-9]*/fd/0 /proc/[0-9]*/fd/1 2>&1
echo @@CMD; head -c 400 /proc/[0-9]*/cmdline 2>/dev/null
"""


def tomar_foto(rem: Remoto) -> dict[int, Proc]:
    rc, out, err = rem.correr(FOTO_CMD, timeout=30)
    if "@@STAT" not in out:
        raise RuntimeError(f"no se pudo leer /proc: {err.strip()[:200]}")
    cabeza, _, resto = out.partition("@@STAT\n")
    lineas = cabeza.split()
    uptime, tck = float(lineas[0]), int(lineas[2]) if len(lineas) > 2 else 100
    stat_txt, _, resto = resto.partition("@@UID\n")
    uid_txt, _, resto = resto.partition("@@LINKS\n")
    links_txt, _, cmd_txt = resto.partition("@@CMD\n")

    base: dict[int, dict] = {}
    for l in stat_txt.splitlines():
        a, b = l.find("("), l.rfind(")")
        if a < 0 or b < 0:
            continue
        campos = l[b + 2:].split()
        try:
            pid, ppid = int(l[:a]), int(campos[1])
            inicio = int(campos[19]) / tck
        except (ValueError, IndexError):
            continue
        base[pid] = {"pid": pid, "ppid": ppid, "comm": l[a + 1:b], "edad": max(0.0, uptime - inicio),
                     "estado": campos[0],
                     "uid": -1, "exe": "", "fd0": "", "fd1": "", "args": ""}
    for l in uid_txt.splitlines():
        m = re.match(r"(\d+) /proc/(\d+)$", l)
        if m and int(m.group(2)) in base:
            base[int(m.group(2))]["uid"] = int(m.group(1))
    for l in links_txt.splitlines():
        m = re.search(r"/proc/(\d+)/(exe|fd/0|fd/1)(?: -> (.*))?$", l)
        if m and int(m.group(1)) in base:
            clave = {"exe": "exe", "fd/0": "fd0", "fd/1": "fd1"}[m.group(2)]
            if m.group(3) is not None:
                base[int(m.group(1))][clave] = m.group(3)
            continue
        # errores de ls: sin permiso (no sabemos) vs. no existe (hilo del kernel: no tiene exe)
        m = re.search(r"cannot read symbolic link '/proc/(\d+)/exe': (.*)$", l)
        if m and int(m.group(1)) in base:
            base[int(m.group(1))]["exe"] = "-" if "No such file" in m.group(2) else ""
    partes = re.split(r"(?:^|\n)==> /proc/(\d+)/cmdline <==\n", cmd_txt)
    for pid_txt, contenido in zip(partes[1::2], partes[2::2]):
        pid = int(pid_txt)
        if pid in base:
            base[pid]["args"] = contenido.replace("\x00", " ").strip()
    return {pid: Proc(**d) for pid, d in base.items()}


# --------------------------------------------------------------------------------------
# Análisis
# --------------------------------------------------------------------------------------
def firma(p: Proc, padre: Proc | None) -> str:
    """Identidad estable de un proceso (sin PIDs ni números que cambian)."""
    args = re.sub(r"\d+", "#", p.args or f"[{p.comm}]")[:160]
    return f"{padre.comm if padre else '?'}>{p.comm} {args}"


def ancestros(pid: int, procs: dict[int, Proc]) -> list[Proc]:
    cadena, visto = [], set()
    p = procs.get(procs[pid].ppid) if pid in procs else None
    while p and p.pid not in visto and len(cadena) < 40:
        visto.add(p.pid)
        cadena.append(p)
        p = procs.get(p.ppid)
    return cadena


def es_socket(fd: str) -> bool:
    return fd.startswith("socket:")


def nombre_base(p: Proc) -> str:
    if p.exe and p.exe != "-":
        return p.exe.split(" (deleted)")[0].rsplit("/", 1)[-1]
    return p.comm


class ProcWatch:
    def __init__(self, args, rem: Remoto, bus=None):
        self.args = args
        self.rem = rem
        self.bus = bus
        self.color = sys.stdout.isatty()
        self.raices_equipo = RAICES_EQUIPO | set(args.raiz_equipo or [])
        self.ruta_base = Path(args.baseline)
        self.ruta_normales = Path(args.normales)
        self.evidencia = Path(args.evidencia)
        self.base_firmas: set[str] = set()
        self.base_vivos: dict[str, str] = {}   # firma -> descripción (procesos de larga vida)
        self.normales: set[str] = set()
        self.ya_avisado: set[str] = set()
        self.pids_vistos: set[int] = set()
        self.desaparecidos: set[str] = set()

    # ---------- salida ----------
    def alertar(self, nivel: str, msg: str, extra=(), clave: str | None = None):
        clave = clave or msg
        if clave in self.ya_avisado:
            return False
        self.ya_avisado.add(clave)
        icono = {"ROJO": "🚨", "AMARILLO": "🟡"}[nivel]
        linea = f"{time.strftime('%H:%M:%S')} {icono} {msg}"
        if self.color:
            linea = ("\033[1;31m" if nivel == "ROJO" else "\033[1;33m") + linea + "\033[0m"
        print(linea)
        for e in extra:
            print(f"           {e}")
        if self.bus:
            try:
                self.bus.send(f"{icono} PROCESOS {msg}"[:400])
            except OSError:
                pass
        return True

    def _sugerir_normal(self, f: str) -> str:
        return f"si es normal, marcarlo:  echo {shlex.quote(f)} >> {self.ruta_normales}"

    # ---------- baseline ----------
    def cargar_o_crear_baseline(self, procs: dict[int, Proc]):
        if self.ruta_base.exists() and not self.args.nueva_baseline:
            d = json.loads(self.ruta_base.read_text(encoding="utf-8"))
            self.base_firmas = set(d["firmas"])
            self.base_vivos = d["vivos"]
            print(f"[*] Usando la foto inicial guardada ({self.ruta_base}, "
                  f"{d.get('fecha', '?')}): {len(self.base_vivos)} procesos de larga vida. "
                  "Para rehacerla: --nueva-baseline")
            return
        for p in procs.values():
            f = firma(p, procs.get(p.ppid))
            self.base_firmas.add(f)
            if p.edad > VIDA_LARGA_S and not p.es_kernel and p.estado != "Z":  # solo procesos estables
                self.base_vivos[f] = f"{p.comm} (pid {p.pid}, uid {p.uid}): {p.args[:120]}"
        self.ruta_base.write_text(json.dumps({
            "fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "firmas": sorted(self.base_firmas),
            "vivos": self.base_vivos}, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"[*] Foto inicial NUEVA guardada en {self.ruta_base}: {len(procs)} procesos. "
              "Revisarla con calma: lo que ya estaba corriendo se considera normal.")

    def _recargar_normales(self):
        if self.ruta_normales.exists():
            self.normales = {l.strip() for l in self.ruta_normales.read_text(
                encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")}

    # ---------- reglas ----------
    def analizar(self, procs: dict[int, Proc]):
        self._recargar_normales()
        firmas_actuales = set()
        for p in procs.values():
            if p.estado == "Z":
                continue  # zombi: ya terminó, solo falta que el padre lo recoja
            padre = procs.get(p.ppid)
            f = firma(p, padre)
            firmas_actuales.add(f)
            if f in self.normales:
                continue
            # Disfraz de hilo del kernel: nombre "[algo]" pero NO es hijo de kthreadd
            if p.args.startswith("[") and p.ppid != 2 and p.pid != 2:
                datos = [f"pid {p.pid} uid {p.uid} · {p.args[:200]}",
                         f"padre: {padre.comm if padre else '?'} ({p.ppid}) — los hilos reales "
                         "del kernel son hijos de kthreadd (2)",
                         f"ejecutable: {p.exe or '(no se pudo leer)'}"]
                if self.alertar("ROJO", f"Proceso DISFRAZADO de hilo del kernel '{p.args[:40]}'",
                                datos, clave=f"kthread:{p.pid}"):
                    self.guardar_evidencia(p, procs, "disfrazado de hilo del kernel")
                continue
            if p.es_kernel:
                continue
            nuevo = f not in self.base_firmas
            linaje = ancestros(p.pid, procs)
            nombres_linaje = {a.comm for a in linaje}
            del_equipo = bool(nombres_linaje & self.raices_equipo)
            base = nombre_base(p)
            desc = f"pid {p.pid} uid {p.uid} · {p.args[:200] or '[' + p.comm + ']'}"
            cadena = " ← ".join(f"{a.comm}({a.pid})" for a in linaje[:6])
            datos = [desc, f"padres: {cadena}", f"ejecutable: {p.exe or '(no se pudo leer)'}"]

            # Ejecutable en ruta sospechosa / borrado / memfd (aunque sea del equipo: se avisa)
            if p.exe and p.exe != "-" and (p.exe.startswith(RUTAS_SOSPECHOSAS)
                                            or p.exe.endswith("(deleted)") or "memfd:" in p.exe):
                motivo = ("su archivo fue BORRADO" if "(deleted)" in p.exe and "memfd:" not in p.exe
                          else "corre desde memoria (memfd)" if "memfd:" in p.exe
                          else "corre desde una carpeta temporal")
                if self.alertar("ROJO", f"Programa sospechoso '{p.comm}': {motivo}", datos,
                                clave=f"exe:{p.exe}:{p.pid}"):
                    self.guardar_evidencia(p, procs, motivo)
                continue

            if del_equipo:
                continue  # sesiones SSH/tmux del equipo: no son intrusiones

            es_shell = base in SHELLS or p.comm in SHELLS
            # Reverse shell: shell con entrada y salida en un socket
            if es_shell and es_socket(p.fd0) and es_socket(p.fd1):
                if self.alertar("ROJO", f"REVERSE SHELL: '{p.comm}' con la entrada/salida conectadas "
                                        "a la red", datos, clave=f"rev:{p.pid}"):
                    self.guardar_evidencia(p, procs, "reverse shell")
                continue

            if not nuevo:
                continue

            # docker exec: el padre directo es el shim del contenedor
            if padre and padre.comm.startswith(SHIMS) and (es_shell or base in HERRAMIENTAS):
                self.alertar("AMARILLO", f"docker exec: alguien abrió '{p.comm}' dentro de un "
                                         "contenedor — ¿fue alguien del equipo?",
                             datos + [self._sugerir_normal(f)], clave=f"dexec:{f}")
                continue

            if es_shell or base in HERRAMIENTAS or p.comm in HERRAMIENTAS:
                if self.alertar("ROJO", f"'{p.comm}' lanzado por un servicio "
                                        f"({padre.comm if padre else '?'}) — posible ejecución de "
                                        "comandos de un atacante", datos + [self._sugerir_normal(f)],
                                clave=f"shell:{f}"):
                    self.guardar_evidencia(p, procs, "shell o herramienta lanzada por un servicio")
                continue

            if INTERPRETES_RE.match(base) and padre and not INTERPRETES_RE.match(nombre_base(padre)):
                self.alertar("AMARILLO", f"Intérprete nuevo '{p.comm}' lanzado por {padre.comm}",
                             datos + [self._sugerir_normal(f)], clave=f"interp:{f}")
                continue

            if p.edad > VIDA_LARGA_S:
                self.alertar("AMARILLO", f"Proceso nuevo de larga vida '{p.comm}' (no estaba en la "
                                         "foto inicial)", datos + [self._sugerir_normal(f)],
                             clave=f"nuevo:{f}")

        # Procesos de larga vida de la foto inicial que ya no están (¿mataron un servicio?)
        for f, desc in self.base_vivos.items():
            if f not in firmas_actuales and f not in self.desaparecidos and f not in self.normales:
                self.desaparecidos.add(f)
                self.alertar("AMARILLO", f"Desapareció un proceso que estaba al inicio: {desc[:120]}",
                             [self._sugerir_normal(f)], clave=f"desap:{f}")
        # si vuelve, que pueda avisar de nuevo si se vuelve a ir
        for f in list(self.desaparecidos):
            if f in firmas_actuales:
                self.desaparecidos.discard(f)
                self.ya_avisado.discard(f"desap:{f}")

    # ---------- evidencia (solo lectura) ----------
    def guardar_evidencia(self, p: Proc, procs: dict[int, Proc], motivo: str):
        carpeta = self.evidencia / f"{time.strftime('%Y%m%d_%H%M%S')}_{p.pid}_{re.sub(r'[^A-Za-z0-9_.-]', '_', p.comm)}"
        carpeta.mkdir(parents=True, exist_ok=True)
        pid = p.pid
        cmd = (f"echo '== cmdline'; tr '\\000' ' ' < /proc/{pid}/cmdline; echo; "
               f"echo '== exe'; ls -l /proc/{pid}/exe; echo '== cwd'; ls -l /proc/{pid}/cwd; "
               f"echo '== status'; cat /proc/{pid}/status; "
               f"echo '== environ'; tr '\\000' '\\n' < /proc/{pid}/environ; "
               f"echo '== fds'; ls -l /proc/{pid}/fd; "
               f"echo '== conexiones'; (ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null) | grep 'pid={pid},' ")
        _, info, err = self.rem.correr(cmd, timeout=15)
        linaje = "\n".join(f"  {a.pid} {a.comm}: {a.args[:200]}" for a in ancestros(pid, procs))
        (carpeta / "info.txt").write_text(
            f"# motivo: {motivo}\n# proceso: {p.pid} {p.comm} uid={p.uid}\n# padres:\n{linaje}\n\n"
            f"{info}\n{err}", encoding="utf-8")
        rc, binario, _ = self.rem.correr(f"head -c 30000000 /proc/{pid}/exe", timeout=30, binario=True)
        if rc == 0 and binario:
            (carpeta / "ejecutable.bin").write_bytes(binario)
        print(f"           evidencia: {carpeta}/  (no se tocó el proceso: decidir a mano)")

    # ---------- pspy (opcional) ----------
    def hilo_pspy(self, ruta_pspy: str):
        cmd = f"{self.rem.sudo}{shlex.quote(ruta_pspy)} -i 100"
        argv = self.rem.base + [cmd] if self.rem.destino else ["sh", "-c", cmd]
        ansi = re.compile(r"\x1b\[[0-9;]*m")
        while True:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    text=True, errors="replace")
            for linea in proc.stdout:
                self.linea_pspy(ansi.sub("", linea))
            self.alertar("AMARILLO", "pspy se cortó; reintentando en 5 s", clave=f"pspy:{time.time()}")
            time.sleep(5)

    def linea_pspy(self, linea: str):
        m = re.search(r"CMD: UID=(\d+)\s+PID=(\d+)\s+\|\s?(.*)$", linea)
        if not m:
            return
        uid, pid, comando = m.group(1), m.group(2), m.group(3).strip()
        for patron, motivo in PATRONES_PSPY:
            if patron.search(comando):
                f = f"pspy {re.sub(r'[0-9]+', '#', comando)[:160]}"
                if f in self.normales:
                    return
                self.alertar("ROJO", f"Comando sospechoso ({motivo}) uid={uid} pid={pid}",
                             [comando[:300], self._sugerir_normal(f)], clave=f)
                return

    # ---------- bucle ----------
    def correr(self):
        procs = tomar_foto(self.rem)
        self.cargar_o_crear_baseline(procs)
        if self.args.pspy:
            threading.Thread(target=self.hilo_pspy, args=(self.args.pspy,), daemon=True).start()
            print(f"[*] pspy activo ({self.args.pspy}): se ven también los comandos de vida corta")
        ultimo_latido = 0.0
        fallando = False
        while True:
            try:
                procs = tomar_foto(self.rem)
                if fallando:
                    self.alertar("AMARILLO", "procwatch vuelve a leer el vulnbox",
                                 clave=f"ok:{time.time()}")
                    fallando = False
                    if self.bus:
                        self.bus.ve("vulnbox")
                self.analizar(procs)
                if time.time() - ultimo_latido > 30:
                    print(f"{time.strftime('%H:%M:%S')} · sin novedad nueva ({len(procs)} procesos)")
                    ultimo_latido = time.time()
            except (RuntimeError, subprocess.TimeoutExpired, OSError) as e:
                if not fallando:
                    self.alertar("ROJO", f"procwatch NO PUEDE leer el vulnbox: {e}",
                                 clave=f"falla:{time.time()}")
                    fallando = True
                    if self.bus:
                        self.bus.ciego("vulnbox", f"no puede leer el vulnbox: {e}")
            time.sleep(self.args.intervalo)


def main():
    p = argparse.ArgumentParser(description="Vigía de procesos del vulnbox (solo observa).")
    fuente = p.add_mutually_exclusive_group(required=True)
    fuente.add_argument("--ssh", help="usuario@ip-vulnbox")
    fuente.add_argument("--local", action="store_true", help="vigilar esta máquina")
    p.add_argument("--intervalo", type=float, default=3.0, help="segundos entre revisiones")
    p.add_argument("--pspy", help="ruta de pspy64 EN EL VULNBOX para ver comandos de vida corta")
    p.add_argument("--baseline", default=str(AQUI / "procs_baseline.json"))
    p.add_argument("--nueva-baseline", action="store_true", help="rehacer la foto inicial")
    p.add_argument("--normales", default=str(AQUI / "procs_normales.txt"))
    p.add_argument("--evidencia", default=str(AQUI / "evidencia_procs"))
    p.add_argument("--raiz-equipo", nargs="*", help="otros procesos cuyos hijos son del equipo")
    p.add_argument("--alert-secret", help="secret.txt para avisar al equipo")
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        bus = AlertBus(Path(args.alert_secret).read_text(encoding="utf-8").strip())

        bus.latir(f"procwatch {args.ssh or 'local'}")

    rem = Remoto(None if args.local else args.ssh, "procwatch")
    rem.preparar("no se ven los ejecutables de otros usuarios")
    print(f"[*] procwatch vigilando {'esta máquina' if args.local else args.ssh} cada "
          f"{args.intervalo:g}s — solo observa, nunca mata procesos")
    try:
        ProcWatch(args, rem, bus).correr()
    except KeyboardInterrupt:
        print("\n[*] Detenido.")
    finally:
        rem.cerrar()


if __name__ == "__main__":
    main()
