#!/usr/bin/env python3
"""
recursowatch — vigía de recursos del vulnbox (item 8 del monitoreo).

Responde: "¿el vulnbox se está quedando sin algo que va a tumbar el SLA?". Disco lleno =
el checker no puede guardar su flag (CORRUPT); RAM agotada = Docker mata el servicio; CPU
al 100% = el checker se cansa de esperar (DOWN). Cada N segundos lee /proc por SSH (una
sola conexión, solo lectura, con baja prioridad) y avisa ANTES de que se caiga:

  🟡/🚨 CPU alta sostenida, carga alta para la cantidad de núcleos
  🟡/🚨 poca RAM disponible, swap muy usada
  🟡/🚨 disco o inodos casi llenos, en cada partición (incluida la de Docker)
  🟡/🚨 PREDICCIÓN: "el disco / crece 300 MB/min, se llena en ~12 min"
  🚨    explosión de procesos (¿fork bomb?), en el host o dentro de un contenedor
  🟡    muchos archivos abiertos (cerca del límite del sistema)
  🟡/🚨 un contenedor cerca de su límite de memoria (Docker lo va a matar) o con CPU al tope
  🟡    pico de tráfico de red entrante (¿DoS?) o saliente (¿fuga de datos?)

Cada alerta dice QUIÉN consume (los procesos o contenedores que más usan) y el comando para
investigar. Se avisa una vez al entrar en 🟡 o 🚨 y otra cuando vuelve a la normalidad.

Solo observa: NUNCA mata procesos, ni borra archivos para liberar disco, ni limita nada.

Uso:
    python recursowatch.py --ssh usuario@ip-vulnbox --alert-secret secret.txt
    python recursowatch.py --local                      # esta misma máquina
Los umbrales están arriba en este archivo (UMBRALES), para ajustarlos el día del juego.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
import time
from collections import deque
from pathlib import Path

from remoto import Remoto

# ------------------------------------------------------------------ umbrales (ajustables)
UMBRALES = {
    "cpu": (85, 95),            # % de CPU total (amarillo, rojo), sostenido
    "carga": (2.0, 4.0),        # carga de 1 min dividida por la cantidad de núcleos
    "ram_libre": (15, 5),       # % de RAM disponible (amarillo si baja de 15, rojo de 5)
    "swap": (50, 80),           # % de swap usada (solo si hay swap)
    "disco": (85, 95),          # % usado de cada partición
    "inodos": (85, 95),         # % de inodos usados
    "archivos": (70, 90),       # % de archivos abiertos sobre el máximo del sistema
    "cont_mem": (80, 92),       # % de memoria de un contenedor sobre SU límite
    "cont_cpu": (90, 180),      # % de CPU de un contenedor (100 = un núcleo entero)
    "llenado_min": (120, 30),   # minutos para llenarse el disco (amarillo, rojo)
}
SOSTENIDO = 2          # lecturas seguidas por encima del umbral antes de avisar CPU/carga
HISTERESIS = 5         # puntos por debajo del umbral para dar por normalizado
CRECIMIENTO_MIN_MB = 2  # MB/min de crecimiento mínimo para hacer predicciones de disco
RED_MIN_MBS = 5.0      # MB/s mínimos para considerar "pico" (además de 5x lo normal)
PROCESOS_EXTRA = 300   # procesos de más sobre lo normal para gritar "fork bomb"

# Particiones que no interesan (memoria del sistema, contenedores, snaps)
TIPOS_IGNORADOS = {"devtmpfs", "overlay", "squashfs", "nsfs", "proc", "sysfs", "cgroup",
                   "cgroup2", "efivarfs", "fuse.portal", "fuse.gvfsd-fuse"}
TMPFS_INTERESANTES = ("/tmp", "/dev/shm", "/var/tmp")

FOTO_CMD = r"""
echo __REC_OK__
echo '##CPU'; head -1 /proc/stat
echo '##LOAD'; cat /proc/loadavg
echo '##NCPU'; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo
echo '##MEM'; grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo
echo '##DF'; df -P -k -T 2>/dev/null
echo '##DFI'; df -P -i 2>/dev/null
echo '##FD'; cat /proc/sys/fs/file-nr
echo '##NPROC'; ls -d /proc/[0-9]* 2>/dev/null | wc -l
echo '##NET'; cat /proc/net/dev
echo '##PSTAT'; cat /proc/[0-9]*/stat 2>/dev/null
if command -v docker >/dev/null 2>&1 && docker ps -q >/dev/null 2>&1; then echo '##DOCKER'; timeout 20 docker stats --no-stream --format '{{json .}}' 2>/dev/null; fi
"""



def tam(kb: float) -> str:
    for u in ("KB", "MB", "GB", "TB"):
        if abs(kb) < 1024:
            return f"{kb:.0f} {u}" if u == "KB" else f"{kb:.1f} {u}"
        kb /= 1024
    return f"{kb:.1f} PB"


def a_bytes(txt: str) -> float:
    m = re.match(r"([\d.]+)\s*([KMGT]?i?B)", txt.strip())
    if not m:
        return 0.0
    mult = {"B": 1, "KB": 1e3, "KiB": 1024, "MB": 1e6, "MiB": 1024 ** 2, "GB": 1e9, "GiB": 1024 ** 3,
            "TB": 1e12, "TiB": 1024 ** 4}.get(m.group(2), 1)
    return float(m.group(1)) * mult


def parsear(out: str) -> dict:
    sec: dict[str, list[str]] = {}
    actual = None
    for l in out.splitlines():
        if l.startswith("##"):
            actual = l[2:].strip()
            sec[actual] = []
        elif actual:
            sec[actual].append(l)
    f: dict = {"hora": time.time()}
    cpu = sec.get("CPU", [""])[0].split()[1:]
    if cpu:
        v = [int(x) for x in cpu[:8]]
        f["cpu_total"], f["cpu_ocio"] = sum(v), v[3] + v[4]  # idle + iowait
    carga = sec.get("LOAD", [""])[0].split()
    f["carga"] = float(carga[0]) if carga else 0.0
    try:
        f["ncpu"] = int(sec.get("NCPU", ["1"])[0])
    except ValueError:
        f["ncpu"] = 1
    mem = {l.split(":")[0]: int(l.split()[1]) for l in sec.get("MEM", []) if ":" in l}
    f["mem"] = mem
    discos = {}
    for l in sec.get("DF", [])[1:]:
        p = l.split()
        if len(p) < 7 or not p[3].isdigit():
            continue
        tipo, montado = p[1], " ".join(p[6:])
        if tipo in TIPOS_IGNORADOS or montado.startswith(("/sys", "/proc", "/snap", "/var/lib/docker/overlay")):
            continue
        if tipo == "tmpfs" and montado not in TMPFS_INTERESANTES:
            continue
        usado, total = int(p[3]), int(p[2])
        if total > 0:
            discos[montado] = {"usado": usado, "total": total, "libre": int(p[4])}
    f["discos"] = discos
    inodos = {}
    for l in sec.get("DFI", [])[1:]:
        p = l.split()
        if len(p) >= 6 and p[1].isdigit() and int(p[1]) > 0:
            montado = " ".join(p[5:])
            if montado in discos:
                inodos[montado] = 100.0 * int(p[2]) / int(p[1])
    f["inodos"] = inodos
    fd = sec.get("FD", ["0 0 1"])[0].split()
    f["fd"] = (int(fd[0]), int(fd[2])) if len(fd) >= 3 else (0, 1)
    try:
        f["nproc"] = int(sec.get("NPROC", ["0"])[0])
    except ValueError:
        f["nproc"] = 0
    red = {}
    for l in sec.get("NET", [])[2:]:
        nombre, _, datos = l.partition(":")
        nombre = nombre.strip()
        if nombre == "lo" or nombre.startswith(("veth", "br-")):
            continue  # loopback y patas de Docker: lo mismo se ve en la interfaz real o docker0
        d = datos.split()
        if len(d) >= 10:
            red[nombre] = (int(d[0]), int(d[8]))
    f["red"] = red
    procs = {}
    for l in sec.get("PSTAT", []):
        a, b = l.find("("), l.rfind(")")
        if a < 0 or b < 0:
            continue
        resto = l[b + 2:].split()
        if len(resto) < 22:
            continue
        try:
            # (comm, ticks de CPU usados, RAM en páginas)
            procs[int(l[:a])] = (l[a + 1:b], int(resto[11]) + int(resto[12]), int(resto[21]))
        except ValueError:
            continue
    f["procs"] = procs
    conts = {}
    for l in sec.get("DOCKER", []):
        try:
            c = json.loads(l)
        except json.JSONDecodeError:
            continue
        uso, _, limite = c.get("MemUsage", "").partition("/")
        conts[c.get("Name", "?")] = {
            "cpu": float(c.get("CPUPerc", "0%").rstrip("%") or 0),
            "mem_pct": float(c.get("MemPerc", "0%").rstrip("%") or 0),
            "mem_uso": a_bytes(uso), "mem_limite": a_bytes(limite),
            "pids": int(c.get("PIDs", "0") or 0),
        }
    f["docker"] = conts if "DOCKER" in sec else None
    return f


def tomar_foto(rem: Remoto) -> dict:
    rc, out, err = rem.correr(FOTO_CMD, timeout=40)
    if "__REC_OK__" not in out:
        raise RuntimeError(f"no se pudo leer el vulnbox: {err.strip()[:200] or f'código {rc}'}")
    return parsear(out)


class RecursoWatch:
    def __init__(self, args, rem: Remoto, bus=None):
        self.args = args
        self.rem = rem
        self.bus = bus
        self.color = sys.stdout.isatty()
        self.nivel: dict[str, int] = {}          # métrica -> 0 normal, 1 amarillo, 2 rojo
        self.seguidas: dict[str, int] = {}       # lecturas seguidas por encima (para "sostenido")
        self.prev: dict | None = None
        self.actual: dict | None = None
        self.hist_disco: dict[str, deque] = {}   # montado -> (hora, usado_kb)
        self.normal_proc: float | None = None    # promedio móvil de procesos
        self.normal_pids: dict[str, float] = {}
        self.normal_red: dict[str, list[float]] = {}

    # ---------- salida ----------
    def imprimir(self, nivel: int, msg: str, extra=(), al_bus=True):
        icono = {0: "✅", 1: "🟡", 2: "🚨"}[nivel]
        linea = f"{time.strftime('%H:%M:%S')} {icono} {msg}"
        if self.color:
            linea = {0: "\033[1;32m", 1: "\033[1;33m", 2: "\033[1;31m"}[nivel] + linea + "\033[0m"
        print(linea)
        for e in extra:
            print(f"           {e}")
        if self.bus and al_bus:
            try:
                self.bus.send(f"{icono} RECURSOS {msg}"[:400])
            except OSError:
                pass

    def evaluar(self, clave: str, nuevo: int, msg: str, extra_fn=None, msg_ok: str | None = None):
        """Avisa cuando el nivel SUBE (con detalle) o cuando vuelve a normal."""
        viejo = self.nivel.get(clave, 0)
        if nuevo > viejo:
            extra = extra_fn() if extra_fn else []
            self.imprimir(nuevo, msg, extra)
        elif nuevo == 0 and viejo > 0:
            self.imprimir(0, msg_ok or f"normalizado: {clave}")
        self.nivel[clave] = nuevo

    @staticmethod
    def nivel_alto(valor: float, umbral: tuple, previo: int) -> int:
        """Nivel para métricas donde MÁS es peor, con histéresis para no parpadear."""
        am, ro = umbral
        if valor >= ro or (previo == 2 and valor >= ro - HISTERESIS):
            return 2
        if valor >= am or (previo >= 1 and valor >= am - HISTERESIS):
            return 1
        return 0

    def sostenido(self, clave: str, nivel: int) -> int:
        if nivel == 0:
            self.seguidas[clave] = 0
            return 0
        self.seguidas[clave] = self.seguidas.get(clave, 0) + 1
        return nivel if self.seguidas[clave] >= SOSTENIDO or self.nivel.get(clave, 0) else 0

    def _ver(self, comando: str) -> str:
        if self.rem.destino:
            return f"ver:  ssh {self.rem.destino} {shlex.quote(comando)}"
        return f"ver:  {comando}"

    # ---------- culpables ----------
    def culpables(self, campo: str) -> list[str]:
        """Los 3 procesos que más usaron CPU EN el último intervalo (no en promedio de toda su
        vida), o más RAM ahora. Sale de la misma lectura: es exacto aunque ya hayan terminado."""
        f, p = self.actual, self.prev
        if not f or not f.get("procs"):
            return []
        if campo == "cpu":
            if not p or not p.get("procs") or "cpu_total" not in p:
                return []
            dt = (f["cpu_total"] - p["cpu_total"]) / max(f["ncpu"], 1)  # ticks de UN núcleo
            if dt <= 0:
                return []
            usos = []
            for pid, (nombre, ticks, _) in f["procs"].items():
                antes = p["procs"].get(pid)
                if antes and antes[0] == nombre:
                    usos.append((100.0 * (ticks - antes[1]) / dt, pid, nombre))
            orden = sorted(usos, reverse=True)[:3]
            res = [f"  pid {pid} {nombre}: CPU {pct:.0f}% (100 = un núcleo)" for pct, pid, nombre in orden if pct >= 1]
        else:
            pagina_kb = 4
            orden = sorted(((rss, pid, nombre) for pid, (nombre, _, rss) in f["procs"].items()), reverse=True)[:3]
            res = [f"  pid {pid} {nombre}: RAM {tam(rss * pagina_kb)}" for rss, pid, nombre in orden]
        return ["procesos que más usan:"] + res if res else []

    def culpables_docker(self, f: dict, campo: str) -> list[str]:
        conts = f.get("docker") or {}
        if not conts:
            return []
        mem_total = f["mem"].get("MemTotal", 0) * 1024
        orden = sorted(conts.items(), key=lambda kv: -kv[1]["cpu" if campo == "cpu" else "mem_uso"])[:3]
        lineas = ["contenedores que más usan:"]
        for n, c in orden:
            linea = f"  {n}: CPU {c['cpu']:.0f}%, RAM {tam(c['mem_uso'] / 1024)}"
            if c["mem_limite"] and c["mem_limite"] < 0.95 * mem_total:
                linea += f" de {tam(c['mem_limite'] / 1024)} ({c['mem_pct']:.0f}% de su límite)"
            lineas.append(linea)
        return lineas

    # ---------- reglas ----------
    def analizar(self, f: dict):
        self.actual = f
        p = self.prev
        self.revisar_cpu(f, p)
        self.revisar_memoria(f)
        self.revisar_discos(f)
        self.revisar_archivos_y_procesos(f)
        self.revisar_docker(f)
        if p:
            self.revisar_red(f, p)
        self.prev = f

    def revisar_cpu(self, f: dict, p: dict | None):
        if p and "cpu_total" in f and "cpu_total" in p:
            dt = f["cpu_total"] - p["cpu_total"]
            uso = 100.0 * (1 - (f["cpu_ocio"] - p["cpu_ocio"]) / dt) if dt > 0 else 0.0
            f["cpu_pct"] = uso
            n = self.sostenido("cpu", self.nivel_alto(uso, UMBRALES["cpu"], self.nivel.get("cpu", 0)))
            self.evaluar("cpu", n, f"CPU del vulnbox al {uso:.0f}% (sostenido) — el checker puede dar DOWN por lentitud",
                         lambda: self.culpables("cpu") + self.culpables_docker(f, "cpu"),
                         f"CPU normal otra vez ({uso:.0f}%)")
        rel = f["carga"] / max(f["ncpu"], 1)
        n = self.sostenido("carga", self.nivel_alto(rel, UMBRALES["carga"], self.nivel.get("carga", 0)))
        self.evaluar("carga", n, f"Carga del vulnbox {f['carga']:.1f} con {f['ncpu']} núcleo(s) "
                                 f"({rel:.1f} por núcleo): hay más trabajo del que puede hacer",
                     lambda: self.culpables("cpu"), f"Carga normal otra vez ({f['carga']:.1f})")

    def revisar_memoria(self, f: dict):
        m = f["mem"]
        if m.get("MemTotal"):
            libre = 100.0 * m.get("MemAvailable", 0) / m["MemTotal"]
            f["ram_libre"] = libre
            previo = self.nivel.get("ram", 0)
            am, ro = UMBRALES["ram_libre"]
            n = 2 if libre <= ro or (previo == 2 and libre <= ro + HISTERESIS) else \
                1 if libre <= am or (previo >= 1 and libre <= am + HISTERESIS) else 0
            self.evaluar("ram", n, f"Queda poca RAM en el vulnbox: {libre:.0f}% disponible "
                                   f"({tam(m.get('MemAvailable', 0))} de {tam(m['MemTotal'])}) — "
                                   "el sistema o Docker pueden empezar a matar servicios",
                         lambda: self.culpables("mem") + self.culpables_docker(f, "mem"),
                         f"RAM normal otra vez ({libre:.0f}% disponible)")
        if m.get("SwapTotal"):
            usada = 100.0 * (m["SwapTotal"] - m.get("SwapFree", 0)) / m["SwapTotal"]
            n = self.nivel_alto(usada, UMBRALES["swap"], self.nivel.get("swap", 0))
            self.evaluar("swap", n, f"Swap del vulnbox usada al {usada:.0f}% — todo se pone lento",
                         lambda: self.culpables("mem"), f"Swap normal otra vez ({usada:.0f}%)")

    def revisar_discos(self, f: dict):
        for montado, d in f["discos"].items():
            pct = 100.0 * d["usado"] / (d["usado"] + d["libre"]) if d["usado"] + d["libre"] else 0
            n = self.nivel_alto(pct, UMBRALES["disco"], self.nivel.get(f"disco {montado}", 0))
            self.evaluar(f"disco {montado}", n,
                         f"Disco {montado} al {pct:.0f}% (quedan {tam(d['libre'])}) — si se llena, el "
                         "checker no puede guardar flags (CORRUPT)",
                         lambda m=montado: [self._ver(f"sudo du -xh --max-depth=2 {m} 2>/dev/null | sort -h | tail -8"),
                                            self._ver("sudo docker system df")],
                         f"Disco {montado} normal otra vez ({pct:.0f}%)")
            ino = f["inodos"].get(montado)
            if ino is not None:
                n = self.nivel_alto(ino, UMBRALES["inodos"], self.nivel.get(f"inodos {montado}", 0))
                self.evaluar(f"inodos {montado}", n,
                             f"Inodos de {montado} al {ino:.0f}%: hay espacio pero no se pueden crear "
                             "más archivos (¿alguien creando millones de archivos chicos?)",
                             lambda m=montado: [self._ver(f"sudo find {m} -xdev -type d -newermt '-10 min' | head")],
                             f"Inodos de {montado} normales otra vez ({ino:.0f}%)")
            self.predecir(montado, d, f["hora"])

    def predecir(self, montado: str, d: dict, ahora: float):
        h = self.hist_disco.setdefault(montado, deque(maxlen=60))
        h.append((ahora, d["usado"]))
        while h and ahora - h[0][0] > 600:  # mirar los últimos 10 minutos
            h.popleft()
        clave = f"llenado {montado}"
        if len(h) < 3 or ahora - h[0][0] < 30:
            return
        t0, u0 = h[0]
        kb_por_min = (d["usado"] - u0) / ((ahora - t0) / 60)
        if kb_por_min < CRECIMIENTO_MIN_MB * 1024:
            self.evaluar(clave, 0, "", msg_ok=f"Disco {montado} dejó de crecer rápido")
            return
        minutos = d["libre"] / kb_por_min
        am, ro = UMBRALES["llenado_min"]
        n = 2 if minutos <= ro else 1 if minutos <= am else 0
        self.evaluar(clave, n, f"El disco {montado} crece {tam(kb_por_min)}/min: se LLENA en ~{minutos:.0f} min "
                               f"(quedan {tam(d['libre'])})",
                     lambda: [self._ver(f"sudo find {montado} -xdev -type f -mmin -5 -size +10M -exec ls -lh {{}} + "
                                        "2>/dev/null | sort -k5 -h | tail -8"),
                              "¿logs creciendo, uploads de un rival, un core dump?"],
                     f"Disco {montado} ya no se está llenando")

    def revisar_archivos_y_procesos(self, f: dict):
        usados, maximo = f["fd"]
        if maximo:
            pct = 100.0 * usados / maximo
            n = self.nivel_alto(pct, UMBRALES["archivos"], self.nivel.get("archivos", 0))
            self.evaluar("archivos", n, f"Archivos abiertos en el vulnbox: {usados} de {maximo} ({pct:.0f}%)",
                         msg_ok=f"Archivos abiertos normales otra vez ({pct:.0f}%)")
        npr = f["nproc"]
        if self.normal_proc is None:
            self.normal_proc = float(npr)
        limite = self.normal_proc * 2 + PROCESOS_EXTRA
        n = 2 if npr >= limite else 0
        self.evaluar("procesos", n, f"EXPLOSIÓN de procesos en el vulnbox: {npr} (lo normal ~{self.normal_proc:.0f}) "
                                    "— ¿fork bomb o algo lanzando procesos sin parar?",
                     lambda: self.culpables("cpu") + [self._ver("ps -eo comm --no-headers | sort | uniq -c | sort -rn | head -5")],
                     f"Cantidad de procesos normal otra vez ({npr})")
        if n == 0:  # solo aprende lo normal cuando no hay alarma
            self.normal_proc = 0.9 * self.normal_proc + 0.1 * npr

    def revisar_docker(self, f: dict):
        conts = f.get("docker")
        if conts is None:
            return
        mem_total = f["mem"].get("MemTotal", 0) * 1024
        for clave in [k for k, v in self.nivel.items() if v and k.split(" ", 1)[0] in ("cmem", "ccpu", "cpids")]:
            nombre = clave.split(" ", 1)[1]
            if nombre not in conts:
                self.nivel[clave] = 0
                self.imprimir(0, f"El contenedor {nombre} ya no está corriendo: se deja de medir su consumo "
                                 "(dockerwatch dice si se cayó o lo borraron)")
        for nombre, c in conts.items():
            con_limite = c["mem_limite"] and c["mem_limite"] < 0.95 * mem_total
            if con_limite:
                n = self.nivel_alto(c["mem_pct"], UMBRALES["cont_mem"], self.nivel.get(f"cmem {nombre}", 0))
                self.evaluar(f"cmem {nombre}", n,
                             f"Contenedor {nombre} usa el {c['mem_pct']:.0f}% de SU límite de memoria "
                             f"({tam(c['mem_uso'] / 1024)} de {tam(c['mem_limite'] / 1024)}) — si llega al 100% "
                             "Docker lo mata (OOM) y el servicio se cae",
                             lambda n=nombre: [self._ver(f"sudo docker top {n} -o pid,rss,args")],
                             f"Memoria del contenedor {nombre} normal otra vez ({c['mem_pct']:.0f}%)")
            n = self.sostenido(f"ccpu {nombre}", self.nivel_alto(c["cpu"], UMBRALES["cont_cpu"],
                                                                  self.nivel.get(f"ccpu {nombre}", 0)))
            self.evaluar(f"ccpu {nombre}", n,
                         f"Contenedor {nombre} con CPU al {c['cpu']:.0f}% (100 = un núcleo entero, sostenido)",
                         lambda n=nombre: [self._ver(f"sudo docker top {n} -o pid,pcpu,args")],
                         f"CPU del contenedor {nombre} normal otra vez ({c['cpu']:.0f}%)")
            normal = self.normal_pids.get(nombre, float(c["pids"]))
            n = 2 if c["pids"] >= normal * 2 + 50 else 0
            self.evaluar(f"cpids {nombre}", n,
                         f"EXPLOSIÓN de procesos dentro del contenedor {nombre}: {c['pids']} "
                         f"(lo normal ~{normal:.0f}) — ¿fork bomb o ataque que lanza procesos?",
                         lambda n=nombre: [self._ver(f"sudo docker top {n} -o pid,ppid,args | head -15")],
                         f"Procesos del contenedor {nombre} normales otra vez ({c['pids']})")
            if n == 0:
                self.normal_pids[nombre] = 0.9 * normal + 0.1 * c["pids"]

    def revisar_red(self, f: dict, p: dict):
        dt = f["hora"] - p["hora"]
        if dt <= 0:
            return
        for iface, (rx, tx) in f["red"].items():
            if iface not in p["red"]:
                continue
            prx, ptx = p["red"][iface]
            tasas = ((rx - prx) / dt / 1e6, (tx - ptx) / dt / 1e6)  # MB/s
            normal = self.normal_red.setdefault(iface, [max(tasas[0], 0.01), max(tasas[1], 0.01)])
            for i, (sentido, que) in enumerate((("entrada", "¿DoS contra nosotros?"),
                                                ("salida", "¿fuga de datos o un rival usándonos para atacar?"))):
                tasa = tasas[i]
                alto = tasa >= RED_MIN_MBS and tasa >= 5 * normal[i]
                clave = f"red {iface} {sentido}"
                # sigue "alto" mientras no baje de la mitad de lo que disparó
                if self.nivel.get(clave) and tasa >= max(RED_MIN_MBS / 2, 2.5 * normal[i]):
                    alto = True
                self.evaluar(clave, 1 if alto else 0,
                             f"Pico de tráfico de {sentido} en {iface}: {tasa:.1f} MB/s (lo normal ~{normal[i]:.2f} MB/s) — {que}",
                             lambda: [self._ver("ss -tn state established | awk '{print $4}' | cut -d: -f1 | sort | uniq -c | sort -rn | head -5"),
                                      "mirar también netwatch y flagwatch"],
                             f"Tráfico de {sentido} en {iface} normal otra vez ({tasa:.1f} MB/s)")
                if not alto:
                    normal[i] = 0.9 * normal[i] + 0.1 * max(tasa, 0.01)

    # ---------- resumen ----------
    def resumen(self, f: dict) -> str:
        partes = []
        if "cpu_pct" in f:
            partes.append(f"CPU {f['cpu_pct']:.0f}%")
        partes.append(f"carga {f['carga']:.1f}/{f['ncpu']}")
        if "ram_libre" in f:
            partes.append(f"RAM libre {f['ram_libre']:.0f}%")
        for m, d in sorted(f["discos"].items(), key=lambda kv: -kv[1]["usado"] / max(kv[1]["total"], 1))[:2]:
            partes.append(f"disco {m} {100.0 * d['usado'] / max(d['usado'] + d['libre'], 1):.0f}%")
        partes.append(f"{f['nproc']} procesos")
        if f.get("docker") is not None:
            partes.append(f"{len(f['docker'])} contenedores")
        return " · ".join(partes)

    # ---------- bucle ----------
    def correr(self):
        ultimo, fallando = 0.0, False
        while True:
            try:
                f = tomar_foto(self.rem)
                if fallando:
                    self.imprimir(0, "recursowatch vuelve a leer el vulnbox")
                    fallando = False
                    if self.bus:
                        self.bus.ve("vulnbox")
                self.analizar(f)
                if time.time() - ultimo > 60:
                    print(f"{time.strftime('%H:%M:%S')} · {self.resumen(f)}")
                    ultimo = time.time()
            except (RuntimeError, OSError) as e:
                if not fallando:
                    self.imprimir(2, f"recursowatch NO PUEDE leer el vulnbox: {e}")
                    fallando = True
                    if self.bus:
                        self.bus.ciego("vulnbox", f"no puede leer el vulnbox: {e}")
            time.sleep(self.args.intervalo)


def main():
    ap = argparse.ArgumentParser(description="Vigía de recursos del vulnbox (solo observa).")
    fuente = ap.add_mutually_exclusive_group(required=True)
    fuente.add_argument("--ssh", help="usuario@ip-vulnbox")
    fuente.add_argument("--local", action="store_true", help="vigilar esta máquina")
    ap.add_argument("--intervalo", type=float, default=10.0)
    ap.add_argument("--alert-secret")
    args = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        bus = AlertBus(Path(args.alert_secret).read_text(encoding="utf-8").strip())

        bus.latir(f"recursowatch {args.ssh or 'local'}")

    rem = Remoto(None if args.local else args.ssh, "recursowatch")
    rem.preparar("se ve todo igual; solo `docker stats` necesita sudo o el grupo docker")
    print(f"[*] recursowatch vigilando {'esta máquina' if args.local else args.ssh} cada "
          f"{args.intervalo:g}s — solo observa, nunca mata ni borra nada")
    try:
        RecursoWatch(args, rem, bus).correr()
    except KeyboardInterrupt:
        print("\n[*] Detenido.")
    finally:
        rem.cerrar()


if __name__ == "__main__":
    main()
