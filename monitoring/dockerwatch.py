#!/usr/bin/env python3
"""
dockerwatch — vigía de los contenedores Docker del vulnbox (item 7 del monitoreo).

Responde: "¿nuestros contenedores están sanos, alguien se metió en uno, o alguien levantó
algo raro?". Dos fuentes, por SSH y solo lectura:

  A) Cada pocos segundos, `docker ps -a` + `docker inspect` comparado con la foto inicial:
       🚨 un contenedor se CAYÓ (con su código de salida; si lo mató la falta de memoria,
          lo dice), se está reiniciando en bucle, quedó "unhealthy" o lo eliminaron
       🟡 se reinició (sigue arriba pero arrancó de nuevo: ¿fuimos nosotros?)
       🚨 contenedor NUEVO que no estaba en la foto
       🚨 configuración peligrosa que antes no tenía: privilegiado, monta / o docker.sock
          o /etc..., red o PIDs del host, capacidades extra, sin apparmor/seccomp
       🟡 cambió la imagen o los puertos publicados (¿parche/rebuild nuestro?)
  B) En vivo, `docker events`:
       🚨 `docker exec` en un contenedor, CON EL COMANDO que corrieron adentro
          (los healthchecks del propio contenedor se reconocen y no cuentan)
       🚨 alguien copió archivos ADENTRO de un contenedor (`docker cp` hacia adentro)
       🚨 se quedó sin memoria (OOM) · 🟡 le mandaron una señal (kill) · 🟡 imagen
          descargada/construida/importada

Lo nuestro también salta (si Defensa hace `docker exec` o `docker compose up`): es a propósito.
Avisar al equipo antes, o marcarlo una vez en docker_normales.txt (con comodines):
    exec web *              cualquier docker exec en el contenedor web
    nuevo checker_*         contenedores nuevos con ese nombre
    config db *             la configuración del contenedor db tal como esté

Solo observa: nunca para, reinicia, borra ni toca un contenedor (solo ps/inspect/events).

Uso:
    python dockerwatch.py --ssh usuario@ip-vulnbox --alert-secret secret.txt
    python dockerwatch.py --local                       # Docker de esta misma máquina
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import shlex
import sys
import threading
import time
from pathlib import Path

from remoto import Remoto

AQUI = Path(__file__).resolve().parent

# Rutas del host que, montadas dentro de un contenedor, equivalen a tener el vulnbox.
MONTAJES_PELIGROSOS = ["/", "/etc", "/root", "/home", "/proc", "/sys", "/dev", "/boot",
                       "/var/run/docker.sock", "/run/docker.sock", "/var/lib/docker",
                       "/run/containerd", "/usr", "/bin", "/sbin", "/lib"]
CAPS_PELIGROSAS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH",
                   "DAC_OVERRIDE", "NET_ADMIN", "SYS_RAWIO", "BPF", "PERFMON"}

FOTO_CMD = "echo __DOCKER_OK__; ids=$(docker ps -aq --no-trunc) && echo __PS_OK__ && " \
           "{ [ -z \"$ids\" ] && echo '[]' || docker inspect $ids; }"


class SinDocker(RuntimeError):
    pass


def hora_local(iso: str) -> str:
    """'2026-12-06T03:34:45.123456789Z' (UTC de Docker) -> '22:34:45' en la hora de esta laptop."""
    from datetime import datetime, timezone
    try:
        base, _, frac = iso.rstrip("Z").partition(".")
        t = datetime.fromisoformat(base).replace(tzinfo=timezone.utc)
        return t.astimezone().strftime("%H:%M:%S")
    except ValueError:
        return iso[11:19]


def tomar_foto(rem: Remoto) -> dict[str, dict]:
    rc, out, err = rem.correr(FOTO_CMD, timeout=60)
    if "__DOCKER_OK__" not in out:
        raise RuntimeError(f"no se pudo leer el vulnbox: {err.strip()[:200] or f'código {rc}'}")
    if "__PS_OK__" not in out:
        raise SinDocker(err.strip()[:200] or "docker ps falló")
    crudo = out.split("__PS_OK__", 1)[1]
    try:
        lista = json.loads(crudo)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"docker inspect devolvió algo ilegible: {e}") from e
    return {c["Name"].lstrip("/"): resumir(c) for c in lista}


def resumir(c: dict) -> dict:
    """Lo que nos importa de un `docker inspect`, en una forma fácil de comparar."""
    st = c.get("State", {}) or {}
    hc = c.get("HostConfig", {}) or {}
    cfg = c.get("Config", {}) or {}
    salud = (st.get("Health") or {}).get("Status")
    test = ((cfg.get("Healthcheck") or {}).get("Test")) or []
    if test[:1] == ["CMD-SHELL"]:
        chequeo_salud = "/bin/sh -c " + " ".join(test[1:])
    elif test[:1] == ["CMD"]:
        chequeo_salud = " ".join(test[1:])
    else:
        chequeo_salud = ""
    montajes = sorted(f"{m.get('Source', '')}:{m.get('Destination', '')}:{'rw' if m.get('RW') else 'ro'}"
                      for m in c.get("Mounts", []) or [])
    puertos = sorted(f"{k}->{(v or [{}])[0].get('HostIp', '')}:{(v or [{}])[0].get('HostPort', '')}"
                     for k, v in ((hc.get("PortBindings") or {}).items()))
    return {
        "id": c.get("Id", "")[:12],
        "imagen": cfg.get("Image", ""),
        "imagen_id": c.get("Image", "")[:19],
        "comando": " ".join((cfg.get("Entrypoint") or []) + (cfg.get("Cmd") or []))[:200],
        "estado": st.get("Status", "?"),
        "codigo": st.get("ExitCode", 0),
        "oom": bool(st.get("OOMKilled")),
        "inicio": st.get("StartedAt", ""),
        "fin": st.get("FinishedAt", ""),
        "reinicios": c.get("RestartCount", 0),
        "salud": salud,
        "chequeo_salud": chequeo_salud,
        "config": {
            "privilegiado": bool(hc.get("Privileged")),
            "red": hc.get("NetworkMode", ""),
            "pid": hc.get("PidMode", ""),
            "ipc": hc.get("IpcMode", ""),
            "caps": sorted(hc.get("CapAdd") or []),
            "seguridad": sorted(hc.get("SecurityOpt") or []),
            "dispositivos": sorted(d.get("PathOnHost", "") for d in (hc.get("Devices") or [])),
            "montajes": montajes,
            "usuario": cfg.get("User", ""),
        },
        "puertos": puertos,
    }


def peligros(cfg: dict) -> list[str]:
    """Lista de cosas de la configuración que dan acceso al vulnbox desde el contenedor."""
    p = []
    if cfg["privilegiado"]:
        p.append("PRIVILEGIADO (puede hacer casi todo en el vulnbox)")
    for m in cfg["montajes"]:
        origen = m.split(":", 1)[0].rstrip("/") or "/"
        if any(origen == d or (d != "/" and origen.startswith(d + "/")) for d in MONTAJES_PELIGROSOS):
            p.append(f"monta {origen} del vulnbox{' (docker.sock = root del vulnbox)' if 'docker.sock' in origen else ''}"
                     f"{' con escritura' if m.endswith(':rw') else ''}")
    if cfg["red"] == "host":
        p.append("usa la RED del host")
    if cfg["pid"] == "host":
        p.append("ve los PROCESOS del host")
    if cfg["ipc"] == "host":
        p.append("comparte IPC con el host")
    caps = [c.replace("CAP_", "") for c in cfg["caps"]]
    for c in caps:
        if c in CAPS_PELIGROSAS:
            p.append(f"capacidad {c}")
    for s in cfg["seguridad"]:
        if "unconfined" in s:
            p.append(f"sin protección: {s}")
    for d in cfg["dispositivos"]:
        p.append(f"acceso al dispositivo {d}")
    return p


def es_chequeo_salud(cmd_evento: str, chequeo: str) -> bool:
    """El evento recorta el comando: comparar por el comienzo."""
    a, b = cmd_evento.strip(), chequeo.strip()
    if not a or not b:
        return False
    n = min(len(a), len(b), 60)
    return a[:n] == b[:n]


class DockerWatch:
    def __init__(self, args, rem: Remoto, bus=None):
        self.args = args
        self.rem = rem
        self.bus = bus
        self.color = sys.stdout.isatty()
        self.ruta_base = Path(args.baseline)
        self.ruta_normales = Path(args.normales)
        self.base: dict[str, dict] = {}
        self.ultima: dict[str, dict] = {}     # última foto (para el hilo de eventos)
        self.normales: list[str] = []
        self.ya_avisado: set[str] = set()
        self.activos: dict[str, str] = {}
        self.lock = threading.Lock()

    # ---------- salida ----------
    def alertar(self, nivel: str, msg: str, extra=(), clave: str | None = None, hora: float | None = None) -> bool:
        with self.lock:
            clave = clave or msg
            if clave in self.ya_avisado:
                return False
            self.ya_avisado.add(clave)
            icono = {"ROJO": "🚨", "AMARILLO": "🟡", "VERDE": "✅"}[nivel]
            linea = f"{time.strftime('%H:%M:%S', time.localtime(hora))} {icono} {msg}"
            if self.color:
                linea = {"ROJO": "\033[1;31m", "AMARILLO": "\033[1;33m", "VERDE": "\033[1;32m"}[nivel] \
                    + linea + "\033[0m"
            print(linea)
            for e in extra:
                print(f"           {e}")
            if self.bus:
                try:
                    self.bus.send(f"{icono} DOCKER {msg}"[:400])
                except OSError:
                    pass
            return True

    def _normal(self, clave: str) -> str:
        return f"si es normal, marcarlo:  echo {shlex.quote(clave)} >> {self.ruta_normales}"

    def es_normal(self, clave: str) -> bool:
        return any(fnmatch.fnmatchcase(clave, p) for p in self.normales)

    def leer_normales(self):
        if self.ruta_normales.exists():
            self.normales = [l.strip() for l in self.ruta_normales.read_text(
                encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]

    def _ver(self, comando: str) -> str:
        pre = f"ssh {self.rem.destino} " if self.rem.destino else ""
        cmd = f"sudo {comando}" if self.rem.sudo else comando
        return f"ver:  {pre}{shlex.quote(cmd) if pre else cmd}"

    # ---------- baseline ----------
    def cargar_o_crear_baseline(self, foto: dict):
        if self.ruta_base.exists() and not self.args.nueva_baseline:
            d = json.loads(self.ruta_base.read_text(encoding="utf-8"))
            self.base = d["contenedores"]
            print(f"[*] Usando la foto inicial guardada ({self.ruta_base}, {d['fecha']}): "
                  f"{len(self.base)} contenedores. Para rehacerla: --nueva-baseline")
        else:
            self.base = foto
            self.guardar_baseline()
            print(f"[*] Foto inicial NUEVA guardada en {self.ruta_base}: {len(foto)} contenedores.")
        for nombre, c in sorted(self.base.items()):
            p = peligros(c["config"])
            print(f"    {nombre:<24} {c['estado']:<10} imagen {c['imagen']}"
                  f"{'  ⚠ ' + '; '.join(p) if p else ''}")
        if any(peligros(c["config"]) for c in self.base.values()):
            print("    (⚠ = ya estaba así en la foto: no se avisa, pero conviene revisarlo con el autoescaneo)")

    def guardar_baseline(self):
        self.ruta_base.write_text(json.dumps({"fecha": time.strftime("%Y-%m-%d %H:%M:%S"),
                                              "contenedores": self.base}, indent=1), encoding="utf-8")

    def marcar(self, clave: str, estado: str) -> bool:
        nuevo = self.activos.get(clave) != estado
        self.activos[clave] = estado
        return nuevo

    # ---------- A) estado y configuración ----------
    def analizar(self, foto: dict):
        self.leer_normales()
        vistos: set[str] = set()
        for nombre, c in sorted(foto.items()):
            b = self.base.get(nombre)
            if b is None:
                self.contenedor_nuevo(nombre, c, vistos)
                continue
            self.revisar_estado(nombre, b, c, vistos)
            self.revisar_config(nombre, b, c, vistos)
        for nombre in self.base:
            if nombre not in foto:
                clave = f"eliminado {nombre}"
                vistos.add(clave)
                if self.marcar(clave, "x"):
                    self.alertar("ROJO", f"Contenedor {nombre} ELIMINADO (ya no existe, ni parado)",
                                 ["¿lo borramos nosotros para recrearlo? si no, el servicio está caído"],
                                 clave=f"{clave}|{time.time()}")
        for clave in list(self.activos):
            if clave not in vistos:
                del self.activos[clave]
                if clave.startswith(("caido ", "eliminado ", "bucle ", "salud ")) and \
                        f"recreado {clave.split(' ', 1)[1]}" not in vistos:
                    nombre = clave.split(" ", 1)[1]
                    self.alertar("VERDE", f"Contenedor {nombre} volvió a estar bien "
                                          f"({foto.get(nombre, {}).get('estado', '?')})",
                                 clave=f"ok {clave} {time.time()}")
                elif clave.startswith("config "):
                    self.alertar("VERDE", f"La configuración de {clave.split(' ')[1]} volvió a como "
                                          "estaba en la foto", clave=f"ok {clave} {time.time()}")
        self.ultima = foto

    def contenedor_nuevo(self, nombre: str, c: dict, vistos: set[str]):
        clave = f"nuevo {nombre}"
        if self.es_normal(clave):
            return
        vistos.add(clave)
        if not self.marcar(clave, c["id"]):
            return
        p = peligros(c["config"])
        self.alertar("ROJO", f"Contenedor NUEVO {nombre} (imagen {c['imagen']}, {c['estado']})"
                             f"{' — ' + p[0] if p else ''}",
                     [f"comando: {c['comando'] or '(el de la imagen)'}"]
                     + [f"peligro: {x}" for x in p]
                     + ([f"puertos: {', '.join(c['puertos'])}"] if c["puertos"] else [])
                     + [self._ver(f"docker inspect {nombre}"),
                        "si lo levantamos nosotros, rehacer la foto con --nueva-baseline o:",
                        self._normal(clave)],
                     clave=f"{clave}|{c['id']}")

    def revisar_estado(self, nombre: str, b: dict, c: dict, vistos: set[str]):
        if self.es_normal(f"estado {nombre}"):
            return
        corriendo_antes = b["estado"] == "running"
        if c["estado"] == "restarting":
            vistos.add(f"bucle {nombre}")
            if self.marcar(f"bucle {nombre}", "r"):
                self.alertar("ROJO", f"Contenedor {nombre} está CAÍDO y Docker lo está levantando (código {c['codigo']}"
                                     f"{', sin memoria (OOM)' if c['oom'] else ''}) — el SLA se está cayendo",
                             [self._ver(f"docker logs --tail 30 {nombre}")],
                             clave=f"bucle {nombre}|{c['inicio']}")
        elif corriendo_antes and c["estado"] != "running":
            vistos.add(f"caido {nombre}")
            if self.marcar(f"caido {nombre}", c["fin"]):
                motivo = "lo MATÓ la falta de memoria (OOM)" if c["oom"] else \
                    "lo mataron con kill -9 (o falta de memoria)" if c["codigo"] == 137 else \
                    "lo pararon (SIGTERM)" if c["codigo"] == 143 else f"código de salida {c['codigo']}"
                self.alertar("ROJO", f"Contenedor {nombre} se CAYÓ ({c['estado']}): {motivo}",
                             [f"terminó a las {hora_local(c['fin'])}",
                              self._ver(f"docker logs --tail 30 {nombre}"),
                              "levantarlo lo decide una persona (este vigía no toca contenedores)"],
                             clave=f"caido {nombre}|{c['fin']}")
        elif c["estado"] == "running" and c["id"] != b["id"]:
            # mismo nombre, otro contenedor: lo borraron y lo crearon de nuevo
            clave = f"recreado {nombre}"
            vistos.add(clave)
            if self.marcar(clave, c["id"]):
                self.alertar("AMARILLO", f"Contenedor {nombre} fue RECREADO (otro contenedor con el mismo "
                                         f"nombre, arriba desde {hora_local(c['inicio'])}) — ¿fuimos nosotros?",
                             ["si fuimos nosotros, rehacer la foto con --nueva-baseline",
                              self._ver(f"docker inspect {nombre}")],
                             clave=f"{clave}|{c['id']}")
        elif c["estado"] == "running" and c["reinicios"] > b["reinicios"]:
            # Docker lo levanta solo cada vez que se cae (restart: always/unless-stopped)
            n = c["reinicios"] - b["reinicios"]
            vistos.add(f"autoreinicio {nombre}")
            escalon = max(x for x in (1, 3, 10, 30, 100, 300, 1000) if x <= n)
            if self.marcar(f"autoreinicio {nombre}", str(escalon)):
                self.alertar("ROJO" if n >= 3 else "AMARILLO",
                             f"Contenedor {nombre} se CAE y Docker lo levanta solo: {n} {'vez' if n == 1 else 'veces'} desde la foto"
                             f"{' — EN BUCLE, el SLA sufre' if n >= 3 else ''}",
                             ["(avisa de nuevo a las 3, 10, 30... caídas)",
                              self._ver(f"docker logs --tail 30 {nombre}")],
                             clave=f"autoreinicio {nombre}|{escalon}")
        elif c["estado"] == "running" and c["inicio"] != b["inicio"]:
            # sigue arriba pero arrancó de nuevo (docker restart / docker start)
            if c["inicio"] != self.activos.get(f"reinicio {nombre}"):
                self.activos[f"reinicio {nombre}"] = c["inicio"]
                self.alertar("AMARILLO", f"Contenedor {nombre} se REINICIÓ (arriba desde "
                                         f"{hora_local(c['inicio'])}) — ¿fuimos nosotros?",
                             [self._ver(f"docker logs --tail 30 {nombre}")],
                             clave=f"reinicio {nombre}|{c['inicio']}")
            vistos.add(f"reinicio {nombre}")
        if c["salud"] == "unhealthy" and c["estado"] == "running":
            vistos.add(f"salud {nombre}")
            if self.marcar(f"salud {nombre}", "u"):
                self.alertar("ROJO", f"Contenedor {nombre} está UNHEALTHY (su propio chequeo de salud falla)",
                             [self._ver(f"docker inspect --format '{{{{json .State.Health}}}}' {nombre}")],
                             clave=f"salud {nombre}|{time.time()}")

    def revisar_config(self, nombre: str, b: dict, c: dict, vistos: set[str]):
        if self.es_normal(f"config {nombre}"):
            return
        nuevos = [p for p in peligros(c["config"]) if p not in peligros(b["config"])]
        if nuevos:
            clave = f"config {nombre}"
            vistos.add(clave)
            if self.marcar(clave, json.dumps(c["config"], sort_keys=True)):
                self.alertar("ROJO", f"Contenedor {nombre} ahora tiene configuración PELIGROSA: {nuevos[0]}",
                             [f"peligro: {x}" for x in nuevos]
                             + ["(alguien lo recreó con otras opciones: con esto se sale del contenedor al vulnbox)",
                                self._ver(f"docker inspect {nombre}"), self._normal(clave)],
                             clave=f"{clave}|{json.dumps(c['config'], sort_keys=True)}")
        cambios = []
        if c["imagen_id"] != b["imagen_id"]:
            cambios.append(f"imagen {b['imagen']} ({b['imagen_id'][7:19]}) → {c['imagen']} ({c['imagen_id'][7:19]})")
        if c["puertos"] != b["puertos"]:
            cambios.append(f"puertos {', '.join(b['puertos']) or '-'} → {', '.join(c['puertos']) or '-'}")
        if cambios:
            clave = f"cambio {nombre}"
            vistos.add(clave)
            estado = "; ".join(cambios)
            if self.marcar(clave, estado) and not self.es_normal(clave):
                self.alertar("AMARILLO", f"Contenedor {nombre} cambió: {cambios[0]} — ¿parche/rebuild nuestro?",
                             cambios[1:] + ["si fuimos nosotros, rehacer la foto con --nueva-baseline"],
                             clave=f"{clave}|{estado}")

    # ---------- B) eventos en vivo ----------
    def evento(self, e: dict):
        self.leer_normales()  # al día: alguien pudo marcar algo hace un segundo
        accion = e.get("Action", "")
        attrs = (e.get("Actor") or {}).get("Attributes") or {}
        nombre = attrs.get("name", "?")
        hora = e.get("timeNano", 0) / 1e9 or None
        tipo = e.get("Type", "")
        if tipo == "container" and accion.startswith("exec_start"):
            cmd = accion.split(":", 1)[1].strip() if ":" in accion else "?"
            chequeo = (self.ultima.get(nombre) or self.base.get(nombre) or {}).get("chequeo_salud", "")
            if es_chequeo_salud(cmd, chequeo):
                return
            clave = f"exec {nombre} {cmd}"
            if self.es_normal(clave):
                return
            self.alertar("ROJO", f"docker exec en {nombre}: {cmd}",
                         ["alguien con acceso al Docker del vulnbox corrió esto ADENTRO del contenedor",
                          "si fuimos nosotros, avisar al equipo; si es rutina:",
                          self._normal(f"exec {nombre} *")],
                         clave=f"exec {attrs.get('execID', time.time())}", hora=hora)
        elif tipo == "container" and accion == "extract-to-dir":
            if not self.es_normal(f"cp {nombre}"):
                self.alertar("ROJO", f"Copiaron archivos ADENTRO del contenedor {nombre} (docker cp)",
                             ["el FIM debería mostrar qué archivo apareció (docker diff)",
                              self._ver(f"docker diff {nombre}")],
                             clave=f"cp {nombre} {e.get('timeNano')}", hora=hora)
        elif tipo == "container" and accion == "oom":
            self.alertar("ROJO", f"Contenedor {nombre} se quedó SIN MEMORIA (OOM)",
                         ["¿alguien lo está saturando a propósito?"],
                         clave=f"oom {nombre} {e.get('timeNano')}", hora=hora)
        elif tipo == "container" and accion == "kill":
            senal = attrs.get("signal", "?")
            if not self.es_normal(f"kill {nombre}"):
                self.alertar("AMARILLO", f"Le mandaron la señal {senal} al contenedor {nombre}"
                                         f"{' (kill -9)' if senal == '9' else ''} — ¿fuimos nosotros?",
                             clave=f"kill {nombre} {e.get('timeNano')}", hora=hora)
        elif tipo == "image" and accion in ("pull", "import", "load", "tag", "build"):
            if not self.es_normal(f"imagen {accion}"):
                self.alertar("AMARILLO", f"Imagen {accion}: {e.get('id', attrs.get('name', '?'))} — "
                                         "¿la trajimos/construimos nosotros?",
                             clave=f"img {accion} {e.get('id')} {e.get('timeNano')}", hora=hora)

    def hilo_eventos(self):
        base_cmd = ("docker events --format '{{json .}}' --filter type=container "
                    "--filter type=image")
        caido, ultimo = False, 0.0
        while True:
            # al reconectar, pedir lo que pasó mientras estuvimos ciegos (--since)
            cmd = base_cmd + (f" --since {int(ultimo)}" if ultimo else "")
            proc = self.rem.flujo(cmd)
            time.sleep(2)
            if proc.poll() is None and caido:
                self.alertar("VERDE", "dockerwatch vuelve a recibir eventos de Docker"
                                      " (se revisa también lo que pasó mientras estuvo cortado)",
                             clave=f"ev-ok {time.time()}")
                caido = False
                if self.bus:
                    self.bus.ve("eventos")
            assert proc.stdout is not None
            for linea in proc.stdout:
                try:
                    e = json.loads(linea)
                    self.evento(e)
                    ultimo = max(ultimo, e.get("timeNano", 0) / 1e9)
                except (json.JSONDecodeError, TypeError, ValueError):
                    continue
            proc.wait()
            if not ultimo:
                ultimo = time.time() - 5
            if not caido:
                self.alertar("ROJO", "dockerwatch dejó de recibir eventos de Docker (docker exec no se "
                                     "vería): reintentando", clave=f"ev-caido {time.time()}")
                caido = True
                if self.bus:
                    self.bus.ciego("eventos", "no recibe eventos de Docker (docker exec no se vería)")
            time.sleep(3)

    # ---------- bucle ----------
    def correr(self):
        foto = tomar_foto(self.rem)
        self.cargar_o_crear_baseline(foto)
        self.ultima = foto
        threading.Thread(target=self.hilo_eventos, daemon=True).start()
        ultimo, fallando = 0.0, False
        while True:
            try:
                foto = tomar_foto(self.rem)
                if fallando:
                    self.alertar("VERDE", "dockerwatch vuelve a leer el vulnbox", clave=f"ok:{time.time()}")
                    fallando = False
                    if self.bus:
                        self.bus.ve("vulnbox")
                self.analizar(foto)
                if time.time() - ultimo > 60:
                    arriba = sum(1 for c in foto.values() if c["estado"] == "running")
                    print(f"{time.strftime('%H:%M:%S')} · sin novedad nueva ({arriba}/{len(foto)} "
                          "contenedores corriendo)")
                    ultimo = time.time()
            except (RuntimeError, OSError) as e:
                if not fallando:
                    self.alertar("ROJO", f"dockerwatch NO PUEDE leer el vulnbox: {e}", clave=f"f:{time.time()}")
                    fallando = True
                    if self.bus:
                        self.bus.ciego("vulnbox", f"no puede leer el vulnbox: {e}")
            time.sleep(self.args.intervalo)


def main():
    p = argparse.ArgumentParser(description="Vigía de los contenedores Docker del vulnbox (solo observa).")
    fuente = p.add_mutually_exclusive_group(required=True)
    fuente.add_argument("--ssh", help="usuario@ip-vulnbox")
    fuente.add_argument("--local", action="store_true", help="vigilar el Docker de esta máquina")
    p.add_argument("--intervalo", type=float, default=5.0)
    p.add_argument("--baseline", default=str(AQUI / "docker_baseline.json"))
    p.add_argument("--nueva-baseline", action="store_true",
                   help="rehacer la foto (p.ej. después de recrear contenedores nosotros)")
    p.add_argument("--normales", default=str(AQUI / "docker_normales.txt"))
    p.add_argument("--alert-secret")
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        bus = AlertBus(Path(args.alert_secret).read_text(encoding="utf-8").strip())

        bus.latir(f"dockerwatch {args.ssh or 'local'}")

    rem = Remoto(None if args.local else args.ssh, "dockerwatch")
    rem.preparar("se usa Docker sin sudo (funciona si el usuario está en el grupo docker)")
    print(f"[*] dockerwatch vigilando {'esta máquina' if args.local else args.ssh} cada "
          f"{args.intervalo:g}s + eventos en vivo — solo observa, nunca toca un contenedor")
    try:
        DockerWatch(args, rem, bus).correr()
    except SinDocker as e:
        sys.exit(f"[!] No se puede usar Docker en el vulnbox: {e}\n"
                 "    (¿está instalado? ¿sudo sin contraseña o el usuario en el grupo docker?)")
    except KeyboardInterrupt:
        print("\n[*] Detenido.")
    finally:
        rem.cerrar()


if __name__ == "__main__":
    main()
