#!/usr/bin/env python3
"""
netwatch — vigía de red del vulnbox (item 5 del monitoreo).

Responde: "¿se abrió una puerta nueva, o nuestro vulnbox está hablando con quien no
debe?". Cada pocos segundos le pide al vulnbox (por SSH, solo lectura) sus sockets — los
del host Y los de ADENTRO de cada contenedor Docker, que `ss` en el host no ve — y los
compara con la foto inicial:

  🚨 Puerto NUEVO escuchando (bind shell, panel de debug, servicio plantado).
  🚨 Conexión SALIENTE nueva desde el vulnbox o un contenedor hacia fuera de la red interna
     de Docker: reverse shell, exfiltración, o un implante "llamando a casa".
  🚨 Intento de conexión saliente (SYN-SENT): una reverse shell que todavía no logra conectar.
  🟡 Puerto que estaba escuchando y ya no (¿se cayó o lo mataron?).
  🟡 Demasiadas conexiones entrantes a un mismo puerto (posible DoS contra nosotros).

Lo normal (DNS, el agente del organizador, un servicio que llama a su base de datos...) queda
en la foto inicial o se marca una vez en net_normales.txt. Para aceptar un puerto de destino
con cualquier IP, usar `*`:  salida host tcp -> *:443

Solo observa: no bloquea, no cierra conexiones, no toca el firewall.

Uso:
    python netwatch.py --ssh usuario@ip-vulnbox --alert-secret secret.txt
    python netwatch.py --local                       # vigilar esta misma máquina
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shlex
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

AQUI = Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI))
from remoto import Remoto  # noqa: E402

UMBRAL_ENTRANTES = 300   # conexiones establecidas a un mismo puerto -> aviso de posible DoS

# Estados TCP de /proc/net/tcp
ESTADOS_TCP = {"01": "ESTAB", "02": "SYN-SENT", "03": "SYN-RECV", "04": "FIN-WAIT-1",
               "05": "FIN-WAIT-2", "06": "TIME-WAIT", "07": "CLOSE", "08": "CLOSE-WAIT",
               "09": "LAST-ACK", "0A": "LISTEN", "0B": "CLOSING"}

FOTO_CMD = r"""
echo @@HOST; ss -H -tunap 2>/dev/null
echo @@REDES; docker network inspect $(docker network ls -q 2>/dev/null) -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null
echo @@HOSTNS; readlink /proc/1/ns/net
docker inspect -f '{{.Name}} {{.State.Pid}}' $(docker ps -q 2>/dev/null) 2>/dev/null | while read n p; do
  echo "@@CONT $n $p $(readlink /proc/$p/ns/net)"
  for f in tcp tcp6 udp udp6; do echo "@@F $f"; cat /proc/$p/net/$f 2>/dev/null; done
done
"""


@dataclass(frozen=True)
class Sock:
    donde: str        # "host" o el nombre del contenedor
    proto: str        # tcp / udp
    estado: str       # LISTEN, ESTAB, SYN-SENT, UNCONN...
    local_ip: str
    local_p: int
    remoto_ip: str
    remoto_p: int
    proceso: str = ""


# --------------------------------------------------------------------------------------
# Lectura
# --------------------------------------------------------------------------------------
def separar(direccion: str) -> tuple[str, int]:
    host, _, puerto = direccion.rpartition(":")
    host = host.split("%", 1)[0].strip("[]")
    if host.startswith("::ffff:"):
        host = host[7:]
    try:
        return host, int(puerto)
    except ValueError:
        return host, 0


def hex_a_ip(h: str) -> str:
    """/proc/net/tcp guarda las IPs en hexadecimal, en el orden de bytes de la máquina."""
    b = bytes.fromhex(h)
    if len(b) == 4:
        return str(ipaddress.IPv4Address(b[::-1]))
    palabras = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
    ip = ipaddress.IPv6Address(palabras)
    return str(ip.ipv4_mapped) if ip.ipv4_mapped else str(ip)


def parsear_proc_net(donde: str, proto: str, texto: str) -> list[Sock]:
    socks = []
    for l in texto.splitlines()[1:]:
        c = l.split()
        if len(c) < 4 or ":" not in c[1]:
            continue
        lh, lp = c[1].split(":")
        rh, rp = c[2].split(":")
        st = c[3].upper()
        if proto.startswith("udp"):
            estado = "UNCONN" if st == "07" else "ESTAB"
        else:
            estado = ESTADOS_TCP.get(st, st)
        socks.append(Sock(donde, "udp" if proto.startswith("udp") else "tcp", estado,
                          hex_a_ip(lh), int(lp, 16), hex_a_ip(rh), int(rp, 16)))
    return socks


def parsear_ss(texto: str) -> list[Sock]:
    socks = []
    for l in texto.splitlines():
        c = l.split()
        if len(c) < 6:
            continue
        proceso = ""
        m = re.search(r'\(\("([^"]+)",pid=(\d+)', l)
        if m:
            proceso = f"{m.group(1)}({m.group(2)})"
        lh, lp = separar(c[4])
        rh, rp = separar(c[5])
        socks.append(Sock("host", c[0], c[1], lh, lp, rh, rp, proceso))
    return socks


def tomar_foto(rem: Remoto) -> tuple[list[Sock], list]:
    rc, out, err = rem.correr(FOTO_CMD, timeout=30)
    if "@@HOST" not in out:
        raise RuntimeError(f"no se pudo leer la red: {err.strip()[:200]}")
    host_txt, _, resto = out.partition("@@HOST\n")[2].partition("@@REDES\n")
    redes_txt, _, resto = resto.partition("@@HOSTNS\n")
    hostns, _, conts = resto.partition("\n")
    socks = parsear_ss(host_txt)
    redes = []
    for r in redes_txt.split():
        try:
            redes.append(ipaddress.ip_network(r, strict=False))
        except ValueError:
            pass
    for bloque in conts.split("@@CONT ")[1:]:
        cabecera, _, cuerpo = bloque.partition("\n")
        partes = cabecera.split()
        if len(partes) < 3:
            continue
        nombre, ns = partes[0].lstrip("/"), partes[2] if len(partes) > 2 else ""
        if ns and ns == hostns.strip():
            continue  # contenedor con la red del host: ya está en `ss`
        for f in cuerpo.split("@@F ")[1:]:
            proto, _, datos = f.partition("\n")
            socks += parsear_proc_net(nombre, proto.strip(), datos)
    return socks, redes


# --------------------------------------------------------------------------------------
# Análisis
# --------------------------------------------------------------------------------------
def ip_puerto(ip: str, puerto: int) -> str:
    return f"[{ip}]:{puerto}" if ":" in ip else f"{ip}:{puerto}"


def es_local(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip in ("*", "")
    return a.is_loopback or a.is_unspecified or a.is_link_local


class NetWatch:
    def __init__(self, args, rem: Remoto, bus=None):
        self.args = args
        self.rem = rem
        self.bus = bus
        self.color = sys.stdout.isatty()
        self.ruta_base = Path(args.baseline)
        self.ruta_normales = Path(args.normales)
        self.base_escucha: set[str] = set()
        self.base_salidas: set[str] = set()
        self.normales: set[str] = set()
        self.ya_avisado: set[str] = set()
        self.cayo: set[str] = set()
        self.redes_docker: list = []

    # ---------- salida ----------
    def alertar(self, nivel: str, msg: str, extra=(), clave: str | None = None) -> bool:
        clave = clave or msg
        if clave in self.ya_avisado:
            return False
        self.ya_avisado.add(clave)
        linea = f"{time.strftime('%H:%M:%S')} {'🚨' if nivel == 'ROJO' else '🟡'} {msg}"
        if self.color:
            linea = ("\033[1;31m" if nivel == "ROJO" else "\033[1;33m") + linea + "\033[0m"
        print(linea)
        for e in extra:
            print(f"           {e}")
        if self.bus:
            try:
                self.bus.send(f"{'🚨' if nivel == 'ROJO' else '🟡'} RED {msg}"[:400])
            except OSError:
                pass
        return True

    def _normal(self, clave: str) -> str:
        return f"si es normal, marcarlo:  echo {shlex.quote(clave)} >> {self.ruta_normales}"

    # ---------- claves estables ----------
    @staticmethod
    def clave_escucha(s: Sock) -> str:
        return f"escucha {s.donde} {s.proto}/{s.local_p}"

    def es_interna(self, ip: str) -> bool:
        if es_local(ip):
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in r for r in self.redes_docker)

    def clave_salida(self, s: Sock) -> str:
        # Por destino IP:puerto; DNS/NTP por puerto (los servidores pueden variar)
        destino = f"*:{s.remoto_p}" if s.remoto_p in (53, 123) else ip_puerto(s.remoto_ip, s.remoto_p)
        return f"salida {s.donde} {s.proto} -> {destino}"

    def clasificar(self, socks: list[Sock]):
        escuchando = [s for s in socks if s.estado in ("LISTEN", "UNCONN")]
        puertos_escucha = {(s.donde, s.proto, s.local_p) for s in escuchando}
        salidas, entrantes = [], Counter()
        for s in socks:
            if s.estado in ("LISTEN", "UNCONN", "TIME-WAIT", "CLOSE"):
                continue
            if (s.donde, s.proto, s.local_p) in puertos_escucha:
                if s.estado == "ESTAB":
                    entrantes[(s.donde, s.proto, s.local_p)] += 1
                continue  # conexión ENTRANTE a uno de nuestros puertos
            if es_local(s.remoto_ip):
                continue
            salidas.append(s)
        return escuchando, salidas, entrantes

    # ---------- baseline ----------
    def cargar_o_crear_baseline(self, socks: list[Sock]):
        if self.ruta_base.exists() and not self.args.nueva_baseline:
            d = json.loads(self.ruta_base.read_text(encoding="utf-8"))
            self.base_escucha, self.base_salidas = set(d["escucha"]), set(d["salidas"])
            print(f"[*] Usando la foto inicial guardada ({self.ruta_base}, {d.get('fecha', '?')}): "
                  f"{len(self.base_escucha)} puertos, {len(self.base_salidas)} salidas. "
                  "Para rehacerla: --nueva-baseline")
            return
        escuchando, salidas, _ = self.clasificar(socks)
        self.base_escucha = {self.clave_escucha(s) for s in escuchando}
        self.base_salidas = {self.clave_salida(s) for s in salidas}
        self.ruta_base.write_text(json.dumps({
            "fecha": time.strftime("%Y-%m-%d %H:%M:%S"),
            "escucha": sorted(self.base_escucha), "salidas": sorted(self.base_salidas)},
            indent=1), encoding="utf-8")
        print(f"[*] Foto inicial NUEVA guardada en {self.ruta_base}: "
              f"{len(self.base_escucha)} puertos escuchando, {len(self.base_salidas)} salidas.")
        for c in sorted(self.base_salidas):
            print(f"    (ya había) {c}")

    # ---------- reglas ----------
    def analizar(self, socks: list[Sock]):
        if self.ruta_normales.exists():
            self.normales = {l.strip() for l in self.ruta_normales.read_text(
                encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")}
        escuchando, salidas, entrantes = self.clasificar(socks)

        actuales = set()
        for s in escuchando:
            c = self.clave_escucha(s)
            actuales.add(c)
            if c in self.base_escucha or c in self.normales:
                continue
            if s.proto == "udp" and es_local(s.local_ip):
                continue
            alcance = "solo local" if es_local(s.local_ip) and s.local_ip not in ("0.0.0.0", "::", "*") \
                else "ABIERTO a la red"
            nivel = "AMARILLO" if alcance == "solo local" else "ROJO"
            self.alertar(nivel, f"Puerto NUEVO escuchando en {s.donde}: {s.proto}/{s.local_p} "
                                f"({alcance}){' — ' + s.proceso if s.proceso else ''}",
                         [f"dirección: {ip_puerto(s.local_ip, s.local_p)}",
                          "puede ser una bind shell o un servicio plantado; mirar procwatch",
                          self._normal(c)], clave=c)

        for c in self.base_escucha - actuales:
            if c not in self.cayo and c not in self.normales:
                self.cayo.add(c)
                self.alertar("AMARILLO", f"Dejó de escuchar: {c.replace('escucha ', '')} — "
                                         "¿se cayó o lo mataron? (mirar el SLA)",
                             [self._normal(c)], clave=f"cayo:{c}")
        for c in list(self.cayo):
            if c in actuales:
                self.cayo.discard(c)
                self.ya_avisado.discard(f"cayo:{c}")
                print(f"{time.strftime('%H:%M:%S')} ✅ volvió a escuchar: {c.replace('escucha ', '')}")

        for s in salidas:
            c = self.clave_salida(s)
            comodin = f"salida {s.donde} {s.proto} -> *:{s.remoto_p}"  # cualquier IP a ese puerto
            if c in self.base_salidas or c in self.normales or comodin in self.normales:
                continue
            interna = self.es_interna(s.remoto_ip)
            if interna and s.estado == "ESTAB":
                nivel, que = "AMARILLO", "conexión interna nueva (entre contenedores)"
            elif s.estado == "SYN-SENT":
                nivel, que = "ROJO", "INTENTO de conexión saliente (¿reverse shell sin éxito todavía?)"
            else:
                nivel, que = "ROJO", "conexión SALIENTE nueva (¿reverse shell o exfiltración?)"
            self.alertar(nivel, f"{s.donde}: {que} → {ip_puerto(s.remoto_ip, s.remoto_p)}",
                         [f"{s.proto} {ip_puerto(s.local_ip, s.local_p)} → {ip_puerto(s.remoto_ip, s.remoto_p)} "
                          f"[{s.estado}]{' ' + s.proceso if s.proceso else ''}",
                          "no cortar nada: mirar procwatch para ver qué proceso es",
                          self._normal(c)], clave=c)

        for (donde, proto, puerto), n in entrantes.items():
            if n >= self.args.umbral_entrantes:
                self.alertar("AMARILLO", f"{donde}: {n} conexiones entrantes a {proto}/{puerto} — "
                                         "¿DoS o un rival farmeando muy fuerte?",
                             clave=f"dos:{donde}:{puerto}:{n // self.args.umbral_entrantes}")

    # ---------- bucle ----------
    def correr(self):
        socks, self.redes_docker = tomar_foto(self.rem)
        self.cargar_o_crear_baseline(socks)
        if self.redes_docker:
            print(f"[*] Redes internas de Docker: {', '.join(map(str, self.redes_docker))}")
        ultimo, fallando = 0.0, False
        while True:
            try:
                socks, redes = tomar_foto(self.rem)
                self.redes_docker = redes or self.redes_docker
                if fallando:
                    self.alertar("AMARILLO", "netwatch vuelve a leer el vulnbox", clave=f"ok:{time.time()}")
                    fallando = False
                    if self.bus:
                        self.bus.ve("vulnbox")
                self.analizar(socks)
                if time.time() - ultimo > 30:
                    n_esc = sum(1 for s in socks if s.estado in ("LISTEN", "UNCONN"))
                    print(f"{time.strftime('%H:%M:%S')} · sin novedad nueva "
                          f"({n_esc} puertos escuchando, {len(socks)} sockets)")
                    ultimo = time.time()
            except (RuntimeError, OSError) as e:
                if not fallando:
                    self.alertar("ROJO", f"netwatch NO PUEDE leer el vulnbox: {e}", clave=f"f:{time.time()}")
                    fallando = True
                    if self.bus:
                        self.bus.ciego("vulnbox", f"no puede leer el vulnbox: {e}")
            time.sleep(self.args.intervalo)


def main():
    p = argparse.ArgumentParser(description="Vigía de red del vulnbox (solo observa).")
    fuente = p.add_mutually_exclusive_group(required=True)
    fuente.add_argument("--ssh", help="usuario@ip-vulnbox")
    fuente.add_argument("--local", action="store_true", help="vigilar esta máquina")
    p.add_argument("--intervalo", type=float, default=3.0)
    p.add_argument("--umbral-entrantes", type=int, default=UMBRAL_ENTRANTES)
    p.add_argument("--baseline", default=str(AQUI / "net_baseline.json"))
    p.add_argument("--nueva-baseline", action="store_true")
    p.add_argument("--normales", default=str(AQUI / "net_normales.txt"))
    p.add_argument("--alert-secret")
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        bus = AlertBus(Path(args.alert_secret).read_text(encoding="utf-8").strip())

        bus.latir(f"netwatch {args.ssh or 'local'}")

    rem = Remoto(None if args.local else args.ssh, "netwatch")
    rem.preparar("no se ve qué proceso es dueño de cada conexión ni los contenedores")
    print(f"[*] netwatch vigilando {'esta máquina' if args.local else args.ssh} cada "
          f"{args.intervalo:g}s — solo observa, no bloquea nada")
    try:
        NetWatch(args, rem, bus).correr()
    except KeyboardInterrupt:
        print("\n[*] Detenido.")
    finally:
        rem.cerrar()


if __name__ == "__main__":
    main()
