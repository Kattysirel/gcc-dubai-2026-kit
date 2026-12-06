#!/usr/bin/env python3
"""
flagwatch — detector EN VIVO de flags nuestras que salen del vulnbox (item 3 del monitoreo).

Es la alarma más importante del juego: si una flag sale de uno de nuestros servicios hacia
alguien, ese servicio tiene un bug que ya están usando. flagwatch dice QUÉ servicio, guarda
la conversación completa (el exploit del rival, listo para estudiarlo) y arma un replay.py
para que Ataque lo pruebe contra los rivales.

Cómo funciona:
  1. Recibe el tráfico del vulnbox en vivo: por SSH (tcpdump allá, análisis acá — el vulnbox
     no guarda nada en disco), o de un pcap, o de stdin.
  2. Reensambla cada conexión TCP (una flag partida en dos paquetes se detecta igual) y sabe
     quién es el servidor (quien recibió el SYN).
  3. FLAG_OUT = flag en lo que RESPONDE nuestro servidor. FLAG_IN = flag en lo que le mandan
     (normalmente el checker guardándola) — se cuenta, no alerta.
  4. Al cerrar la conexión revisa también lo comprimido (gzip) y lo codificado (base64, hex),
     porque hay equipos que codifican las flags para esquivar estos filtros.
  5. Separa checker de ataque. El checker también lee flags (cada ronda), así que no basta
     con "salió una flag". Se usa la HUELLA del pedido (p.ej. "GET /note/#"):
       - huella conocida del checker (traffic/huellas_checker.txt)  -> normal, se cuenta
       - varias flags en UNA conexión                              -> 🚨 casi seguro ataque
       - huella nueva que saca flags                               -> 🟡 revisar (checker o exploit)
       - demasiadas salidas por minuto en un servicio              -> 🚨 alguien está farmeando
     Al marcar las huellas del checker en las primeras rondas, todo lo demás que saque flags
     es un ataque.

Solo observa: no bloquea, no filtra, no toca ninguna conexión (nada de firewall).

Uso:
    # en vivo desde el vulnbox (necesita tcpdump allá y sudo sin contraseña):
    python3 traffic/flagwatch.py --ssh usuario@ip-vulnbox --iface eth0 --alert-secret monitoring/secret.txt
    # analizar pcaps ya grabados (forense):
    python3 traffic/flagwatch.py --pcap traffic/captures/*.pcap
    # cualquier fuente que dé pcap por stdin:
    tcpdump -i eth0 -U -w - 'tcp and not port 22' | python3 traffic/flagwatch.py --stdin

El formato de flag por defecto es el de ForcAD ([A-Z0-9]{31}=). Cambiarlo con --regex en
cuanto el jurado publique el formato real.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import json
import re
import shlex
import signal
import struct
import subprocess
import sys
import time
import zlib
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
REGEX_POR_DEFECTO = r"[A-Z0-9]{31}="  # ForcAD; ajustar al formato oficial
MAX_BUFFER = 512 * 1024      # bytes guardados por dirección y conexión
SOLAPE = 256                 # para no perder una flag partida entre dos paquetes
INACTIVIDAD = 30             # s sin paquetes = conexión terminada
VENTANA_FARMEO = 60          # s
UMBRAL_FARMEO = 6            # salidas de flag por servicio en la ventana -> alerta (--umbral-farmeo)

# ======================================================================================
# Lectura de pcap (formato clásico; tcpdump -w lo escribe así)
# ======================================================================================
class LectorPcap:
    def __init__(self, flujo, espejo=None):
        self.f = flujo
        self.espejo = espejo  # Rotador que guarda una copia en disco
        cabecera = self._leer(24)
        magia = cabecera[:4]
        if magia in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            self.e = "<"
        elif magia in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            self.e = ">"
        else:
            raise ValueError("no es un pcap clásico (¿pcapng? usar tcpdump -w, no dumpcap)")
        self.nano = magia in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        self.linktype = struct.unpack(self.e + "I", cabecera[20:24])[0]
        if self.espejo:
            self.espejo.cabecera(cabecera)

    def _leer(self, n: int) -> bytes:
        datos = b""
        while len(datos) < n:
            trozo = self.f.read(n - len(datos))
            if not trozo:
                raise EOFError
            datos += trozo
        return datos

    def __iter__(self):
        while True:
            try:
                cab = self._leer(16)
                seg, frac, incl, _ = struct.unpack(self.e + "IIII", cab)
                datos = self._leer(incl)
            except EOFError:
                return
            if self.espejo:
                self.espejo.registro(cab + datos)
            yield seg + frac / (1e9 if self.nano else 1e6), datos


class Rotador:
    """Guarda en la laptop una copia del tráfico en pcaps de N minutos (el vulnbox no guarda nada)."""

    def __init__(self, carpeta: Path, minutos: int):
        self.carpeta = carpeta
        self.segundos = minutos * 60
        self.cab = b""
        self.archivo = None
        self.desde = 0.0
        self.ultimo_flush = 0.0
        carpeta.mkdir(parents=True, exist_ok=True)

    def cabecera(self, cab: bytes):
        self.cab = cab

    def bajar(self):
        if self.archivo:
            self.archivo.flush()

    def registro(self, datos: bytes):
        ahora = time.time()
        if self.archivo is None or ahora - self.desde >= self.segundos:
            if self.archivo:
                self.archivo.close()
            ruta = self.carpeta / time.strftime("cap_%Y%m%d_%H%M%S.pcap")
            self.archivo = open(ruta, "wb")
            self.archivo.write(self.cab)
            self.desde = ahora
        self.archivo.write(datos)
        # bajar a disco cada segundo: si el programa se cierra de golpe no se pierde la
        # captura, y el archivo actual se puede abrir en Wireshark mientras se graba
        if ahora - self.ultimo_flush >= 1:
            self.archivo.flush()
            self.ultimo_flush = ahora


# ======================================================================================
# Decodificación de paquetes: Ethernet / Linux cooked / IP crudo -> IPv4/IPv6 -> TCP
# ======================================================================================
def decodificar(linktype: int, d: bytes):
    """Devuelve (ip_origen, ip_destino, p_origen, p_destino, flags_tcp, seq, payload) o None."""
    try:
        if linktype == 1:  # Ethernet
            tipo, i = struct.unpack("!H", d[12:14])[0], 14
            while tipo in (0x8100, 0x88A8):  # VLAN
                tipo, i = struct.unpack("!H", d[i + 2:i + 4])[0], i + 4
        elif linktype == 113:  # Linux cooked (tcpdump -i any)
            tipo, i = struct.unpack("!H", d[14:16])[0], 16
        elif linktype == 276:  # Linux cooked v2
            tipo, i = struct.unpack("!H", d[0:2])[0], 20
        elif linktype in (101, 12, 228, 229):  # IP crudo (p.ej. interfaz tun de la VPN)
            tipo = 0x0800 if d[0] >> 4 == 4 else 0x86DD
            i = 0
        elif linktype == 0:  # loopback BSD
            tipo = 0x0800 if d[4] >> 4 == 4 else 0x86DD
            i = 4
        else:
            return None
        if tipo == 0x0800:
            ihl = (d[i] & 0x0F) * 4
            if d[i + 9] != 6:
                return None
            largo_total = struct.unpack("!H", d[i + 2:i + 4])[0]
            src = ".".join(str(b) for b in d[i + 12:i + 16])
            dst = ".".join(str(b) for b in d[i + 16:i + 20])
            fin_ip = i + largo_total
            i += ihl
        elif tipo == 0x86DD:
            if d[i + 6] != 6:  # sin soporte de cabeceras de extensión: raro en CTF
                return None
            largo = struct.unpack("!H", d[i + 4:i + 6])[0]
            src = _ipv6(d[i + 8:i + 24])
            dst = _ipv6(d[i + 24:i + 40])
            fin_ip = i + 40 + largo
            i += 40
        else:
            return None
        sport, dport, seq = struct.unpack("!HHI", d[i:i + 8])
        off = (d[i + 12] >> 4) * 4
        flags = d[i + 13]
        return src, dst, sport, dport, flags, seq, d[i + off:fin_ip]
    except (IndexError, struct.error):
        return None


def _ipv6(b: bytes) -> str:
    return ":".join(f"{b[j] << 8 | b[j + 1]:x}" for j in range(0, 16, 2))


SYN, FIN, RST, ACK = 0x02, 0x01, 0x04, 0x10


# ======================================================================================
# Reensamblado de conexiones
# ======================================================================================
@dataclass
class Direccion:
    sig_seq: int | None = None
    datos: bytearray = field(default_factory=bytearray)
    revisado: int = 0
    cortado: bool = False


@dataclass
class Conexion:
    cliente: tuple[str, int]
    servidor: tuple[str, int]
    inicio: float
    ultimo: float
    c2s: Direccion = field(default_factory=Direccion)
    s2c: Direccion = field(default_factory=Direccion)
    trozos: list = field(default_factory=list)  # [(direccion, bytes)] en orden, para la evidencia
    trozos_bytes: int = 0
    flags_out: list = field(default_factory=list)
    flags_in: set = field(default_factory=set)
    canarios: set = field(default_factory=set)
    alertada: bool = False
    fines: int = 0

    def agregar(self, d: Direccion, nombre: str, seq: int, carga: bytes):
        if d.sig_seq is not None:
            if seq + len(carga) <= d.sig_seq:
                return b""  # retransmisión completa
            if seq < d.sig_seq:
                carga = carga[d.sig_seq - seq:]  # solapamiento: quedarse con lo nuevo
                seq = d.sig_seq
        d.sig_seq = seq + len(carga)
        if len(d.datos) + len(carga) > MAX_BUFFER:
            d.cortado = True
            carga = carga[:max(0, MAX_BUFFER - len(d.datos))]
        d.datos += carga
        if carga and self.trozos_bytes < 2 * MAX_BUFFER:
            if self.trozos and self.trozos[-1][0] == nombre:
                self.trozos[-1] = (nombre, self.trozos[-1][1] + carga)
            else:
                self.trozos.append((nombre, carga))
            self.trozos_bytes += len(carga)
        return carga


# ======================================================================================
# Huellas: para separar el checker de los exploits
# ======================================================================================
METODOS_HTTP = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")


def huella(puerto: int, datos_cliente: bytes) -> str:
    """Resumen del PEDIDO, con los valores variables reemplazados por #."""
    inicio = bytes(datos_cliente[:400])
    if inicio.startswith(METODOS_HTTP):
        primera = inicio.split(b"\r\n", 1)[0].decode("latin-1")
        partes = primera.split(" ")
        ruta = partes[1] if len(partes) > 1 else ""
        ruta, _, consulta = ruta.partition("?")
        claves = sorted(k.split("=", 1)[0] for k in consulta.split("&") if k)
        ruta = re.sub(r"[0-9a-fA-F]{8,}|\d+", "#", ruta)
        texto = f"{partes[0]} {ruta}" + (f"?{'&'.join(claves)}" if claves else "")
    else:
        primera = inicio.split(b"\n", 1)[0][:80].decode("latin-1")
        texto = re.sub(r"[A-Za-z0-9+/=_-]{12,}", "#", primera)
        texto = re.sub(r"\d+", "#", texto)
        texto = "".join(c if c.isprintable() else "." for c in texto).strip() or "(binario)"
    return f"{puerto} {texto}"


# ======================================================================================
# El detector
# ======================================================================================
class FlagWatch:
    def __init__(self, args, bus=None):
        self.re = re.compile(args.regex.encode())
        self.re_txt = re.compile(args.regex)
        self.bus = bus
        self.color = sys.stdout.isatty()
        self.conexiones: dict[tuple, Conexion] = {}
        self.puertos_servicio: set[int] = set(args.puertos or [])
        self.nombres: dict[int, str] = {}
        self.ruta_huellas = Path(args.huellas)
        self.huellas_checker: set[str] = set()
        self.huellas_vistas: dict[str, int] = defaultdict(int)
        self.huellas_leidas = 0.0
        self.salidas_recientes: dict[int, deque] = defaultdict(deque)
        self.farmeo_alertado: dict[int, float] = {}
        self.evidencia = Path(args.evidencia)
        # Índice central de ataques capturados: un exploit DISTINTO (por huella) = una entrada,
        # para que Ataque lea una lista limpia y no una carpeta por ronda. Ver _registrar_ataque.
        self.ataques_dir = Path(args.ataques)
        self.indice: dict[str, dict] = {}
        self._cargar_indice()
        self.ultima_limpieza = 0.0
        self.stats = defaultdict(int)
        self.umbral_farmeo = args.umbral_farmeo
        self.ruta_trampas = Path(args.trampas)
        self.trampas: dict[bytes, str] = {}
        self.trampas_leidas = float("-inf")
        self._leer_services(Path(args.services))
        self._recargar_trampas(time.time())

    # ---------- configuración ----------
    def _leer_services(self, ruta: Path):
        if not ruta.exists():
            return
        texto = ruta.read_text(encoding="utf-8", errors="replace")
        nombre = None
        for linea in texto.splitlines():
            m = re.match(r"\s*-\s*name:\s*['\"]?([^'\"]+)", linea)
            if m:
                nombre = m.group(1).strip()
            m = re.match(r"\s*port:\s*(\d+)", linea) or re.search(r"url:\s*['\"]?\w+://[^/:\s]+:(\d+)", linea)
            if m and nombre:
                self.puertos_servicio.add(int(m.group(1)))
                self.nombres[int(m.group(1))] = nombre

    def _recargar_huellas(self, ahora: float):
        if ahora - self.huellas_leidas < 10:
            return
        self.huellas_leidas = ahora
        if self.ruta_huellas.exists():
            self.huellas_checker = {l.strip() for l in self.ruta_huellas.read_text(
                encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")}

    def _recargar_trampas(self, ahora: float):
        """Valores únicos de monitoring/trampas.py (canarios y señuelos)."""
        if ahora - self.trampas_leidas < 30:
            return
        self.trampas_leidas = ahora
        try:
            datos = json.loads(self.ruta_trampas.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        nuevas = {}
        for t in datos.get("trampas", []):
            desc = t.get("ruta") or t.get("donde") or "?"
            for campo in ("valor", "usuario", "clave"):
                if t.get(campo):
                    nuevas[t[campo].encode()] = f"{campo} de la trampa «{desc}»"
        self.trampas = nuevas

    def _buscar_trampas(self, con: Conexion, d: Direccion, salida: bool, ts: float, desde: int):
        self._recargar_trampas(time.time())
        for valor, desc in self.trampas.items():
            if valor in con.canarios or d.datos.find(valor, max(0, desde - len(valor))) < 0:
                continue
            con.canarios.add(valor)
            con.alertada = True
            svc = self.servicio(con.servidor[1])
            if salida:
                self.alertar("ROJO", f"{svc}: SALIÓ un valor TRAMPA ({desc}) hacia "
                                     f"{con.cliente[0]} — alguien está vaciando/explotando este servicio. "
                                     "Sin dudas: nadie legítimo lee la trampa",
                             [f"valor: {valor.decode()}"], ts=ts)
            else:
                self.alertar("ROJO", f"{svc}: {con.cliente[0]} MANDÓ un valor TRAMPA ({desc}) — está usando "
                                     "algo que robó de un señuelo (credencial o token)",
                             [f"valor: {valor.decode()}"], ts=ts)

    def servicio(self, puerto: int) -> str:
        return self.nombres.get(puerto, f"puerto {puerto}")

    # ---------- salida ----------
    def alertar(self, nivel: str, msg: str, extra: list[str] = (), ts: float | None = None):
        icono = {"ROJO": "🚨", "AMARILLO": "🟡", "INFO": "·"}[nivel]
        hora = time.strftime("%H:%M:%S", time.localtime(ts if ts is not None else time.time()))
        linea = f"{hora} {icono} {msg}"
        if self.color and nivel != "INFO":
            linea = ("\033[1;31m" if nivel == "ROJO" else "\033[1;33m") + linea + "\033[0m"
        print(linea)
        for e in extra:
            print(f"           {e}")
        if self.bus and nivel != "INFO":
            try:
                self.bus.send(f"{icono} FLAGWATCH {msg}"[:400])
            except OSError:
                pass

    # ---------- procesamiento ----------
    def paquete(self, ts: float, pkt):
        src, dst, sport, dport, flags, seq, carga = pkt
        a, b = (src, sport), (dst, dport)
        clave = (a, b) if a < b else (b, a)
        con = self.conexiones.get(clave)
        if con is None:
            if flags & RST:
                return
            if flags & SYN and not flags & ACK:
                cliente, servidor = a, b
            elif flags & SYN and flags & ACK:
                cliente, servidor = b, a
            elif sport in self.puertos_servicio and dport not in self.puertos_servicio:
                cliente, servidor = b, a
            elif dport in self.puertos_servicio:
                cliente, servidor = a, b
            else:  # empezamos a mitad de conexión y no sabemos: el puerto menor es el servidor
                cliente, servidor = (a, b) if sport > dport else (b, a)
            con = Conexion(cliente, servidor, ts, ts)
            self.conexiones[clave] = con
            self.stats["conexiones"] += 1
        con.ultimo = ts
        if carga:
            if a == con.servidor:
                nuevo = con.agregar(con.s2c, "S", seq, carga)
                if nuevo:
                    self._buscar(con, con.s2c, salida=True, ts=ts)
            else:
                nuevo = con.agregar(con.c2s, "C", seq, carga)
                if nuevo:
                    self._buscar(con, con.c2s, salida=False, ts=ts)
        if flags & (FIN | RST):
            con.fines += 1 if flags & FIN else 2
            if con.fines >= 2:
                self.cerrar(clave)
        if ts - self.ultima_limpieza > 5:
            self.ultima_limpieza = ts
            for k in [k for k, c in self.conexiones.items() if ts - c.ultimo > INACTIVIDAD]:
                self.cerrar(k)

    def _buscar(self, con: Conexion, d: Direccion, salida: bool, ts: float):
        desde = max(0, d.revisado - SOLAPE)
        if self.trampas:
            self._buscar_trampas(con, d, salida, ts, desde)
        for m in self.re.finditer(d.datos, desde):
            flag = m.group().decode("latin-1")
            if salida:
                if flag not in con.flags_out:
                    con.flags_out.append(flag)
                    self._flag_salio(con, ts, origen="texto plano")
            else:
                if flag not in con.flags_in:
                    con.flags_in.add(flag)
                    self.stats["flags_in"] += 1
        d.revisado = len(d.datos)

    def _flag_salio(self, con: Conexion, ts: float, origen: str):
        self._recargar_huellas(time.time())
        puerto = con.servidor[1]
        svc = self.servicio(puerto)
        h = huella(puerto, bytes(con.c2s.datos))
        self.stats["flags_out"] += 1
        quien = f"{con.cliente[0]}:{con.cliente[1]} ← {con.servidor[0]}:{puerto}"
        # huella conocida del checker -> normal (no cuenta para farmeo)
        if h in self.huellas_checker and len(con.flags_out) == 1:
            self.stats["checker"] += 1
            return
        # farmeo: muchas salidas que NO son del checker en poco tiempo en el mismo servicio
        cola = self.salidas_recientes[puerto]
        cola.append(ts)
        while cola and ts - cola[0] > VENTANA_FARMEO:
            cola.popleft()
        if len(cola) >= self.umbral_farmeo and ts - self.farmeo_alertado.get(puerto, 0) > VENTANA_FARMEO:
            self.farmeo_alertado[puerto] = ts
            self.alertar("ROJO", f"{svc}: {len(cola)} flags salieron en {VENTANA_FARMEO}s (sin contar "
                                 "las del checker) — alguien está farmeando este servicio",
                         [f"última: {quien}"], ts)
        # 2) varias flags en la misma conexión
        if len(con.flags_out) == 2:
            con.alertada = True
            self.alertar("ROJO", f"{svc}: VARIAS flags en UNA conexión ({origen}) — casi seguro un "
                                 "exploit", [quien, f"huella: {h}"], ts)
            return
        if len(con.flags_out) > 2:
            return
        # 4) flag escondida en base64/hex: el checker no hace eso
        self.huellas_vistas[h] += 1
        if origen in ("base64", "hex"):
            con.alertada = True
            self.alertar("ROJO", f"{svc}: flag CODIFICADA en {origen} salió — exploit que intenta "
                                 "esconderse de los filtros", [quien, f"huella: {h}"], ts)
        # 5) huella nueva que saca flags
        elif self.huellas_vistas[h] == 1:
            con.alertada = True
            self.alertar("AMARILLO", f"{svc}: salió una flag con un pedido NUEVO ({origen}) — "
                                     "¿checker o exploit?",
                         [quien, f"huella: {h}",
                          "si es el checker, marcarla:  echo "
                          f"{shlex.quote(h)} >> {self.ruta_huellas}"], ts)
        else:
            self.alertar("INFO", f"{svc}: flag salió otra vez con la huella {h!r} "
                                 f"(vez {self.huellas_vistas[h]}, sin marcar como checker)", ts=ts)

    def cerrar(self, clave):
        con = self.conexiones.pop(clave, None)
        if con is None:
            return
        # Revisión profunda: gzip / base64 / hex en la respuesta
        ya = set(con.flags_out)
        for origen, texto in self._decodificados(bytes(con.s2c.datos)):
            for flag in self.re_txt.findall(texto):
                if flag not in ya:
                    ya.add(flag)
                    con.flags_out.append(flag)
                    self._flag_salio(con, con.ultimo, origen=origen)
        # trampas dentro de respuestas comprimidas/codificadas
        for origen, texto in self._decodificados(bytes(con.s2c.datos)):
            for valor, desc in self.trampas.items():
                if valor not in con.canarios and valor.decode() in texto:
                    con.canarios.add(valor)
                    con.alertada = True
                    self.alertar("ROJO", f"{self.servicio(con.servidor[1])}: SALIÓ un valor TRAMPA ({desc}, "
                                         f"{origen}) hacia {con.cliente[0]} — alguien está vaciando este servicio",
                                 [f"valor: {valor.decode()}"], ts=con.ultimo)
        if con.canarios or (con.flags_out and (con.alertada or len(con.flags_out) > 1)):
            self._guardar_evidencia(con)

    def _decodificados(self, datos: bytes):
        # gzip/deflate de respuestas HTTP
        for m in re.finditer(rb"\r\n\r\n", datos):
            cuerpo = datos[m.end():]
            for intento in (lambda c: gzip.decompress(c),
                            lambda c: zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(c),
                            lambda c: zlib.decompress(c)):
                try:
                    yield "gzip", intento(cuerpo).decode("latin-1")
                    break
                except Exception:  # noqa: BLE001
                    continue
        texto = datos.decode("latin-1")
        for m in re.finditer(r"[A-Za-z0-9+/_-]{24,}={0,2}", texto):
            bloque = m.group()
            try:
                yield "base64", base64.b64decode(bloque + "=" * (-len(bloque) % 4),
                                                 altchars=b"-_" if "-" in bloque or "_" in bloque else None
                                                 ).decode("latin-1")
            except (binascii.Error, ValueError):
                pass
        for m in re.finditer(r"(?:[0-9a-fA-F]{2}){24,}", texto):
            try:
                yield "hex", bytes.fromhex(m.group()).decode("latin-1")
            except ValueError:
                pass

    def _cargar_indice(self):
        ruta = self.ataques_dir / "indice.json"
        try:
            self.indice = {a["huella"]: a for a in json.loads(ruta.read_text(encoding="utf-8"))}
        except (OSError, ValueError, KeyError, TypeError):
            self.indice = {}

    def _registrar_ataque(self, con: Conexion, h: str, carpeta: Path | None) -> bool:
        """Mantiene el índice central deduplicado por huella. Devuelve True si esta huella es
        NUEVA (y por tanto conviene volcar la conversación completa)."""
        ahora = con.ultimo
        rec = self.indice.get(h)
        nueva = rec is None
        if nueva:
            rec = {"huella": h, "servicio": self.servicio(con.servidor[1]), "puerto": con.servidor[1],
                   "veces": 0, "primera": ahora, "ultima": ahora, "ips": [], "flags_total": 0,
                   "trampa": False, "ejemplo": None, "replay": None}
            self.indice[h] = rec
        rec["veces"] += 1
        rec["ultima"] = ahora
        rec["flags_total"] += len(con.flags_out)
        rec["trampa"] = rec["trampa"] or bool(con.canarios)
        if con.cliente[0] not in rec["ips"]:
            rec["ips"].append(con.cliente[0])
        if carpeta is not None and rec["ejemplo"] is None:  # guardamos la 1ª captura como ejemplo
            rec["ejemplo"] = str(carpeta / "conversacion.txt")
            rec["replay"] = str(carpeta / "replay.py")
        self._escribir_indice()
        return nueva

    def _escribir_indice(self):
        self.ataques_dir.mkdir(parents=True, exist_ok=True)
        orden = sorted(self.indice.values(), key=lambda r: (-r["veces"], r["huella"]))
        (self.ataques_dir / "indice.json").write_text(
            json.dumps(orden, indent=1, ensure_ascii=False), encoding="utf-8")
        md = ["# Ataques capturados contra nuestro vulnbox",
              "", "Un exploit distinto (por huella) = una fila. Cada `replay.py` reenvía la petición "
              "del atacante al host que se le pase: `python3 replay.py IP_RIVAL PUERTO`.",
              "Para Ataque: estos exploits ya funcionaron contra nosotros y sirven contra los 19 rivales.",
              "", "| Veces | Servicio | Huella | Flags | Trampa | IPs atacantes | replay |",
              "|---|---|---|---|---|---|---|"]
        for r in orden:
            md.append(f"| {r['veces']} | {r['servicio']} | `{r['huella']}` | {r['flags_total']} | "
                      f"{'sí' if r['trampa'] else '-'} | {', '.join(r['ips'][:6])} | "
                      f"{r['replay'] or '(sin ejemplo)'} |")
        (self.ataques_dir / "INDICE.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    def _guardar_evidencia(self, con: Conexion):
        puerto = con.servidor[1]
        h = huella(puerto, bytes(con.c2s.datos))
        # Dedup: solo volcamos la conversación completa la PRIMERA vez que vemos esta huella
        # (o si salió un valor trampa: cada exfil es evidencia aparte). Las repeticiones solo
        # suman en el índice, para no llenar el disco con una carpeta por ronda.
        volcar = h not in self.indice or bool(con.canarios)
        if not volcar:
            self._registrar_ataque(con, h, None)
            return
        carpeta = self.evidencia / (time.strftime("%Y%m%d_%H%M%S", time.localtime(con.inicio))
                                    + f"_{puerto}_{con.cliente[1]}")
        carpeta.mkdir(parents=True, exist_ok=True)
        lineas = [f"# {self.servicio(puerto)} — {con.cliente[0]}:{con.cliente[1]} -> "
                  f"{con.servidor[0]}:{puerto}",
                  f"# huella: {h}",
                  f"# flags que salieron: {', '.join(con.flags_out)}",
                  f"# valores trampa: {', '.join(v.decode() for v in con.canarios) or '-'}", ""]
        for quien, datos in con.trozos:
            lineas.append(">>> CLIENTE (lo que mandó el atacante)" if quien == "C"
                          else "<<< NUESTRO SERVIDOR (lo que respondió)")
            lineas.append(datos.decode("utf-8", "backslashreplace"))
            lineas.append("")
        (carpeta / "conversacion.txt").write_text("\n".join(lineas), encoding="utf-8")
        envios = [d for q, d in con.trozos if q == "C"]
        (carpeta / "replay.py").write_text(
            "#!/usr/bin/env python3\n"
            "# Reenvía EXACTAMENTE lo que mandó el cliente en esta conexión.\n"
            "# Sirve para (1) confirmar el bug contra NUESTRO servicio después de parchar y\n"
            "# (2) que Ataque lo adapte. Solo contra los servidores designados del juego.\n"
            "# Ojo: puede llevar IDs/credenciales de esa ronda; casi siempre hay que adaptarlo.\n"
            "import socket, sys, time\n"
            f"HOST = sys.argv[1] if len(sys.argv) > 1 else {con.servidor[0]!r}\n"
            f"PORT = int(sys.argv[2]) if len(sys.argv) > 2 else {puerto}\n"
            f"ENVIOS = {envios!r}\n"
            "s = socket.create_connection((HOST, PORT), timeout=5)\n"
            "for e in ENVIOS:\n"
            "    s.sendall(e)\n"
            "    time.sleep(0.3)\n"
            "s.settimeout(2)\n"
            "datos = b''\n"
            "try:\n"
            "    while True:\n"
            "        r = s.recv(65536)\n"
            "        if not r:\n"
            "            break\n"
            "        datos += r\n"
            "except socket.timeout:\n"
            "    pass\n"
            "print(datos.decode('utf-8', 'backslashreplace'))\n", encoding="utf-8")
        self._registrar_ataque(con, h, carpeta)
        print(f"           evidencia: {carpeta}/conversacion.txt  (y replay.py)")
        print(f"           índice para Ataque: {self.ataques_dir}/INDICE.md")

    def terminar(self):
        for k in list(self.conexiones):
            self.cerrar(k)
        s = self.stats
        print(f"\n[*] Conexiones: {s['conexiones']} · flags que entraron: {s['flags_in']} · "
              f"flags que salieron: {s['flags_out']} (de ellas por huellas del checker: {s['checker']})")


# ======================================================================================
def fuentes(args, avisar=print):
    """Genera (linktype, iterador de (ts, datos)) según de dónde venga el tráfico."""
    if args.pcap:
        for ruta in args.pcap:
            with open(ruta, "rb") as f:
                lector = LectorPcap(f)
                yield lector.linktype, iter(lector)
        return
    espejo = Rotador(Path(args.guardar), args.rotar_min) if args.guardar else None
    if args.stdin:
        lector = LectorPcap(sys.stdin.buffer, espejo)
        yield lector.linktype, iter(lector)
        return
    filtro = f"tcp and not port 22 {args.filtro}".strip()
    tcpdump = f"tcpdump -i {shlex.quote(args.iface)} -U -s 0 -w - {shlex.quote(filtro)}"
    if args.ssh:
        cmd = ["ssh", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
               "-o", "ConnectTimeout=10", "-o", "BatchMode=yes", args.ssh,
               f"sudo -n nice -n 10 {tcpdump}"]
    else:
        cmd = ["sh", "-c", tcpdump]
    print(f"[*] Capturando: {' '.join(cmd)}")
    primera = True
    while True:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)
        try:
            lector = LectorPcap(proc.stdout, espejo)
        except (EOFError, ValueError):
            proc.wait()
            if primera:
                sys.exit("[!] tcpdump no arrancó (¿existe en el vulnbox? ¿sudo sin contraseña? ¿--iface bien?)")
            time.sleep(5)  # sigue caído: reintentar sin repetir el aviso
            continue
        if not primera:
            avisar("✅ flagwatch volvió a capturar tráfico")
        primera = False
        try:
            yield lector.linktype, iter(lector)
        finally:
            if espejo:
                espejo.bajar()
        proc.terminate()
        proc.wait()
        # la captura se cortó (SSH caído, vulnbox reiniciado...): NO quedarse ciego en silencio
        avisar("⚠️  flagwatch dejó de recibir tráfico (se cortó la captura); reintentando cada 5s")
        time.sleep(5)


def main():
    p = argparse.ArgumentParser(description="Detector en vivo de flags que salen del vulnbox.")
    fuente = p.add_mutually_exclusive_group(required=True)
    fuente.add_argument("--ssh", help="usuario@ip-vulnbox: correr tcpdump allá y analizar acá")
    fuente.add_argument("--local", action="store_true", help="tcpdump en esta máquina")
    fuente.add_argument("--pcap", nargs="+", help="analizar pcaps grabados")
    fuente.add_argument("--stdin", action="store_true", help="leer pcap de stdin")
    p.add_argument("--iface", default="any", help="interfaz de la red de juego en el vulnbox")
    p.add_argument("--filtro", default="", help="filtro tcpdump extra, p.ej. 'and (port 8080 or port 2121)'")
    p.add_argument("--regex", default=REGEX_POR_DEFECTO, help="formato de flag")
    p.add_argument("--puertos", type=int, nargs="*", help="puertos de nuestros servicios")
    p.add_argument("--services", default=str(KIT / "monitoring" / "services.yaml"))
    p.add_argument("--huellas", default=str(KIT / "traffic" / "huellas_checker.txt"))
    p.add_argument("--trampas", default=str(KIT / "monitoring" / "trampas.json"),
                   help="valores de monitoring/trampas.py a reconocer")
    p.add_argument("--evidencia", default=str(KIT / "traffic" / "flagout"))
    p.add_argument("--ataques", default=str(KIT / "traffic" / "ataques_capturados"),
                   help="índice deduplicado de exploits capturados (para que Ataque los reuse)")
    p.add_argument("--guardar", default=str(KIT / "traffic" / "captures"),
                   help="carpeta para guardar copia del tráfico en vivo ('' = no guardar)")
    p.add_argument("--rotar-min", type=int, default=5)
    p.add_argument("--umbral-farmeo", type=int, default=UMBRAL_FARMEO,
                   help="flags que salen por minuto en un servicio para alertar de farmeo")
    p.add_argument("--alert-secret", help="secret.txt para avisar al equipo")
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    bus = None
    if args.alert_secret:
        sys.path.insert(0, str(KIT / "monitoring"))
        from alerts import AlertBus

        bus = AlertBus(Path(args.alert_secret).read_text(encoding="utf-8").strip())
        bus.latir(f"flagwatch {args.ssh or 'local'}")

    fw = FlagWatch(args, bus)
    # un `kill` (SIGTERM) se trata como Ctrl+C: así se guarda lo capturado y el resumen
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))

    def fw_avisar(msg: str):
        print(f"{time.strftime('%H:%M:%S')} {msg}")
        if bus:
            bus.send(msg[:200])
            if "dejó de recibir" in msg:
                bus.ciego("captura", "sin tráfico capturado")
            elif "volvió a capturar" in msg:
                bus.ve("captura")

    print(f"[*] flagwatch — formato de flag: {args.regex} · solo observa, no bloquea nada")
    if fw.puertos_servicio:
        print(f"[*] Puertos de servicios: {sorted(fw.puertos_servicio)}")
    try:
        for linktype, paquetes in fuentes(args, fw_avisar):
            for ts, datos in paquetes:
                pkt = decodificar(linktype, datos)
                if pkt:
                    fw.paquete(ts, pkt)
    except KeyboardInterrupt:
        pass
    finally:
        fw.terminar()


if __name__ == "__main__":
    main()
