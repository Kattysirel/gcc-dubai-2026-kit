#!/usr/bin/env python3
"""
selfscan — autoescaneo de NUESTRO propio vulnbox (fase 0 del monitoreo).

Responde: "¿qué ve y explota primero un rival?". Se corre entre las 11:00 y las 13:00 del día
de juego y de nuevo después de cada parche grande. Diseño completo en selfscan/DISENO.md.

Reglas que este script nunca rompe:
  - Solo lectura: no modifica archivos, usuarios, servicios ni contenedores.
  - Nada de firewall: no toca iptables/nftables/ufw ni filtra tráfico, y nunca lo recomienda.
  - No mata ni reinicia procesos (pueden ser del organizador).
  - Sin tráfico de red extra: todo se mira desde adentro del vulnbox (ss, docker ps).
  - "No pude revisarlo" nunca sale en verde: sale en gris con el motivo.

Uso:
    python3 selfscan/selfscan.py usuario@ip-vulnbox
    python3 selfscan/selfscan.py usuario@ip-vulnbox --puertos-servicios 8080 2121 5000
    python3 selfscan/selfscan.py --local            # si lo corren dentro del propio vulnbox

Los puertos de nuestros servicios se leen de monitoring/services.yaml si existe; si no, se
pueden pasar con --puertos-servicios. Sin esa info, todo puerto abierto sale en amarillo
para revisarlo a mano.

Solo usa Python estándar + el cliente ssh. No instala nada en el vulnbox.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from checks_binarios import check_bin  # noqa: E402
from checks_codigo import carpetas_codigo, check_cod  # noqa: E402
from checks_docker import CHECKS_DOC  # noqa: E402
from checks_sistema import CHECKS_CTA, CHECKS_PER, CHECKS_REC  # noqa: E402
from nucleo import (ANSI, ANSI_RESET, AMARILLO, GRIS, ICONO, KIT_DIR, ORDEN_NIVEL, ROJO,  # noqa: E402
                    VERDE, Ejecutor, Hallazgo)


# --------------------------------------------------------------------------------------
# Utilidades de red
# --------------------------------------------------------------------------------------
# Puertos que NUNCA deberían estar abiertos hacia la red: bases de datos, cachés, paneles y
# APIs de administración. Si un rival llega a uno de estos, suele ser lectura directa de flags.
PUERTOS_SENSIBLES = {
    21: "FTP", 23: "Telnet", 111: "rpcbind", 445: "SMB", 873: "rsync",
    1433: "MS SQL Server", 1521: "Oracle DB", 2375: "API de Docker SIN TLS (= root en el host)",
    2376: "API de Docker", 2379: "etcd", 3306: "MySQL/MariaDB", 3389: "RDP",
    4369: "Erlang epmd", 5432: "PostgreSQL", 5672: "RabbitMQ", 5900: "VNC",
    5984: "CouchDB", 6379: "Redis", 6443: "API de Kubernetes", 7474: "Neo4j",
    8086: "InfluxDB", 8500: "Consul", 9042: "Cassandra", 9200: "Elasticsearch",
    9300: "Elasticsearch (nodos)", 10250: "kubelet", 11211: "Memcached",
    15672: "panel de RabbitMQ", 27017: "MongoDB", 28017: "MongoDB (web)",
}
# Puertos de clientes del propio sistema que salen como "escuchando" en UDP y no son un riesgo.
PUERTOS_UDP_IGNORAR = {68, 546, 5353}  # DHCP cliente, DHCPv6 cliente, mDNS

# Cómo dejar cada BD escuchando solo en localhost — es CONFIGURACIÓN del servicio, no firewall.
COMO_CERRAR_BD = {
    3306: "MySQL/MariaDB: `bind-address = 127.0.0.1` en my.cnf",
    5432: "PostgreSQL: `listen_addresses = 'localhost'` en postgresql.conf",
    6379: "Redis: `bind 127.0.0.1` y `protected-mode yes` en redis.conf (y poner `requirepass`)",
    27017: "MongoDB: `bindIp: 127.0.0.1` en mongod.conf",
    11211: "Memcached: opción `-l 127.0.0.1`",
    9200: "Elasticsearch: `network.host: 127.0.0.1` en elasticsearch.yml",
}


def separar_host_puerto(direccion: str) -> tuple[str, int | None]:
    """'0.0.0.0:22' / '[::]:80' / '*:53' / '127.0.0.53%lo:53' -> (host, puerto)."""
    host, _, puerto = direccion.rpartition(":")
    host = host.split("%", 1)[0].strip("[]")
    try:
        return host, int(puerto)
    except ValueError:
        return host, None


def es_loopback(host: str) -> bool:
    return host.startswith("127.") or host in ("::1", "localhost")


def es_todas_las_interfaces(host: str) -> bool:
    return host in ("0.0.0.0", "*", "::", "")


def leer_puertos_de_services_yaml(ruta: Path) -> set[int]:
    """Saca los puertos de monitoring/services.yaml sin depender de PyYAML."""
    puertos: set[int] = set()
    if not ruta.exists():
        return puertos
    texto = ruta.read_text(encoding="utf-8", errors="replace")
    for m in re.finditer(r"^\s*port:\s*(\d+)", texto, re.MULTILINE):
        puertos.add(int(m.group(1)))
    for m in re.finditer(r"url:\s*[\"']?\w+://[^/:\s\"']+:(\d+)", texto):
        puertos.add(int(m.group(1)))
    return puertos


# --------------------------------------------------------------------------------------
# Grupo RED — qué está expuesto
# --------------------------------------------------------------------------------------
@dataclass
class Escucha:
    proto: str
    host: str
    puerto: int
    proceso: str
    linea: str


def obtener_escuchas(ej: Ejecutor) -> tuple[list[Escucha] | None, str]:
    if not hasattr(ej, "_escuchas"):
        ej._escuchas = _obtener_escuchas(ej)
    return ej._escuchas


def _obtener_escuchas(ej: Ejecutor) -> tuple[list[Escucha] | None, str]:
    rc, out, err = ej.correr("red_escuchando", "ss -H -tulpn")
    if rc != 0:
        rc, out, err = ej.correr("red_escuchando_netstat", "netstat -tulpn")
        if rc != 0:
            return None, (err or "ni `ss` ni `netstat` funcionaron").strip()
        return _parsear_netstat(out), ""
    escuchas = []
    for linea in out.splitlines():
        partes = linea.split()
        if len(partes) < 5:
            continue
        proto = partes[0]
        host, puerto = separar_host_puerto(partes[4])
        if puerto is None:
            continue
        proceso = " ".join(partes[6:]) if len(partes) > 6 else ""
        escuchas.append(Escucha(proto, host, puerto, _nombre_proceso(proceso), linea.strip()))
    return escuchas, ""


def _parsear_netstat(out: str) -> list[Escucha]:
    escuchas = []
    for linea in out.splitlines():
        partes = linea.split()
        if not partes or not partes[0].startswith(("tcp", "udp")) or len(partes) < 4:
            continue
        proto = "udp" if partes[0].startswith("udp") else "tcp"
        if proto == "tcp" and "LISTEN" not in linea:
            continue
        host, puerto = separar_host_puerto(partes[3])
        if puerto is None:
            continue
        escuchas.append(Escucha(proto, host, puerto, _nombre_proceso(partes[-1]), linea.strip()))
    return escuchas


def _nombre_proceso(texto: str) -> str:
    m = re.search(r'\(\("([^"]+)",pid=(\d+)', texto)
    if m:
        return f"{m.group(1)} (pid {m.group(2)})"
    m = re.search(r"(\d+)/(\S+)", texto)  # formato netstat: 1234/nombre
    if m:
        return f"{m.group(2)} (pid {m.group(1)})"
    return "?"


def check_red_01(ej: Ejecutor, puertos_servicios: set[int]) -> list[Hallazgo]:
    """RED-01: qué puertos escuchan hacia la red, y si alguno es una BD/caché/panel."""
    escuchas, error = obtener_escuchas(ej)
    if escuchas is None:
        return [Hallazgo("RED-01", GRIS, "No se pudieron listar los puertos abiertos",
                         detalle=error, como_verlo="ss -tulpn")]

    hallazgos: list[Hallazgo] = []
    expuestas = [e for e in escuchas if not es_loopback(e.host)
                 and not (e.proto == "udp" and e.puerto in PUERTOS_UDP_IGNORAR)
                 and not e.host.startswith("fe80")]
    locales = [e for e in escuchas if es_loopback(e.host)]

    sensibles = [e for e in expuestas if e.puerto in PUERTOS_SENSIBLES]
    for e in sensibles:
        nombre = PUERTOS_SENSIBLES[e.puerto]
        donde = "todas las interfaces" if es_todas_las_interfaces(e.host) else e.host
        if "docker-proxy" in e.proceso:
            donde += ", lo abre Docker: ver RED-02"
        arreglo = COMO_CERRAR_BD.get(e.puerto, "configurar el servicio para escuchar solo en 127.0.0.1")
        hallazgos.append(Hallazgo(
            "RED-01", ROJO,
            f"{nombre} expuesto a la red en {e.proto}/{e.puerto} ({donde})",
            detalle=("Cualquier equipo rival puede conectarse directo a este puerto. Si es una "
                     "base de datos o caché, suele bastar para leer o borrar nuestras flags."),
            evidencia=[e.linea, f"proceso: {e.proceso}"],
            como_verlo=f"ss -tulpn | grep ':{e.puerto} '",
            que_hacer=(f"Parchar la configuración para que escuche solo en localhost — {arreglo}. "
                       "Si es un contenedor, quitar o cambiar a `127.0.0.1:PUERTO:PUERTO` su "
                       "`ports:` en el docker-compose. Antes, confirmar que ningún servicio de otro "
                       "contenedor lo usa por esa IP, y después verificar el SLA en la ronda "
                       "siguiente. No usar firewall."),
        ))

    if puertos_servicios:
        raros = [e for e in expuestas if e.puerto not in PUERTOS_SENSIBLES
                 and e.puerto not in puertos_servicios and e.puerto != 22]
        nivel_raros, motivo = AMARILLO, "no es uno de los puertos de nuestros servicios"
    else:
        raros = [e for e in expuestas if e.puerto not in PUERTOS_SENSIBLES and e.puerto != 22]
        nivel_raros = AMARILLO
        motivo = ("no hay monitoring/services.yaml ni --puertos-servicios, así que no sé cuáles "
                  "son los servicios del juego")
    for e in raros:
        hallazgos.append(Hallazgo(
            "RED-01", nivel_raros,
            f"Puerto {e.proto}/{e.puerto} abierto a la red — {e.proceso}",
            detalle=(f"Revisar a mano: {motivo}. Un puerto que nadie esperaba puede ser un panel "
                     "de debug, un servicio olvidado o una puerta trasera (bind shell)."),
            evidencia=[e.linea],
            como_verlo=f"ss -tulpn | grep ':{e.puerto} '",
            que_hacer=("Identificar qué programa es. Si es de un servicio del juego, agregarlo a "
                       "services.yaml. Si no debería estar, avisar a Defensa antes de tocar nada: "
                       "puede ser del organizador o puede ser evidencia de una intrusión."),
        ))

    ok = [e for e in expuestas if e not in sensibles and e not in raros]
    if ok:
        hallazgos.append(Hallazgo(
            "RED-01", VERDE,
            f"{len(ok)} puerto(s) esperados abiertos a la red (servicios del juego y SSH)",
            evidencia=[f"{e.proto}/{e.puerto} — {e.proceso}" for e in ok],
        ))
    if locales:
        hallazgos.append(Hallazgo(
            "RED-01", VERDE,
            f"{len(locales)} puerto(s) solo locales (127.0.0.1): no alcanzables por rivales",
            evidencia=[f"{e.proto} {e.host}:{e.puerto} — {e.proceso}" for e in locales],
        ))
    if not ej.tiene_root and any(e.proceso == "?" for e in escuchas):
        hallazgos.append(Hallazgo(
            "RED-01", GRIS, "Sin root: no se ve qué programa abrió cada puerto",
            detalle="Los puertos sí son correctos; solo falta el nombre del proceso dueño.",
            que_hacer="Correr con un usuario que tenga `sudo` sin contraseña para ver los dueños.",
        ))
    return hallazgos


def check_red_02(ej: Ejecutor, puertos_servicios: set[int]) -> list[Hallazgo]:
    """RED-02: puertos que Docker publica. Docker publica por su cuenta (se salta ufw)."""
    rc, out, err = ej.correr("red_docker_ps",
                             "docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}'")
    if rc != 0:
        texto = (err or out).lower()
        if "not found" in texto or "no such file" in texto:
            return [Hallazgo("RED-02", GRIS, "Docker no está instalado en el objetivo",
                             detalle="Si los servicios no usan Docker, este check no aplica.")]
        return [Hallazgo("RED-02", GRIS, "No se pudo consultar Docker",
                         detalle=(err or out).strip()[:300],
                         que_hacer="Usar un usuario con sudo sin contraseña o del grupo docker.")]

    # Agrupar por (contenedor, puerto del host): IPv4 e IPv6 del mismo puerto son UN hallazgo.
    publicados: dict[tuple[str, int], dict] = {}
    for linea in out.splitlines():
        partes = linea.split("\t")
        if len(partes) < 3:
            continue
        nombre, imagen, puertos = partes[0], partes[1], partes[2]
        for entrada in [p.strip() for p in puertos.split(",") if "->" in p]:
            origen, _, destino = entrada.partition("->")
            host, puerto_host = separar_host_puerto(origen)
            m = re.match(r"\d+", destino)
            if puerto_host is None or not m:
                continue
            clave = (nombre, puerto_host)
            info = publicados.setdefault(clave, {"imagen": imagen, "cont": int(m.group()),
                                                 "entradas": [], "local": True})
            info["entradas"].append(entrada)
            if not es_loopback(host):
                info["local"] = False

    hallazgos: list[Hallazgo] = []
    verdes: list[str] = []
    for (nombre, puerto_host), info in sorted(publicados.items()):
        puerto_cont = info["cont"]
        desc = f"{nombre} ({info['imagen']}): {', '.join(info['entradas'])}"
        if info["local"]:
            verdes.append(f"{desc} — solo local")
            continue
        sensible = PUERTOS_SENSIBLES.get(puerto_cont) or PUERTOS_SENSIBLES.get(puerto_host)
        if sensible:
            hallazgos.append(Hallazgo(
                "RED-02", ROJO,
                f"Contenedor '{nombre}' publica {sensible} a la red en el puerto {puerto_host}",
                detalle=("Docker abre este puerto por su cuenta, aunque haya ufw. Cualquier "
                         "rival llega directo a la base de datos o servicio interno."),
                evidencia=[desc],
                como_verlo=f"docker port {nombre}",
                que_hacer=("En el docker-compose, quitar ese `ports:` si solo lo usan otros "
                           "contenedores (se hablan por la red interna de Docker), o cambiarlo "
                           f"a `127.0.0.1:{puerto_host}:{puerto_cont}`. Aplicarlo recrea el "
                           "contenedor: hacerlo con backup, en un momento acordado, y verificar "
                           "el SLA después. No usar firewall."),
            ))
        elif puertos_servicios and puerto_host in puertos_servicios:
            verdes.append(f"{desc} — servicio del juego")
        else:
            motivo = ("no es uno de los puertos de nuestros servicios" if puertos_servicios
                      else "no hay services.yaml ni --puertos-servicios para saber si es un servicio")
            hallazgos.append(Hallazgo(
                "RED-02", AMARILLO,
                f"Contenedor '{nombre}' publica el puerto {puerto_host} a la red",
                detalle=f"Revisar a mano: {motivo}.",
                evidencia=[desc],
                como_verlo=f"docker port {nombre}",
                que_hacer=("Confirmar que es un servicio del juego (y agregarlo a services.yaml). "
                           "Si es un panel o servicio interno, tratarlo como un rojo."),
            ))
    if verdes:
        hallazgos.append(Hallazgo(
            "RED-02", VERDE, f"{len(verdes)} puerto(s) de Docker esperados o solo locales",
            evidencia=verdes))
    if not publicados:
        hallazgos.append(Hallazgo("RED-02", VERDE, "Docker no publica ningún puerto"))
    return hallazgos


def check_red_03(ej: Ejecutor) -> list[Hallazgo]:
    """RED-03: conexiones salientes ya establecidas (antes del juego no debería haber)."""
    escuchas, _ = obtener_escuchas(ej)
    puertos_escucha = {e.puerto for e in (escuchas or []) if e.proto == "tcp"}
    rc, out, err = ej.correr("red_establecidas", "ss -H -tnp state established")
    if rc != 0:
        return [Hallazgo("RED-03", GRIS, "No se pudieron listar las conexiones establecidas",
                         detalle=(err or out).strip()[:300])]
    salientes = []
    for linea in out.splitlines():
        partes = linea.split()
        if len(partes) < 4:
            continue
        _, puerto_local = separar_host_puerto(partes[2])
        host_remoto, _ = separar_host_puerto(partes[3])
        if puerto_local in puertos_escucha or es_loopback(host_remoto):
            continue  # entrante a uno de nuestros puertos, o tráfico interno
        salientes.append(linea.strip())
    if not salientes:
        return [Hallazgo("RED-03", VERDE, "Ninguna conexión saliente desde el vulnbox")]
    return [Hallazgo(
        "RED-03", AMARILLO,
        f"{len(salientes)} conexión(es) salientes desde el vulnbox",
        detalle=("Un vulnbox recién entregado casi no debería conectarse hacia afuera. Una "
                 "conexión saliente a un puerto raro puede ser una reverse shell. Puede ser "
                 "normal (actualizaciones, DNS, el agente del organizador): revisar cada una."),
        evidencia=salientes,
        como_verlo="ss -tnp state established",
        que_hacer=("Identificar el proceso dueño de cada una. No matar nada: si parece una "
                   "intrusión, avisar a todo el equipo y guardar la evidencia primero."),
    )]


# --------------------------------------------------------------------------------------
# Salida: terminal, JSON y HTML
# --------------------------------------------------------------------------------------
def imprimir_terminal(hallazgos: list[Hallazgo], color: bool):
    for h in hallazgos:
        etiqueta = f"{ICONO[h.nivel]} {h.nivel:<8}"
        if color:
            etiqueta = f"{ANSI[h.nivel]}{etiqueta}{ANSI_RESET}"
        print(f"{etiqueta} {h.id}  {h.titulo}")
        if h.nivel in (ROJO, AMARILLO):
            for ev in h.evidencia[:5]:
                print(f"             │ {ev}")
            if len(h.evidencia) > 5:
                print(f"             │ … y {len(h.evidencia) - 5} más (ver reporte.html)")


def escribir_html(ruta: Path, hallazgos: list[Hallazgo], meta: dict):
    e = html.escape
    conteo = {n: sum(1 for h in hallazgos if h.nivel == n) for n in ORDEN_NIVEL}
    filas = []
    for h in hallazgos:
        evidencia = "".join(f"<code>{e(x)}</code>" for x in h.evidencia)
        filas.append(f"""
<div class="hallazgo {h.nivel.lower()}">
  <div class="cabeza"><span class="nivel">{ICONO[h.nivel]} {h.nivel}</span>
    <span class="id">{e(h.id)}</span> <b>{e(h.titulo)}</b></div>
  {f'<p>{e(h.detalle)}</p>' if h.detalle else ''}
  {f'<div class="evidencia">{evidencia}</div>' if evidencia else ''}
  {f'<p><b>Cómo verlo:</b> <code>{e(h.como_verlo)}</code></p>' if h.como_verlo else ''}
  {f'<p><b>Qué hacer:</b> {e(h.que_hacer)}</p>' if h.que_hacer else ''}
</div>""")
    ruta.write_text(f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<title>selfscan — {e(meta['objetivo'])} — {e(meta['fecha'])}</title>
<style>
  body {{ font-family: sans-serif; max-width: 1000px; margin: 20px auto; padding: 0 12px;
         background: #f4f4f4; color: #222; }}
  h1 {{ margin-bottom: 4px; }}
  .meta {{ color: #555; margin-bottom: 16px; }}
  .resumen span {{ display: inline-block; padding: 6px 12px; margin: 0 6px 12px 0;
                   border-radius: 4px; font-weight: bold; }}
  .hallazgo {{ background: #fff; border-left: 8px solid #999; padding: 8px 12px;
               margin-bottom: 10px; border-radius: 4px; }}
  .rojo {{ border-color: #d32f2f; }} .amarillo {{ border-color: #f9a825; }}
  .verde {{ border-color: #2e7d32; }} .gris {{ border-color: #9e9e9e; }}
  .r {{ background: #ffcdd2; }} .a {{ background: #fff59d; }}
  .v {{ background: #c8e6c9; }} .g {{ background: #e0e0e0; }}
  .id {{ color: #666; margin: 0 6px; }}
  .evidencia code, p code {{ display: block; background: #272727; color: #eee;
                             padding: 4px 8px; margin: 2px 0; white-space: pre-wrap;
                             word-break: break-all; }}
  p code {{ display: inline; }}
</style></head><body>
<h1>Autoescaneo del vulnbox</h1>
<div class="meta">Objetivo: <b>{e(meta['objetivo'])}</b> · {e(meta['fecha'])} ·
  root: {'sí' if meta['root'] else 'no (lo gris no se pudo revisar)'} · solo lectura, sin firewall</div>
<div class="resumen">
  <span class="r">🔴 {conteo[ROJO]} rojo</span><span class="a">🟡 {conteo[AMARILLO]} amarillo</span>
  <span class="g">⚪ {conteo[GRIS]} gris</span><span class="v">🟢 {conteo[VERDE]} verde</span>
</div>
{''.join(filas)}
</body></html>
""", encoding="utf-8")


# --------------------------------------------------------------------------------------
GRUPOS = ["RED", "CTA", "PER", "DOC", "REC", "COD", "BIN"]


def check_red_04(ej: Ejecutor, puertos_servicios: set[int]) -> list[Hallazgo]:
    """RED-04 (solo con --externo): qué ve un rival desde afuera, con un nmap suave."""
    if not ej.destino:
        return [Hallazgo("RED-04", GRIS, "--externo no aplica con --local")]
    if not shutil.which("nmap"):
        return [Hallazgo("RED-04", GRIS, "nmap no está instalado en esta laptop")]
    ip = ej.destino.rsplit("@", 1)[-1]
    try:
        r = subprocess.run(["nmap", "-Pn", "-sT", "-T3", "--top-ports", "1000", "--open", "-oG", "-", ip],
                           capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return [Hallazgo("RED-04", GRIS, "nmap tardó demasiado")]
    (ej.dir_crudo / "red_nmap_externo.txt").write_text(r.stdout, encoding="utf-8")
    abiertos = [int(m.group(1)) for m in re.finditer(r"(\d+)/open/tcp", r.stdout)]
    hs = []
    for pto in abiertos:
        if pto in PUERTOS_SENSIBLES:
            hs.append(Hallazgo("RED-04", ROJO, f"Desde afuera se ve {PUERTOS_SENSIBLES[pto]} en tcp/{pto}",
                               como_verlo=f"nmap -Pn -p {pto} {ip}", que_hacer="Ver RED-01/RED-02. No usar firewall."))
        elif pto != 22 and pto not in puertos_servicios:
            hs.append(Hallazgo("RED-04", AMARILLO, f"Desde afuera se ve tcp/{pto}, que no es un servicio conocido",
                               como_verlo=f"nmap -Pn -sV -p {pto} {ip}"))
    if not hs:
        hs.append(Hallazgo("RED-04", VERDE, f"Desde afuera solo se ven puertos esperados: {abiertos}"))
    return hs


def guardar_baseline(ej: Ejecutor, carpeta: Path, extra: list[str]):
    """Foto inicial para comparar después: lo que recolectaron los checks + hashes del código."""
    carpeta.mkdir(exist_ok=True)
    escuchas, _ = obtener_escuchas(ej) if hasattr(ej, "_escuchas") else (None, "")
    datos = dict(ej.datos)
    if escuchas:
        datos["puertos"] = [asdict(e) for e in escuchas]
    dirs = carpetas_codigo(ej, extra) if hasattr(ej, "_carpetas") else []
    if dirs:
        cmd = ("find " + " ".join(shlex.quote(d) for d in dirs) + " \\( -type d \\( -name node_modules -o -name .git "
               "-o -name __pycache__ -o -name venv -o -name .venv \\) -prune \\) -o \\( -type f -size -5M"
               + ej.find_sin_senuelos() + " -exec sha256sum {} + \\) 2>/dev/null")
        rc, out, _ = ej.correr("baseline_hashes", cmd, timeout=300)
        datos["hashes_codigo"] = {l[66:]: l[:64] for l in out.splitlines() if len(l) > 66}
    for nombre, valor in datos.items():
        (carpeta / f"{nombre}.json").write_text(json.dumps(valor, indent=1, ensure_ascii=False, default=str),
                                                encoding="utf-8")


def main():
    p = argparse.ArgumentParser(description="Autoescaneo de solo lectura de nuestro vulnbox.")
    p.add_argument("destino", nargs="?", help="usuario@ip-vulnbox (por SSH)")
    p.add_argument("--local", action="store_true", help="escanear esta misma máquina")
    p.add_argument("--puertos-servicios", type=int, nargs="*", default=[],
                   help="puertos de los servicios del juego (si no hay services.yaml)")
    p.add_argument("--services", default=str(KIT_DIR / "monitoring" / "services.yaml"),
                   help="services.yaml del que sacar los puertos de los servicios")
    p.add_argument("--salida", default=str(KIT_DIR / "selfscan" / "resultados"),
                   help="carpeta donde se guardan los resultados")
    p.add_argument("--code", nargs="*", default=[], help="carpetas de código de los servicios (además de las detectadas)")
    p.add_argument("--grupos", nargs="*", default=GRUPOS, choices=GRUPOS, help="solo estos grupos")
    p.add_argument("--externo", action="store_true",
                   help="además, nmap suave desde esta laptop contra NUESTRA IP (apagado por defecto)")
    p.add_argument("--sin-baseline", action="store_true", help="no guardar baseline/ (hashes del código, etc.)")
    p.add_argument("--sin-color", action="store_true")
    args = p.parse_args()

    if not args.local and not args.destino:
        p.error("indica usuario@ip-vulnbox, o --local para escanear esta máquina")

    objetivo = "local" if args.local else args.destino
    sello = time.strftime("%Y-%m-%d_%H%M%S")
    carpeta = Path(args.salida) / sello
    (carpeta / "crudo").mkdir(parents=True, exist_ok=True)

    puertos_servicios = set(args.puertos_servicios) | leer_puertos_de_services_yaml(Path(args.services))

    ej = Ejecutor(None if args.local else args.destino, carpeta / "crudo")
    try:  # los señuelos de trampas.py nunca se leen (dispararían la alarma)
        sys.path.insert(0, str(KIT_DIR / "monitoring"))
        from trampas import rutas_senuelo
        ej.excluir = rutas_senuelo(KIT_DIR / "monitoring" / "trampas.json")
    except (OSError, ValueError, ImportError):
        pass
    print(f"[*] Autoescaneo de {objetivo} (solo lectura) → {carpeta}")
    ok, error = ej.conectar()
    if not ok:
        print(f"[!] No se pudo conectar a {objetivo}: {error}", file=sys.stderr)
        print("    Revisa que `ssh usuario@ip` entre SIN pedir contraseña (llave SSH).",
              file=sys.stderr)
        sys.exit(2)
    root = ej.tiene_root
    print(f"[*] Conectado. Root: {'sí' if root else 'no — lo que lo necesite saldrá en gris'}")
    if puertos_servicios:
        print(f"[*] Puertos de servicios conocidos: {sorted(puertos_servicios)}")
    print()

    hallazgos: list[Hallazgo] = []
    try:
        tabla = {
            "RED": [lambda e: check_red_01(e, puertos_servicios), lambda e: check_red_02(e, puertos_servicios),
                    check_red_03] + ([lambda e: check_red_04(e, puertos_servicios)] if args.externo else []),
            "CTA": CHECKS_CTA, "PER": CHECKS_PER, "DOC": CHECKS_DOC, "REC": CHECKS_REC,
            "COD": [lambda e: check_cod(e, args.code)],
            "BIN": [lambda e: check_bin(e, args.code, carpeta)],
        }
        for grupo in GRUPOS:
            if grupo not in args.grupos:
                continue
            checks = tabla[grupo]
            print(f"[*] Revisando {grupo}...")
            for check in checks:
                try:
                    hallazgos += check(ej)
                except Exception as e:  # un check roto no tumba el escaneo entero
                    hallazgos.append(Hallazgo(grupo, GRIS, f"{check.__name__} falló: {type(e).__name__}: {e}"))
        if not args.sin_baseline:
            guardar_baseline(ej, carpeta / "baseline", args.code)
    finally:
        ej.cerrar()

    hallazgos.sort(key=lambda h: (ORDEN_NIVEL[h.nivel], h.id))
    imprimir_terminal(hallazgos, color=not args.sin_color and sys.stdout.isatty())

    meta = {"objetivo": objetivo, "fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "root": root}
    (carpeta / "hallazgos.json").write_text(
        json.dumps({"meta": meta, "hallazgos": [asdict(h) for h in hallazgos]},
                   indent=2, ensure_ascii=False), encoding="utf-8")
    escribir_html(carpeta / "reporte.html", hallazgos, meta)

    conteo = {n: sum(1 for h in hallazgos if h.nivel == n) for n in ORDEN_NIVEL}
    print(f"\n[+] {conteo[ROJO]} rojo · {conteo[AMARILLO]} amarillo · {conteo[GRIS]} gris · "
          f"{conteo[VERDE]} verde")
    print(f"[+] Reporte: {carpeta / 'reporte.html'}")
    sys.exit(1 if conteo[ROJO] else 0)


if __name__ == "__main__":
    main()
