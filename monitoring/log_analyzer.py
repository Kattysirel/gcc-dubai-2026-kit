#!/usr/bin/env python3
"""
Analizador de logs del vulnbox — para la máquina de Monitoreo/Análisis.

Sigue (tail -f) uno o varios archivos de log del servicio y busca:
  1. Patrones típicos de explotación (path traversal, inyección SQL, overflow de buffer
     visible en texto, format strings, comandos de sistema, etc.) — así detectan que un
     rival está probando algo contra un servicio que todavía no rompieron ustedes mismos.
  2. Strings con forma de flag apareciendo en el log — si una flag propia aparece en texto
     plano en un log (no debería, pero pasa), es una pista de que el servicio está filtrando
     datos que no debería.
  3. Ráfagas de requests desde la misma IP — indicio de automatización rival (su flag farm)
     contra un servicio puntual.

Cuando algo dispara, imprime la alerta y (si se les da --alert-secret) la retransmite por
monitoring/alerts.py para que la vea la máquina de Defensa en tiempo real.

Uso:
    python log_analyzer.py /var/log/servicio1.log /var/log/servicio2.log
    python log_analyzer.py /var/log/servicio1.log --alert-secret secret.txt

    # también vigila logs de sistema (fuente #4: logins, sudo) igual que los de aplicación,
    # tailándolo directo del vulnbox por SSH:
    python log_analyzer.py /var/log/auth.log --remote user@vulnbox --alert-secret secret.txt

    # servicios en Docker: sus logs NO están en archivos sino en `docker logs`
    python log_analyzer.py --docker web db --remote user@vulnbox --alert-secret secret.txt
    python log_analyzer.py --docker todos --remote user@vulnbox     # todos los que corren
    # (se pueden mezclar: archivos y --docker en el mismo comando)

Nota: esto analiza logs LOCALES del propio vulnbox (vía tail -f directo si corren esto en
el vulnbox, o vía `ssh user@host tail -f archivo` canalizado a este script por stdin si lo
corren desde su laptop — ver --remote más abajo).
"""
from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import sys
import time
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import unquote_plus

# formato de flag del juego (ForcAD). Antes era "cualquier texto largo" y saltaba con huellas
# SSH, tokens JWT, hashes... Se cambia con --regex si el día del juego el formato es otro.
FLAG_RE = re.compile(r"[A-Z0-9]{31}=")

ATTACK_PATTERNS = {
    "path_traversal": re.compile(r"\.\./|%2e%2e%2f", re.IGNORECASE),
    "sql_injection": re.compile(r"(\bunion\b.{0,20}\bselect\b|' or '1'='1|;--|/\*.*\*/)", re.IGNORECASE),
    "command_injection": re.compile(r"(\$\(|`[^`]+`|;\s*(cat|ls|wget|curl|nc|bash|sh)\b)", re.IGNORECASE),
    "format_string": re.compile(r"%n|%s%s%s%s|%x%x%x%x"),
    "overflow_pattern": re.compile(r"A{40,}|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){10,}", re.IGNORECASE),
    "xxe_or_ssrf": re.compile(r"<!ENTITY|file:///|http://169\.254\.169\.254"),
    # fuente #4: logs de sistema (auth.log / journalctl) — alguien entrando o escalando
    # privilegios en nuestro propio vulnbox, señal de que ya tienen pie adentro.
    "login_exitoso": re.compile(r"Accepted (password|publickey) for", re.IGNORECASE),
    "login_fallido_repetido": re.compile(r"Failed password for", re.IGNORECASE),
    "uso_de_sudo": re.compile(r"sudo:.*COMMAND=", re.IGNORECASE),
    "usuario_nuevo": re.compile(r"useradd|adduser.*new user", re.IGNORECASE),
}

# cuántos hits de la misma IP en la ventana para avisar "ráfaga"
BURST_THRESHOLD = 15
BURST_WINDOW_SECONDS = 10
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def follow(path: Path):
    """tail -f simple en Python, sin depender de GNU tail (sirve en Windows también)."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, 2)  # al final: solo nos interesa lo nuevo
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.3)
                continue
            yield line.rstrip("\n")


def follow_remote(remote: str, remote_path: str):
    """Para cuando el log vive en el vulnbox y corren esto desde su laptop.

    Si el SSH se corta, lo avisa (línea especial __SSH_CAIDO__) y reintenta cada 5s."""
    cmd = (f"S=; sudo -n true 2>/dev/null && S='sudo -n'; "
           f"$S tail -n0 -F {shlex.quote(remote_path)}")
    while True:
        proc = subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
             "-o", "ServerAliveInterval=10", remote, cmd],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
            bufsize=1,
        )
        assert proc.stdout is not None
        for line in proc.stdout:
            yield line.rstrip("\n")
        proc.wait()
        yield "__SSH_CAIDO__"
        time.sleep(5)


def _abrir(remote: str | None, cmd: str):
    """Corre `cmd` en el vulnbox (o acá si remote es None) y devuelve el proceso."""
    argv = (["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
             "-o", "ServerAliveInterval=10", remote, cmd] if remote else ["sh", "-c", cmd])
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            stdin=subprocess.DEVNULL, text=True, errors="replace", bufsize=1)


SUDO_SI_HAY = "S=; sudo -n true 2>/dev/null && S='sudo -n'; "


def follow_docker(remote: str | None, nombre: str):
    """Sigue `docker logs -f` de un contenedor (solo lectura; stdout y stderr juntos).

    Si se corta (el contenedor se cayó/recreó, o el SSH) avisa con __DOCKER_CORTE__ y
    reintenta cada 5s. Al reconectar pide las líneas desde la última que vimos, usando la
    marca de tiempo que pone Docker (no el reloj de esta laptop): no se repite ni se pierde nada."""
    ultima = ""   # marca de tiempo de Docker de la última línea leída
    while True:
        desde = f"--since {shlex.quote(ultima)}" if ultima else "--tail 0"
        cmd = SUDO_SI_HAY + f"$S docker logs -f --timestamps {desde} {shlex.quote(nombre)} 2>&1"
        proc = _abrir(remote, cmd)
        assert proc.stdout is not None
        for line in proc.stdout:
            marca, _, texto = line.rstrip("\n").partition(" ")
            if not (len(marca) > 20 and marca[4] == "-" and "T" in marca):
                yield line.rstrip("\n")  # (sin marca: p.ej. un error de docker)
                continue
            if ultima and marca <= ultima:
                continue  # ya la vimos (--since incluye la última)
            ultima = marca
            yield texto
        proc.wait()
        yield "__DOCKER_CORTE__"
        time.sleep(5)


def contenedores_corriendo(remote: str | None) -> list[str]:
    proc = _abrir(remote, SUDO_SI_HAY + "$S docker ps --format '{{.Names}}'")
    out, _ = proc.communicate(timeout=30)
    return [l.strip() for l in out.splitlines() if l.strip()]


def analyze_line(line: str, source: str, bursts: dict[str, deque]) -> list[str]:
    alerts = []
    # en los logs de acceso la URL viene codificada (%27%20UNION...): mirar también decodificada
    # (dos veces, por si viene doblemente codificada)
    decodificada = unquote_plus(unquote_plus(line))
    texto = line if decodificada == line else f"{line}\n{decodificada}"

    for name, pattern in ATTACK_PATTERNS.items():
        if pattern.search(texto):
            alerts.append(f"[{source}] posible {name}: {line[:120]}")

    # (las flags en los logs son normales: el checker las guarda cada ronda. Se muestran
    # aparte como "info" en la terminal y no se mandan al equipo; ver handle() en main)

    for ip in set(IP_RE.findall(line)):
        now = time.monotonic()
        window = bursts.setdefault(ip, deque())
        window.append(now)
        while window and now - window[0] > BURST_WINDOW_SECONDS:
            window.popleft()
        if len(window) == BURST_THRESHOLD:  # solo una vez por ráfaga, no spamear
            alerts.append(f"[{source}] ráfaga de requests desde {ip}: {len(window)} en {BURST_WINDOW_SECONDS}s")

    return alerts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("logs", nargs="*", help="archivos de log a seguir")
    parser.add_argument("--docker", nargs="+", metavar="CONTENEDOR",
                        help="seguir `docker logs` de estos contenedores ('todos' = los que corren)")
    parser.add_argument("--remote", help="user@host si los logs están en el vulnbox remoto")
    parser.add_argument("--alert-secret", help="secret.txt para retransmitir alertas al equipo")
    parser.add_argument("--regex", help=f"regex de flag (por defecto {FLAG_RE.pattern})")
    parser.add_argument("--trampas", default=str(Path(__file__).resolve().parent / "trampas.json"),
                        help="valores de trampas.py a reconocer en los logs")
    args = parser.parse_args()
    if not args.logs and not args.docker:
        parser.error("indicar al menos un archivo de log o --docker CONTENEDOR")
    sys.stdout.reconfigure(line_buffering=True)
    flag_re = re.compile(args.regex) if args.regex else FLAG_RE

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        with open(args.alert_secret, "r", encoding="utf-8") as f:
            bus = AlertBus(f.read().strip())
        bus.latir(f"logs {args.remote or 'local'}")

    bursts: dict[str, deque] = defaultdict(deque)

    cache_trampas = {"t": 0.0, "v": {}}

    def trampas_al_dia() -> dict[str, str]:
        """Valores de trampas.json (se relee cada 30 s por si plantan canarios nuevos)."""
        if time.time() - cache_trampas["t"] > 30:
            cache_trampas["t"] = time.time()
            try:
                from trampas import valores_a_buscar
                cache_trampas["v"] = valores_a_buscar(Path(args.trampas))
            except (OSError, ValueError, ImportError):
                pass
        return cache_trampas["v"]

    def handle(source: str, gen):
        caido = False
        for line in gen:
            if line == "__DOCKER_CORTE__":
                if not caido:
                    msg = (f"[{source}] dejó de leer los logs del contenedor (¿se cayó o lo recrearon? "
                           "¿se cortó el SSH?): reintentando")
                    print(f"{time.strftime('%H:%M:%S')} ⚠️  {msg}")
                    if bus:
                        bus.send(f"⚠️ LOGS {msg}"[:200])
                        bus.ciego(source, f"{source}: sin logs")
                caido = True
                continue
            if line == "__SSH_CAIDO__":
                if not caido:
                    msg = f"[{source}] se cortó el SSH al vulnbox: no se están leyendo los logs (reintentando)"
                    print(f"{time.strftime('%H:%M:%S')} ⚠️  {msg}")
                    if bus:
                        bus.send(f"⚠️ LOGS {msg}"[:200])
                        bus.ciego(source, f"{source}: sin logs")
                caido = True
                continue
            if caido:
                print(f"{time.strftime('%H:%M:%S')} ✅ [{source}] leyendo logs otra vez")
                caido = False
                if bus:
                    bus.ve(source)
            for valor, desc in trampas_al_dia().items():
                if valor in line:
                    msg = (f"[{source}] apareció un valor TRAMPA en el log ({desc}) — alguien usó algo "
                           f"robado de un señuelo: {line[:160]}")
                    print(f"{time.strftime('%H:%M:%S')} 🚨 {msg}")
                    if bus:
                        bus.send(f"🚨 LOGS {msg}"[:300])
            if flag_re.search(line):
                print(f"{time.strftime('%H:%M:%S')} ·  [{source}] info: flag en el log: {line[:120]}")
            for alert in analyze_line(line, source, bursts):
                print(f"{time.strftime('%H:%M:%S')} ⚠️  {alert}")
                if bus:
                    bus.send(f"⚠️ LOGS {alert}"[:200])

    fuentes = []
    for log_path in args.logs:
        gen = follow_remote(args.remote, log_path) if args.remote else follow(Path(log_path))
        fuentes.append((log_path, gen))
    if args.docker:
        nombres = args.docker
        if nombres == ["todos"]:
            nombres = contenedores_corriendo(args.remote)
            if not nombres:
                sys.exit("[!] No hay contenedores corriendo (o no se pudo usar Docker en el vulnbox)")
        for n in nombres:
            fuentes.append((f"docker:{n}", follow_docker(args.remote, n)))
    print(f"[*] Leyendo {len(fuentes)} fuente(s): {', '.join(f for f, _ in fuentes)}")

    # una fuente por hilo
    import threading

    for source, gen in fuentes:
        threading.Thread(target=handle, args=(source, gen), daemon=True).start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
