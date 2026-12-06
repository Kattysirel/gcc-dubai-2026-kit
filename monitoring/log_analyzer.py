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


def analyze_line(line: str, source: str, bursts: dict[str, deque]) -> list[str]:
    alerts = []

    for name, pattern in ATTACK_PATTERNS.items():
        if pattern.search(line):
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
    parser.add_argument("logs", nargs="+", help="archivos de log locales a seguir")
    parser.add_argument("--remote", help="user@host si los logs están en el vulnbox remoto")
    parser.add_argument("--alert-secret", help="secret.txt para retransmitir alertas al equipo")
    parser.add_argument("--regex", help=f"regex de flag (por defecto {FLAG_RE.pattern})")
    args = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)
    flag_re = re.compile(args.regex) if args.regex else FLAG_RE

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        with open(args.alert_secret, "r", encoding="utf-8") as f:
            bus = AlertBus(f.read().strip())

    bursts: dict[str, deque] = defaultdict(deque)

    def handle(source: str, gen):
        caido = False
        for line in gen:
            if line == "__SSH_CAIDO__":
                if not caido:
                    msg = f"[{source}] se cortó el SSH al vulnbox: no se están leyendo los logs (reintentando)"
                    print(f"{time.strftime('%H:%M:%S')} ⚠️  {msg}")
                    if bus:
                        bus.send(msg[:200])
                caido = True
                continue
            if caido:
                print(f"{time.strftime('%H:%M:%S')} ✅ [{source}] volvió el SSH, leyendo logs otra vez")
                caido = False
            if flag_re.search(line):
                print(f"{time.strftime('%H:%M:%S')} ·  [{source}] info: flag en el log: {line[:120]}")
            for alert in analyze_line(line, source, bursts):
                print(f"{time.strftime('%H:%M:%S')} ⚠️  {alert}")
                if bus:
                    bus.send(alert[:200])

    if len(args.logs) == 1:
        source = args.logs[0]
        gen = follow_remote(args.remote, source) if args.remote else follow(Path(source))
        handle(source, gen)
    else:
        # varios logs: hilos simples, uno por archivo
        import threading

        threads = []
        for log_path in args.logs:
            gen = follow_remote(args.remote, log_path) if args.remote else follow(Path(log_path))
            t = threading.Thread(target=handle, args=(log_path, gen), daemon=True)
            t.start()
            threads.append(t)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            sys.exit(0)


if __name__ == "__main__":
    main()
