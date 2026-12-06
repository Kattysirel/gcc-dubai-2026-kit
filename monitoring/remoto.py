"""
Conexión de solo lectura al vulnbox, compartida por los vigías (procwatch, netwatch, ...).

Una sola conexión SSH multiplexada (ControlMaster) para todos los comandos, con baja
prioridad (nice) y tiempo límite. Si el usuario tiene `sudo` sin contraseña lo usa (para ver
procesos y sockets de otros usuarios); si no, funciona igual con menos detalle.
Con destino None corre los comandos en esta misma máquina (modo --local, para pruebas).
"""
from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
import tempfile


class Remoto:
    def __init__(self, destino: str | None, nombre: str = "vigia"):
        self.destino = destino
        self.sudo = ""
        self._tmp = tempfile.mkdtemp(prefix=f"{nombre}-") if destino else None
        self.base = ([
            "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=10", "-o", "ControlMaster=auto",
            "-o", f"ControlPath={self._tmp}/cm-%C", "-o", "ControlPersist=300", destino,
        ] if destino else [])

    def correr(self, comando: str, timeout: float = 20, binario: bool = False):
        envuelto = f"LC_ALL=C nice -n 10 {self.sudo}sh -c {shlex.quote(comando)}"
        argv = self.base + [envuelto] if self.destino else ["sh", "-c", envuelto]
        r = subprocess.run(argv, capture_output=True, timeout=timeout)
        out = r.stdout if binario else r.stdout.decode("utf-8", "replace")
        return r.returncode, out, r.stderr.decode("utf-8", "replace")

    def flujo(self, comando: str) -> subprocess.Popen:
        """Comando que no termina (p.ej. `docker events`): devuelve el proceso para leer
        su salida línea por línea. Usa la misma conexión multiplexada."""
        envuelto = f"LC_ALL=C nice -n 10 {self.sudo}sh -c {shlex.quote(comando)}"
        argv = self.base + [envuelto] if self.destino else ["sh", "-c", envuelto]
        return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL, text=True, errors="replace", bufsize=1)

    def preparar(self, aviso_sin_sudo: str = "algunos datos de otros usuarios no se verán"):
        rc, out, err = self.correr("echo ok")
        if rc != 0 or "ok" not in out:
            sys.exit(f"[!] No se pudo conectar: {err.strip()}\n"
                     f"    ¿`ssh {self.destino}` entra sin contraseña?")
        if self.correr("sudo -n true")[0] == 0:
            self.sudo = "sudo -n "
        else:
            print(f"[!] Sin sudo sin contraseña: {aviso_sin_sudo}. Funciona, pero con menos detalle.")

    def cerrar(self):
        if self._tmp:
            subprocess.run(self.base[:-1] + ["-O", "exit", self.destino], capture_output=True)
            shutil.rmtree(self._tmp, ignore_errors=True)
