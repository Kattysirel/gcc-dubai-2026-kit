"""Lo común a todos los grupos del autoescaneo: niveles, Hallazgo y el Ejecutor de comandos."""
from __future__ import annotations

import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

KIT_DIR = Path(__file__).resolve().parent.parent
TIMEOUT_COMANDO = 60  # segundos por comando remoto

# --------------------------------------------------------------------------------------
# Niveles del semáforo
# --------------------------------------------------------------------------------------
ROJO, AMARILLO, VERDE, GRIS = "ROJO", "AMARILLO", "VERDE", "GRIS"
ORDEN_NIVEL = {ROJO: 0, AMARILLO: 1, GRIS: 2, VERDE: 3}
ICONO = {ROJO: "🔴", AMARILLO: "🟡", VERDE: "🟢", GRIS: "⚪"}
ANSI = {ROJO: "\033[1;31m", AMARILLO: "\033[1;33m", VERDE: "\033[1;32m", GRIS: "\033[1;37m"}
ANSI_RESET = "\033[0m"


@dataclass
class Hallazgo:
    id: str                 # p.ej. RED-01
    nivel: str              # ROJO / AMARILLO / VERDE / GRIS
    titulo: str             # una línea, lo que se ve en la terminal
    detalle: str = ""       # explicación corta en lenguaje simple
    evidencia: list[str] = field(default_factory=list)  # líneas literales (copiar/pegar)
    como_verlo: str = ""    # comando para verlo uno mismo en el vulnbox
    que_hacer: str = ""     # qué parchar/revisar (nunca firewall)


# --------------------------------------------------------------------------------------
# Ejecución de comandos en el vulnbox (por SSH) o en esta máquina (--local)
# --------------------------------------------------------------------------------------
class Ejecutor:
    """Corre comandos de solo lectura en el objetivo, con baja prioridad y tiempo límite.

    Por SSH usa UNA sola conexión multiplexada (ControlMaster) para todos los comandos.
    Si el usuario tiene `sudo` sin contraseña, lo usa; si no, corre sin root y los checks
    que lo necesitan salen en gris.
    """

    def __init__(self, destino: str | None, dir_crudo: Path):
        self.destino = destino  # None = local
        self.dir_crudo = dir_crudo
        self.sudo = ""
        self.datos: dict = {}  # lo que los checks recolectan para la baseline
        self._root: bool | None = None
        self.excluir: list[str] = []  # señuelos de trampas.py: NUNCA se leen (dispararían la alarma)
        self._tmp = None
        self._ssh_base: list[str] = []
        if destino:
            self._tmp = tempfile.mkdtemp(prefix="selfscan-")
            self._ssh_base = [
                "ssh",
                "-o", "BatchMode=yes",          # nunca se queda esperando una contraseña
                "-o", "ConnectTimeout=10",
                "-o", "ServerAliveInterval=10",
                "-o", "ControlMaster=auto",
                "-o", f"ControlPath={self._tmp}/cm-%C",
                "-o", "ControlPersist=120",
                destino,
            ]

    def conectar(self) -> tuple[bool, str]:
        rc, out, err = self._ejecutar("echo selfscan-ok")
        if rc != 0 or "selfscan-ok" not in out:
            return False, (err or out).strip()
        rc, _, _ = self._ejecutar("sudo -n true")
        if rc == 0:
            self.sudo = "sudo -n "
        return True, ""

    @property
    def tiene_root(self) -> bool:
        if self._root is None:
            rc, out, _ = self._ejecutar("id -u")
            self._root = bool(self.sudo) or (rc == 0 and out.strip() == "0")
        return self._root

    def correr(self, nombre: str, comando: str, root: bool = True,
               timeout: int = TIMEOUT_COMANDO) -> tuple[int, str, str]:
        """Corre `comando` (shell POSIX) y guarda la salida cruda en crudo/<nombre>.txt."""
        # ionice -c3 sobre el propio shell: todo lo que lance hereda prioridad de disco "idle"
        bajo = "command -v ionice >/dev/null 2>&1 && ionice -c3 -p $$ 2>/dev/null; "
        envuelto = f"LC_ALL=C nice -n 19 {self.sudo if root else ''}sh -c {shlex.quote(bajo + comando)}"
        rc, out, err = self._ejecutar(envuelto, timeout)
        crudo = self.dir_crudo / f"{nombre}.txt"
        crudo.write_text(
            f"# comando: {comando}\n# rc: {rc}\n{out}"
            + (f"\n# stderr:\n{err}" if err.strip() else ""),
            encoding="utf-8",
        )
        return rc, out, err

    def _ejecutar(self, comando: str, timeout: int = TIMEOUT_COMANDO) -> tuple[int, str, str]:
        argv = self._ssh_base + [comando] if self.destino else ["sh", "-c", comando]
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                               errors="replace")
            return r.returncode, r.stdout, r.stderr
        except subprocess.TimeoutExpired:
            return 124, "", f"tiempo agotado ({timeout}s)"

    def leer_binario(self, ruta: str, max_bytes: int = 20_000_000) -> bytes | None:
        """Copia un archivo del objetivo tal cual (para analizar binarios en la laptop)."""
        if self.es_senuelo(ruta):
            return None
        cmd = f"LC_ALL=C nice -n 19 {self.sudo}head -c {max_bytes} -- {shlex.quote(ruta)}"
        argv = self._ssh_base + [cmd] if self.destino else ["sh", "-c", cmd]
        try:
            r = subprocess.run(argv, capture_output=True, timeout=TIMEOUT_COMANDO)
        except subprocess.TimeoutExpired:
            return None
        return r.stdout if r.returncode == 0 else None

    def es_senuelo(self, ruta: str) -> bool:
        return any(ruta == s or ruta.startswith(s.rstrip("/") + "/") for s in self.excluir)

    def find_sin_senuelos(self) -> str:
        """Condición para `find` que deja fuera los señuelos (va antes de -print/-exec)."""
        return "".join(f" ! -path {shlex.quote(s)}" for s in self.excluir)

    def cerrar(self):
        if self.destino and self._tmp:
            subprocess.run(self._ssh_base[:-1] + ["-O", "exit", self.destino],
                           capture_output=True, timeout=10)
            shutil.rmtree(self._tmp, ignore_errors=True)


