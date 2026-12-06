#!/usr/bin/env python3
"""
Lector del scoreboard oficial — item 2 del monitoreo.

El scoreboard del jurado es la VERDAD: dice en qué estado ve el checker cada servicio nuestro
y cuántas flags nos robaron. Este script lo lee cada pocos segundos (solo GET, como un
navegador) y avisa al equipo de lo que importa:

  - Servicio que deja de estar OK para el JURADO (con el mensaje del checker, que dice POR QUÉ).
  - FLAGS PERDIDAS que suben en un servicio = nos están explotando ESE servicio. La primera
    vez que pasa en un servicio sale como alerta grande: hay que buscar el bug ya.
  - Desacuerdo con nuestro sla_monitor: si el jurado dice MUMBLE y nosotros OK, nuestro
    chequeo no está viendo lo mismo que el checker.
  - Que no se pueda leer el scoreboard (para no confundir silencio con "todo bien").

No es un firewall ni toca el vulnbox: solo lee una página pública del jurado a ritmo bajo.

Uso:
    python scoreboard_monitor.py --config scoreboard.yaml
    python scoreboard_monitor.py --config scoreboard.yaml --alert-secret secret.txt
    python scoreboard_monitor.py --config scoreboard.yaml --once

Plataformas (campo `tipo` en scoreboard.yaml):
    forcad   ForcAD (la más probable para este evento). Usa /api/client/teams/, /tasks/ y
             /teams/<id>/ por HTTP simple.
    script   Cualquier otra: un adaptador chico en Python (ver scoreboards/ejemplo_adaptador.py)
             que devuelve el estado por servicio. Se escribe en la mañana del juego si la
             plataforma no es ForcAD.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

USER_AGENT = "Mozilla/5.0 (gcc-scoreboard-reader)"

OK, MUMBLE, CORRUPT, DOWN = "OK", "MUMBLE", "CORRUPT", "DOWN"
ERROR_JURADO, SIN_DATOS = "ERROR_JURADO", "SIN_DATOS"
ICONO = {OK: "✅", MUMBLE: "🟡", CORRUPT: "🟠", DOWN: "🔴", ERROR_JURADO: "⚙️", SIN_DATOS: "⚪"}

# Códigos numéricos de ForcAD (lib/models/types.py: TaskStatus).
ESTADOS_FORCAD = {101: OK, 102: CORRUPT, 103: MUMBLE, 104: DOWN, 110: ERROR_JURADO,
                  -1: SIN_DATOS, 0: SIN_DATOS}


@dataclass
class EstadoServicio:
    estado: str
    perdidas: int | None = None   # flags nuestras robadas por rivales (acumulado)
    robadas: int | None = None    # flags que nosotros robamos en este servicio (acumulado)
    sla: float | None = None      # 0..100 según el jurado
    mensaje: str = ""             # mensaje público del checker (dice por qué falló)


@dataclass
class Foto:
    ronda: int | None
    servicios: dict[str, EstadoServicio] = field(default_factory=dict)


# --------------------------------------------------------------------------------------
# HTTP mínimo
# --------------------------------------------------------------------------------------
def get_json(url: str, timeout: float = 8.0):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(5_000_000).decode("utf-8", errors="replace"))


def normalizar_estado(valor) -> str:
    """Acepta códigos de ForcAD (101..110) o textos ('UP', 'OK', 'mumble', ...)."""
    if isinstance(valor, str) and valor.lstrip("-").isdigit():
        valor = int(valor)
    if isinstance(valor, int):
        return ESTADOS_FORCAD.get(valor, SIN_DATOS)
    texto = str(valor or "").strip().upper()
    return {"UP": OK, "OK": OK, "MUMBLE": MUMBLE, "CORRUPT": CORRUPT, "DOWN": DOWN,
            "OFFLINE": DOWN, "CHECK_FAILED": ERROR_JURADO, "FAULTY": MUMBLE,
            "FLAG_NOT_FOUND": CORRUPT, "RECOVERING": CORRUPT}.get(texto, SIN_DATOS)


def _entero(valor) -> int | None:
    try:
        return int(valor)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------------------
# Adaptador ForcAD
# --------------------------------------------------------------------------------------
class AdaptadorForcAD:
    """Lee el scoreboard de ForcAD por HTTP simple (sin socket.io).

    /api/client/teams/        -> lista de equipos (para encontrar el nuestro por nombre/IP/id)
    /api/client/tasks/        -> lista de servicios (id -> nombre)
    /api/client/teams/<id>/   -> historial por servicio; el registro más nuevo de cada
                                 servicio trae status, lost, stolen, checks, checks_passed,
                                 message y round.
    """

    def __init__(self, cfg: dict):
        self.base = cfg["url"].rstrip("/")
        self.equipo = str(cfg["equipo"])  # nombre, IP o id numérico de NUESTRO equipo
        self.team_id: int | None = None
        self.tareas: dict[int, str] = {}

    def _api(self, ruta: str):
        return get_json(f"{self.base}/api/client/{ruta}")

    def _resolver(self):
        if self.team_id is None:
            equipos = self._api("teams/")
            for t in equipos:
                candidatos = {str(t.get("id")), str(t.get("name", "")).lower(),
                              str(t.get("ip", ""))}
                if self.equipo.lower() in candidatos:
                    self.team_id = int(t["id"])
                    break
            if self.team_id is None:
                nombres = ", ".join(f"{t.get('id')}:{t.get('name')}" for t in equipos[:25])
                raise RuntimeError(f"no encuentro el equipo {self.equipo!r}. Equipos: {nombres}")
        if not self.tareas:
            self.tareas = {int(t["id"]): t.get("name", f"servicio_{t['id']}")
                           for t in self._api("tasks/")}

    def leer(self) -> Foto:
        self._resolver()
        historial = self._api(f"teams/{self.team_id}/")
        ultimo: dict[int, dict] = {}
        for reg in historial:
            tid = _entero(reg.get("task_id"))
            if tid is None:
                continue
            # el más nuevo: mayor ronda y, a igual ronda, mayor timestamp (ids de Redis
            # "1700000000000-0" o números: se comparan como texto rellenado)
            clave = (_entero(reg.get("round")) or 0, str(reg.get("timestamp") or "").zfill(24))
            if tid not in ultimo or clave >= ultimo[tid]["_clave"]:
                ultimo[tid] = dict(reg, _clave=clave)
        foto = Foto(ronda=None)
        for tid, nombre in self.tareas.items():
            reg = ultimo.get(tid)
            if reg is None:
                foto.servicios[nombre] = EstadoServicio(SIN_DATOS)
                continue
            checks, pasados = _entero(reg.get("checks")), _entero(reg.get("checks_passed"))
            foto.servicios[nombre] = EstadoServicio(
                estado=normalizar_estado(reg.get("status")),
                perdidas=_entero(reg.get("lost")),
                robadas=_entero(reg.get("stolen")),
                sla=(100.0 * pasados / max(checks, 1)) if checks is not None and pasados is not None else None,
                mensaje=str(reg.get("message") or "")[:300],
            )
            r = _entero(reg.get("round"))
            if r is not None:
                foto.ronda = max(foto.ronda or 0, r)
        return foto


class AdaptadorScript:
    """Adaptador escrito por el equipo para una plataforma que no es ForcAD."""

    def __init__(self, cfg: dict):
        ruta = Path(cfg["script"])
        if not ruta.is_absolute():
            ruta = Path(__file__).resolve().parent / ruta
        spec = importlib.util.spec_from_file_location("adaptador_scoreboard", ruta)
        self.modulo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.modulo)
        self.cfg = cfg

    def leer(self) -> Foto:
        crudo = self.modulo.leer(self.cfg, get_json)
        foto = Foto(ronda=_entero(crudo.get("ronda")))
        for nombre, s in crudo.get("servicios", {}).items():
            foto.servicios[nombre] = EstadoServicio(
                estado=normalizar_estado(s.get("estado")),
                perdidas=_entero(s.get("perdidas")), robadas=_entero(s.get("robadas")),
                sla=s.get("sla"), mensaje=str(s.get("mensaje") or "")[:300])
        return foto


ADAPTADORES = {"forcad": AdaptadorForcAD, "script": AdaptadorScript}


# --------------------------------------------------------------------------------------
# Comparación con nuestro sla_monitor (opcional)
# --------------------------------------------------------------------------------------
def ultimo_estado_propio(ruta_log: Path, max_edad_s: float = 60) -> dict[str, str]:
    """Último estado de cada servicio según sla_log.jsonl (si es reciente)."""
    if not ruta_log.exists():
        return {}
    estados: dict[str, str] = {}
    ahora = time.time()
    with ruta_log.open("rb") as f:
        f.seek(0, 2)
        f.seek(max(0, f.tell() - 200_000))
        for linea in f.read().decode("utf-8", "replace").splitlines():
            try:
                d = json.loads(linea)
            except ValueError:
                continue
            if ahora - d.get("ts", 0) <= max_edad_s:
                estados[str(d["servicio"]).lower()] = d["estado"]
    return estados


# --------------------------------------------------------------------------------------
# Bucle principal
# --------------------------------------------------------------------------------------
class Lector:
    def __init__(self, cfg: dict, bus=None, log_path: str | None = None,
                 sla_log: str | None = None, color: bool = True):
        self.adaptador = ADAPTADORES[cfg.get("tipo", "forcad")](cfg)
        self.intervalo = int(cfg.get("intervalo_segundos", 10))
        self.bus = bus
        self.log = open(log_path, "a", encoding="utf-8") if log_path else None
        self.sla_log = Path(sla_log) if sla_log else None
        self.color = color
        self.anterior: Foto | None = None
        self.ya_explotados: set[str] = set()
        self.desacuerdo: dict[str, bool] = {}
        self.fallando_desde: float | None = None
        self.ultima_ronda_impresa: int | None = None

    def _alertar(self, mensaje: str, grande: bool = False):
        marca = "🚨🚨" if grande else "⚠️ "
        texto = f"    {marca} ALERTA: {mensaje}"
        print(f"\033[1;31m{texto}\033[0m" if self.color and grande else texto)
        if self.bus:
            try:
                self.bus.send(mensaje[:400])
            except OSError as e:
                print(f"    (no se pudo mandar la alerta al equipo: {e})")

    def procesar(self, foto: Foto):
        hora = time.strftime("%H:%M:%S")
        prev = self.anterior
        for nombre, s in foto.servicios.items():
            p = prev.servicios.get(nombre) if prev else None
            # 1) cambio de estado según el jurado
            if p is None:
                if s.estado not in (OK, SIN_DATOS):
                    self._alertar(f"JURADO {nombre} está {s.estado}: {s.mensaje or 'sin mensaje'}")
            elif p.estado != s.estado:
                if s.estado == OK:
                    self._alertar(f"JURADO {nombre} volvió a OK (estaba {p.estado})")
                elif s.estado == ERROR_JURADO:
                    self._alertar(f"JURADO {nombre}: error del propio checker del jurado "
                                  "(no es culpa nuestra; no tocar nada por esto)")
                else:
                    self._alertar(f"JURADO {nombre} {p.estado} -> {s.estado}: "
                                  f"{s.mensaje or 'sin mensaje'}")
            # 2) flags perdidas que suben = nos están explotando este servicio
            if p and s.perdidas is not None and p.perdidas is not None and s.perdidas > p.perdidas:
                delta = s.perdidas - p.perdidas
                if nombre not in self.ya_explotados:
                    self.ya_explotados.add(nombre)
                    self._alertar(f"NOS ESTÁN EXPLOTANDO {nombre}: primeras {delta} flag(s) "
                                  f"perdidas (ronda {foto.ronda}). Buscar el bug y parchar YA; "
                                  "el mismo bug sirve para atacar a los rivales.", grande=True)
                else:
                    self._alertar(f"{nombre}: +{delta} flag(s) perdidas "
                                  f"(total {s.perdidas}, ronda {foto.ronda})")
            elif p is None and s.perdidas:
                self.ya_explotados.add(nombre)
                self._alertar(f"{nombre} ya tiene {s.perdidas} flag(s) perdidas al arrancar "
                              "este lector: lo están explotando.", grande=True)

        # 3) desacuerdo con nuestro sla_monitor
        if self.sla_log:
            propios = ultimo_estado_propio(self.sla_log)
            for nombre, s in foto.servicios.items():
                nuestro = propios.get(nombre.lower())
                hay = (nuestro == OK and s.estado in (MUMBLE, CORRUPT, DOWN))
                if hay and not self.desacuerdo.get(nombre):
                    self._alertar(f"{nombre}: el JURADO dice {s.estado} pero nuestro sla_monitor "
                                  "dice OK — nuestro chequeo no ve lo que ve el checker; "
                                  f"mensaje del jurado: {s.mensaje or 'sin mensaje'}")
                self.desacuerdo[nombre] = hay

        # Línea de resumen: una por ronda (o cuando cambia algo si no hay número de ronda)
        cambio = prev is None or any(
            prev.servicios.get(n) is None or prev.servicios[n].estado != s.estado
            or prev.servicios[n].perdidas != s.perdidas for n, s in foto.servicios.items())
        if foto.ronda != self.ultima_ronda_impresa or (foto.ronda is None and cambio):
            partes = []
            for nombre, s in foto.servicios.items():
                extra = []
                if s.perdidas is not None:
                    extra.append(f"perdidas {s.perdidas}")
                if s.robadas is not None:
                    extra.append(f"robadas {s.robadas}")
                if s.sla is not None:
                    extra.append(f"SLA {s.sla:.0f}%")
                partes.append(f"{nombre} {ICONO[s.estado]}" + (f" ({', '.join(extra)})" if extra else ""))
            todo_ok = all(s.estado == OK for s in foto.servicios.values())
            linea = f"{hora} ronda {foto.ronda if foto.ronda is not None else '?'} | " + " | ".join(partes)
            if self.color:
                linea = ("\033[32m" if todo_ok else "\033[1;33m") + linea + "\033[0m"
            print(linea)
            self.ultima_ronda_impresa = foto.ronda

        if self.log:
            self.log.write(json.dumps({
                "ts": time.time(), "hora": hora, "ronda": foto.ronda,
                "servicios": {n: s.__dict__ for n, s in foto.servicios.items()},
            }, ensure_ascii=False) + "\n")
            self.log.flush()
        self.anterior = foto

    def correr(self, una_vez: bool = False):
        print(f"[*] Leyendo el scoreboard cada {self.intervalo}s (solo lectura). Ctrl+C para salir.")
        while True:
            try:
                foto = self.adaptador.leer()
                if self.fallando_desde is not None:
                    self._alertar(f"scoreboard legible otra vez (estuvo caído "
                                  f"{time.time() - self.fallando_desde:.0f}s)")
                    self.fallando_desde = None
                    if self.bus:
                        self.bus.ve("scoreboard")
                self.procesar(foto)
            except (urllib.error.URLError, OSError, ValueError, RuntimeError, KeyError) as e:
                if self.fallando_desde is None:
                    self.fallando_desde = time.time()
                    self._alertar(f"NO PUEDO LEER EL SCOREBOARD: {type(e).__name__}: {e}")
                    if self.bus:
                        self.bus.ciego("scoreboard", "scoreboard ilegible")
                else:
                    print(f"{time.strftime('%H:%M:%S')} (scoreboard sigue sin responder: {e})")
            if una_vez:
                return
            time.sleep(self.intervalo)


def main():
    parser = argparse.ArgumentParser(description="Lector del scoreboard oficial.")
    parser.add_argument("--config", default="scoreboard.yaml")
    parser.add_argument("--once", action="store_true", help="una sola lectura y salir")
    parser.add_argument("--alert-secret", help="secret.txt para avisar al equipo por el bus")
    parser.add_argument("--log", default="scoreboard_log.jsonl",
                        help="historial en JSON por línea; '' para no guardar")
    parser.add_argument("--sla-log", default="sla_log.jsonl",
                        help="log de sla_monitor.py para comparar; '' para no comparar")
    parser.add_argument("--sin-color", action="store_true")
    args = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)  # que se vea al instante aunque vaya a un archivo

    import yaml  # pip install pyyaml

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    bus = None
    if args.alert_secret:
        from alerts import AlertBus

        with open(args.alert_secret, "r", encoding="utf-8") as f:
            bus = AlertBus(f.read().strip())
        bus.latir("scoreboard")

    lector = Lector(cfg, bus=bus, log_path=args.log or None, sla_log=args.sla_log or None,
                    color=not args.sin_color and sys.stdout.isatty())
    try:
        lector.correr(una_vez=args.once)
    except KeyboardInterrupt:
        print("\n[*] Detenido.")


if __name__ == "__main__":
    main()
