"""Grupo DOC — configuración peligrosa de los contenedores (solo `docker inspect`)."""
from __future__ import annotations

import json

from nucleo import AMARILLO, GRIS, ROJO, VERDE, Ejecutor, Hallazgo

CAPS_ROJAS = {"SYS_ADMIN", "ALL", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_PTRACE"}
MONTAJES_HOST = ("/", "/etc", "/root", "/home", "/var/run", "/run", "/proc", "/sys", "/dev")


def inspeccionar(ej: Ejecutor) -> tuple[list[dict] | None, str]:
    if not hasattr(ej, "_inspect"):
        rc, out, err = ej.correr("doc_inspect",
                                 "ids=$(docker ps -aq); [ -z \"$ids\" ] && echo '[]' || docker inspect $ids")
        try:
            ej._inspect = (json.loads(out), "") if rc == 0 else (None, (err or out).strip()[:300])
        except ValueError:
            ej._inspect = (None, "salida de docker inspect ilegible")
        ej.datos["contenedores"] = [
            {"nombre": c.get("Name", "").lstrip("/"), "imagen": c.get("Config", {}).get("Image"),
             "privilegiado": c.get("HostConfig", {}).get("Privileged"),
             "montajes": [m.get("Source") for m in c.get("Mounts", [])]}
            for c in (ej._inspect[0] or [])]
    return ej._inspect


def check_doc(ej: Ejecutor) -> list[Hallazgo]:
    conts, error = inspeccionar(ej)
    if conts is None:
        return [Hallazgo("DOC-01", GRIS, "No se pudo consultar Docker", detalle=error,
                         que_hacer="Usar un usuario con sudo sin contraseña o del grupo docker.")]
    if not conts:
        return [Hallazgo("DOC-01", VERDE, "No hay contenedores")]
    rojos: dict[str, list[str]] = {"DOC-01": [], "DOC-02": [], "DOC-06": []}
    amarillos: dict[str, list[str]] = {"DOC-03": [], "DOC-04": [], "DOC-05": [], "DOC-06": []}
    for c in conts:
        n = c.get("Name", "?").lstrip("/")
        hc, cfg = c.get("HostConfig", {}) or {}, c.get("Config", {}) or {}
        if hc.get("Privileged"):
            rojos["DOC-01"].append(f"{n}: --privileged")
        for m in c.get("Mounts", []) or []:
            src = m.get("Source", "")
            if src.endswith("docker.sock"):
                rojos["DOC-02"].append(f"{n}: monta {src} (= root en el host)")
            elif src in MONTAJES_HOST and m.get("RW"):
                rojos["DOC-02"].append(f"{n}: monta {src} del host con escritura")
        for modo in ("NetworkMode", "PidMode", "IpcMode"):
            if hc.get(modo) == "host":
                amarillos["DOC-03"].append(f"{n}: {modo}=host")
        if cfg.get("User", "") in ("", "root", "0", "0:0"):
            amarillos["DOC-04"].append(f"{n}: corre como root")
        if hc.get("PidsLimit") in (None, 0, -1) or not hc.get("Memory"):
            amarillos["DOC-05"].append(f"{n}: pids={hc.get('PidsLimit')} memoria={hc.get('Memory') or 'sin límite'}")
        for cap in hc.get("CapAdd") or []:
            cap = cap.upper().removeprefix("CAP_")
            (rojos if cap in CAPS_ROJAS else amarillos)["DOC-06"].append(f"{n}: cap_add {cap}")
        for so in hc.get("SecurityOpt") or []:
            if "unconfined" in so:
                amarillos["DOC-06"].append(f"{n}: security_opt {so}")
    titulos = {
        "DOC-01": "Contenedor(es) privilegiados: escapar al host es trivial",
        "DOC-02": "Contenedor(es) con docker.sock o carpetas del host montadas",
        "DOC-03": "Contenedor(es) que comparten red/PID/IPC con el host",
        "DOC-04": "Contenedor(es) que corren como root",
        "DOC-05": "Contenedor(es) sin límite de procesos o memoria (una fork bomb = DOWN)",
        "DOC-06": "Capabilities u opciones de seguridad relajadas",
    }
    hs: list[Hallazgo] = []
    for id_, ev in sorted(rojos.items()):
        if ev:
            hs.append(Hallazgo(id_, ROJO, f"{len(ev)} — {titulos[id_]}", evidencia=ev,
                               como_verlo="docker inspect NOMBRE",
                               que_hacer=("Quitarlo del docker-compose si el servicio no lo necesita; aplicarlo "
                                          "recrea el contenedor: con backup y verificando el SLA después.")))
    for id_, ev in sorted(amarillos.items()):
        if ev:
            hs.append(Hallazgo(id_, AMARILLO, f"{len(ev)} — {titulos[id_]}", evidencia=ev,
                               como_verlo="docker inspect NOMBRE"))
    if not hs:
        hs.append(Hallazgo("DOC-01", VERDE, f"{len(conts)} contenedor(es) sin configuración peligrosa"))
    return hs


CHECKS_DOC = [check_doc]
