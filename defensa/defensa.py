#!/usr/bin/env python3
"""
defensa.py — la entrada única de la defensa. Lo de todos los días en 4 comandos:

  detectar   Mira el vulnbox y ESCRIBE defensa.yaml solo: para cada puerto de servicio
             encuentra el proceso o contenedor, la carpeta del código, cómo recargarlo sin
             reiniciar (gunicorn/uwsgi -> SIGHUP, PHP/xinetd/socat -> nada) y las bases de datos
             (SQLite en la carpeta, contenedores mysql/mariadb/postgres con sus credenciales).
             Usa los nombres y puertos de monitoring/services.yaml si existe.
             Marca con "REVISAR" lo que no pudo deducir.
  iniciar    Una vez, con el vulnbox limpio: respaldo completo (código + BD + espejo) y foto
             buena de los archivos de acceso.
  vigilar    Deja todo corriendo en UNA terminal:
               - guardian: deshace llaves/cron/cuentas plantadas         (cada 10 s)
               - parches: si un parche desaparece (reset del vulnbox o un rival devolvió el
                 archivo) lo REAPLICA solo, con checker y rollback        (cada 60 s)
               - volcado de BD                                           (cada 5 min)
               - espejo del código con historial                         (cada 2 min)
               - escucha las alertas del monitoreo: si fim/trampas/procwatch avisan un 🚨,
                 corre YA el guardián o los parches (sin esperar su turno) y, si es código
                 de un servicio o flagwatch, dice qué comando usar para restaurar/parchar
  estado     Una pantalla: checker de cada servicio, parches puestos/perdidos, edad de los
             respaldos, últimas acciones de la defensa.

Uso:
    python3 defensa/defensa.py detectar
    python3 defensa/defensa.py iniciar
    python3 defensa/defensa.py vigilar
    python3 defensa/defensa.py estado
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comun import (DATOS, DEFENSA_DIR, VERDE, ROJO, AMARILLO, aviso, avisar_equipo, bus_equipo, c,  # noqa: E402
                   cargar_config, conectar, error, info, ok, q, ruta_kit, Vulnbox)

# Cómo recargar según el proceso: (patrón en la línea de comando, recarga, seguro?)
RECARGAS = [
    (r"gunicorn", "hup:gunicorn", True),
    (r"uwsgi", "hup:uwsgi", True),
    (r"php-fpm", "ninguna", True),
    (r"apache2|httpd", "ninguna", True),           # PHP con mod_php: lee el archivo en cada request
    (r"xinetd|socat|ynetd|inetd|tcpserver|nsjail", "ninguna", True),  # un proceso por conexión
    (r"nginx", "hup:nginx", True),
    (r"flask .*--reload|--reload|nodemon|uvicorn.*--reload", "ninguna", True),  # se recargan solos
    (r"uvicorn|hypercorn", "reinicio", False),
    (r"node|java|dotnet|python|ruby|perl", "reinicio", False),
]
IMAGENES_BD = {"mysql": "mysql", "mariadb": "mysql", "postgres": "postgres"}


# --------------------------------------------------------------------------------------
# detectar
# --------------------------------------------------------------------------------------
def _servicios_conocidos(cfg_path: Path) -> list[tuple[str, int]]:
    import yaml
    p = DEFENSA_DIR.parent / "monitoring" / "services.yaml"
    if not p.exists():
        return []
    s = yaml.safe_load(p.read_text()) or {}
    res = []
    for svc in s.get("services", []):
        port = svc.get("port")
        if not port and svc.get("url"):
            m = re.search(r":(\d+)", svc["url"].split("//", 1)[-1])
            port = int(m.group(1)) if m else 80
        if port:
            res.append((svc["name"], int(port)))
    return res


def _recarga_de(cmdline: str) -> tuple[str, bool]:
    for patron, recarga, seguro in RECARGAS:
        if re.search(patron, cmdline):
            return recarga, seguro
    return "reinicio", False


def _contenedores(vb: Vulnbox) -> dict[str, dict]:
    rc, out, _ = vb.correr("docker ps -q 2>/dev/null | xargs -r docker inspect 2>/dev/null")
    if rc != 0 or not out.strip():
        return {}
    res = {}
    for d in json.loads(out):
        nombre = d["Name"].lstrip("/")
        puertos = set()
        for _p, binds in (d.get("NetworkSettings", {}).get("Ports") or {}).items():
            for b in binds or []:
                if b.get("HostPort"):
                    puertos.add(int(b["HostPort"]))
        res[nombre] = {
            "puertos": puertos, "imagen": d["Config"].get("Image", ""),
            "workdir": d["Config"].get("WorkingDir") or "/",
            "cmd": " ".join((d["Config"].get("Entrypoint") or []) + (d["Config"].get("Cmd") or [])),
            "env": dict(e.split("=", 1) for e in d["Config"].get("Env") or [] if "=" in e),
            "montajes": [(m.get("Source"), m.get("Destination")) for m in d.get("Mounts", [])
                         if m.get("Type") == "bind"],
            "proyecto": d["Config"].get("Labels", {}).get("com.docker.compose.project", ""),
            "host_net": d.get("HostConfig", {}).get("NetworkMode") == "host",
        }
    return res


def _procesos_escuchando(vb: Vulnbox) -> dict[int, tuple[int, str, str]]:
    """puerto -> (pid, cmdline, cwd), para procesos del host."""
    rc, out, _ = vb.correr("ss -Hltnp 2>/dev/null")
    res = {}
    for l in out.splitlines():
        partes = l.split()
        if len(partes) < 4:
            continue
        try:
            puerto = int(partes[3].rsplit(":", 1)[1])
        except (ValueError, IndexError):
            continue
        m = re.search(r"pid=(\d+)", l)
        if not m or puerto in res:
            continue
        pid = int(m.group(1))
        _, info_p, _ = vb.correr(f"tr '\\0' ' ' < /proc/{pid}/cmdline; echo; readlink /proc/{pid}/cwd; "
                                 f"ps -o ppid= -p {pid}")
        lineas = (info_p.splitlines() + ["", "", ""])[:3]
        cmd, cwd, ppid = lineas[0].strip(), lineas[1].strip(), lineas[2].strip()
        # si es un worker, mirar al padre (el maestro dice gunicorn/uwsgi/xinetd)
        if ppid.isdigit() and int(ppid) > 1:
            _, pcmd, _ = vb.correr(f"tr '\\0' ' ' < /proc/{ppid}/cmdline")
            cmd = cmd + " | padre: " + pcmd.strip()
        res[puerto] = (pid, cmd, cwd)
    return res


def _sqlite_en(vb: Vulnbox, ruta: str, contenedor: str | None) -> list[str]:
    rc, out, _ = vb.correr(f"find {q(ruta)} -maxdepth 4 -type f \\( -name '*.db' -o -name '*.sqlite' "
                           f"-o -name '*.sqlite3' \\) 2>/dev/null | head -5", contenedor=contenedor)
    return [l for l in out.splitlines() if l.strip()]


def cmd_detectar(a):
    import yaml
    destino = DEFENSA_DIR / "defensa.yaml"
    if destino.exists() and not a.forzar and not a.config_salida:
        sys.exit(f"[X] Ya existe {destino}. Usa --forzar para reescribirlo o --config-salida OTRO.yaml")
    salida = Path(a.config_salida) if a.config_salida else destino
    if not a.vulnbox and not a.local:
        sys.exit("[X] Falta --vulnbox usuario@ip")
    vb = Vulnbox(None if a.local else a.vulnbox)
    vb.preparar("sin root no veo los procesos de otros usuarios ni Docker")
    try:
        conts = _contenedores(vb)
        procs = _procesos_escuchando(vb)
        conocidos = _servicios_conocidos(salida) or [(f"puerto_{p}", p) for p in sorted(procs) if p not in (22,)]
        servicios, revisar = [], []
        for nombre, puerto in conocidos:
            s = {"nombre": nombre}
            cont = next((n for n, d in conts.items() if puerto in d["puertos"]), None)
            if cont:
                d = conts[cont]
                # ¿el código está montado desde el host? entonces se parcha en el host
                montaje = next(((src, dst) for src, dst in d["montajes"]
                                if d["workdir"] == dst or d["workdir"].startswith(dst.rstrip("/") + "/")), None)
                if montaje:
                    s["ruta"] = montaje[0] + d["workdir"][len(montaje[1]):]
                else:
                    s["ruta"] = d["workdir"]
                    s["contenedor"] = cont
                _, top, _ = vb.correr(f"docker top {q(cont)} -eo args 2>/dev/null")
                recarga, seguro = _recarga_de(top + " " + d["cmd"])
                if recarga == "reinicio":
                    recarga = f"reinicio:docker restart {cont}"
                s["recarga"] = recarga
                bds = _sqlite_en(vb, s["ruta"], s.get("contenedor"))
                if bds:
                    s["bd"] = {"tipo": "sqlite", "ruta": bds[0]}
                    if s.get("contenedor"):
                        s["bd"]["contenedor"] = cont
                else:  # BD en otro contenedor del mismo proyecto compose
                    for n2, d2 in conts.items():
                        tipo = next((t for k, t in IMAGENES_BD.items() if k in d2["imagen"]), None)
                        if tipo and d2["proyecto"] and d2["proyecto"] == d["proyecto"]:
                            e = d2["env"]
                            if tipo == "mysql":
                                s["bd"] = {"tipo": "mysql", "contenedor": n2, "usuario": "root",
                                           "clave": e.get("MYSQL_ROOT_PASSWORD") or e.get("MARIADB_ROOT_PASSWORD", ""),
                                           "base": e.get("MYSQL_DATABASE") or e.get("MARIADB_DATABASE", "")}
                            else:
                                s["bd"] = {"tipo": "postgres", "contenedor": n2,
                                           "usuario": e.get("POSTGRES_USER", "postgres"),
                                           "base": e.get("POSTGRES_DB", e.get("POSTGRES_USER", "postgres"))}
                            break
                origen = f"contenedor {cont} ({d['imagen']})"
            elif puerto in procs:
                pid, cmd, cwd = procs[puerto]
                s["ruta"] = cwd or "/REVISAR"
                recarga, seguro = _recarga_de(cmd)
                s["recarga"] = recarga if recarga != "reinicio" else "reinicio:REVISAR (systemctl restart X)"
                bds = _sqlite_en(vb, s["ruta"], None)
                if bds:
                    s["bd"] = {"tipo": "sqlite", "ruta": bds[0]}
                origen = f"proceso {pid}: {cmd[:80]}"
            else:
                s.update(ruta="/REVISAR", recarga="ninguna")
                seguro, origen = False, "no encontré quién escucha ese puerto"
                revisar.append(f"{nombre}: {origen}")
            if not seguro:
                revisar.append(f"{nombre}: recarga '{s['recarga']}' (el proceso es persistente: un cambio "
                               "de código solo entra reiniciando; buscar si tiene recarga suave)")
            servicios.append(s)
            print(f"  {c(VERDE, nombre):20} :{puerto:<6} {origen}")
            print(f"  {'':20}  ruta {s['ruta']}{' (dentro de ' + s['contenedor'] + ')' if s.get('contenedor') else ''}"
                  f" | recarga {s['recarga']}{' | bd ' + s['bd']['tipo'] if s.get('bd') else ''}")
        cfg = {"vulnbox": a.vulnbox, "services_yaml": "../monitoring/services.yaml",
               "alert_secret": "../monitoring/secret.txt", "organizador": ["checker", "jury", "organizer"],
               "extra": [], "servicios": servicios}
        texto = ("# Generado por `defensa.py detectar`. Revisar lo marcado REVISAR.\n"
                 "# Explicación de cada campo: defensa.example.yaml\n"
                 + yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False))
        salida.write_text(texto, encoding="utf-8")
        ok(f"Config escrita en {salida}")
        for r in revisar:
            aviso("REVISAR " + r)
        if not _servicios_conocidos(salida):
            aviso("No hay monitoring/services.yaml: usé nombres puerto_N. Pongan los mismos nombres en los "
                  "dos archivos (parchar.py prueba cada parche con ese checker).")
    finally:
        vb.cerrar()


# --------------------------------------------------------------------------------------
# iniciar / vigilar / estado
# --------------------------------------------------------------------------------------
def _ns(**k):
    return argparse.Namespace(**k)


def cmd_iniciar(a):
    import guardian
    import respaldo
    cfg = cargar_config(a.config)
    vb = conectar(cfg, a.vulnbox, a.local)
    try:
        info("1/2 Respaldo completo (código, BD, hashes, espejo)")
        respaldo.cmd_completo(cfg, vb, _ns(servicio=None, cada=None))
        info("2/2 Foto buena de los archivos de acceso")
        guardian.cmd_foto(cfg, vb, a)
        ok("Listo. Ahora: python3 defensa/defensa.py vigilar")
    finally:
        vb.cerrar()


MIN_ENTRE_CORRIDAS = 3.0  # s: una ráfaga de alertas no hace correr una tarea en bucle


def _bucle(nombre: str, cada: float, funcion, parar: threading.Event, despertar: threading.Event):
    """Corre `funcion` cada `cada` s, o antes si alguien pone `despertar` (una alerta)."""
    while not parar.is_set():
        try:
            funcion()
        except SystemExit as e:
            error(f"[{nombre}] {e}")
        except Exception as e:  # una tarea que falla no tumba a las demás
            error(f"[{nombre}] {type(e).__name__}: {e}")
        parar.wait(MIN_ENTRE_CORRIDAS)
        despertar.wait(max(0.0, cada - MIN_ENTRE_CORRIDAS))
        despertar.clear()


def _edad_s(p: Path) -> float | None:
    return round(time.time() - p.stat().st_mtime) if p.exists() else None


def _resumen(cfg: dict, vb, estado_parches: dict[str, str]) -> dict:
    """Lo que el dashboard muestra en su panel Defensa (lo mismo que `estado`, sin checker)."""
    import parchar
    regs = parchar.leer_registro()
    parches = [{"id": r["id"], "svc": r["servicio"], "estado": estado_parches.get(r["id"], "?"),
                "nota": (r.get("nota") or "")[:60]}
               for r in regs if r["estado"] in ("aplicado", "aplicado_con_fallas")]
    completos = sorted((DATOS / "respaldos").glob("completo_*"))
    resp = {"completo": _edad_s(completos[-1]) if completos else None,
            "foto guardián": _edad_s(DATOS / "guardian" / "bueno" / "manifiesto.json")}
    for s in cfg["servicios"]:
        g = DATOS / "espejo" / s["nombre"] / ".git" / "index"
        resp[f"espejo {s['nombre']}"] = _edad_s(g)
        if s.get("bd"):
            d = DATOS / "respaldos" / "bd" / s["nombre"]
            vols = sorted(d.glob("*")) if d.exists() else []
            resp[f"bd {s['nombre']}"] = _edad_s(vols[-1]) if vols else None
    acciones = []
    b = DATOS / "bitacora.jsonl"
    for linea in (b.read_text(encoding="utf-8").splitlines()[-6:] if b.exists() else []):
        try:
            r = json.loads(linea)
        except ValueError:
            continue
        que = r.get("ruta") or r.get("id") or r.get("servicio") or ""
        acciones.append({"ts": r.get("ts", "")[-8:], "accion": r.get("accion", ""), "que": str(que)[:60]})
    return {"vulnbox": vb.destino or "local", "parches": parches[:15],
            "rollbacks": sum(r["estado"] == "deshecho_auto" for r in regs),
            "respaldos": resp, "acciones": acciones}


def _mandar_estado(cfg: dict, vb, bus, estado_parches: dict[str, str]):
    """Manda el resumen al dashboard por el bus (UDP: tiene que caber en un paquete)."""
    r = _resumen(cfg, vb, estado_parches)
    texto = json.dumps(r, ensure_ascii=False, separators=(",", ":"))
    while len(texto.encode()) > 3000 and (r["acciones"] or r["parches"]):
        (r["acciones"] or r["parches"]).pop(0 if r["acciones"] else -1)
        texto = json.dumps(r, ensure_ascii=False, separators=(",", ":"))
    bus.send(f"ESTADO|defensa|{texto}")


def _servicio_de(cfg: dict, ruta: str) -> tuple[dict, str] | None:
    """(servicio, ruta relativa) si `ruta` está dentro de la carpeta de un servicio."""
    for s in cfg["servicios"]:
        base = s.get("ruta", "").rstrip("/")
        if base and ruta.startswith(base + "/"):
            return s, ruta[len(base) + 1:]
    return None


def _reaccion(cfg: dict, msg: str) -> tuple[list[str], str | None]:
    """Qué hacer con una alerta del monitoreo: (tareas a correr YA, consejo para la persona).
    Solo adelanta lo que vigilar ya hace solo; nunca restaura código ni reinicia nada."""
    from alerts import CRITICA, clasificar, cuerpo
    gravedad, origen = clasificar(msg)
    if gravedad != CRITICA or origen not in ("FIM", "TRAMPA", "PROCESOS", "FLAGWATCH"):
        return [], None
    texto = cuerpo(msg)
    if origen == "FIM":
        if "(SISTEMA)" in texto:   # llave, cron, sudoers... -> el guardián lo deshace
            return ["guardian"], None
        m = re.search(r"(?:MODIFICADO|BORRADO|NUEVO) \(servicio\): (\S+)", texto)
        consejo = None
        if m and (sr := _servicio_de(cfg, m.group(1))):
            svc, rel = sr
            consejo = (f"si no fuimos nosotros: python3 defensa/respaldo.py historial {svc['nombre']}  y  "
                       f"python3 defensa/respaldo.py restaurar {svc['nombre']} {rel} --version V "
                       "(una versión de ANTES del cambio)")
        return ["parches"], consejo   # ¿era un archivo parchado? -> se reaplica ya
    if origen in ("TRAMPA", "PROCESOS"):  # un rival con shell suele dejar persistencia
        return ["guardian"], None
    m = re.match(r"(\S+):", texto)   # FLAGWATCH: "<servicio>: flag ..." -> hay que parchar
    nombre = m.group(1) if m else "el servicio"
    return [], (f"{nombre} está perdiendo flags: buscar el bug y  python3 defensa/parchar.py editar "
                f"{nombre} RUTA  (el exploit del rival lo guarda flagwatch)")


def _escuchar_monitoreo(cfg: dict, bus, despertadores: dict[str, threading.Event]):
    """Hilo: lee las alertas del bus y despierta al guardián o a los parches al instante."""
    for _ts, msg, ip in bus.listen():
        try:
            tareas, consejo = _reaccion(cfg, msg)
        except Exception as e:  # una alerta rara no tumba la escucha
            error(f"[monitoreo] {type(e).__name__}: {e}")
            continue
        listas = [t for t in tareas if t in despertadores]
        if listas:
            info(f"[monitoreo] {msg[:140]}  ->  corro ya: {', '.join(listas)}")
            for t in listas:
                despertadores[t].set()
        if consejo:
            aviso(f"[monitoreo] {msg[:140]}")
            print(f"            {consejo}", flush=True)


def _revisar_ssh(cfg, vb, bus):
    """Marca la defensa como ciega en su latido mientras no pueda hablar con el vulnbox."""
    try:
        rc, _, err = vb.correr("true", timeout=20)
        motivo = None if rc == 0 else (err.strip().splitlines() or [f"rc={rc}"])[-1][:120]
    except Exception as e:  # timeout u otro fallo del ssh
        motivo = f"{type(e).__name__}: {e}"[:120]
    if motivo and "vulnbox" not in bus.ciegos:
        bus.ciego("vulnbox", f"sin SSH al vulnbox: {motivo}")
        error(f"[ssh] sin conexión al vulnbox: {motivo}")
        avisar_equipo(cfg, f"🚨 sin SSH al vulnbox, la defensa está CIEGA ({motivo})")
    elif not motivo and "vulnbox" in bus.ciegos:
        bus.ve("vulnbox")
        ok("[ssh] conexión al vulnbox de vuelta")
        avisar_equipo(cfg, "✅ SSH al vulnbox de vuelta, la defensa vuelve a vigilar")


def cmd_vigilar(a):
    import guardian
    import parchar
    import respaldo
    cfg = cargar_config(a.config)
    vb = conectar(cfg, a.vulnbox, a.local)
    parar = threading.Event()

    def parches():
        activos = [r for r in parchar.leer_registro() if r["estado"] in ("aplicado", "aplicado_con_fallas")]
        for reg in activos:
            estado = parchar.estado_en_vulnbox(vb, cfg, reg)
            estado_parches[reg["id"]] = estado
            if estado == "original":
                aviso(f"[parches] {reg['id']} desapareció del vulnbox: lo reaplico")
                avisar_equipo(cfg, f"🔄 parche {reg['id']} desapareció (¿reset?): reaplicando")
                parchar.cmd_reaplicar(cfg, vb, _ns(si=True))
                return
            if estado in ("otro", "mezcla") and reg["id"] not in avisados:
                avisados.add(reg["id"])
                error(f"[parches] el archivo de {reg['id']} cambió y no es ni el original ni el parche")
                avisar_equipo(cfg, f"🚨 alguien cambió el archivo parchado de {reg['servicio']} ({reg['id']})")
    avisados: set[str] = set()
    estado_parches: dict[str, str] = {}  # id -> puesto/original/otro/mezcla (para el dashboard)

    tareas = []
    if (guardian.BUENO / "manifiesto.json").exists():
        tareas.append(("guardian", a.guardian, lambda: guardian.cmd_vigilar(
            cfg, vb, _ns(cada=0, solo_mostrar=False, una_vez=True))))
    else:
        aviso("Sin foto buena: el guardián no corre (primero: defensa.py iniciar)")
    tareas.append(("parches", a.parches, parches))
    if any(s.get("bd") for s in cfg["servicios"]):
        tareas.append(("bd", a.bd, lambda: respaldo.cmd_bd(cfg, vb, _ns(servicio=None, cada=None, guardar=50))))
    tareas.append(("espejo", a.espejo, lambda: respaldo.cmd_espejo(cfg, vb, _ns(servicio=None, cada=None, silencioso=True))))
    # Latido para latidos.py / dashboard: "defensa <vulnbox>" (--esperados defensa). Si se
    # corta el SSH, el latido sigue pero dice "ciego" y se avisa al equipo una vez.
    bus = bus_equipo(cfg)
    if bus:
        bus.latir(f"defensa {vb.destino or 'local'}")
        tareas.append(("ssh", 10, lambda: _revisar_ssh(cfg, vb, bus)))
        tareas.append(("dashboard", 15, lambda: _mandar_estado(cfg, vb, bus, estado_parches)))
    else:
        aviso("Sin secret.txt del monitoreo: la defensa no late ni avisa por el bus")
    despertadores = {nombre: threading.Event() for nombre, _, _ in tareas}
    for nombre, cada, f in tareas:
        info(f"{nombre}: cada {cada:g}s")
        threading.Thread(target=_bucle, args=(nombre, cada, f, parar, despertadores[nombre]),
                         daemon=True).start()
    if bus:  # alertas del monitoreo (fim, trampas, procwatch, flagwatch) -> reaccionar ya
        info("monitoreo: escuchando el bus (fim/trampas/procesos adelantan guardián y parches)")
        threading.Thread(target=_escuchar_monitoreo, args=(cfg, bus, despertadores), daemon=True).start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        parar.set()
        print("\n[*] Detenido")
    finally:
        vb.cerrar()


def _edad(p: Path) -> str:
    if not p.exists():
        return c(ROJO, "nunca")
    s = time.time() - p.stat().st_mtime
    txt = f"hace {int(s // 60)} min" if s >= 60 else f"hace {int(s)} s"
    return c(VERDE if s < 900 else AMARILLO, txt)


def cmd_estado(a):
    import parchar
    cfg = cargar_config(a.config)
    print(c(VERDE, "== Servicios (checker)"))
    for s in cfg["servicios"]:
        try:
            r = parchar.Checker(cfg, s["nombre"]).una()
            color = VERDE if r.estado == "OK" else ROJO
            print(f"  {s['nombre']:20} {c(color, r.estado):18} {r.ms}ms  {r.detalle[:70]}")
        except SystemExit as e:
            print(f"  {s['nombre']:20} {c(AMARILLO, 'SIN CHECKER')}  {str(e)[:90]}")
    print(c(VERDE, "== Parches"))
    regs = parchar.leer_registro()
    activos = [r for r in regs if r["estado"] in ("aplicado", "aplicado_con_fallas")]
    if activos and not a.sin_vulnbox:
        vb = conectar(cfg, a.vulnbox, a.local)
        try:
            for r in activos:
                e = parchar.estado_en_vulnbox(vb, cfg, r)
                print(f"  {r['id']:34} {c(VERDE if e == 'puesto' else ROJO, e):18} {r.get('nota', '')[:50]}")
        finally:
            vb.cerrar()
    else:
        print(f"  {len(activos)} activo(s)")
    print(f"  rollbacks automáticos: {sum(r['estado'] == 'deshecho_auto' for r in regs)}")
    print(c(VERDE, "== Respaldos"))
    completos = sorted((DATOS / "respaldos").glob("completo_*"))
    print(f"  completo:  {_edad(completos[-1]) if completos else c(ROJO, 'nunca')}")
    for s in cfg["servicios"]:
        d = DATOS / "respaldos" / "bd" / s["nombre"]
        if s.get("bd"):
            vols = sorted(d.glob("*")) if d.exists() else []
            print(f"  bd {s['nombre']:15} {_edad(vols[-1]) if vols else c(ROJO, 'nunca')}")
        g = DATOS / "espejo" / s["nombre"] / ".git"
        print(f"  espejo {s['nombre']:11} {_edad(g / 'index') if g.exists() else c(ROJO, 'nunca')}")
    print(f"  foto guardián: {_edad(DATOS / 'guardian' / 'bueno' / 'manifiesto.json')}")
    print(c(VERDE, "== Últimas acciones de la defensa"))
    b = DATOS / "bitacora.jsonl"
    for l in (b.read_text(encoding="utf-8").splitlines()[-8:] if b.exists() else []):
        r = json.loads(l)
        extra = r.get("ruta") or r.get("id") or r.get("servicio") or ""
        print(f"  {r['ts']}  {r['accion']:20} {str(extra)[:60]}")


def main():
    ap = argparse.ArgumentParser(description="Entrada única de la defensa.")
    ap.add_argument("--config")
    ap.add_argument("--vulnbox")
    ap.add_argument("--local", action="store_true", help="el 'vulnbox' es esta máquina (pruebas)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("detectar")
    p.add_argument("--forzar", action="store_true", help="reescribir defensa.yaml si ya existe")
    p.add_argument("--config-salida", help="escribir en otro archivo")
    sub.add_parser("iniciar")
    p = sub.add_parser("vigilar")
    p.add_argument("--guardian", type=float, default=10)
    p.add_argument("--parches", type=float, default=60)
    p.add_argument("--bd", type=float, default=300)
    p.add_argument("--espejo", type=float, default=120)
    p = sub.add_parser("estado")
    p.add_argument("--sin-vulnbox", action="store_true", help="no conectarse (solo lo local)")
    a = ap.parse_args()
    if a.cmd == "detectar" and not a.vulnbox:
        cfg_p = Path(a.config) if a.config else DEFENSA_DIR / "defensa.yaml"
        if cfg_p.exists():
            a.vulnbox = cargar_config(a.config).get("vulnbox")
    {"detectar": cmd_detectar, "iniciar": cmd_iniciar, "vigilar": cmd_vigilar, "estado": cmd_estado}[a.cmd](a)


if __name__ == "__main__":
    main()
