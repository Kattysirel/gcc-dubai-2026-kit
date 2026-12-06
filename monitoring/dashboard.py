#!/usr/bin/env python3
"""
Dashboard HTML (item 12) para la máquina de Monitoreo: una sola página en el navegador con

  - Servicios: último estado y SLA de cada servicio según sla_monitor.py (sla_log.jsonl)
  - Jurado: lo que dice el scoreboard oficial (scoreboard_log.jsonl de scoreboard_monitor.py)
  - Vigías: quién está latiendo, quién está ciego o mudo (latidos del bus, item 10)
  - Defensa: parches puestos/perdidos, edad de los respaldos y últimas acciones, según el
    resumen que manda `defensa.py vigilar` por el bus cada 15 s (corre en otra laptop)
  - Alertas: todo lo que llega por el bus, con color por gravedad y filtros por origen

Solo muestra; no manda nada ni toca el vulnbox. La página no usa nada de internet (todo
va embebido), y los textos de las alertas se pintan como texto, nunca como HTML (pueden
traer cosas que mandó un atacante, p.ej. una línea de log).

Uso:
    python dashboard.py --secret-file secret.txt            # abrir http://127.0.0.1:8080
    python dashboard.py --secret-file secret.txt --bind 0.0.0.0 --port 8080
        # para que lo vean las otras laptops del equipo (no tiene contraseña: solo en la
        # red del equipo, nunca expuesto a la red de juego)
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from alerts import DEFAULT_PORT, ESTADO, LATIDO, AlertBus, clasificar, cuerpo

MAX_ALERTAS = 500
MIN_SILENCIO = 30.0  # igual que latidos.py


def leer_cola(ruta: Path, bytes_max: int = 400_000) -> list[dict]:
    """Últimas líneas JSON de un .jsonl (sin leer el archivo entero)."""
    if not ruta.exists():
        return []
    with ruta.open("rb") as f:
        f.seek(0, 2)
        f.seek(max(0, f.tell() - bytes_max))
        lineas = f.read().decode("utf-8", "replace").splitlines()
    out = []
    for linea in lineas:
        try:
            out.append(json.loads(linea))
        except ValueError:
            continue
    return out


class Estado:
    def __init__(self, sla_log: Path | None, sb_log: Path | None, historial: Path | None):
        self.sla_log, self.sb_log = sla_log, sb_log
        self.alertas: deque[dict] = deque(maxlen=MAX_ALERTAS)
        self.vigias: dict[str, dict] = {}
        self.defensa: dict[str, dict] = {}  # laptop -> último resumen de defensa.py vigilar
        self.lock = threading.Lock()
        self.n = 0
        if historial:  # lo que alerts.py listen guardó antes de que abriéramos el dashboard
            for d in leer_cola(historial)[-MAX_ALERTAS:]:
                self._agregar(d.get("t", 0), d.get("msg", ""), d.get("ip", ""))

    def _agregar(self, t: float, msg: str, ip: str):
        gravedad, origen = clasificar(msg)
        self.n += 1
        self.alertas.append({"id": self.n, "t": t, "hora": time.strftime("%H:%M:%S", time.localtime(t)),
                             "ip": ip, "gravedad": gravedad, "origen": origen, "texto": cuerpo(msg)})

    def mensaje(self, msg: str, ip: str):
        with self.lock:
            if msg.startswith(LATIDO):
                try:
                    nombre, host, pid, intervalo, estado = msg[len(LATIDO):].split("|", 4)
                    intervalo = float(intervalo)
                except ValueError:
                    return
                clave = f"{nombre}|{host}"
                v = self.vigias.get(clave)
                reinicios = (v["reinicios"] + (v["pid"] != pid)) if v else 0
                self.vigias[clave] = {"nombre": nombre, "host": host, "ip": ip, "pid": pid,
                                      "intervalo": intervalo, "estado": estado, "visto": time.time(),
                                      "reinicios": reinicios}
            elif msg.startswith(ESTADO + "defensa|"):
                try:
                    d = json.loads(msg[len(ESTADO + "defensa|"):])
                except ValueError:
                    return
                if isinstance(d, dict):
                    self.defensa[ip] = {"datos": d, "ip": ip, "visto": time.time()}
            else:
                self._agregar(time.time(), msg, ip)

    def servicios(self) -> list[dict]:
        if not self.sla_log:
            return []
        filas = leer_cola(self.sla_log)
        por: dict[str, dict] = {}
        for d in filas:
            s = por.setdefault(d["servicio"], {"total": 0, "ok": 0, "hist": deque(maxlen=20)})
            s["total"] += 1
            s["ok"] += d.get("estado") == "OK"
            s["hist"].append(d.get("estado"))
            s.update(ultimo=d)
        out = []
        for nombre, s in sorted(por.items()):
            u = s["ultimo"]
            out.append({"nombre": nombre, "estado": u.get("estado"), "ms": u.get("ms"),
                        "lento": u.get("lento"), "detalle": u.get("detalle", ""),
                        "hace": time.time() - u.get("ts", 0),
                        "sla": round(100 * s["ok"] / s["total"], 1) if s["total"] else None,
                        "hist": list(s["hist"])})
        return out

    def jurado(self) -> dict:
        if not self.sb_log:
            return {}
        filas = leer_cola(self.sb_log, 100_000)
        if not filas:
            return {}
        u = filas[-1]
        return {"ronda": u.get("ronda"), "hace": time.time() - u.get("ts", 0),
                "servicios": [{"nombre": n, **s} for n, s in sorted(u.get("servicios", {}).items())]}

    def foto(self, desde: int) -> dict:
        ahora = time.time()
        with self.lock:
            alertas = [a for a in self.alertas if a["id"] > desde]
            vigias = []
            for v in sorted(self.vigias.values(), key=lambda v: (v["nombre"], v["host"])):
                hace = ahora - v["visto"]
                mudo = hace > max(MIN_SILENCIO, 3 * v["intervalo"])
                vigias.append({**v, "hace": hace,
                               "situacion": "MUDO" if mudo else ("CIEGO" if v["estado"] != "ok" else "OK")})
            defensa = [{**v["datos"], "ip": v["ip"], "hace": ahora - v["visto"]}
                       for v in sorted(self.defensa.values(), key=lambda v: v["ip"])]
            criticas_10m = sum(1 for a in self.alertas
                               if a["gravedad"] == "CRITICA" and ahora - a["t"] < 600)
        return {"hora": time.strftime("%H:%M:%S"), "alertas": alertas, "vigias": vigias,
                "servicios": self.servicios(), "jurado": self.jurado(), "defensa": defensa,
                "criticas_10m": criticas_10m}


PAGINA = r"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Monitoreo — GCC Dubai 2026</title>
<style>
:root{--bg:#0f1115;--panel:#171a21;--borde:#262b36;--txt:#d7dbe3;--tenue:#8a93a6;
--rojo:#ff5c5c;--amar:#f2c14e;--verde:#4fd18b;--azul:#6aa8ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);
font:14px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{display:flex;gap:16px;align-items:center;padding:10px 16px;border-bottom:1px solid var(--borde);
position:sticky;top:0;background:var(--bg);z-index:2}
header h1{font-size:15px;margin:0;font-weight:600}
#semaforo{padding:4px 10px;border-radius:4px;font-weight:700}
.ok{color:var(--verde)}.av{color:var(--amar)}.cr{color:var(--rojo)}.in{color:var(--tenue)}
.bg-ok{background:#16351f;color:var(--verde)}.bg-av{background:#3a3115;color:var(--amar)}
.bg-cr{background:#401919;color:var(--rojo)}
header .sp{flex:1}header button{background:var(--panel);color:var(--txt);border:1px solid var(--borde);
border-radius:4px;padding:4px 10px;cursor:pointer;font:inherit}
main{display:grid;grid-template-columns:minmax(380px,1fr) 2fr;gap:12px;padding:12px}
@media (max-width:1000px){main{grid-template-columns:1fr}}
section{background:var(--panel);border:1px solid var(--borde);border-radius:6px;padding:10px 12px;min-width:0;overflow-x:auto}
section h2{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--tenue);margin:0 0 8px}
table{width:100%;border-collapse:collapse}td,th{padding:3px 6px;text-align:left;white-space:nowrap}
th{color:var(--tenue);font-weight:400;font-size:12px}tr+tr td{border-top:1px solid var(--borde)}
td.det{white-space:normal;color:var(--tenue);font-size:12px}
.hist{display:inline-flex;gap:1px}.hist i{width:3px;height:12px;display:inline-block;border-radius:1px}
.col{display:flex;flex-direction:column;gap:12px;min-width:0}
#filtros{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px}
#filtros label{border:1px solid var(--borde);border-radius:4px;padding:2px 8px;cursor:pointer;user-select:none}
#filtros input{margin:0 4px 0 0;vertical-align:-1px}
#alertas{max-height:calc(100vh - 170px);overflow:auto}
.al{display:grid;grid-template-columns:70px 22px 90px 1fr;gap:6px;padding:3px 0;border-top:1px solid var(--borde)}
.al .t{color:var(--tenue)}.al .o{color:var(--azul)}.al .x{white-space:pre-wrap;word-break:break-word}
.al.cr{background:#2a1414}.al.nueva{animation:fl 2s}@keyframes fl{from{background:#5a2020}}
.vacio{color:var(--tenue);font-style:italic}
</style></head><body>
<header><h1>Monitoreo del equipo</h1><span id="semaforo" class="bg-ok">…</span>
<span id="resumen" class="in"></span><span class="sp"></span><span id="hora" class="in"></span>
<button id="sonido" title="beep en cada alerta crítica">🔇 sonido</button></header>
<main>
 <div class="col">
  <section><h2>Servicios (sla_monitor)</h2><div id="servicios"></div></section>
  <section><h2>Jurado (scoreboard)</h2><div id="jurado"></div></section>
  <section><h2>Vigías</h2><div id="vigias"></div></section>
  <section><h2>Defensa (defensa.py vigilar)</h2><div id="defensa"></div></section>
 </div>
 <section><h2>Alertas</h2><div id="filtros"></div><div id="alertas"></div></section>
</main>
<script>
"use strict";
const G={CRITICA:["🚨","cr"],AVISO:["🟡","av"],OK:["✅","ok"],INFO:["·","in"]};
let ultimo=0, alertas=[], sonido=false, ctx=null, ocultos=new Set(), primera=true;
const $=id=>document.getElementById(id);
function el(tag,txt,cls){const e=document.createElement(tag);if(txt!=null)e.textContent=txt;if(cls)e.className=cls;return e}
function hace(s){s=Math.round(s);return s<90?s+"s":s<5400?Math.round(s/60)+"m":Math.round(s/3600)+"h"}
function claseEstado(e){e=(e||"").toUpperCase();return e==="OK"?"ok":(e==="LENTO"||e==="CHECK FAILED"?"av":"cr")}
function beep(){if(!sonido)return;try{ctx=ctx||new AudioContext();const o=ctx.createOscillator(),g=ctx.createGain();
o.frequency.value=880;g.gain.value=.15;o.connect(g);g.connect(ctx.destination);o.start();o.stop(ctx.currentTime+.25)}catch(e){}}
$("sonido").onclick=()=>{sonido=!sonido;$("sonido").textContent=sonido?"🔔 sonido":"🔇 sonido";if(sonido)beep()};
function tabla(cols,filas){const t=el("table"),h=el("tr");cols.forEach(c=>h.appendChild(el("th",c)));t.appendChild(h);
 filas.forEach(f=>{const tr=el("tr");f.forEach(c=>{const td=el("td");if(c instanceof Node)td.appendChild(c);
 else if(Array.isArray(c)){td.textContent=c[0];td.className=c[1]||""}else td.textContent=c??"";tr.appendChild(td)});t.appendChild(tr)});return t}
function pintarServicios(ss){const d=$("servicios");d.replaceChildren();
 if(!ss.length){d.appendChild(el("div","sin datos: correr sla_monitor.py en esta carpeta (escribe sla_log.jsonl)","vacio"));return}
 d.appendChild(tabla(["servicio","estado","ms","SLA","últimos","hace",""],ss.map(s=>{const h=el("span",null,"hist");
  s.hist.forEach(x=>{const i=el("i");i.style.background=x==="OK"?"var(--verde)":"var(--rojo)";i.title=x;h.appendChild(i)});
  const est=s.lento&&s.estado==="OK"?"LENTO":s.estado;const viejo=s.hace>60;
  return [s.nombre,[est,claseEstado(est)],s.ms??"",s.sla==null?"":s.sla+"%",h,[hace(s.hace),viejo?"cr":"in"],[s.estado==="OK"?"":s.detalle,"det"]]})))}
function pintarJurado(j){const d=$("jurado");d.replaceChildren();
 if(!j.servicios){d.appendChild(el("div","sin datos: correr scoreboard_monitor.py en esta carpeta","vacio"));return}
 d.appendChild(el("div",`ronda ${j.ronda??"?"} · leído hace ${hace(j.hace)}`,j.hace>120?"cr":"in"));
 d.appendChild(tabla(["servicio","estado","SLA","perdidas","robadas",""],j.servicios.map(s=>
  [s.nombre,[s.estado,claseEstado(s.estado)],s.sla==null?"":s.sla+"%",[s.perdidas??"",s.perdidas?"cr":""],s.robadas??"",[s.mensaje||"","det"]])))}
function pintarVigias(vs){const d=$("vigias");d.replaceChildren();
 if(!vs.length){d.appendChild(el("div","ningún vigía ha latido (¿corren con --alert-secret?)","vacio"));return}
 d.appendChild(tabla(["vigía","máquina","situación","hace","reinicios",""],vs.map(v=>
  [v.nombre,v.host,[v.situacion,v.situacion==="OK"?"ok":"cr"],hace(v.hace),[v.reinicios||"",v.reinicios?"av":""],[v.estado==="ok"?"":v.estado,"det"]])))}
const PARCHE={puesto:["puesto","ok"],original:["PERDIDO","cr"],otro:["CAMBIADO","cr"],mezcla:["CAMBIADO","cr"]};
function edadResp(s,extra){if(s==null)return["nunca","cr"];s+=extra;return[hace(s),s<900?"ok":"av"]}
function pintarDefensa(ds){const d=$("defensa");d.replaceChildren();
 if(!ds.length){d.appendChild(el("div","sin datos: correr defensa.py vigilar con el mismo secret.txt","vacio"));return}
 ds.forEach(x=>{const viejo=x.hace>60;
  d.appendChild(el("div",`${x.vulnbox} · desde ${x.ip} · hace ${hace(x.hace)}${viejo?" (¿se cayó vigilar?)":""}`,viejo?"cr":"in"));
  const ps=x.parches||[];
  if(ps.length)d.appendChild(tabla(["parche","servicio","estado","nota"],ps.map(p=>{const e=PARCHE[p.estado]||[p.estado,"av"];
   return[p.id,p.svc,e,[p.nota,"det"]]})));
  else d.appendChild(el("div","sin parches puestos","vacio"));
  if(x.rollbacks)d.appendChild(el("div",`rollbacks automáticos: ${x.rollbacks}`,"av"));
  const r=Object.entries(x.respaldos||{});
  if(r.length)d.appendChild(tabla(["respaldo","edad"],r.map(([k,v])=>[k,edadResp(v,x.hace)])));
  const ac=x.acciones||[];
  if(ac.length)d.appendChild(tabla(["hora","acción",""],ac.slice().reverse().map(a=>[a.ts,a.accion,[a.que,"det"]])))})}
function pintarFiltros(){const f=$("filtros");const origenes=[...new Set(alertas.map(a=>a.origen))].sort();
 const claves=["CRITICA","AVISO","OK",...origenes];if(f.dataset.k===claves.join())return;f.dataset.k=claves.join();f.replaceChildren();
 claves.forEach(k=>{const l=el("label"),c=el("input");c.type="checkbox";c.checked=!ocultos.has(k);
  c.onchange=()=>{c.checked?ocultos.delete(k):ocultos.add(k);pintarAlertas(false)};l.appendChild(c);l.appendChild(document.createTextNode(G[k]?G[k][0]+" "+k:k));f.appendChild(l)})}
function pintarAlertas(nuevas){const d=$("alertas");d.replaceChildren();const vis=alertas.filter(a=>!ocultos.has(a.gravedad)&&!ocultos.has(a.origen));
 if(!vis.length){d.appendChild(el("div","sin alertas","vacio"));return}
 vis.slice().reverse().forEach(a=>{const r=el("div",null,"al "+G[a.gravedad][1]+(nuevas&&nuevas.has(a.id)?" nueva":""));
  r.appendChild(el("span",a.hora,"t"));r.appendChild(el("span",G[a.gravedad][0]));r.appendChild(el("span",a.origen,"o"));
  const x=el("span",a.texto,"x");x.title="desde "+a.ip;r.appendChild(x);d.appendChild(r)})}
async function tic(){try{const r=await fetch("estado.json?desde="+ultimo,{cache:"no-store"});const e=await r.json();
 $("hora").textContent="actualizado "+e.hora;
 const nuevas=new Set(e.alertas.map(a=>a.id));if(e.alertas.length){ultimo=e.alertas[e.alertas.length-1].id;
  alertas=alertas.concat(e.alertas).slice(-500);if(!primera&&e.alertas.some(a=>a.gravedad==="CRITICA"))beep()}
 pintarServicios(e.servicios);pintarJurado(e.jurado||{});pintarVigias(e.vigias);pintarDefensa(e.defensa||[]);pintarFiltros();
 if(e.alertas.length||primera)pintarAlertas(primera?null:nuevas);
 const caidos=e.servicios.filter(s=>s.estado!=="OK").length+(e.jurado.servicios||[]).filter(s=>s.estado!=="OK").length;
 const malV=e.vigias.filter(v=>v.situacion!=="OK").length;
 const perdidos=(e.defensa||[]).reduce((n,x)=>n+(x.parches||[]).filter(p=>p.estado!=="puesto"&&p.estado!=="?").length,0);
 const sem=$("semaforo");const rojo=caidos||malV||e.criticas_10m||perdidos;
 sem.textContent=rojo?"REVISAR":"TODO OK";sem.className=rojo?"bg-cr":"bg-ok";
 $("resumen").textContent=`${caidos} servicio(s) mal · ${malV} vigía(s) mudo/ciego · ${e.criticas_10m} crítica(s) en 10 min${perdidos?` · ${perdidos} parche(s) perdido(s)`:""}`;
 document.title=(rojo?"🚨 ":"")+"Monitoreo";primera=false
}catch(err){$("hora").textContent="⚠ sin conexión con dashboard.py";$("semaforo").textContent="SIN DATOS";$("semaforo").className="bg-av"}}
tic();setInterval(tic,2000);
</script></body></html>
"""


def main():
    p = argparse.ArgumentParser(description="Dashboard HTML del monitoreo (solo muestra).")
    p.add_argument("--secret-file", default="secret.txt")
    p.add_argument("--bus-port", type=int, default=DEFAULT_PORT)
    p.add_argument("--bind", default="127.0.0.1", help="0.0.0.0 para que lo vea el equipo")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--sla-log", default="sla_log.jsonl", help="'' para no mostrar servicios")
    p.add_argument("--scoreboard-log", default="scoreboard_log.jsonl", help="'' para no mostrar jurado")
    p.add_argument("--historial", default="alertas_log.jsonl",
                   help="historial de alerts.py listen para no arrancar vacío; '' para no usar")
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)

    with open(args.secret_file, "r", encoding="utf-8") as f:
        bus = AlertBus(f.read().strip(), port=args.bus_port)
    estado = Estado(Path(args.sla_log) if args.sla_log else None,
                    Path(args.scoreboard_log) if args.scoreboard_log else None,
                    Path(args.historial) if args.historial else None)

    def escuchar():
        for _ts, msg, ip in bus.listen(latidos=True, estados=True):
            estado.mensaje(msg, ip)

    threading.Thread(target=escuchar, daemon=True).start()

    pagina = PAGINA.encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            ruta, _, query = self.path.partition("?")
            if ruta in ("/", "/index.html"):
                cuerpo_http, tipo = pagina, "text/html; charset=utf-8"
            elif ruta == "/estado.json":
                desde = 0
                for par in query.split("&"):
                    if par.startswith("desde="):
                        try:
                            desde = int(par[6:])
                        except ValueError:
                            pass
                cuerpo_http = json.dumps(estado.foto(desde), ensure_ascii=False).encode("utf-8")
                tipo = "application/json; charset=utf-8"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(cuerpo_http)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'")
            self.end_headers()
            self.wfile.write(cuerpo_http)

        def log_message(self, *a):
            pass  # no llenar la terminal con cada refresco

    srv = ThreadingHTTPServer((args.bind, args.port), Handler)
    print(f"[*] Dashboard en http://{'127.0.0.1' if args.bind == '0.0.0.0' else args.bind}:{args.port}/ "
          f"(solo muestra; escucha el bus en el puerto {args.bus_port}). Ctrl+C para salir.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
