"""
Adaptador de ejemplo para scoreboard_monitor.py (tipo: script).

Sirve si la plataforma del jurado NO es ForcAD. Hay que escribir UNA función, leer(), que
devuelva el estado de NUESTRO equipo en este formato:

    {
      "ronda": 42,                      # número de ronda actual (o None)
      "servicios": {
        "portal": {
          "estado": "OK",               # OK / MUMBLE / CORRUPT / DOWN (o el código numérico)
          "perdidas": 3,                # flags nuestras robadas (acumulado), o None
          "robadas": 10,                # flags que robamos en este servicio, o None
          "sla": 97.5,                  # 0..100 si la tabla lo muestra, o None
          "mensaje": "...",             # texto del checker si lo muestra
        },
        ...
      }
    }

Cómo encontrar de dónde sacar los datos: abrir el scoreboard en el navegador, F12 → pestaña
Red (Network) → recargar, y buscar la petición que trae el JSON de la tabla. Copiar esa URL.

Este ejemplo supone una API JSON inventada en <url>/api/scoreboard con la forma:
    {"round": 42, "teams": [{"name": "...", "services": [{"name": "...", "status": "UP",
     "lost": 3, "stolen": 10, "sla": 97.5, "message": ""}]}]}
"""
from __future__ import annotations


def leer(cfg: dict, get_json) -> dict:
    datos = get_json(cfg["url"].rstrip("/") + "/api/scoreboard")
    nuestro = next(t for t in datos["teams"]
                   if t["name"].lower() == str(cfg["equipo"]).lower())
    return {
        "ronda": datos.get("round"),
        "servicios": {
            s["name"]: {
                "estado": s.get("status"),
                "perdidas": s.get("lost"),
                "robadas": s.get("stolen"),
                "sla": s.get("sla"),
                "mensaje": s.get("message", ""),
            }
            for s in nuestro["services"]
        },
    }
