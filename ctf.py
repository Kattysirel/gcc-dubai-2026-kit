#!/usr/bin/env python3
"""
ctf.py — menu por ROLES del kit (GCC Dubai 2026).

Cada laptop tiene UNA mision. Abres, eliges tu rol una vez, y ves solo tus pasos,
grandes y claros, con una explicacion antes de ejecutar nada.

    python3 ctf.py

NO reimplementa nada: solo llama a los scripts del repo.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent
PY = sys.executable or "python3"


def limpiar() -> None:
    os.system("clear" if os.name != "nt" else "cls")


def pedir(texto: str, por_defecto: str = "") -> str:
    val = input(f"  {texto}" + (f" [{por_defecto}]" if por_defecto else "") + ": ").strip()
    return val or por_defecto


def correr(cmd: list[str], cwd: Path | None = None, desc: str = "") -> None:
    """Explica la accion, muestra el comando y lo ejecuta si confirmas."""
    if desc:
        print("\n  " + desc.strip().replace("\n", "\n  "))
    print(f"\n  Comando que se va a ejecutar:\n    $ {' '.join(cmd)}\n")
    if input("  Enter para ejecutarlo, o q para volver: ").strip().lower() == "q":
        return
    try:
        subprocess.run(cmd, cwd=str(cwd or REPO))
    except KeyboardInterrupt:
        pass
    except FileNotFoundError as e:
        print(f"  [X] No se encontro: {e}")
    input("\n  --- Enter para volver ---")


# ===========================================================================
# ACCIONES (cada una: (etiqueta, funcion)). Se reparten entre los roles.
# ===========================================================================

def ac_detectar():
    vb = pedir("vulnbox (usuario@ip)")
    correr([PY, "defensa/defensa.py", "detectar"] + (["--vulnbox", vb] if vb else []),
           desc="Se conecta al vulnbox y descubre que servicios tiene. Escribe defensa.yaml. "
                "Hazlo al recibir el vulnbox.")

def ac_iniciar():
    correr([PY, "defensa/defensa.py", "iniciar"],
           desc="Respaldo completo + 'foto' del vulnbox limpio. UNA vez, al principio.")

def ac_vigilar():
    correr([PY, "defensa/defensa.py", "vigilar"],
           desc="DEJALO CORRIENDO todo el juego: deshace llaves/cron/cuentas plantadas y reaplica "
                "los parches que desaparezcan.")

def ac_estado():
    correr([PY, "defensa/defensa.py", "estado"],
           desc="Resumen rapido de como esta la defensa ahora.")

def ac_parchar():
    svc = pedir("servicio"); ruta = pedir("ruta del archivo"); nota = pedir("que arregla")
    correr([PY, "defensa/parchar.py", "editar", svc, ruta, "--nota", nota],
           desc="Abre el archivo para editarlo; al guardar lo aplica seguro (si rompe el servicio, "
                "lo deshace solo). Usalo cuando te roban flags. Mira defensa/PARCHES.md.")

def ac_lista_parches():
    correr([PY, "defensa/parchar.py", "lista"], desc="Los parches que pusiste y su ID.")

def ac_deshacer():
    correr([PY, "defensa/parchar.py", "deshacer", pedir("ID del parche")],
           desc="Quita un parche (p.ej. si rompio algo).")

def ac_restaurar():
    correr([PY, "defensa/respaldo.py", "restaurar", pedir("servicio"), "--aplicar"],
           desc="Devuelve un servicio a la ultima version buena. Si un rival te rompio archivos.")

def ac_tablero():
    correr([PY, "dashboard.py", "--bind", "0.0.0.0"], cwd=REPO / "monitoring",
           desc="Abre la pagina web con el estado de todo. DEJALA CORRIENDO y abrela en el "
                "navegador. Es lo que miras tu todo el juego.")

def ac_manual():
    correr(["less" if os.name != "nt" else "more", "MANUAL.txt"], cwd=REPO / "monitoring",
           desc="El manual: que hace cada vigilante y como arrancarlo.")

def ac_trampas():
    correr([PY, "trampas.py", "plantar", "--ssh", pedir("vulnbox (usuario@ip)")],
           cwd=REPO / "monitoring",
           desc="Pone archivos trampa en el vulnbox: si un rival los abre, salta alerta. "
                "Avisa al equipo de NO abrirlos.")

def ac_granja_once():
    correr([PY, "attack_runner.py", "--config", "config.yaml", "--once"], cwd=REPO / "flagfarm",
           desc="Lanza los exploits UNA vez contra todos los rivales. Para probar antes del bucle.")

def ac_granja_bucle():
    correr([PY, "attack_runner.py", "--config", "config.yaml"], cwd=REPO / "flagfarm",
           desc="DEJALO CORRIENDO: cada ronda roba flags a los rivales y las manda al jurado solo. "
                "Necesita config.yaml con las IPs.")

def ac_ver_ataque():
    correr(["less" if os.name != "nt" else "more", "ATAQUE.md"], cwd=REPO / "flagfarm",
           desc="Guia de ataque paso a paso (texto plano).")

def ac_copiar_plantilla():
    print("\n  Plantillas: sqli, blind_sqli, cmdi, ssti, pathtraversal, idor, jwt, authbypass, pwn")
    cual = pedir("cual plantilla (ej. sqli)")
    nombre = pedir("nombre nuevo del exploit (ej. portal_sqli)")
    origen = REPO / "flagfarm" / "exploits" / f"_plantilla_{cual}.py"
    destino = REPO / "flagfarm" / "exploits" / f"{nombre}.py"
    if not origen.exists():
        print(f"  [X] No existe la plantilla: {origen.name}")
    else:
        shutil.copy(origen, destino)
        print(f"  + creado: flagfarm/exploits/{nombre}.py  -> editalo (busca 'CAMBIA ESTO')")
    input("\n  --- Enter para volver ---")

def ac_probar_exploit():
    exp = pedir("archivo del exploit (ej. exploits/portal_sqli.py)")
    tgt = pedir("IP del rival a probar (vacio = todos)")
    cmd = [PY, "probar.py", exp] + ([tgt] if tgt else [])
    correr(cmd, cwd=REPO / "flagfarm",
           desc="Prueba tu exploit sin tocar la granja: dice cuantas flags saca por objetivo.")

def ac_copiar_configs():
    print("\n  Creo los archivos de config que falten (los editas luego con los datos del jurado).\n")
    for origen, destino in [
        ("flagfarm/config.example.yaml", "flagfarm/config.yaml"),
        ("monitoring/services.example.yaml", "monitoring/services.yaml"),
        ("monitoring/scoreboard.example.yaml", "monitoring/scoreboard.yaml"),
        ("monitoring/secret.example.txt", "monitoring/secret.txt"),
        ("defensa/defensa.example.yaml", "defensa/defensa.yaml"),
    ]:
        d = REPO / destino
        if d.exists():
            print(f"  = ya existe: {destino}")
        elif (REPO / origen).exists():
            shutil.copy(REPO / origen, d); print(f"  + creado:    {destino}")
    input("\n  --- Enter para volver ---")

def ac_selfscan():
    correr([PY, "selfscan/selfscan.py", pedir("vulnbox (usuario@ip)")],
           desc="Mira NUESTRO vulnbox como un rival y hace un reporte. Arregla primero los ROJOS.")

def ac_simulador():
    correr([PY, "practice/ctf_sim.py"],
           desc="Partida de practica en esta PC. Ensaya aqui hasta que te salga sola.")


# ===========================================================================
# ROLES: icono, nombre, mision, y los pasos (en orden) de ese rol.
# ===========================================================================
ROLES = [
    ("", "LAPTOP 1", "Defensa: proteger nuestros servicios (respaldar, vigilar y parchar).", [
        ("1) Detectar servicios del vulnbox", ac_detectar),
        ("2) Iniciar (respaldo + foto limpia)", ac_iniciar),
        ("3) Vigilar (DEJAR CORRIENDO)", ac_vigilar),
        ("Parchar un servicio (te roban flags)", ac_parchar),
        ("Restaurar codigo (lo rompieron)", ac_restaurar),
        ("Lista de parches", ac_lista_parches),
        ("Deshacer un parche", ac_deshacer),
        ("Estado de la defensa", ac_estado),
    ]),
    ("", "LAPTOP 2", "Monitoreo: mirar el tablero y avisar cuando algo se ponga rojo.", [
        ("1) Tablero (DEJAR CORRIENDO y mirarlo)", ac_tablero),
        ("2) Plantar trampas en el vulnbox", ac_trampas),
        ("Ver el MANUAL (vigilantes uno por uno)", ac_manual),
    ]),
    ("", "LAPTOP 3", "Granja de ataques: operar el runner (lanza los exploits a todos).", [
        ("1) Probar UNA ronda", ac_granja_once),
        ("2) Correr en bucle (DEJAR CORRIENDO)", ac_granja_bucle),
        ("Ver la guia de ataque", ac_ver_ataque),
    ]),
    ("", "LAPTOP 4", "Exploits: encontrar bugs y escribir los exploits que usa la granja.", [
        ("1) Ver la guia y las plantillas", ac_ver_ataque),
        ("2) Copiar una plantilla para trabajar", ac_copiar_plantilla),
        ("3) Probar mi exploit contra un rival", ac_probar_exploit),
    ]),
    ("", "LAPTOP 5", "Capitan / apoyo: coordinar, mirar el estado general y echar una mano.", [
        ("Tablero general", ac_tablero),
        ("Estado de la defensa", ac_estado),
        ("Simulador de practica", ac_simulador),
    ]),
]

PREP = ("", "PREPARACION (antes del juego)",
        "Lo de antes: crear configs, autoescaneo y ensayar.", [
    ("Copiar los config.example -> reales", ac_copiar_configs),
    ("Autoescaneo del vulnbox", ac_selfscan),
    ("Simulador: ensayar sin red real", ac_simulador),
])

GUIA = """
¿POR DONDE EMPIEZO?

Cada laptop tiene UNA mision (elige tu rol en el menu). En resumen:

  ANTES DEL JUEGO:  Preparacion > Copiar configs. Misma frase secreta en las 5 laptops.
  AL RECIBIR EL VULNBOX:  Defensa > Detectar, Iniciar. Preparacion > Autoescaneo.
  DURANTE:  Defensa > Vigilar | Monitoreo > Tablero | Granja > Correr en bucle.
  SI SE PONE ROJO:  te roban flags -> parchar | servicio caido -> restaurar |
                    alerta ATAQUE -> parchar ese servicio (lo tienes igual).

Solo tocas 2 cosas: este MENU (tu rol) y el TABLERO (la web que mira y avisa).
"""


def vista_rol(icono: str, nombre: str, mision: str, pasos) -> None:
    while True:
        limpiar()
        print(f"=== {nombre} ===")
        print(f"TU MISION: {mision}\n")
        for i, (etq, _) in enumerate(pasos, 1):
            print(f"  {i}. {etq}")
        print("\n  q. Volver a elegir rol")
        op = input("\n> ").strip().lower()
        if op == "q":
            return
        if op.isdigit() and 1 <= int(op) <= len(pasos):
            pasos[int(op) - 1][1]()


def main() -> None:
    while True:
        limpiar()
        print("==================================================")
        print("  GCC Dubai 2026 — ¿cual es tu laptop?")
        print("==================================================")
        print("  Elige tu laptop. Veras solo TUS pasos.\n")
        for i, (icono, nombre, mision, _) in enumerate(ROLES, 1):
            print(f"  {i}. {nombre}")
            print(f"       {mision}")
        print(f"\n  p. {PREP[1]}")
        print("  g. ¿Por donde empiezo? (guia rapida)")
        print("  v. Ver la guia visual (mapa en el navegador)")
        print("  q. Salir")
        op = input("\n> ").strip().lower()
        if op == "q":
            print("Hasta luego."); return
        if op == "g":
            limpiar(); print(GUIA); input("\n  --- Enter para volver ---")
        elif op == "v":
            correr(["xdg-open", "guia.html"], desc="Abre el mapa visual del kit en el navegador.")
        elif op == "p":
            vista_rol(PREP[0], PREP[1], PREP[2], PREP[3])
        elif op.isdigit() and 1 <= int(op) <= len(ROLES):
            icono, nombre, mision, pasos = ROLES[int(op) - 1]
            vista_rol(icono, nombre, mision, pasos)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nHasta luego.")
