#!/usr/bin/env python3
"""
ctf.py — menu guiado del kit (GCC Dubai 2026).

Una lista con numeros. Escribes un numero y hace la cosa. Cada opcion te explica,
en palabras simples, QUE es y CUANDO se usa, antes de ejecutar nada.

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
    resp = input("  Enter para ejecutarlo, o q para volver sin hacer nada: ").strip().lower()
    if resp == "q":
        return
    try:
        subprocess.run(cmd, cwd=str(cwd or REPO))
    except KeyboardInterrupt:
        pass
    except FileNotFoundError as e:
        print(f"  [X] No se encontro: {e}")
    input("\n  --- Enter para volver al menu ---")


# ---------------------------------------------------------------------------
# Guia: ¿por donde empiezo?
# ---------------------------------------------------------------------------
GUIA = """
¿POR DONDE EMPIEZO?   (el dia del juego, en orden)

En realidad solo tocas 2 cosas: este MENU y el TABLERO (la pagina web que solo
mira y avisa). Todo lo demas son piezas que estos usan por dentro.

ANTES DEL JUEGO (una vez):
  - Preparacion > Copiar los config.example   (crea los archivos para llenar)
  - Pon la MISMA frase secreta del equipo en las 5 laptops (monitoring/secret.txt)

CUANDO TE DEN EL VULNBOX:
  - Defensa > Detectar servicios     (descubre que hay)
  - Defensa > Iniciar                (respaldo + foto del vulnbox limpio)
  - Preparacion > Autoescaneo        (que ve un rival primero; arregla los ROJOS)

DURANTE EL JUEGO (dejar corriendo, cada uno en su terminal):
  - Defensa > Vigilar                (deshace cosas plantadas, reaplica parches)
  - Monitoreo > Tablero              (la web que miras todo el rato)
  - Ataque > Correr en bucle         (roba flags a los rivales)

SI ALGO SE PONE ROJO EN EL TABLERO:
  - "Te roban flags"   -> Defensa > Parchar ese servicio
  - "Servicio caido"   -> Defensa > Restaurar codigo
  - Alerta "ATAQUE"    -> parchar ese servicio (lo tienes igual de vulnerable)

Tu trabajo: mirar el tablero y actuar cuando algo se ponga rojo.
"""


def guia() -> None:
    limpiar()
    print(GUIA)
    input("\n  --- Enter para volver al menu ---")


# ---------------------------------------------------------------------------
# Secciones. Cada accion lleva su explicacion (desc) en palabras simples.
# ---------------------------------------------------------------------------

def m_defensa():
    def detectar():
        vb = pedir("vulnbox (usuario@ip)")
        correr([PY, "defensa/defensa.py", "detectar"] + (["--vulnbox", vb] if vb else []),
                desc="Se conecta al vulnbox y descubre que servicios tiene. Escribe un "
                     "archivo (defensa.yaml) que luego usa la defensa. Hazlo al recibir el vulnbox.")

    def parchar():
        svc = pedir("servicio (su nombre)")
        ruta = pedir("ruta del archivo a arreglar")
        nota = pedir("nota corta (que arregla)")
        correr([PY, "defensa/parchar.py", "editar", svc, ruta, "--nota", nota],
                desc="Abre el archivo para que lo edites; al guardar, aplica el cambio de forma "
                     "segura (con respaldo y, si rompe el servicio, lo deshace solo). Usalo cuando "
                     "te roban flags de un servicio. Mira antes defensa/PARCHES.md.")

    def deshacer():
        idp = pedir("ID del parche (vlo en 'Lista de parches')")
        correr([PY, "defensa/parchar.py", "deshacer", idp],
                desc="Quita un parche que pusiste antes (p.ej. si rompio algo).")

    def restaurar():
        svc = pedir("servicio")
        correr([PY, "defensa/respaldo.py", "restaurar", svc, "--aplicar"],
                desc="Devuelve los archivos de un servicio a la ultima version buena. Usalo si un "
                     "rival te rompio archivos y el servicio se cayo.")

    return ("Defensa — proteger NUESTRO vulnbox",
            "Detectar, respaldar, vigilar y parchar nuestros servicios.", [
        ("Detectar servicios del vulnbox", detectar),
        ("Iniciar (respaldo + foto del vulnbox limpio)",
         lambda: correr([PY, "defensa/defensa.py", "iniciar"],
                        desc="Hace un respaldo completo y guarda una 'foto' del vulnbox limpio. "
                             "Hazlo UNA vez, al principio, antes de que nadie lo toque.")),
        ("Vigilar (DEJAR CORRIENDO todo el juego)",
         lambda: correr([PY, "defensa/defensa.py", "vigilar"],
                        desc="Deja esto corriendo en su terminal todo el juego: deshace llaves/cron/"
                             "cuentas que planten los rivales y reaplica los parches que desaparezcan.")),
        ("Estado (una pantalla con todo)",
         lambda: correr([PY, "defensa/defensa.py", "estado"],
                        desc="Un resumen rapido de como esta la defensa ahora mismo.")),
        ("Parchar un archivo (cuando te roban flags)", parchar),
        ("Lista de parches aplicados",
         lambda: correr([PY, "defensa/parchar.py", "lista"],
                        desc="Muestra los parches que pusiste y su ID.")),
        ("Deshacer un parche", deshacer),
        ("Restaurar codigo de un servicio (si lo rompieron)", restaurar),
    ])


def m_monitoreo():
    md = REPO / "monitoring"
    return ("Monitoreo — mirar y avisar",
            "Herramientas que SOLO miran y avisan. El tablero es lo que miras tu.", [
        ("Tablero (la web que miras todo el juego, DEJAR CORRIENDO)",
         lambda: correr([PY, "dashboard.py", "--bind", "0.0.0.0"], cwd=md,
                        desc="Abre una pagina web con el estado de todo: servicios, alertas, quien "
                             "entro. Dejala corriendo y abrela en el navegador. Es lo que miras tu.")),
        ("Ver el MANUAL de monitoreo (los vigilantes, uno por uno)",
         lambda: correr(["less" if os.name != "nt" else "more", "MANUAL.txt"], cwd=md,
                        desc="El manual completo: que hace cada vigilante y como arrancarlo.")),
        ("Plantar trampas (archivos senuelo en el vulnbox)",
         lambda: correr([PY, "trampas.py", "plantar", "--ssh", pedir("vulnbox (usuario@ip)")], cwd=md,
                        desc="Pone archivos trampa en el vulnbox: si un rival los abre, salta una "
                             "alerta -> sabes que entro. Avisa al equipo de NO abrirlos.")),
    ])


def m_ataque():
    fd = REPO / "flagfarm"
    return ("Ataque — robar flags a los rivales",
            "La granja lanza tus exploits contra todos los rivales cada ronda.", [
        ("Probar UNA ronda (para ver si funciona)",
         lambda: correr([PY, "attack_runner.py", "--config", "config.yaml", "--once"], cwd=fd,
                        desc="Lanza tus exploits una sola vez contra todos los rivales. Para probar "
                             "que todo esta bien antes de dejarlo en bucle.")),
        ("Correr en bucle (DEJAR CORRIENDO)",
         lambda: correr([PY, "attack_runner.py", "--config", "config.yaml"], cwd=fd,
                        desc="Deja esto corriendo: cada ronda roba flags a los rivales y las manda "
                             "al jurado solo. Necesita config.yaml con las IPs rivales.")),
        ("Ver la guia de ataque (paso a paso)",
         lambda: correr(["less" if os.name != "nt" else "more", "ATAQUE.md"], cwd=fd,
                        desc="Como encontrar un bug, elegir una plantilla y lanzarla. Texto plano.")),
    ])


def m_chat():
    return ("Chat del equipo — copiar y pegar IPs/flags",
            "Chat IRC en la LAN para pegar texto entre las 5 laptops.", [
        ("Levantar el chat (en ESTE portatil, DEJAR CORRIENDO)",
         lambda: correr(["bash", "teamchat/levantar.sh"],
                        desc="Convierte este portatil en el 'servidor' del chat. Los demas se "
                             "conectan con HexChat a la IP que aparece. Solo UNO hace esto.")),
        ("Ver como se conectan los demas",
         lambda: correr(["less" if os.name != "nt" else "more", "teamchat/README.md"],
                        desc="Pasos para que el resto del equipo entre al chat.")),
    ])


def m_preparar():
    def copiar_configs():
        print("\n  Creo los archivos de config que faltan (copiando los de ejemplo).")
        print("  Luego tienes que EDITARLOS con los datos reales que de el jurado.\n")
        pares = [
            ("flagfarm/config.example.yaml", "flagfarm/config.yaml"),
            ("monitoring/services.example.yaml", "monitoring/services.yaml"),
            ("monitoring/scoreboard.example.yaml", "monitoring/scoreboard.yaml"),
            ("monitoring/secret.example.txt", "monitoring/secret.txt"),
            ("defensa/defensa.example.yaml", "defensa/defensa.yaml"),
        ]
        for origen, destino in pares:
            d = REPO / destino
            if d.exists():
                print(f"  = ya existe: {destino} (no lo toco)")
            elif (REPO / origen).exists():
                shutil.copy(REPO / origen, d)
                print(f"  + creado:    {destino}  (editalo con los datos reales)")
        input("\n  --- Enter para volver ---")

    def selfscan():
        vb = pedir("vulnbox (usuario@ip)")
        correr([PY, "selfscan/selfscan.py", vb],
                desc="Mira NUESTRO vulnbox como lo veria un rival y hace un reporte. Atiende "
                     "primero lo que salga en ROJO. Hazlo al recibir el vulnbox.")

    return ("Preparacion y practica",
            "Lo de antes del juego: crear configs, autoescaneo y ensayar.", [
        ("Copiar los config.example -> reales (para llenar)", copiar_configs),
        ("Autoescaneo del vulnbox (que ve un rival primero)", selfscan),
        ("Simulador: ensayar sin red real (MUY recomendado)",
         lambda: correr([PY, "practice/ctf_sim.py"],
                        desc="Una partida de practica en esta misma PC. Ensaya aqui la defensa "
                             "hasta que te salga sola, antes del dia 12.")),
    ])


SECCIONES = [m_defensa, m_monitoreo, m_ataque, m_chat, m_preparar]


def submenu(titulo: str, intro: str, items) -> None:
    while True:
        limpiar()
        print(f"=== {titulo} ===")
        print(f"{intro}\n")
        for i, (etq, _) in enumerate(items, 1):
            print(f"  {i}. {etq}")
        print("\n  q. Volver atras")
        op = input("\n> ").strip().lower()
        if op == "q":
            return
        if op.isdigit() and 1 <= int(op) <= len(items):
            items[int(op) - 1][1]()


def main() -> None:
    while True:
        limpiar()
        print("==================================================")
        print("  GCC Dubai 2026 — menu del kit")
        print("==================================================")
        print("  Escribe un numero y Enter. Cada opcion te explica")
        print("  que hace antes de ejecutar nada.\n")
        print("  0. ¿Por donde empiezo?  (leeme primero)\n")
        secciones = [c() for c in SECCIONES]
        for i, (titulo, hint, _) in enumerate(secciones, 1):
            print(f"  {i}. {titulo}")
            print(f"       {hint}")
        print("\n  q. Salir")
        op = input("\n> ").strip().lower()
        if op == "q":
            print("Hasta luego.")
            return
        if op == "0":
            guia()
        elif op.isdigit() and 1 <= int(op) <= len(secciones):
            titulo, hint, items = secciones[int(op) - 1]
            submenu(titulo, hint, items)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nHasta luego.")
