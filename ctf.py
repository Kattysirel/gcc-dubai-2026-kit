#!/usr/bin/env python3
"""
ctf.py — menu unico del kit (GCC Dubai 2026).

Un solo lugar para lanzar defensa, monitoreo, ataque, chat y practica, sin tener
que recordar comandos. NO reimplementa nada: solo llama a los scripts del repo.

    python3 ctf.py

Cada accion muestra el comando exacto y te deja ejecutarlo (Enter) o volver (q).
Las acciones "dejar corriendo" (vigilar, dashboard, chat) ocupan esta terminal
hasta que pulses Ctrl+C; abre otra terminal y otro ctf.py para varias a la vez.
"""
from __future__ import annotations

import os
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


def correr(cmd: list[str], cwd: Path | None = None) -> None:
    """Muestra el comando y lo ejecuta en esta terminal (hereda stdin/stdout)."""
    mostrado = " ".join(cmd)
    print(f"\n  $ {mostrado}\n")
    resp = input("  Enter para ejecutar, q para volver: ").strip().lower()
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
# Cada menu es una lista de (etiqueta, funcion). La funcion arma y corre el cmd.
# ---------------------------------------------------------------------------

def m_defensa() -> list[tuple[str, object]]:
    def detectar():
        vb = pedir("vulnbox (usuario@ip)")
        correr([PY, "defensa/defensa.py", "detectar", "--vulnbox", vb] if vb
                else [PY, "defensa/defensa.py", "detectar"])

    def parchar():
        svc = pedir("servicio")
        ruta = pedir("ruta del archivo (dentro del servicio)")
        nota = pedir("nota (que arregla)")
        correr([PY, "defensa/parchar.py", "editar", svc, ruta, "--nota", nota])

    def deshacer():
        idp = pedir("ID del parche (vlo con 'lista parches')")
        correr([PY, "defensa/parchar.py", "deshacer", idp])

    def restaurar():
        svc = pedir("servicio")
        correr([PY, "defensa/respaldo.py", "restaurar", svc, "--aplicar"])

    return [
        ("Detectar servicios (escribe defensa.yaml)", detectar),
        ("Iniciar (respaldo + foto buena del vulnbox limpio)",
         lambda: correr([PY, "defensa/defensa.py", "iniciar"])),
        ("Vigilar (DEJAR CORRIENDO todo el juego)",
         lambda: correr([PY, "defensa/defensa.py", "vigilar"])),
        ("Estado (una pantalla con todo)",
         lambda: correr([PY, "defensa/defensa.py", "estado"])),
        ("Parchar un archivo", parchar),
        ("Lista de parches aplicados",
         lambda: correr([PY, "defensa/parchar.py", "lista"])),
        ("Deshacer un parche", deshacer),
        ("Restaurar codigo de un servicio a la ultima version buena", restaurar),
    ]


def m_monitoreo() -> list[tuple[str, object]]:
    md = REPO / "monitoring"
    return [
        ("Dashboard (tablero web del equipo, DEJAR CORRIENDO)",
         lambda: correr([PY, "dashboard.py", "--bind", "0.0.0.0"], cwd=md)),
        ("Ver el MANUAL de monitoreo (todos los vigilantes)",
         lambda: correr(["less" if os.name != "nt" else "more", "MANUAL.txt"], cwd=md)),
        ("Plantar trampas (archivos senuelo en el vulnbox)",
         lambda: correr([PY, "trampas.py", "plantar", "--ssh", pedir("vulnbox (usuario@ip)")], cwd=md)),
    ]


def m_ataque() -> list[tuple[str, object]]:
    fd = REPO / "flagfarm"
    return [
        ("Probar UNA ronda (--once)",
         lambda: correr([PY, "attack_runner.py", "--config", "config.yaml", "--once"], cwd=fd)),
        ("Correr en bucle (DEJAR CORRIENDO)",
         lambda: correr([PY, "attack_runner.py", "--config", "config.yaml"], cwd=fd)),
        ("Ver la guia de ataque (ATAQUE.md)",
         lambda: correr(["less" if os.name != "nt" else "more", "ATAQUE.md"], cwd=fd)),
    ]


def m_chat() -> list[tuple[str, object]]:
    return [
        ("Levantar el chat del equipo (IRC, DEJAR CORRIENDO)",
         lambda: correr(["bash", "teamchat/levantar.sh"])),
        ("Ver como se conectan los demas (README)",
         lambda: correr(["less" if os.name != "nt" else "more", "teamchat/README.md"])),
    ]


def m_preparar() -> list[tuple[str, object]]:
    def copiar_configs():
        pares = [
            ("flagfarm/config.example.yaml", "flagfarm/config.yaml"),
            ("monitoring/services.example.yaml", "monitoring/services.yaml"),
            ("monitoring/scoreboard.example.yaml", "monitoring/scoreboard.yaml"),
            ("monitoring/secret.example.txt", "monitoring/secret.txt"),
            ("defensa/defensa.example.yaml", "defensa/defensa.yaml"),
        ]
        print()
        for origen, destino in pares:
            d = REPO / destino
            if d.exists():
                print(f"  = ya existe: {destino} (no lo toco)")
            else:
                (REPO / origen).exists() and __import__("shutil").copy(REPO / origen, d)
                print(f"  + creado:    {destino}  (editalo con los datos reales)")
        input("\n  --- Enter para volver ---")

    def selfscan():
        vb = pedir("vulnbox (usuario@ip)")
        correr([PY, "selfscan/selfscan.py", vb])

    return [
        ("Copiar los config.example -> reales (para llenar)", copiar_configs),
        ("Autoescaneo del vulnbox (que ve un rival primero)", selfscan),
        ("Simulador de practica (ensayar sin red real)",
         lambda: correr([PY, "practice/ctf_sim.py"])),
    ]


MENU_PRINCIPAL = [
    ("Defensa", m_defensa),
    ("Monitoreo", m_monitoreo),
    ("Ataque", m_ataque),
    ("Chat del equipo", m_chat),
    ("Preparacion y practica", m_preparar),
]


def submenu(titulo: str, items: list[tuple[str, object]]) -> None:
    while True:
        limpiar()
        print(f"=== {titulo} ===\n")
        for i, (etq, _) in enumerate(items, 1):
            print(f"  {i}. {etq}")
        print("\n  q. Volver")
        op = input("\n> ").strip().lower()
        if op == "q":
            return
        if op.isdigit() and 1 <= int(op) <= len(items):
            items[int(op) - 1][1]()


def main() -> None:
    while True:
        limpiar()
        print("==============================================")
        print("  GCC Dubai 2026 - menu del kit")
        print("==============================================\n")
        for i, (etq, _) in enumerate(MENU_PRINCIPAL, 1):
            print(f"  {i}. {etq}")
        print("\n  q. Salir")
        op = input("\n> ").strip().lower()
        if op == "q":
            print("Hasta luego.")
            return
        if op.isdigit() and 1 <= int(op) <= len(MENU_PRINCIPAL):
            etq, constructor = MENU_PRINCIPAL[int(op) - 1]
            submenu(etq, constructor())


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nHasta luego.")
