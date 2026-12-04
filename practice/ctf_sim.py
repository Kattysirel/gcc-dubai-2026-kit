#!/usr/bin/env python3
"""
Simulación local de una partida de Attack-Defense, en una sola PC, sin red real.
Sirve para que las 5 practiquen el flujo (checker, flags, defensa) antes de la red del
juego real. No sustituye una partida real contra las otras 4 PCs del equipo.

Por defecto usa rondas de 60s (igual al PDF oficial: "rounds last for 1 minute" en la
final de Dubái). Para practicar rápido, bajen la duración con --round-seconds.

Uso:
    python ctf_sim.py
    python ctf_sim.py --round-seconds 20 --rounds 4   # ensayo rápido
"""
import argparse
import queue
import threading
import time

commands = queue.Queue()
print_lock = threading.Lock()


def show(message):
    with print_lock:
        print(f"\n{time.strftime('%H:%M:%S')}  {message}", flush=True)


def read_commands():
    while True:
        try:
            commands.put(input("ctf> ").strip())
        except EOFError:
            commands.put("salir")
            return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--round-seconds", type=int, default=60, help="duración de cada ronda (oficial: 60s)")
    parser.add_argument("--rounds", type=int, default=6, help="rondas de la simulación")
    args = parser.parse_args()
    seconds_per_round = args.round_seconds
    total_rounds = args.rounds

    print(
        "\nCTF ATTACK-DEFENSE · SIMULACIÓN LOCAL\n"
        "Equipo: ECUADOR (ECU) | Servicios propios: portal, archivos\n"
        f"Duración: {total_rounds} rondas de {seconds_per_round} segundos\n"
        "Escribe ayuda para ver los comandos.\n"
    )
    threading.Thread(target=read_commands, daemon=True).start()

    points = {"ECU": 0, "RIVAL-A": 0, "RIVAL-B": 0}
    portal = "OK"
    portal_checks_ok = 0

    for round_number in range(1, total_rounds + 1):
        deadline = time.monotonic() + seconds_per_round
        flag = f"FLAG{{demo_r{round_number}_rival_a}}"
        flag_available = False
        flag_submitted = False

        show(
            f"RONDA {round_number}/{total_rounds} | "
            f"Checker ECU: portal={portal}, archivos=OK"
        )

        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()

            if not flag_available and remaining <= seconds_per_round * 0.75:
                flag_available = True
                show(
                    f"Equipo ECU | Una compañera comparte una flag de práctica: {flag}\n"
                    f"          Para registrarla escribe: enviar {flag}"
                )

            if round_number == 2 and portal == "OK" and remaining <= seconds_per_round * 0.4:
                portal = "MUMBLE"
                show(
                    "Checker ECU | El portal responde, pero el resultado es incorrecto.\n"
                    "          Puedes ensayar el relevo con: revisar portal"
                )

            try:
                command = commands.get(timeout=min(0.25, remaining))
            except queue.Empty:
                continue

            if command == "salir":
                return
            if command == "ayuda":
                show("equipos | estado | marcador | enviar <flag> | revisar portal | salir")
            elif command == "equipos":
                show(
                    "ECU       Ecuador       Servicios propios\n"
                    "RIVAL-A   Equipo rival  A\n"
                    "RIVAL-B   Equipo rival  B\n"
                    "JURADO    Checker, recepción de flags y puntuación"
                )
            elif command == "estado":
                show(f"ECU | portal={portal} | archivos=OK")
            elif command == "marcador":
                show("Marcador de práctica | " + " | ".join(
                    f"{team}: {score}" for team, score in points.items()
                ))
            elif command == "revisar portal":
                if portal == "MUMBLE":
                    portal = "RECUPERADO"
                    show("Defensa ECU | Revisión simulada completada. Pendiente del checker.")
                else:
                    show(f"Defensa ECU | Estado actual del portal: {portal}")
            elif command.startswith("enviar "):
                if command[7:].strip() != flag or not flag_available:
                    show("Jurado | Flag de práctica desconocida o de otra ronda.")
                elif flag_submitted:
                    show("Jurado | Esa flag ya fue registrada.")
                else:
                    flag_submitted = True
                    points["ECU"] += 10
                    show("Jurado | Flag aceptada. ECU suma 10 puntos de práctica.")
            elif command:
                show("Comando desconocido. Escribe ayuda.")

        if portal == "RECUPERADO":
            portal = "OK"
            show("Checker ECU | Recuperación verificada. Portal: OK.")

        if portal == "OK":
            portal_checks_ok += 1
            points["ECU"] += 5

        points["RIVAL-A"] += 8
        points["RIVAL-B"] += 6
        show(f"CIERRE RONDA {round_number} | Portal ECU: {portal}")

    show("FIN DE LA SIMULACIÓN")
    for team, score in sorted(points.items(), key=lambda item: -item[1]):
        print(f"  {team:<8} {score:>3} puntos")

    print(f"  Portal ECU: OK en {portal_checks_ok}/{total_rounds} cierres de ronda")


if __name__ == "__main__":
    main()
