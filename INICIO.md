# Empezar — guía rápida

Todo el kit en un solo menú. **Instala y prueba esto ANTES de viajar** (durante
la competencia no hay IA de confianza ni repos privados: todo tiene que estar ya
descargado y funcionando).

## 1. Clonar el repo (en cada laptop del equipo)
```bash
git clone <URL-DEL-REPO> gcc-dubai-2026-kit
cd gcc-dubai-2026-kit
```

## 2. Instalar lo necesario (una vez)
```bash
sudo apt update && sudo apt install -y python3 python3-pip ngircd
bash setup.sh
```
- `setup.sh` instala las librerías de Python (pyyaml, scapy, pwntools).
- `ngircd` es el servidor del **chat del equipo** (solo hace falta en el laptop
  que hará de servidor; ver `teamchat/README.md`).

## 3. Abrir el menú
```bash
python3 ctf.py
```
Desde ahí lanzas todo:

| Opción | Para qué |
|---|---|
| **Defensa** | detectar, iniciar, vigilar, estado, parchar, restaurar |
| **Monitoreo** | tablero web, manual, trampas |
| **Ataque** | runner de exploits, guía |
| **Chat del equipo** | levantar el IRC para copiar/pegar IPs y flags |
| **Preparación y práctica** | copiar configs, autoescaneo, simulador |

## 4. Ensayar antes de ir (lo más importante)
En el menú → **Preparación y práctica → Simulador**. Practica el flujo de defensa
y parcheo sin red real, hasta que te salga solo.

## Durante la competencia (día 12)
- Los datos reales (IPs, servicios, formato de flag) los da el jurado: en el menú
  usa **Preparación → Copiar los config.example** y rellena los archivos.
- La defensa y el monitoreo se dejan **corriendo** (opciones "DEJAR CORRIENDO").
- El ataque: ver `flagfarm/ATAQUE.md`.

## Guías por tema
- Defensa: `defensa/DEFENSA.md` y `defensa/PARCHES.md`
- Monitoreo: `monitoring/MANUAL.txt`
- Ataque: `flagfarm/ATAQUE.md`
- Chat: `teamchat/README.md`
