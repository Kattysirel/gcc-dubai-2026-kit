# Redundancia — que todo siga si una compu muere

Objetivo: cualquier integrante puede levantar **ataque + defensa + monitoreo** en su
compu en pocos minutos, **sin internet** y **sin el repo privado de GitHub** (prohibido
durante el juego). Todo viaja en **USB**.

El código ya corre standalone (solo Python + 2–3 librerías). Lo único que falta en una
compu nueva es: las librerías (van offline en `vendor/wheels/`) y los datos del juego
(configs + `secret.txt`, que NO están en git).

---

## 1. Qué llevar en el USB

- **El repo completo** (esta carpeta `gcc-dubai-2026-kit/`).
- **`vendor/wheels/`** — las librerías ya descargadas (~53 MB). NO están en git; cópialas
  a mano al USB.
- **Los configs reales y la clave** una vez que el jurado dé los datos (ver §4). También
  fuera de git.

Verifica antes de viajar:

```bash
ls vendor/wheels/ | wc -l    # debe dar ~39 archivos .whl
```

---

## 2. Instalar en una compu nueva (SIN internet)

Desde la carpeta del repo, con el USB ya copiado al disco:

```bash
python3 -m pip install --no-index --find-links vendor/wheels pyyaml scapy pwntools
```

Comprueba que entró todo:

```bash
python3 -c "import yaml, scapy, pwn; print('deps OK')"
```

> Nota: `pwntools` solo hace falta para exploits de **binario/pwn**. Para SQLi, IDOR, JWT,
> path traversal, etc. basta con `pyyaml` (stdlib + requests ya viene con los wheels).

### Si da error "externally-managed-environment" (Kali/Debian)

Usa un entorno virtual (recomendado) o fuerza la instalación:

```bash
# opción A (limpia): venv
python3 -m venv .venv && . .venv/bin/activate
pip install --no-index --find-links vendor/wheels pyyaml scapy pwntools

# opción B (rápida): al sistema
python3 -m pip install --break-system-packages --no-index --find-links vendor/wheels pyyaml scapy pwntools
```

---

## 3. Regenerar los wheels (solo CON internet, antes del viaje)

Los wheels son **específicos del Python y del sistema** con que se descargaron
(aquí: Python 3.14, Linux x86_64). Si una compu de respaldo usa otra versión de Python u
otro sistema, **vuelve a descargarlos en esa compu** mientras haya internet:

```bash
python3 -m pip download -d vendor/wheels pyyaml scapy pwntools pip setuptools wheel
```

Lo ideal: que **todas las compus del equipo usen el mismo Python** (misma imagen de Kali),
así un solo `vendor/wheels/` sirve para todas.

---

## 4. Datos del juego (NO están en git — copiar a mano en cada compu)

Estos archivos tienen datos reales (IPs, tokens, flags, claves) y por eso están en
`.gitignore`. Hay que crearlos/copiarlos en **cada** compu el día del juego:

| Archivo | De dónde sale | Para qué |
|---|---|---|
| `flagfarm/config.yaml` | copiar de `config.example.yaml` + datos del jurado | IPs rivales, regex de flag, endpoint de envío |
| `monitoring/services.yaml` | copiar de `services.example.yaml` | servicios a vigilar (SLA) |
| `monitoring/scoreboard.yaml` | copiar de `scoreboard.example.yaml` | leer el marcador |
| `defensa/defensa.yaml` | copiar de `defensa.example.yaml` | datos del vulnbox a defender |
| `monitoring/secret.txt` | **la MISMA en todas las compus** | clave del bus de alertas entre máquinas |

> **Clave compartida:** `monitoring/secret.txt` debe ser **idéntica** en todas las compus,
> o el monitoreo entre máquinas no se entiende (las alertas van firmadas con HMAC). Cópiala
> por USB, no la generes de nuevo en cada compu.

Crear los configs de golpe:

```bash
cp flagfarm/config.example.yaml      flagfarm/config.yaml
cp monitoring/services.example.yaml  monitoring/services.yaml
cp monitoring/scoreboard.example.yaml monitoring/scoreboard.yaml
cp defensa/defensa.example.yaml      defensa/defensa.yaml
# luego editar cada uno con los datos que dé el jurado
```

---

## 5. Prueba rápida de que una compu quedó lista

```bash
# simulador de attack-defense, 100% local, sin red
python3 practice/ctf_sim.py

# defensa en modo local (esta máquina como 'vulnbox' de prueba)
python3 defensa/defensa.py --local estado

# cargar una plantilla de exploit contra un target de prueba
python3 flagfarm/probar.py flagfarm/exploits/_plantilla_sqli.py 127.0.0.1
```

Si los tres arrancan sin `ModuleNotFoundError`, esa compu puede tomar el relevo.

---

## 6. Reparto sugerido (que no dependa de una sola persona)

- Mínimo **2 compus** con el kit completo + `vendor/wheels/` + configs + `secret.txt`.
- Si una muere: la otra ya tiene todo; solo conecta el Ethernet y sigue.
- `monitoring/remoto.py` usa `ssh` por línea de comandos (sin librerías extra), así que
  desde cualquier compu se puede vigilar/parchar el vulnbox si hay acceso SSH.
