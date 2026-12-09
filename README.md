# Kit del equipo — Attack/Defense CTF

Herramientas para un CTF de **ataque y defensa**. Todo está en **Python** y funciona
**sin internet y sin IA**. Cada laptop tiene **una misión** y abre un menú que solo le
muestra lo suyo.

Este documento es el tutorial del equipo: **cómo se instala, qué hace cada laptop y qué
le falta a cada una**. Léelo, pruébalo y mejóralo.

---

## 1. Instalación

### Con internet (lo normal, antes del juego)

Clona el repo y corre el setup en **cada** laptop:

```bash
git clone https://github.com/Kattysirel/gcc-dubai-2026-kit.git
cd gcc-dubai-2026-kit
```

```bash
sudo apt update && sudo apt install -y python3 python3-pip ngircd
bash setup.sh
```

- `setup.sh` instala las librerías de Python (`pyyaml`, `scapy`, `pwntools`).
- `ngircd` solo hace falta en la laptop que haga de servidor del chat (ver §6).

### Sin internet (laptop de respaldo)

Las librerías van ya descargadas en `vendor/wheels/` (se llevan por USB, no por git):

```bash
python3 -m pip install --no-index --find-links vendor/wheels pyyaml scapy pwntools
```

Procedimiento completo de respaldo y portabilidad en **`REDUNDANCIA.md`**.

### Comprobar que quedó lista

```bash
python3 -c "import yaml, scapy, pwn; print('deps OK')"
python3 practice/ctf_sim.py      # partida de práctica, 100% local
```

---

## 2. El menú (lo único que hay que recordar)

En cualquier laptop:

```bash
python3 ctf.py
```

Eliges el número de tu laptop y ves **solo tus pasos**, en orden. Cada opción explica
en palabras simples qué hace antes de ejecutar nada. También hay un **mapa visual**:
abre `guia.html` en el navegador (`xdg-open guia.html`).

No hace falta memorizar comandos: todo se lanza desde el menú.

---

## 3. Qué hace cada laptop (los roles)

| Laptop | Misión | Qué deja corriendo / su herramienta |
|---|---|---|
| **1 — Defensa** | Proteger nuestros servicios: respaldar, vigilar y parchar | `defensa/defensa.py vigilar` |
| **2 — Monitoreo** | Mirar el tablero y avisar cuando algo se ponga rojo | `monitoring/dashboard.py --bind 0.0.0.0` |
| **3 — Granja de ataques** | Lanzar los exploits a todos los rivales cada ronda | `flagfarm/attack_runner.py --config config.yaml` |
| **4 — Exploits** | Encontrar bugs y escribir los exploits que usa la granja | `flagfarm/probar.py exploits/mi_exploit.py IP` |
| **5 — Capitán / apoyo** | Coordinar, mirar el estado general, 2º de exploits | `defensa/defensa.py estado` |

---

## 4. Lo que le falta a cada rol (tareas pendientes)

El **código ya está hecho y probado**. Lo que falta es lo que depende de los datos
reales (que no están en el repo) o del trabajo de cada quien durante el juego:

### Laptop 1 — Defensa
- [ ] Al tener el vulnbox: correr **Detectar** y luego **Iniciar** (respaldo + foto limpia).
- [ ] Escribir **parches reales** cuando roben flags (recetas en `defensa/PARCHES.md`).
- Código listo: respaldo, vigilancia e hot-patch atómico funcionan.

### Laptop 2 — Monitoreo
- [ ] Copiar los configs reales: `monitoring/services.yaml` y `monitoring/scoreboard.yaml`.
- [ ] Poner la **misma** `monitoring/secret.txt` que las demás laptops (ver §6).
- Código listo: tablero, vigilantes (procesos, red, archivos, docker) y trampas.

### Laptop 3 — Granja de ataques
- [ ] Crear `flagfarm/config.yaml` con las **IPs de los rivales**, el **formato de flag**
      y el **endpoint de envío** reales.
- Código listo: el runner recarga exploits solo, dispara en paralelo y envía flags.

### Laptop 4 — Exploits  ← **el hueco principal**
- [ ] **Escribir los exploits concretos.** Las plantillas están
      (`sqli`, `blind_sqli`, `cmdi`, `ssti`, `pathtraversal`, `idor`, `jwt`, `authbypass`, `pwn`),
      pero el exploit real se escribe al **ver el bug del servicio**.
- [ ] Probarlos con `flagfarm/probar.py` y dejarlos en `flagfarm/exploits/` sin el `_`.
- Guía paso a paso en `flagfarm/ATAQUE.md`.

### Laptop 5 — Capitán / apoyo
- [ ] Coordinar: repartir servicios entre Exploits, vigilar el estado general.
- [ ] Respaldo: si una laptop muere, levanta su rol con el USB (ver `REDUNDANCIA.md`).

### Pendiente común (todas)
- [ ] Copiar los `*.example.*` a sus nombres reales (menú → `p` → *Copiar configs*).
- [ ] La **misma frase secreta** (`secret.txt`) en las 5 laptops.

---

## 5. La idea clave: un bug sirve para las dos cosas

Todas las vulnbox son **idénticas**. Así que cualquier bug que alguien encuentre sirve
para **atacar a los rivales Y para parchar lo nuestro** a la vez:

- Lo encuentra **Exploits** → se lo pasa a la **Granja** para robar flags a los rivales.
- A la vez → **Defensa** parcha ese mismo servicio en nuestro vulnbox.

La granja avisa sola: cuando un exploit funciona contra un rival, manda al tablero una
alerta **"ATAQUE: parchar ese servicio"** con el nombre del exploit. Defensa sabe qué
arreglar sin que nadie se lo diga a mano. **Ataque y defensa están unidos por el tablero.**

---

## 6. Cómo se conectan las 5 laptops

1. **Misma frase secreta** en las 5. Copia `monitoring/secret.example.txt` a
   `monitoring/secret.txt` y pon una frase cualquiera, **la misma en todas** (se pasa en
   persona, nunca por el repo). Con eso comparten el **bus de alertas**: lo que detecta
   una, lo ven las demás.
2. **El tablero** (Laptop 2) junta todo: servicios caídos, alertas, intrusos. Cualquier
   laptop lo abre en el navegador.
3. **Chat del equipo** (opcional): una laptop levanta el chat IRC y las demás se conectan.
   Ver `teamchat/README.md`.

---

## 7. Flujo durante el juego

**Al empezar (una vez):** copiar configs · misma `secret.txt` · Defensa → Detectar e Iniciar · Autoescaneo del vulnbox.

**Dejar corriendo, cada uno en su laptop:**
- Laptop 1 → **Vigilar**
- Laptop 2 → **Tablero** (y mirarlo todo el rato)
- Laptop 3 → **Granja en bucle**
- Laptop 4 y 5 → buscar bugs y escribir exploits

**Si algo se pone ROJO en el tablero:**
- *Te roban flags* → Laptop 1 **parcha** ese servicio.
- *Servicio caído* → Laptop 1 **restaura** el código.
- Alerta *"ATAQUE"* → **parchar** ese servicio (lo tenemos igual de vulnerable).

---

## 8. Reglas de oro (técnicas)

- **Nunca reiniciar un servicio para parcharlo.** Se reemplaza el archivo en caliente
  (atómico), con respaldo previo; si el parche rompe el servicio, se deshace solo.
- **Nunca firewall** ni filtrar tráfico; **nunca tocar** lo que no es nuestro.
- Detalles en `defensa/DEFENSA.md`.

---

## 9. Guías por tema

| Tema | Dónde |
|---|---|
| Empezar / menú | este README y `python3 ctf.py` |
| Mapa visual | `guia.html` |
| Defensa | `defensa/DEFENSA.md`, `defensa/PARCHES.md` |
| Monitoreo | `monitoring/MANUAL.txt` |
| Ataque | `flagfarm/ATAQUE.md` |
| Respaldo / sin internet | `REDUNDANCIA.md` |
| Chat del equipo | `teamchat/README.md` |
