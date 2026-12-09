# GCC Cybersecurity Dubai 2026 — Kit del equipo

Herramientas para el Attack-Defense CTF del Global Coding Championship.
Todo funciona **sin internet y sin IA** (durante el juego no se pueden usar), con
scripts en Python. Cada laptop tiene UNA misión y abre un menú que solo le muestra
lo suyo.


## 1. Cómo descargarlo (en CADA laptop)

En cada una de las 5 laptops, abre una terminal y escribe:

```bash
git clone https://github.com/Kattysirel/gcc-dubai-2026-kit.git
cd gcc-dubai-2026-kit
```

Hazlo ANTES de viajar y deja el repo descargado. Durante la competencia no se
puede acceder a repos privados ni a internet con cuenta.


## 2. Instalarlo (una vez por laptop)

```bash
sudo apt update && sudo apt install -y python3 python3-pip ngircd
bash setup.sh
```

- `setup.sh` instala las librerías de Python (pyyaml, scapy, pwntools).
- `ngircd` solo hace falta en la laptop que haga de servidor del chat.


## 3. Cómo se usa: el menú

En cualquier laptop:

```bash
python3 ctf.py
```

Se abre un menú. **Eliges el número de tu laptop** y ves solo tus pasos, en orden.
Cada opción te explica en palabras simples qué hace antes de ejecutar nada.

También hay una **guía visual**: abre `guia.html` en el navegador (`xdg-open guia.html`).
Es un mapa de una pantalla con una tarjeta por laptop.


## 4. Qué hace cada laptop

| Laptop | Misión | Comando principal |
|---|---|---|
| **Laptop 1 — Defensa** | Proteger nuestros servicios: respaldar, vigilar y parchar | `python3 defensa/defensa.py vigilar` |
| **Laptop 2 — Monitoreo** | Mirar el tablero y avisar si algo se pone rojo | `python3 monitoring/dashboard.py --bind 0.0.0.0` |
| **Laptop 3 — Granja de ataques** | Lanzar los exploits a todos los rivales cada ronda | `python3 flagfarm/attack_runner.py --config config.yaml` |
| **Laptop 4 — Exploits** | Encontrar bugs y escribir los exploits | `python3 flagfarm/probar.py exploits/mi_exploit.py IP` |
| **Laptop 5 — Capitán / apoyo** | Coordinar, mirar el estado general, 2º de exploits | `python3 defensa/defensa.py estado` |

Todo se lanza desde el menú (`python3 ctf.py`); no hace falta recordar comandos.


## 5. Cómo se conectan las 5 entre sí

1. **Misma frase secreta** en las 5 laptops. Copia `monitoring/secret.example.txt`
   a `monitoring/secret.txt` y pon una frase cualquiera, la MISMA en todas (se la
   pasan en persona, nunca por el repo). Con eso, todas comparten el **bus de
   alertas**: lo que detecta una, lo ven las demás en el tablero.
2. **El tablero** (Laptop 2) junta todo: servicios caídos, alertas, quién entró.
   Todas las laptops pueden abrirlo en el navegador.
3. **Chat del equipo** (opcional): para pegar IPs y flags entre las 5. Ver
   `teamchat/README.md`. Una laptop levanta el chat, las demás se conectan con HexChat.


## 6. El orden del día (día 12)

**Antes del juego (una vez):**
- Menú → `p` (Preparación) → Copiar los config.example a sus nombres reales.
- Misma frase secreta en las 5 laptops.

**Al recibir el vulnbox:**
- Laptop 1 → Detectar servicios, luego Iniciar (respaldo + foto limpia).
- Preparación → Autoescaneo (qué ve un rival primero; arregla los ROJOS).

**Durante el juego (dejar corriendo, cada uno en su laptop):**
- Laptop 1 → Vigilar.
- Laptop 2 → Tablero (y mirarlo todo el rato).
- Laptop 3 → Granja en bucle.
- Laptop 4 y 5 → buscar bugs y escribir exploits.

**Si algo se pone ROJO en el tablero:**
- "Te roban flags" → Laptop 1 parcha ese servicio.
- "Servicio caído" → Laptop 1 restaura el código.
- Alerta "ATAQUE" → parchar ese servicio (lo tenemos igual de vulnerable).


## 7. La idea clave: un bug sirve para las dos cosas

Las 20 vulnbox son IDÉNTICAS. Así que **cualquier bug que alguien encuentre sirve
para atacar a los rivales Y para parchar lo nuestro** al mismo tiempo:

- Lo encuentra Exploits (Laptop 4/5) → se lo pasa a la Granja (Laptop 3) para robar
  flags a los 19 rivales.
- A la vez → Defensa (Laptop 1) parcha ese mismo servicio en nuestro vulnbox.

La granja lo avisa sola: cuando un exploit funciona contra un rival, manda al
tablero una alerta roja **"ATAQUE: parchar ese servicio"**, con el nombre del
exploit. Así Defensa sabe qué arreglar sin que nadie se lo diga a mano.


## 8. Cómo funciona la granja (Laptop 3)

El exploit se escribe UNA vez y la granja lo dispara sola cada ronda:

1. Exploits escribe el exploit y lo prueba con `flagfarm/probar.py`.
2. Lo deja en `flagfarm/exploits/` (con nombre SIN `_`).
3. La granja lo recarga sola y lo lanza contra las 19 IPs cada ronda, junta las
   flags nuevas y las manda al jurado. No repite flags ya enviadas.
4. Si un rival se parcha, ese exploit deja de darle flags a ESE rival; los demás
   siguen. Nadie tiene que intervenir.

Los dos de exploits se reparten por **servicio** (no por país): la granja ya cubre
todos los países sola. Guía completa en `flagfarm/ATAQUE.md`.


## 9. Regla de oro de la defensa

**Nunca reiniciar un servicio para parcharlo.** Se reemplaza el archivo en caliente
(atómico), con respaldo previo; si el parche rompe el servicio, se deshace solo.
Nunca firewall, nunca tocar lo del organizador. Detalles en `defensa/DEFENSA.md` y
las recetas de parches en `defensa/PARCHES.md`.


## 10. Checklist antes de viajar

- [ ] Las 5 laptops con el repo clonado (sin depender de internet el día 12).
- [ ] `bash setup.sh` corrido en cada una.
- [ ] `ngircd` y un cliente IRC (HexChat) instalados y el chat probado.
- [ ] Adaptador USB-Ethernet y enchufe tipo G (la conexión es solo por cable).
- [ ] Ensayada la defensa en el simulador (`practice/ctf_sim.py`) hasta que salga sola.
- [ ] Probado SSH al vulnbox sin contraseña (con llave).


## Guías por tema

- Empezar / menú: este README y `python3 ctf.py`
- Mapa visual: `guia.html`
- Defensa: `defensa/DEFENSA.md` y `defensa/PARCHES.md`
- Monitoreo: `monitoring/MANUAL.txt`
- Ataque: `flagfarm/ATAQUE.md`
- Chat del equipo: `teamchat/README.md`
