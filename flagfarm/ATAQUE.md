# Ataque — guía corta (flagfarm)

El objetivo: encontrar un bug en un servicio y, con él, **robar flags a los
rivales cada ronda automáticamente**. El runner y el envío ya están hechos; solo
pones el exploit y las IPs.

## Antes del juego (ya probado)
```bash
python3 practice/ctf_sim.py     # practica el flujo sin red real
```

## Cuando el jurado dé los datos
```bash
cp flagfarm/config.example.yaml flagfarm/config.yaml
```
Edita `config.yaml`: IPs de los rivales, formato de flag (regex), y cómo se
entrega la flag (HTTP o TCP) con la URL/token del jurado.

## Durante el juego — los 3 pasos

**1. Encuentra el bug** en UN servicio (mira el código del vulnbox, o el tráfico
que te capturó `traffic/flagwatch.py` cuando te atacaron: el mismo exploit sirve
contra los demás).

**2. Escribe el exploit.** Copia una plantilla de `exploits/` (empiezan por `_`,
el runner NO las ejecuta) a un nombre **sin** `_`:
```bash
cp flagfarm/exploits/_plantilla_sqli.py flagfarm/exploits/portal_sqli.py
```
Plantillas listas: SQLi, path traversal, IDOR, JWT con secreto fijo. Ajusta la
URL/parámetro y pruébala contra un rival:
```bash
python3 flagfarm/exploits/portal_sqli.py 10.10.1.1
```
Si imprime algo que parece una flag, ya está.

**3. Lánzalo contra todos.** Una ronda de prueba primero, luego en bucle:
```bash
python3 flagfarm/attack_runner.py --config flagfarm/config.yaml --once
python3 flagfarm/attack_runner.py --config flagfarm/config.yaml
```
El runner corre **cada exploit sin `_`** contra cada rival cada ronda, deduplica
y envía las flags al jurado. Todo queda en `flagfarm/flagfarm.log`.

## Cómo trabajan los 2 atacantes juntos (sin pisarse)

La granja lanza **cada exploit contra los 19 países** sola. Así que NO os repartís
países — os repartís **servicios**:

- Atacante A → servicios 1 y 2.
- Atacante B → servicios 3, 4 y 5.

Cada uno, cuando termina un exploit, lo deja en la carpeta `exploits/` de **una
sola granja** (una laptop de ataque con el `config.yaml` que tiene las 19 IPs).
La granja **recarga los exploits cada ronda**, así que en cuanto sueltas el
archivo ya empieza a usarse, sin reiniciar. El único desperdicio sería que los
dos hagan el exploit del MISMO servicio: por eso se reparten por servicio.

Para pasar el exploit a esa laptop: `scp`, o pégalo por el chat del equipo y el
que opera la granja lo guarda en `exploits/`.

## Aviso automático a defensa (importante)

Todos tienen el **mismo** servicio vulnerable. Si TÚ explotas el servicio 1 de un
rival, ese mismo bug lo tienes en TU vulnbox → defensa debe parcharlo ya.

La granja lo hace sola: en cuanto un exploit saca flags, **avisa por el bus del
equipo** (una vez por exploit) y sale en el tablero como alerta roja:

```
🚨 ATAQUE 'portal_sqli' funciona contra rivales -> PARCHAR ese servicio en nuestro vulnbox
```

Defensa ve el **nombre del exploit** y parcha ese servicio (ver `defensa/PARCHES.md`).
Para que funcione, en `config.yaml` la línea `alert_secret` debe apuntar al mismo
`secret.txt` que usan monitoreo y defensa.

## Reglas (no te descalifiquen)
- Nada de **DoS ni tráfico excesivo**: en IDOR/fuerza bruta, rangos cortos.
- **No borres flags** ni rompas servicios ajenos.
- Ataca **solo** a los vulnbox rivales, nada del organizador.
- **No compartas** exploits con otros equipos.
