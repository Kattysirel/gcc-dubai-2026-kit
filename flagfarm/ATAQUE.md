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

## Reglas (no te descalifiquen)
- Nada de **DoS ni tráfico excesivo**: en IDOR/fuerza bruta, rangos cortos.
- **No borres flags** ni rompas servicios ajenos.
- Ataca **solo** a los vulnbox rivales, nada del organizador.
- **No compartas** exploits con otros equipos.
