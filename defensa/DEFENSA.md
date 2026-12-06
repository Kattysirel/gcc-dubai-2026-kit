# Defensa: qué correr y qué hacer en cada incidente

Objetivo: **el SLA nunca baja**. Nunca reiniciar un servicio para "arreglar" algo; nunca
firewall; nunca tocar lo del organizador. Las alertas las da el monitoreo; aquí está cómo actuar.

## Lo de todos los días: 4 comandos

```bash
python3 defensa/defensa.py detectar --vulnbox root@IP   # escribe defensa.yaml solo (revisar lo marcado REVISAR)
python3 defensa/defensa.py iniciar                      # respaldo completo + foto buena (vulnbox limpio)
python3 defensa/defensa.py vigilar                      # dejar corriendo todo el juego
python3 defensa/defensa.py estado                       # una pantalla con todo
```
`vigilar` hace, en una sola terminal: deshacer llaves/cron/cuentas plantadas (10 s), reaplicar
solo los parches que desaparezcan (60 s, con checker y rollback), volcado de BD (5 min) y
espejo del código con historial (2 min).

Cada servicio tiene que estar también en `monitoring/services.yaml` con el MISMO nombre y un
checker de `monitoring/checkers/` (guarda y relee como el jurado): sin checker no se parcha.

## Parchar (lo más fácil)

```bash
python3 defensa/parchar.py editar SERVICIO ruta/archivo.py --nota "qué arregla"
```
Abre el archivo en el editor; al guardar y cerrar lo aplica con todo el flujo seguro.

## Playbooks

### 🚨 Nos roban flags de un servicio (flagwatch / scoreboard)
1. Ver el exploit: `traffic/ataques_capturados/` (flagwatch) o el tráfico de ese puerto.
2. Entender QUÉ bug usa (ver `defensa/PARCHES.md`). No parchar a ciegas.
3. `parchar.py editar SERVICIO archivo --nota "..."` (el cambio mínimo; ver PARCHES.md).
4. Pasarle el exploit a Ataque: sirve contra los demás.

### 🔴 Servicio DOWN o MUMBLE justo después de un parche
`parchar.py aplicar` ya lo deshace solo. Si fue un parche viejo:
```bash
python3 defensa/parchar.py lista
python3 defensa/parchar.py deshacer ID
```

### 🔴 Servicio DOWN/MUMBLE sin parche nuestro (¿un rival rompió archivos?)
```bash
python3 defensa/respaldo.py espejo SERVICIO           # trae lo que hay ahora
python3 defensa/respaldo.py historial SERVICIO        # qué archivos cambiaron y cuándo
python3 defensa/respaldo.py restaurar SERVICIO --aplicar            # todo a la última versión buena
python3 defensa/respaldo.py restaurar SERVICIO --version HASH --aplicar   # o a una anterior
```
Restaura archivo por archivo con mv atómico y recarga sin reiniciar.

### 🟠 CORRUPT: se perdieron flags viejas (BD borrada o vaciada)
Solo si la BD fue destruida (pierde lo guardado después del volcado):
```bash
python3 defensa/respaldo.py restaurar-bd SERVICIO --aplicar
```

### 🚨 Llave SSH, cron, usuario o sudoers plantados
`guardian vigilar` ya lo deshace. Si fue un cambio nuestro legítimo: `guardian.py aceptar RUTA`.

### 🚨 Proceso del rival (reverse shell, miner, `[kworker]` falso de usuario no root)
```bash
python3 defensa/guardian.py matar PID --arbol
```
Se niega si escucha un puerto (sería el servicio) o si es del organizador. Después: buscar por
dónde entró (bug del servicio → parchar).

### 🔄 El organizador reseteó el vulnbox
```bash
# `defensa.py vigilar` ya reaplica solo los parches perdidos. A mano:
python3 defensa/parchar.py reaplicar
python3 defensa/guardian.py foto        # solo si el vulnbox quedó limpio
```

### 🟡 Disco lleno
No borrar nada de los servicios. Buscar logs/pcaps/basura del rival (`du -xh / | sort -h | tail`)
y borrar solo eso.

## Parchar binarios

```bash
python3 defensa/parchar.py traer SERVICIO bin/servicio
python3 defensa/binparche.py info defensa/datos/trabajo/SERVICIO/bin/servicio
python3 defensa/binparche.py llamadas defensa/datos/trabajo/SERVICIO/bin/servicio read
python3 defensa/binparche.py bytes ...servicio 0x4011a2 --viejo "ba 00 02 00 00" --asm "mov edx, 0x40" -o /tmp/servicio.p
python3 defensa/parchar.py aplicar SERVICIO bin/servicio=/tmp/servicio.p --nota "read limitado a 0x40"
```
Si el binario lo corre un proceso por conexión (xinetd/socat), toma efecto en la próxima
conexión (`recarga: ninguna`). Si es un proceso persistente, el binario nuevo solo entra
reiniciándolo: `parchar.py` pide confirmación antes (último recurso).

## Dónde queda todo (defensa/datos/, fuera del repo)

| Carpeta | Qué |
|---|---|
| `respaldos/` | completos (tar + hashes + BD) y volcados de BD |
| `espejo/SERVICIO/` | git con cada versión del código |
| `parches/` | registro.jsonl + originales y nuevos de cada parche |
| `trabajo/` | copias para editar |
| `guardian/bueno/` | versión buena de los archivos de acceso |
| `bitacora.jsonl` | todo lo que la defensa hizo, con hora y laptop |
