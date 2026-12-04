# Roles del equipo (5 personas + coach)

Basado en los "cinco flujos de trabajo" que describe el organizador: antes del inicio,
ataque, defensa, flag farm (automatización) y análisis de tráfico. Antes del inicio lo hacen
las 5; durante el juego cada una sostiene su línea pero se ayudan entre sí.

## PC 1 — Capitana / Infraestructura
**Antes:** coordina accesos y backups de las 5, revisa el vulnbox completo al abrir la red.
**Durante:** vigila el estado (`OK`/`MUMBLE`/`CORRUPT`/`DOWN`) de los 5 servicios con
`monitoring/sla_monitor.py`, decide prioridades, habla con el jurado/apelaciones (en inglés),
corre `backup/backup.sh` antes de cualquier cambio riesgoso.

## PC 2 — Ataque
**Antes:** lee el código fuente de los 5 servicios buscando vulnerabilidades, documenta cada
hallazgo (qué endpoint, qué payload, qué devuelve la flag).
**Durante:** convierte cada hallazgo en un exploit dentro de `flagfarm/exploits/`, lo prueba
contra el propio vulnbox antes de lanzarlo contra rivales.

## PC 3 — Defensa
**Antes:** entiende cómo reiniciar/recompilar cada servicio sin downtime, prepara un patch
template por servicio.
**Durante:** cuando Ataque o Análisis de tráfico detectan una vulnerabilidad, la parcha sin
romper el servicio (usa `monitoring/sla_monitor.py` para confirmar que sigue en `OK` después
de cada parche).

## PC 4 — Automatización (Flag Farm)
**Antes:** prepara y prueba `flagfarm/attack_runner.py` y `flagfarm/submitter.py` contra un
objetivo de prueba; carga `config.yaml` con la lista de IPs rivales en cuanto el jurado las dé.
**Durante:** mantiene corriendo el runner que ejecuta cada exploit de `exploits/` contra todos
los rivales cada ronda y envía las flags encontradas en lotes; revisa que no se esté
reenviando basura (rate-limit, errores del jurado).

## PC 5 — Análisis de tráfico
**Antes:** prepara `traffic/capture.sh` y `traffic/flag_sniffer.py`, confirma que la captura
no viole las reglas (nada de sniffing fuera del rango oficial).
**Durante:** captura el tráfico propio y, si las reglas del rango lo permiten, el de la red de
juego; corre `flag_sniffer.py` sobre los .pcap para detectar cómo te están atacando o qué
exploit usa un rival contra un servicio que todavía no rompieron ustedes; avisa a Ataque
(para copiar la técnica) y a Defensa (para parcharla).

## Responsable de servicio

Además del rol, cada una adopta **uno de los 5 servicios** como responsable principal desde
el día 1 (antes de que abra la red): lo lee de punta a punta, prueba el checker manualmente y
es quien primero nota si algo cambia en ese servicio durante el juego.

## Frases útiles en inglés (para el jurado / apelaciones)

- "Our service X is showing status DOWN since round N, requesting a check." 
- "We would like to file an appeal regarding round N, service X."
- "Can you confirm the flag format / submission protocol for service X?"
- "We believe this is a false positive from the checker, here is our evidence: ..."
