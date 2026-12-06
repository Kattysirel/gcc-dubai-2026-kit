# Vigilar el SLA, cazar el FLAG_OUT y blindar el vulnbox

El mejor sistema para GCC Dubai 2026 no es una suite grande de detección. Son dos piezas en orden. Primero va un autoescaneo de nuestro vulnbox, de lectura y sin agresividad, que entre las 11:00 y las 13:00 encuentre lo que un rival explota primero: secretos y claves fijos en el código, credenciales por defecto, backdoors plantados y puertos de base de datos publicados por Docker. Después va un monitoreo continuo con la **ronda** como eje, que responda a tres preguntas en menos de una ronda: si nuestros 5 servicios están en OK, si alguna flag nuestra está saliendo y si alguien tiene shell en la caja. La razón es la regla del evento: **el SLA es la proporción de rondas en OK y multiplica la suma de ataque y defensa**, solo OK puntúa y apagar un servicio cuenta como servicio roto ([gcc-world.com/format](https://gcc-world.com/format/)). Una ronda perdida por un parche o un firewall mal puesto cuesta más que varias flags robadas. El kit ya tiene la base: un bus de alertas firmado, FIM, un analizador de logs, una sonda de SLA, captura, backup y rollback. Le faltan cinco cosas: un analizador de flujos con etiqueta FLAG_OUT (Tulip o Shovel con Suricata), una forma de sacar el tráfico del vulnbox en caliente, vigilancia de procesos, red, persistencia y Docker por diff contra baseline, un "checker casero" que haga el flujo put/get real en vez de un health check, y heartbeats para detectar que el propio monitoreo murió. La regla que no se negocia: **la automatización alerta y un humano decide**. Nada de bloquear IPs, matar procesos ni reiniciar contenedores de forma automática, porque el checker es indistinguible de un atacante.

## Seis horas, 5 servicios y un SLA multiplicador: lo que el reglamento impone

El formato público de GCC fija el calendario y las reglas del juego. **Las credenciales y la red llegan a las 11:00 y el juego empieza a las 13:00 (GMT+4)**, así que hay unas dos horas de preparación con el vulnbox en la mano. El juego dura 6 horas, son 20 equipos, cada uno con 5 servicios idénticos en su vulnbox, y el jurado pone flags nuevas cada ronda que siguen válidas "unas rondas más" ([gcc-world.com/format](https://gcc-world.com/format/); [gcc-world.com](https://gcc-world.com/)). Los estados son **OK, MUMBLE, CORRUPT y DOWN**. Se permiten parches de código y de binarios, con la advertencia de que **un restart puede costar una ronda**. Está prohibido interferir con la infraestructura o el jury server, sobrecargar la red, actuar fuera del range y manipular los equipos de otros ([gcc-world.com/format](https://gcc-world.com/format/)). No se publicaron la duración de la ronda, la vida exacta de la flag, el protocolo de envío ni si hay NAT. Todo eso hay que confirmarlo en el briefing.

Los estados, la fórmula "(ataque + defensa) × SLA" y el origen ruso del organizador encajan con la familia ForcAD/Hackerdom. Esto es una inferencia, no un dato confirmado, pero sirve para prepararse. En ForcAD el checker hace **CHECK** (el servicio funciona), **PUT** (guarda la flag) y **GET** (recupera una flag de las últimas rondas). **CORRUPT** significa que el servicio responde pero perdió flags viejas, **MUMBLE** que el servicio funciona mal y **DOWN** que no hubo conexión. En caso de fallo, el stdout del checker aparece en el scoreboard ([ForcAD wiki](https://github.com/pomo-mondreganto/ForcAD/wiki/Writing-a-checker)). El formato de flag por defecto de ForcAD es **`[A-Z0-9]{31}=`** ([ForcAD README](https://github.com/pomo-mondreganto/ForcAD)). Cada estado apunta a una causa distinta, y el monitoreo tiene que mostrarla. CORRUPT suele venir de una migración o borrado de la BD, de un restart que limpió la capa escribible o de un sabotaje. MUMBLE apunta a un parche que rompió la lógica. DOWN apunta a un proceso caído o a un firewall.

La restricción técnica más importante es que **el checker no se distingue de un atacante**. En ENOWARS el router hace SNAT y todo el tráfico entrante parece venir de 10.0.1.1 ([ENOWARS docs](https://enowars.github.io/docs/play/general)). FAUST usa HAProxy con TPROXY y elimina las cabeceras identificativas de forma centralizada, precisamente para que nadie pueda "permitir solo al checker" ([HAProxy user spotlight](https://cdn.haproxy.com/user-spotlight-series/preventing-traffic-fingerprinting-in-capture-the-flag-competitions)). CTF Gameserver exige que los checkers actúen "como usuarios normales" ([ctf-gameserver.org](https://ctf-gameserver.org/checkers/)). De ahí salen las reglas operativas del sistema:

- No bloquear por IP ni hacer rate limiting agresivo.
- No matar conexiones establecidas al puerto de un servicio.
- No reiniciar contenedores en bucle por una alerta.
- Escanear solo nuestro propio vulnbox, nunca el gateway ni el jury server.
- Antes de tocar iptables, guardar el estado con `iptables-save`, porque una regla amplia puede dejar fuera hasta el SSH ([HackMD A/D cheatsheet](https://hackmd.io/@Masamune/SyiHF1qcA)).

Las herramientas maduras de filtrado en línea están construidas alrededor de esta idea. firegex se describe como "built to never be the reason a service is down" y sus filtros **fallan abiertos** ([firegex](https://github.com/Pwnzer0tt1/firegex)).

## Lo que un rival explota primero son secretos fijos, cuentas por defecto y puertos expuestos

Todos los vulnboxes son idénticos. Por eso las vulnerabilidades baratas caen primero y le sirven a cualquier equipo contra todos los demás. Hay ejemplos públicos:

- **saarCTF 2023 "Pasteable":** `$APP_SECRET` estaba fijo como `"0123456789ABCDEF"` en `config.php`, lo que permitía falsificar el HMAC de un endpoint y lograr RCE. Los equipos tardaron "unas horas" en rotarlo ([pwnthenope](https://pwnthenope.github.io/writeups/2023/11/20/saar_pasteable.html)).
- **FAUST 2024 "Floppcraft":** el secreto JWT se derivaba de una semilla predecible y bastaba falsificar una cookie de nivel 2 para leer las flags ([Czech Cyber Team](https://czechcyberteam.github.io/posts/faust2024-floppcraft-writeup)).
- **FAUST 2022:** apareció una función `check_backdoor` plantada en un binario ([c0r3dump](https://c0r3dump.github.io/CTF/2022/FaustCTF/Digital-Seconds-Ago)).
- **Guías AWD:** tratan los webshells y backdoors preinstalados como algo estándar ([tyeyeah](https://tyeyeah.github.io/2020/11/20/2020-11-20-Attack-Defense-Tips)).
- **ENOWARS:** advierte que los servicios con bugs fáciles "han sido explotados" rápido ([ENOWARS docs](https://enowars.github.io/docs/play/general)).

De estos casos sale el orden del autoescaneo: secretos fijos, cuentas y credenciales sembradas, backdoors y endpoints de debug, puertos internos expuestos, path traversal/IDOR, y al final los bugs lógicos y de memoria.

El autoescaneo tiene tres vistas. La **vista externa** responde a "qué ve un rival". La verdad en el host es `ss -tulpn` más `docker ps --format '{{.Names}}\t{{.Ports}}'`. Un `0.0.0.0` en 3306, 5432, 6379, 27017 o 9200 es un hallazgo crítico. Ojo con un detalle: Docker enruta los puertos publicados en la tabla `nat` **antes** de que se apliquen las reglas del firewall, así que ufw no los protege ([Docker docs](https://docs.docker.com/engine/network/packet-filtering-firewalls/)). La corrección es quitar el `ports:` de la BD en el compose o atarla a `127.0.0.1`. Después se contrasta con un `nmap -Pn -p-` desde una laptop contra nuestra IP. Para web basta una revisión manual de `/.git/HEAD`, `/.env`, `/console`, `/debug`, `/admin` y `/swagger`. Si se usa nuclei, que sea solo con las etiquetas `exposure,config,debug,default-login` y con un límite de velocidad. nikto y los fuzzers grandes generan ruido contra código CTF a medida y pueden sobrecargar nuestros propios servicios.

La **vista de host** empieza por rotar la contraseña del vulnbox y meter las 5 claves del equipo. Cambiar todas las contraseñas al inicio es el primer paso en todas las guías ([CTF Wiki](https://ctf-wiki.mahaloz.re/introduction/experience/)). Solo hay que desactivar la autenticación por contraseña después de comprobar que el login con clave funciona desde dos laptops, porque los organizadores pueden negarse a resetear un vulnbox bloqueado ([RabaCTF](https://rabactf.pages.dev/setup)). Luego se revisan usuarios con UID 0 o shell válida, `authorized_keys`, cron, timers de systemd, sudoers, SUID y capabilities. En cada contenedor se buscan las configuraciones que convierten un RCE de servicio en root del host: el socket de Docker montado, `Privileged=true`, `NetworkMode=host`, ejecución como root y binds de `/` o `/etc`. Las herramientas genéricas (docker-bench-security, lynis, linpeas, trivy) tienen un uso secundario. Se lanzan una vez con `nice` y se lee solo lo rojo. trivy necesita su base de datos descargada con antelación (`--download-db-only`) y luego se corre con `--skip-db-update` ([Trivy air-gap](https://trivy.dev/latest/docs/advanced/air-gap/)). El repo publicado de docker-bench se basa en CIS v1.6.0 y conviene construirlo en local ([docker-bench-security](https://github.com/docker/docker-bench-security)).

La **vista de código** es donde se encuentran los bugs de verdad. A los 5 minutos hay que bajar todo a las laptops y meterlo en git, así cada parche es un diff y el rollback es un `git checkout`. Después se pasan, sin conexión, las siguientes herramientas:

- gitleaks y trufflehog en modo filesystem sin verificación.
- Un grep de `SECRET_KEY|jwt|api_key|BEGIN .*PRIVATE`.
- Un grep de semillas constantes (`random.seed`, `srand`).
- Grep de sinks peligrosos por lenguaje.
- semgrep con reglas clonadas en local. semgrep puede correr directorios de reglas locales sin red con `--metrics=off` ([Semgrep docs](https://docs.semgrep.dev/running-rules)), y Trail of Bits desaconseja `--config auto` ([trailofbits/semgrep-rules](https://www.github.com/trailofbits/semgrep-rules)).
- `checksec` y `strings` en los binarios.

Todo esto se trata como pistas que un humano revisa. Rotar un secreto fijo es "defensa gratis", pero tiene un riesgo: si el checker guarda tokens firmados entre rondas, rotar a mitad del juego puede dar CORRUPT. Por eso conviene rotar **antes de las 13:00**. El fuzzing pesado y sqlmap van contra una réplica local levantada con `docker compose up` desde el backup, nunca contra el vulnbox en producción.

Esto no existe en el kit. Hay que construirlo: un `selfscan.sh` que corra por SSH las comprobaciones de inventario y de Docker, escriba un informe con semáforo y tome la **baseline** que después usa el monitoreo (puertos, procesos, usuarios, claves, crons, hashes).

## FLAG_OUT es la alarma que importa, y el kit todavía la busca a ciegas

Los equipos que publican su experiencia coinciden en cómo detectan que los explotan: ven sus propias flags saliendo en el tráfico. SRLabs, en la final de DEF CON 2025, notó los robos por la etiqueta `FLAG_OUT` de Tulip y no tenía ningún otro sistema formal de alertas ([SRLabs](https://srlabs.de/blog/competing-at-the-def-con-ctf-finals-2025)). Attacking-Lab recomienda capturar desde el primer segundo de red abierta, porque **el tráfico temprano es casi todo del checker** y sirve de referencia para distinguirlo después ([Attacking-Lab Strategy](https://wiki.attacking-lab.com/attack-defense/playing/strategy/)). LosFuzzys advierte que **las flags pueden salir en base64 para evadir los filtros** ([LosFuzzys](https://losfuzzys.net/resources/trainings/2025/intro_to_ad.pdf)).

Para un equipo con una laptop de monitoreo, lo indicado es **un único analizador pasivo** de los que se mantienen activamente en 2026, ensayado antes del evento:

- **Tulip** es el más probado en ataque. Genera snippets en Python a partir de un flujo, lee el `eve.json` de Suricata y convierte la metadata de las reglas en etiquetas filtrables ([Tulip](https://github.com/OpenAttackDefenseTools/tulip)).
- **Shovel** delega en Suricata el reensamblado y la disección de protocolos. Su autor defendió en SSTIC 2026 que ese enfoque es más robusto que el reensamblado casero ([SSTIC 2026](https://www.synacktiv.com/sites/default/files/2026-07/sstic2026-slides-shovel_utiliser_suricata_pour_mieux_se_dfendre_en_ctf-iooss.pdf)). Además agrupa ataques repetidos con fuzzy hashes ([Shovel](https://github.com/FCSC-FR/shovel)).
- **pkappa2** es la alternativa con el modelo `flag_in`/`flag_out` más limpio (regex sobre datos de cliente o de servidor) y con un conversor TLS ([pkappa2](https://github.com/spq/pkappa2)).
- Caronte y flower están prácticamente abandonados, y Caronte trae MongoDB sin autenticación ([Caronte](https://github.com/eciavatta/caronte)).

La recomendación es **Tulip con Suricata**, porque el equipo también ataca y "Copy as Python" acorta el ciclo de robar un exploit del tráfico y lanzarlo contra los otros 19 equipos. Shovel queda como plan B. La interfaz y la BD del analizador guardan flags robadas, así que nunca se exponen a la red de juego.

Para transportar el tráfico hay dos patrones probados. El primero es tcpdump rotado en el vulnbox más rsync hacia la laptop, que es el que asume Tulip. El segundo es **PCAP-over-IP con pcap-broker por SSH**, en tiempo casi real. Su ejemplo usa el filtro BPF `not port 22` para no crear un bucle con el propio túnel ([pcap-broker](https://awesome.ecosyste.ms/projects/github.com%2Ffox-it%2Fpcap-broker)). Shovel y pkappa2 lo aceptan directamente ([Shovel](https://github.com/FCSC-FR/shovel)). En Hackintro 2026 el sexto clasificado trajo los PCAP cada 30 s con rsync a Tulip y a pkappa2 ([report equipo 11](https://github.com/tsakos74456/attack-defence-ctf-competion-2026/blob/main/report.md)).

La detección necesita dos capas. La primera es una **regex del formato** en dirección servidor→cliente, que en Suricata es una regla `pcre` con `flow:to_client` y una etiqueta `flag_out`, más variantes en base64 y hex. La segunda es una **coincidencia exacta con las flags que nuestros servicios guardan en ese momento**. Se sacan de la BD o de los archivos cada ronda, se regenera la regla y se recarga con `pkill -USR2 suricata` ([ctftime](https://ctftime.org)). Una coincidencia con una flag vigente en un flujo que no sigue el patrón put/get normal del checker es casi con seguridad un robo, y ese flujo contiene el exploit del rival.

Al cruzar esto con el kit salen tres problemas concretos. **`traffic/capture.sh`** no filtra `not port 22`, no comprime, no tiene buffer circular (`-C/-W`) y escribe los PCAP junto al script. Si corre en el vulnbox, llena su disco y deja los archivos donde el monitoreo no los ve. **`traffic/flag_sniffer.py`** lee paquete por paquete con `rdpcap`, sin reensamblar flujos, así que una flag partida entre dos segmentos TCP no aparece. Tampoco distingue dirección. Además, su regex por defecto `[A-Za-z0-9+/=_-]{20,64}={0,2}` encaja con casi cualquier token base64 y produce mucho ruido. Hay que cambiarla por el formato oficial en cuanto se publique. **`monitoring/log_analyzer.py`** reutiliza esa misma regex, y su detección de ráfagas por IP pierde valor si hay NAT, porque todo vendrá de una sola dirección. Lo que conviene es convertir flag_sniffer en una **herramienta forense** de respaldo, con reensamblado básico por flujo, dirección y variantes codificadas, y dejar la alerta en vivo a Tulip/Suricata. Un puente pequeño que lea el `eve.json` y reenvíe cada `flag_out` al bus de `alerts.py` cierra el circuito con el dashboard.

El filtrado en línea es una segunda línea de defensa, no la primera. CyberChallenge 2026 usó Tulip más un proxy MITM con reglas DROP por payload y resumió la lección: **"bloquear el puerto completo mata el SLA"** ([write-up CyberChallenge 2026](https://gjinikr.github.io/2026/05/09/cyberchallenge-ad-2026/)). Si se lleva firegex, se usa en modo proxy, con fail-open comprobado antes del juego, bloqueando el token exacto del exploit observado y probando cada regla contra tráfico real del checker ([firegex](https://github.com/Pwnzer0tt1/firegex)). Para servicios TLS, la salida robusta es terminar el TLS en el proxy y capturar el texto claro detrás. Descifrar con la clave RSA solo sirve sin forward secrecy ([Packmate](https://github.com/sigmaparticipant1/packmate)).

## Procesos, red, persistencia y recursos se vigilan por diff contra baseline, sin agentes

En el host, lo que más rinde por hora invertida es un **sondeo agentless por SSH**. Cada pocos segundos se toman snapshots de `ps`, `/proc/*/exe`, `ss` y `docker` y se comparan con la baseline tomada con los servicios sanos. El caso real más instructivo es el de Hackintro 2026: el equipo encontró un backdoor con el usuario del servicio disfrazado de `[kworker/u2:0]`. Lo delató que los kernel threads reales corren como root. Tenía un hijo `sleep 300` para exfiltrar de forma periódica. También aparecieron claves SSH ajenas en `authorized_keys` ([report equipo 11](https://github.com/tsakos74456/attack-defence-ctf-competion-2026/blob/main/report.md)). Los procesos de los contenedores son visibles desde el `/proc` del host, y `/proc/PID/cgroup` da el contenedor. Las señales con buena relación señal/ruido son estas:

- Una shell, `nc`, `socat`, `curl` o un intérprete hijo de un worker del servicio.
- Un ejecutable en `/tmp`, `/dev/shm` o `memfd:`, o marcado como `(deleted)`.
- Procesos cuyo stdin o stdout es un socket, que es la heurística barata de reverse shell.
- Un LISTEN nuevo, que suele ser una bind shell.
- Una conexión saliente establecida que inicia un proceso del servicio.

Hay una limitación: `ss` en el host no ve los sockets dentro del network namespace de cada contenedor. Se leen con `nsenter -t <pid> -n ss` o desde `/proc/<pid>/net/tcp`. Para los procesos efímeros que el sondeo no alcanza, **pspy64** es un binario estático de unos 4 MB que funciona sin root vigilando `/proc` con disparadores inotify, aunque no garantiza capturar todo ([pspy](https://github.com/DominicBreuker/pspy)).

**Falco con modern_ebpf** solo vale la pena si se lleva la imagen como tarball, el kernel la soporta y la instalación no pasa de 20 o 30 minutos. Trae reglas estables justo para este juego: shell desde un proceso servidor, redirección de stdin/stdout a un socket, binario nuevo en la capa escribible del contenedor, ejecución desde `/dev/shm` y memfd ([falco_rules.yaml](https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco_rules.yaml)). Las fuentes no coinciden sobre el kernel mínimo: los docs antiguos piden 5.8 y hay reportes de fallo en 5.4 ([Falco blog](https://falco.org/blog/falco-modern-bpf-0-35-0/); [issue #2792](https://github.com/falcosecurity/falco/issues/2792)). auditd solo sirve si ya viene instalado. Con contenedores pierde la atribución (`auid` unset), y el filtro habitual `auid!=-1` **excluye justo la actividad de los contenedores** ([Red Hat](https://access.redhat.com/articles/4494341)). Si se usa, siempre con `-f 1` y nunca con `-f 2`, que provoca un kernel panic ([Neo23x0/auditd](https://github.com/Neo23x0/auditd/blob/master/audit.rules)).

El `monitoring/fim.py` actual solo hashea las carpetas de código. Detecta archivos nuevos, modificados y borrados, lo cual cubre webshells y `rm -rf`. Le falta la **lista de persistencia del host** que vigila el ruleset de Neo23x0:

- crontab, `cron.d` y `/var/spool/cron`.
- `/etc/systemd` y las rutas de systemd en `/lib`.
- `/root/.ssh` y `/etc/ssh`.
- passwd, shadow, group y sudoers.
- `/etc/ld.so.preload`.
- `/etc/pam.d`.
- `modprobe.d` ([Neo23x0/auditd](https://github.com/Neo23x0/auditd/blob/master/audit.rules)).

A eso hay que sumar los `authorized_keys` de cada usuario, los perfiles de shell, el `docker-compose.yml`, los Dockerfile y los binarios críticos (`sshd`, `sudo`, `bash`, `ps`, `ss`). Dos detalles de implementación. Hoy `remote_snapshot` lanza un `sha256sum` por archivo con `-exec ... \;`, y conviene pasar a `-exec ... +`. Además, después de cada parche intencional hay que rehacer la baseline, o el FIM gritará con nuestro propio cambio.

Para Docker hace falta un **stream persistente de `docker events --format json`**. Este comando da `exec_start`, `die`, `kill`, `oom` y `restart`, pero `--since` solo devuelve los últimos 256 eventos, así que el stream tiene que reconectarse con el último timestamp ([Docker events](https://docs.docker.com/reference/cli/docker/system/events/)). Hay que complementarlo con un `docker diff` periódico por contenedor, filtrando los uploads y la BD legítimos. Un `exec_start` que nadie anunció es una alerta.

Los recursos se miden con un solo comando compuesto cada 5 a 10 s: load, memoria, `df` y `df -i`, número de procesos, `file-nr` y `docker stats --no-stream` (este último cada 15 a 30 s, porque tarda en muestrear). Los umbrales de partida son relativos a la baseline:

- Disco o inodos por encima del 90 %.
- MemAvailable por debajo del 10 %.
- Más de 3 veces los procesos de la baseline.
- Load mayor que 2 × nproc.

Docker documenta los límites `--pids-limit`, `--memory`, `--cpus` y `--ulimit` ([Docker run](https://docs.docker.com/reference/cli/docker/container/run/)). Son prevención contra fork bombs y DoS de aplicación, pero se aplican antes del juego y probando el servicio, nunca a ciegas.

Los honeytokens completan la vigilancia con muy poco ruido. Son archivos señuelo en rutas que un atacante con shell o LFI probaría (`/flag`, `.env.bak`, `id_rsa_backup`). Si alguien los lee, tiene RCE o lectura arbitraria de archivos, que es justo lo que hay que parchear. No deben tener formato de flag real dentro del almacén que lee el checker.

## El SLA, el scoreboard y la salud del monitoreo se anclan al número de ronda

**`monitoring/sla_monitor.py`** comprueba que una URL devuelva un estado o un texto, o que un puerto TCP acepte conexiones. Eso detecta DOWN, pero no detecta MUMBLE ni CORRUPT, que son los estados que provocan nuestros propios parches. Le falta un **checker casero por servicio**: un script que haga el flujo real de usuario (registro, login, guardar un dato, recuperarlo) y, a ser posible, que lea uno de los datos guardados en rondas anteriores. Con eso se puede validar un parche en local antes de desplegarlo y otra vez en producción justo después. Sigue siendo una sonda interna. La verdad es el **estado oficial del scoreboard**, y en ForcAD el stdout del checker aparece ahí cuando falla ([ForcAD wiki](https://github.com/pomo-mondreganto/ForcAD/wiki/Writing-a-checker)). Por eso hay que construir un **poller del scoreboard o de su API** que publique en el bus cada cambio de estado propio por servicio y ronda, y las flags perdidas por ronda si el scoreboard las muestra.

Todos los eventos deben llevar la ronda: estado, alerta FLAG_OUT, parche aplicado, restart. Solo así se puede correlacionar "parche en R12 → MUMBLE en R13" y revertir de inmediato con `patch/rollback`. Hoy `dashboard.py` muestra las últimas 20 alertas como texto. Debería tener una cabecera fija con los 5 servicios (estado oficial, sonda interna, última flag_out), la ronda actual, el estado de cada fuente y una severidad por alerta. La escala propuesta en las notas:

- **CRIT:** servicio no-OK, proceso o clave nueva, disco por encima del 90 %.
- **HIGH:** flag_out confirmado.
- **MED:** exploit propio con 0 flags aceptadas.
- **INFO:** cambios de ranking.

El último punto ciego es **el propio monitoreo**. Si la conexión SSH cae, si un rival con root mata pspy o si el disco se llena, el dashboard se queda en silencio y el silencio parece calma. La solución tiene cuatro partes:

1. Cada script manda un `HB <nombre> <ts>` en cada ciclo, y el dashboard marca STALE cualquier fuente sin latido en 3 intervalos.
2. Un watchdog en el vulnbox emite su propio latido, para distinguir "cayó el vulnbox" de "cayó mi SSH".
3. Un **canario de ruta completa** toca cada N minutos un archivo vigilado por el FIM y escribe una línea con un patrón conocido en un log analizado. Si la alerta no llega en X segundos, la cadena está rota.
4. `ssh -O check` cada 10 s.

Para SSH se usa un único master multiplexado (ControlMaster, ControlPersist, ServerAliveInterval 15) con el socket fuera de `/tmp`. Hay dos precauciones. `ssh -O exit` termina de inmediato todas las sesiones multiplexadas, y `MaxSessions` vale **10 por defecto** y cuenta las sesiones multiplexadas ([OpenSSH Cookbook](https://en.wikibooks.org/wiki/OpenSSH/Cookbook/Multiplexing)). Con unos 8 monitores en paralelo se está al borde del límite, así que conviene separar un master para monitores y otro para operadores. autossh puede reiniciar los streams, aunque su sondeo por defecto es de 600 s ([autossh](https://man.archlinux.org/man/autossh.1)). Hay tres detalles más:

- **`logs/collector_push.sh`** copia el log entero con `scp` cada 5 s. Con logs grandes eso satura el enlace y el vulnbox. Es mejor un `tail -F` por el master o `rsync --append`.
- **`alerts.py`** firma con HMAC pero no incluye timestamp ni nonce, así que alguien en la misma LAN del venue puede **reenviar** una alerta legítima capturada. Añadir el timestamp firmado y descartar mensajes de más de 30 s lo resuelve.
- Bajo fork bomb o con el disco lleno, el SSH no puede abrir sesiones nuevas. El master ya abierto y el watchdog local son lo que queda.

## Cómo encaja cada pieza del kit y qué falta

| Pieza del kit | Qué cubre hoy | Hueco principal | Acción |
|---|---|---|---|
| `monitoring/sla_monitor.py` | DOWN por HTTP/TCP | No ve MUMBLE ni CORRUPT; no sigue la ronda | Añadir checkers caseros put/get por servicio y etiqueta de ronda |
| `monitoring/fim.py` | Código nuevo, modificado o borrado | No vigila la persistencia del host ni Docker; un `sha256sum` por archivo | Lista de persistencia, `-exec +`, rebaseline tras cada parche, latido |
| `monitoring/log_analyzer.py` | Patrones de ataque en logs de app y auth.log | Regex de flag demasiado amplia; ráfagas por IP inútiles con NAT | Regex oficial; ráfagas por endpoint o patrón; latido |
| `monitoring/alerts.py` | Bus UDP firmado | Sin protección contra replay; sin severidad | Timestamp y nonce firmados; campo de severidad y ronda |
| `monitoring/dashboard.py` | Lista de alertas | Sin vista por servicio, ronda ni salud de las fuentes | Panel 5×estado, ronda, STALE por fuente |
| `traffic/capture.sh` | Rotación cada 5 min | Sin `not port 22`, sin compresión ni ring buffer, PCAP en local | BPF de puertos de servicio, `-z gzip`, `-C/-W`, rsync o pcap-broker a la laptop |
| `traffic/flag_sniffer.py` | Búsqueda offline de flags por paquete | Sin reensamblado, sin dirección, sin base64/hex | Pasar a forense de respaldo; la alerta en vivo la da Tulip/Suricata |
| `patch/hotpatch` + `rollback` | Reemplazo atómico y vuelta atrás | Sin verificación posterior automática | Encadenar con checker casero y anuncio en el bus con la ronda |
| `backup/backup` + `restore` | tar.gz del vulnbox en local | Sin volcado de la BD ni del almacén de flags | Añadir dump de BD y volúmenes, y `docker cp` del código de las imágenes |
| `logs/collector_push` | Espejo de logs en la máquina 4 | `scp` completo en cada ciclo | `tail -F` o `rsync --append` por ControlMaster |

## Dos horas de preparación y la primera hora de juego

Las dos horas entre las 11:00 y las 13:00 son el equivalente a la "hora cerrada" de ENOWARS ([ENOWARS docs](https://enowars.github.io/docs/play/general)). El orden que aparece en las fuentes es: acceso y backup, inventario, captura, herramientas y fallos fáciles ([Attacking-Lab Strategy](https://wiki.attacking-lab.com/attack-defense/playing/strategy/)). La propuesta por bloques es esta:

| Hora | Quién | Qué |
|---|---|---|
| 11:00–11:10 | P1 (host) | Rotar contraseña, meter las claves del equipo, ControlMaster; `backup` completo (código, compose, volúmenes, BD) a la laptop y a git |
| 11:00–11:10 | P4 (monitoreo) | Comprobar la VPN; `uname -r`, BTF, `which auditctl`; offset de reloj; levantar Tulip+Suricata en local |
| 11:10–11:30 | P1 | `selfscan`: puertos internos y externos, docker inspect, usuarios, claves, cron, SUID; arreglar puertos de BD expuestos |
| 11:10–11:30 | P2, P3, P5 + P1 | Un servicio cada uno: gitleaks, grep de secretos y semillas, rutas, sinks, credenciales sembradas, checksec |
| 11:30–12:15 | Todos | Rotar secretos y credenciales por defecto, quitar backdoors obvios, sin cambiar el comportamiento visible para el checker |
| 11:30–12:30 | P4 | Captura con transporte a la laptop, FIM ampliado, sondeo de procesos/red/Docker, `docker events`, recursos, latidos, canario; probar el pipeline de punta a punta |
| 12:15–12:50 | Defensa | Checker casero por servicio contra la réplica local y contra producción; rollback probado |
| 12:50–13:00 | P4 | **Baseline final** de FIM, procesos, puertos y recursos con todo ya aplicado |
| 13:00–13:30 | P4 | Guardar las primeras rondas como baseline de tráfico del checker; vigilar que los 5 servicios estén en OK en el scoreboard |
| 13:30–14:00 | P4 + defensa | Primeros flag_out → extraer el payload → parche mínimo y anuncio con la ronda → el exploit pasa a los atacantes |

Si la red de juego se abre a las 11:00, cuando aún no corre el checker, el tráfico entrante de esas dos horas es ruido o escaneo rival y no sirve como baseline del checker. La baseline útil son las primeras rondas a partir de las 13:00.

## Los errores que más SLA cuestan son autoinfligidos

Los fallos documentados se repiten. SECCON 2020 perdió alrededor del 25 % del SLA porque un parche de query dejó comillas de más y tumbó el servidor ([csictf vía búsqueda](https://medium.com/csictf/cisco-seccon-2020-ad-ctf-2614b27f387a)). En Hackintro 2026 hubo un parche bcrypt incompleto, parches que dañaron el SLA, parches aplicados sin entender el exploit y scripts tan mal documentados que nadie los encontraba ([report equipo 11](https://github.com/tsakos74456/attack-defence-ctf-competion-2026/blob/main/report.md)). SRLabs advierte que algunos rivales **meten backdoors en sus parches**, así que copiar un parche ajeno sin leerlo es otro riesgo ([SRLabs](https://srlabs.de/blog/competing-at-the-def-con-ctf-finals-2025)). Whatdahack resume la disciplina: confirmar el SLA en la ronda siguiente a cada parche, tener el original listo para el rollback y "never block the checker" ([Whatdahack](https://www.whatdahack.com/resources/attack-defense)).

En el lado del monitoreo, los errores típicos son estos:

- Que los PCAP o los logs de pspy y auditd llenen el disco del vulnbox.
- Que los monitores escriban en directorios que vigila el propio FIM.
- Matar el worker padre (`pkill -f python`) en vez de la shell hija concreta.
- Reiniciar un contenedor cuyas flags viven en la capa escribible, lo que provoca CORRUPT.
- Cambiar `sshd_config` sin `sshd -t`.
- Fiarse de que "no hay alertas" sin un canario que lo demuestre.

Hay incertidumbres que el sistema debe absorber sin romperse. No se conocen la duración de la ronda, el formato de flag, si existe API de flag IDs, si hay NAT, ni si el kernel del vulnbox permite eBPF. Por eso la regex, los intervalos y las herramientas opcionales tienen que ser parámetros y no constantes.

## Conclusión

La ventaja no está en detectar más cosas, sino en acortar el ciclo flag_out → parche → exploit propio sin sacrificar ni una ronda de SLA. Cada componente tiene que justificarse por la latencia que recorta en ese ciclo o por el riesgo de SLA que elimina. Por eso el analizador de flujos con flags vigentes y el checker casero valen más que Falco, y el latido del monitoreo vale más que otra regex de ataque. El autoescaneo previo tiene un efecto que se suele infravalorar: como los 20 vulnboxes son idénticos, cada secreto que rotamos antes de las 13:00 nos protege a nosotros y además nos dice exactamente con qué atacar a los equipos que no lo rotaron.

Lo que queda abierto depende del briefing: el formato de flag, la duración de la ronda, la API del scoreboard y si hay NAT. El sistema debe llegar a Dubai con esas cuatro cosas como parámetros de configuración, para ajustarlas en minutos a las 11:00.

## Lista priorizada de qué construir e instalar, en orden

| # | Qué | Construir o reutilizar | Por qué en este puesto |
|---|---|---|---|
| 1 | Kit offline: imágenes Docker de Tulip y Suricata (más Shovel como plan B, firegex), pspy64, gitleaks, trufflehog, nuclei con templates, reglas semgrep clonadas, caché de trivy, checksec, busybox estático | Reutilizar (preparar antes de viajar) | Sin internet en la red de juego, lo que no se lleve no existe |
| 2 | `selfscan.sh`: inventario de puertos internos y externos, docker inspect, usuarios, claves, cron, SUID, grep de secretos y semillas, con salida en semáforo y generación de baseline | Construir | Encuentra lo que un rival explota primero y crea la baseline que usan los monitores |
| 3 | `backup` ampliado: dump de BD y volúmenes, `docker cp` del código de las imágenes, todo a git local | Extender el kit | Sin backup no hay rollback ni réplica local |
| 4 | Captura corregida: `capture.sh` con BPF `not port 22` y puertos de servicio, `-z gzip`, `-C/-W`, y rsync cada 30 s o pcap-broker hacia la laptop | Extender el kit + reutilizar pcap-broker | Es la materia prima del FLAG_OUT y no debe llenar el vulnbox |
| 5 | Tulip + Suricata con regla flag_out (regex oficial, más base64 y hex) y un puente `eve.json` → `alerts.py` | Reutilizar + construir el puente | La señal principal de que nos explotan y la fuente de exploits robados |
| 6 | Checker casero put/get por servicio, encadenado a `hotpatch` y `rollback` | Construir | Detecta MUMBLE y CORRUPT que provocamos nosotros, antes que el scoreboard |
| 7 | Poller del scoreboard o de la API: estado oficial por servicio y ronda, flags perdidas, todo publicado en el bus | Construir | Es la verdad del SLA y da el eje de ronda para correlacionar |
| 8 | Latidos en todos los scripts, panel STALE, watchdog en el vulnbox, canario de ruta completa, `ssh -O check`, dos masters SSH | Construir sobre `alerts.py` y `dashboard.py` | Sin esto, un monitoreo muerto parece un juego tranquilo |
| 9 | Sondeo de procesos y red por diff (shell hija de servicio, exe en /tmp o deleted, fd socket, LISTEN nuevo, salida establecida, contenedor vía nsenter) + pspy64 | Construir + reutilizar pspy | Detecta RCE y backdoors aunque no salgan flags |
| 10 | FIM ampliado a la lista de persistencia del host, compose y Dockerfile, binarios críticos; `-exec +`; rebaseline tras cada parche | Extender `fim.py` | Cubre claves SSH ajenas, cron, systemd, ld.so.preload y PAM |
| 11 | Stream de `docker events` con reconexión + `docker diff` periódico | Construir | exec_start, die, oom y restart anticipan caídas y revelan intrusos |
| 12 | Monitor de recursos (load, memoria, disco, inodos, procesos, fds, docker stats) con umbrales relativos | Construir | Fork bombs, disco lleno y OOM se convierten en DOWN en una ronda |
| 13 | Endurecer `alerts.py` (timestamp y nonce firmados, severidad, ronda) y rehacer `dashboard.py` como panel 5×estado | Extender el kit | Evita replays en la LAN del venue y hace la información accionable |
| 14 | Ajustes del analizador: regex oficial en `log_analyzer.py`, ráfagas por endpoint; `flag_sniffer.py` con reensamblado y dirección como forense; `collector_push` con tail o rsync | Extender el kit | Menos ruido y menos carga sobre el vulnbox |
| 15 | Honeytokens (`/flag`, `.env.bak`, `id_rsa_backup`) vigilados por atime, inotify o FIM | Construir | Alarma casi sin falsos positivos de LFI o shell |
| 16 | Opcional, con un máximo de 30 min: Falco modern_ebpf con 8 reglas y salida JSON al bus, si el kernel y el tiempo lo permiten | Reutilizar | Más visibilidad dentro de los contenedores, pero no es imprescindible |
| 17 | Opcional, solo tras observar un exploit: firegex en modo proxy con fail-open probado y reglas por token exacto validadas contra tráfico del checker | Reutilizar | Bloquea en caliente mientras sale el parche; mal usado mata el SLA |
