# Monitoreo e IDS a nivel host en el vulnbox (CTF Attack-Defense)

Contexto: GCC Cybersecurity Dubai 2026, vulnboxes Linux idénticos, ~5 servicios (probablemente Docker/docker-compose), el monitoreo se hace desde una laptop separada por SSH. El equipo ya tiene: SLA checker, FIM sha256 por SSH, analizador de logs por regex (app + auth.log), bus de alertas UDP con HMAC y dashboard. Estas notas cubren lo que **falta** a nivel host.

Nota de método: cuando algo viene de documentación primaria (Falco, Docker, bcc, pspy, Neo23x0/auditd, OpenSSH wikibooks, ENOWARS) se cita. Lo que es conocimiento estándar de Linux que no verifiqué con una fuente en esta sesión va en "Inferences" o "Gaps", no en "Cited Findings".

---

## 1. Monitoreo de procesos: shells lanzadas por servicios, reverse/bind shells, ejecución desde /tmp y /dev/shm, binarios borrados

### Takeaway
La opción más robusta y sin instalar nada es un **sondeo de /proc por SSH** (snapshot cada 2-5 s con diff contra una baseline) más un **pspy64 estático** (~4 MB, sin root, sin dependencias) para capturar procesos efímeros. Si el kernel es >=5.8 y se puede correr Docker privilegiado, **Falco con modern_ebpf** aporta las mejores reglas listas (shell desde servicio, reverse shell, binario nuevo dentro de contenedor, /dev/shm, memfd). auditd sirve de respaldo con un execve global, pero dentro de contenedores pierde la atribución (auid unset).

### Cited Findings
- pspy monitorea procesos **sin root**: escanea `/proc` y usa watchers inotify (en `/usr`, `/tmp`, `/etc`, etc.) como disparadores para re-escanear y así atrapar procesos de vida corta. Los binarios estáticos `pspy64`/`pspy32` funcionan en cualquier Linux y pesan unos 4 MB. Las versiones `pspy64s` (~1 MB) dependen de libc y van comprimidas con UPX. — [pspy README](https://github.com/DominicBreuker/pspy)
- Flags de pspy: `-p` imprime comandos (activo por defecto), `-f` eventos de FS, `-i <ms>` intervalo de escaneo de procfs (ej. `-pf -i 1000`), `-r`/`-d` directorios recursivos y no recursivos, `-c` colorea por UID. Limitación declarada: **no garantiza** capturar todos los procesos muy efímeros. — [pspy README](https://github.com/DominicBreuker/pspy)
- `execsnoop` (bcc/eBPF) traza `execve()` y muestra COMM, PID, RET y ARGS, con columnas opcionales de tiempo (`-T`/`-t`), PPID y UID (`-U`). Opciones: `-x` incluye exec fallidos, `-n` filtra por nombre con regex, `-l` filtra por argumento (solo mira los primeros 20 args), `-u` filtra por usuario, `--cgroupmap`/`--mntnsmap` filtran por cgroup o mount namespace (útil para contenedores). **No ve** procesos que hacen fork sin exec (workers). — [bcc execsnoop_example.txt](https://github.com/iovisor/bcc/blob/master/tools/execsnoop_example.txt)
- Reglas estables de Falco (todas con `maturity_stable`) relevantes para A/D:
  - "Run shell untrusted": shell lanzada por un proceso servidor o descendiente, con allowlist de padres. NOTICE.
  - "Redirect STDOUT/STDIN to Network Connection in Container": syscall de la familia dup que redirige stdin/stdout/stderr a un socket IPv4/IPv6, el patrón clásico de reverse shell. NOTICE.
  - "Netcat Remote Code Execution in Container": nc/ncat con flags que permiten ejecutar comandos. WARNING.
  - "Drop and execute new binary in container": ejecución de un binario que está en la capa escribible del contenedor y no en la imagen base. CRITICAL.
  - "Execution from /dev/shm". WARNING.
  - "Fileless execution via memfd_create". CRITICAL.
  - "Terminal shell in container", "Read sensitive file untrusted" (/etc/shadow, sudoers, pam.d), "Search Private Keys or Passwords", "Clear Log Activities" (O_TRUNC sobre logs), "Directory traversal monitored file read", "PTRACE attached to process".
  — [falco_rules.yaml](https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco_rules.yaml)
- Falco modern_ebpf: la sonda va embebida en el binario (CO-RE), sin headers del kernel. Se activa con `engine.kind=modern_ebpf`. Se puede correr como contenedor `falcosecurity/falco-no-driver` con `--privileged` y montajes de docker.sock, `/proc` y `/etc`. Las capacidades mínimas son CAP_SYS_BPF, CAP_SYS_PERFMON, CAP_SYS_RESOURCE y CAP_SYS_PTRACE. Los docs viejos (0.34) piden kernel **>=5.8**. Los docs nuevos dicen que no hace falta una versión específica, y hay un reporte de fallo en 5.4. — [Falco blog modern BPF](https://falco.org/blog/falco-modern-bpf-0-35-0/); [Falco kernel events v0.38](https://v0-38.falco.org/docs/event-sources/kernel); [issue #2792](https://github.com/falcosecurity/falco/issues/2792) (fuentes en conflicto sobre la versión mínima de kernel)
- auditd, regla execve global (Neo23x0): `-a always,exit -F arch=b64 -S execve -S execveat -k process_creation` (más la equivalente b32). El ruleset **no** trae reglas específicas para nc/socat/wget/curl y delega esa detección a Sigma. — [Neo23x0/auditd audit.rules](https://github.com/Neo23x0/auditd/blob/master/audit.rules)
- auditd y contenedores: los procesos lanzados por el runtime de contenedores aparecen con `auid=4294967295` (unset) y auditd no resuelve el contenedor. La atribución hay que hacerla correlacionando PID/PPID/cgroup. Un filtro `auid!=-1`, común en rulesets, **excluiría justamente la actividad de contenedores**. Solo puede correr un auditd a la vez. — [Red Hat: auditd en contenedor](https://access.redhat.com/articles/4494341); [Red Hat bugzilla 1496176](https://bugzilla.redhat.com/show_bug.cgi?id=1496176); [linux-audit ML](https://listman.redhat.com/archives/linux-audit/2018-March/013529.html)
- osquery detecta procesos cuyo binario fue borrado con `SELECT name, path, pid FROM processes WHERE on_disk = 0;` y se combina con `listening_ports` haciendo JOIN por pid para encontrar backdoors en escucha. Da falsos positivos cuando un programa se actualiza o cambia de ruta. — [Rapid7 intro osquery](https://www.rapid7.com/blog/post/2016/05/09/introduction-to-osquery-for-threat-detection-dfir/); [osquery community thread](https://chat.osquery.io/t/22922655/in-the-processes-table-what-is-the-intention-of-on-disk-to-c)

### Inferences
- **Recomendación para un juego de 8-10 h, en orden:**
  1. **Polling de /proc por SSH** (sin instalar nada). Cada 2-5 s se toma un snapshot `ps -eo pid,ppid,user,etimes,cmd --no-headers` más `readlink /proc/*/exe` y se compara contra la baseline tomada al inicio, cuando los servicios estaban sanos. Se alerta en estos casos:
     - (a) proceso nuevo cuyo padre es un worker del servicio (php-fpm, node, python, gunicorn, java, apache/nginx) y cuyo `comm` sea `sh|bash|dash|ash|nc|ncat|socat|python*|perl|ruby|php|busybox|curl|wget`;
     - (b) `/proc/PID/exe` que apunta a `/tmp`, `/dev/shm`, `/var/tmp`, `/run/user` o que termina en ` (deleted)`, o que empieza por `/memfd:`;
     - (c) procesos con stdin/stdout que son sockets: `ls -l /proc/PID/fd/0 /proc/PID/fd/1` → `socket:[inode]`, una heurística de reverse shell barata y de buena señal;
     - (d) cualquier proceso nuevo con usuario `root` que no esté en la baseline.
  2. **pspy64 en background** en el vulnbox (`./pspy64 -pf -i 500 > /dev/shm/.p.log`, o mejor en un directorio del equipo) para no perder procesos efímeros que el polling cada 2-5 s no ve. Se leen sus líneas con `tail -F` a través de la conexión SSH multiplexada.
  3. **Falco** solo si el kernel es >=5.8 y Docker está disponible. Ventaja: ve dentro de contenedores con el nombre de contenedor e imagen. Coste: hay que bajar la imagen con anticipación y llevarla como tarball (`docker save`) por si no hay internet. Hay que ajustar la allowlist de "Run shell untrusted", porque muchos servicios CTF invocan `sh -c` de forma legítima (por ejemplo `system()` en PHP o `subprocess` con `shell=True`).
  4. **auditd** solo si ya está instalado. La regla execve global es útil para forense posterior, pero genera mucho volumen y dentro de los contenedores pierde la identidad.
- **Visibilidad desde el host hacia Docker:** los procesos de los contenedores **son visibles en el `/proc` del host** (con otro PID namespace), así que el polling de /proc, pspy ejecutado como root en el host, execsnoop y Falco ven todo. `docker top <c>` da la vista por contenedor. `cat /proc/PID/cgroup` (o `/proc/PID/cpuset`) da el ID del contenedor para atribuir el proceso.
- **Falsos positivos típicos en A/D:**
  - servicios que lanzan `sh -c` por diseño, porque el propio servicio vulnerable a veces es "ejecuta un comando";
  - healthchecks de Docker (`docker exec` / `HEALTHCHECK CMD`), que lanzan sh periódicamente;
  - el propio equipo entrando por SSH;
  - cron del sistema.

  Conviene hacer la baseline **después** de unos minutos de tráfico del checker.
- **Overhead:**
  - polling de /proc cada 2-5 s: despreciable;
  - pspy: bajo, aunque con `-f` y watchers recursivos sobre directorios grandes puede subir;
  - execsnoop/Falco con eBPF: bajo;
  - auditd con execve global: moderado, y el volumen de logs crece rápido bajo ataque.

### Gaps
- No encontré cifras de overhead cuantificadas (CPU % o eventos/s) para pspy, execsnoop o Falco en un host comparable.
- No verifiqué si el vulnbox del GCC Dubai 2026 traerá bcc/bpftrace, auditd o kernel >=5.8. Hay que comprobarlo en la primera hora (`uname -r`, `ls /sys/kernel/btf/vmlinux`, `which auditctl bpftrace execsnoop-bpfcc`).
- No encontré una referencia primaria verificada en esta sesión sobre el sufijo ` (deleted)` en `/proc/PID/exe` (proc(5)). Es comportamiento estándar del kernel, pero conviene citarlo desde la man page si hace falta.

---

## 2. Red en el host: puertos nuevos en escucha, conexiones salientes inesperadas, reverse shells

### Takeaway
Hacer diff de `ss -Htlnp` / `ss -Hulnp` (puertos en escucha con proceso) y de `ss -Htnp state established` contra la baseline cada pocos segundos. Cualquier **LISTEN nuevo** o **conexión saliente establecida iniciada por un proceso de servicio** es señal fuerte. En A/D hay NAT: todo el tráfico entrante puede parecer venir de una sola IP, así que **no se puede distinguir checker de atacante por IP origen**.

### Cited Findings
- En ENOWARS, la VPN usa NAT para ocultar si un paquete viene del gameserver o de otro equipo: todo el tráfico entrante aparece como si viniera de 10.0.1.1. El gameserver "no corre exploits", usa el servicio de forma normal, guarda flags cada pocos minutos y luego las recupera. De eso depende el SLA. — [ENOWARS docs: general](https://enowars.github.io/docs/play/general)
- Regla de Falco "Redirect STDOUT/STDIN to Network Connection in Container": detecta el dup2 de los descriptores estándar a un socket, que es el núcleo de una reverse shell. — [falco_rules.yaml](https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco_rules.yaml)
- osquery, `listening_ports` JOIN `processes USING (pid)` con `port != 0`, para listar qué proceso escucha en cada puerto. — [Rapid7](https://www.rapid7.com/blog/post/2016/05/09/introduction-to-osquery-for-threat-detection-dfir/); [osquery cheat sheet](https://nhimg.org/osquery-sql-cheat-sheet)
- Herramientas de tráfico típicas en A/D: Tulip (con `FLAG_REGEX`), `tcpdump -i any -w ...` rotando pcaps y pcap-broker. Proxies con reglas regex de ingreso y egreso que alertan cuando sale el formato de flag. — [HackMD A/D cheatsheet](https://hackmd.io/@Masamune/SyiHF1qcA)

### Inferences
- **Comandos agentless sugeridos:**
  - escuchas: `ss -Htlnp; ss -Hulnp` → normalizar a `proto:addr:port:proceso` y comparar con la baseline;
  - salientes: `ss -Htnp state established` → filtrar las conexiones cuyo puerto **local** no sea uno de los puertos de servicio (si el puerto local es efímero y el remoto es cualquiera, la conexión la inició el vulnbox → salida).

  Una reverse shell es una conexión saliente de `sh`/`bash`/`python`/`nc`. Un servicio web casi nunca inicia conexiones salientes salvo hacia su propia BD o contenedores hermanos, así que hay que meter en la allowlist las IPs de la red bridge de Docker (172.16.0.0/12).
- **Contenedores:** `ss` en el host **no muestra** los sockets que están dentro del network namespace de cada contenedor. Las opciones son `nsenter -t <pid_del_contenedor> -n ss -tnp` o `docker exec <c> ss`, aunque la imagen puede no tener `ss`. En los contenedores sin herramientas se puede leer `/proc/<pid>/net/tcp` desde el host, porque refleja el netns de ese proceso.
- **conntrack:** si `conntrack -L` está disponible (paquete conntrack-tools), muestra todos los flujos NAT del bridge de Docker, incluidas las salidas desde contenedores. Si no está instalado, existe `/proc/net/nf_conntrack` solo si el módulo lo expone, lo cual no está garantizado.
- **Bind shells:** aparecen como LISTEN nuevo en un puerto alto, que es el diff más fácil y con casi cero falsos positivos.
- **Detección de robo de flags en egreso:** un grep del formato de flag en las respuestas salientes (proxy o Tulip) detecta la explotación aunque no haya RCE. Esto lo cubre otro investigador o herramienta. Aquí solo interesa como correlación con eventos del host.

### Gaps
- No hay fuente sobre la topología de red concreta del GCC Dubai 2026 (si hay NAT o no, ni la IP del checker). Conviene revisar las reglas del evento.
- No verifiqué con documentación oficial la disponibilidad de `/proc/net/nf_conntrack` en kernels modernos.

---

## 3. Ubicaciones de persistencia a vigilar y cambios en contenedores (docker diff / docker events)

### Takeaway
Hay que ampliar el FIM existente (sha256 de los directorios de código) a una **lista fija de rutas de persistencia del host** y **dentro de cada contenedor** (`docker diff`). Además hay que mantener un `docker events --format json` en streaming por SSH para ver `exec_start`, `die`, `oom`, `kill`, `restart`, `create` e imágenes nuevas.

### Cited Findings
- Rutas de persistencia que vigila el ruleset de Neo23x0 (watch `-p wa`):
  - cron: `/etc/crontab`, `/etc/cron.d/`, `/etc/cron.{hourly,daily,weekly,monthly}/`, `/etc/cron.allow`, `/etc/cron.deny`, `/etc/anacrontab`, `/etc/at.allow`, `/etc/at.deny`, `/var/spool/cron/`;
  - systemd: `/etc/systemd/`, `/usr/lib/systemd`, `/lib/systemd/`, `/usr/local/lib/systemd/`;
  - SSH: `/root/.ssh` (key `rootkey`), `/etc/ssh/`;
  - cuentas: `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/`;
  - preload: `/etc/ld.so.preload` (key `systemwide_preloads`);
  - PAM: `/etc/pam.d/`, `/etc/security/`, `/etc/polkit-1/`;
  - módulos del kernel: syscalls `init_module`, `finit_module`, `delete_module`, más `/etc/modprobe.d`, `/etc/modules-load.d/`.

  Parámetros del ruleset: `-b 8192` (buffer) y `-f 1` (modo de fallo: imprimir mensaje en vez de panic). — [Neo23x0/auditd audit.rules](https://github.com/Neo23x0/auditd/blob/master/audit.rules)
- Eventos de contenedor de `docker events`: attach, commit, copy, create, destroy, detach, die, **exec_create, exec_detach, exec_die, exec_start**, export, health_status, **kill, oom**, pause, rename, resize, **restart**, start, stop, top, unpause, update. Eventos de imagen: delete, import, load, pull, push, save, tag, untag. Filtros con `--filter event=...` / `type=...` (misma clave = OR, claves distintas = AND), `--format json` (JSON Lines). `--since` acepta duraciones tipo `10m` y **solo devuelve los últimos 256 eventos**. — [Docker docs: docker system events](https://docs.docker.com/reference/cli/docker/system/events/)
- La regla de Falco "Drop and execute new binary in container" detecta exactamente lo que `docker diff` vería después: un ejecutable nuevo en la capa escribible. — [falco_rules.yaml](https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco_rules.yaml)

### Inferences
- **Lista de vigilancia para el FIM (hash + mtime + listado), extendiendo el `monitoring/` existente:**
  - cuentas y privilegios: `/etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/sudoers.d/`;
  - SSH: `/root/.ssh/authorized_keys`, `/home/*/.ssh/authorized_keys`, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/`;
  - cron: `/etc/crontab /etc/cron.d/ /var/spool/cron/` (y `crontab -l -u` para cada usuario);
  - systemd: `/etc/systemd/system/` (servicios **y timers**: `systemctl list-timers --all`), `~/.config/systemd/user/`;
  - preload: `/etc/ld.so.preload`, y `/etc/environment` por si alguien mete `LD_PRELOAD`;
  - PAM: `/etc/pam.d/` y los propios módulos `/lib/*/security/pam_*.so` (hash: pam_unix.so es objetivo de backdoors);
  - perfiles de shell: `/etc/profile /etc/profile.d/ /etc/bash.bashrc /root/.bashrc /root/.profile /home/*/.bashrc`;
  - arranque: `/etc/rc.local`, `/etc/init.d/`;
  - Docker: `/etc/docker/daemon.json`, el `docker-compose.yml` de los servicios y los **Dockerfile** (un atacante con acceso al socket de Docker puede cambiar la definición del servicio);
  - módulos del kernel: `lsmod` (diff contra la baseline);
  - binarios críticos: `/usr/bin/sudo`, `/usr/sbin/sshd`, `/bin/bash`, `ps`, `ss`, `ls` (si cambian el hash, alguien instaló un rootkit de userland).
- **Docker, cada 10-30 s:**
  - `docker ps -a --format '{{.ID}} {{.Names}} {{.Image}} {{.Status}}'`: alertar por contenedores nuevos o por reinicios (Status "Up X seconds" cuando antes eran horas);
  - `docker images -q`: alertar por imágenes nuevas;
  - `docker diff <c>` por contenedor contra la baseline: los archivos `A` (añadidos) en `/tmp`, `/var/www`, `/app` o el directorio de la app son la mejor señal de webshell o binario soltado. Hay que filtrar lo que el servicio escribe de forma legítima (uploads, BD SQLite, directorio de flags);
  - **`docker events` en streaming persistente**: `exec_start` es muy útil, porque nadie del equipo debería estar haciendo `docker exec` sin avisar, aunque los healthchecks generan exec_* en algunas versiones. `oom`, `die` y `kill` anticipan caídas de SLA. Como `--since` solo guarda 256 eventos, el stream tiene que estar siempre conectado y reconectar con `--since <último timestamp>`.
- **Acceso al socket de Docker = root en el host.** Si algún servicio monta `/var/run/docker.sock` o corre como `privileged`, es la ruta de escalada prioritaria a vigilar: `docker inspect --format '{{.HostConfig.Privileged}} {{.Mounts}}'`.

### Gaps
- No pude consultar el repositorio PANIX (la herramienta de fetch bloqueó la petición), así que no tengo la lista exhaustiva de técnicas de persistencia de Linux de esa fuente. La lista anterior se basa en el ruleset de Neo23x0 más conocimiento general (marcado como inferencia).
- No confirmé si `docker events` genera exec_* por los HEALTHCHECK en la versión de Docker que traerá el vulnbox.

---

## 4. Comportamiento típico del atacante tras el RCE en A/D y cómo detectar cada uno

### Takeaway
En A/D el atacante quiere robar flags rápido y en silencio y, a veces, **sabotear** (borrar o sobrescribir flags, matar el servicio, fork bomb, llenar el disco, cambiar contraseñas) para bajar el SLA del rival. La mayoría de estas acciones dejan huellas baratas de detectar con los diffs de los puntos 1-3 y con las métricas de recursos del punto 5.

### Cited Findings
- En A/D la puntuación de defensa depende de proteger las flags del vulnbox, y el SLA depende de que el gameserver recupere la flag almacenada. Romper funcionalidad legítima está prohibido o penaliza. Servicios con bugs fáciles han sido explotados nada más empezar la competición. — [ENOWARS docs](https://enowars.github.io/docs/play/general)
- Falco tiene reglas para varios de estos comportamientos: "Clear Log Activities" (borrar logs con O_TRUNC), "Search Private Keys or Passwords", "Read sensitive file untrusted" y "Fileless execution via memfd_create". — [falco_rules.yaml](https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco_rules.yaml)

### Inferences
| Comportamiento | Huella | Detección barata (SSH) | Calidad de señal |
|---|---|---|---|
| Robo de flags (lectura) | `cat`/`grep` sobre el dir de flags o la BD; la flag aparece en la respuesta saliente | Proxy/Tulip con regex de flag en egreso. A nivel host, pspy/execsnoop con `-l flag` o con la ruta de la BD | Alta en red; en host solo si usan shell |
| Borrar o sobrescribir flags (sabotaje) | Archivos de flags o filas de la BD desaparecen | FIM con conteo de archivos y de filas del store de flags (`ls | wc -l`, `SELECT count(*)`); el SLA checker falla en la recuperación | Alta |
| Fork bomb | Número de procesos dispara, load sube | `ls /proc | grep -c '^[0-9]'` o `ps -e --no-headers | wc -l` contra un umbral; `cat /sys/fs/cgroup/.../pids.current` | Alta (prevención: `pids_limit` en compose) |
| `rm -rf` del código o de los datos | Archivos desaparecen | FIM (ya existente) con alerta por **archivos faltantes**, no solo por hash distinto; `docker diff` muestra `D` | Alta |
| Llenar el disco | `df` y `df -i` al 100 % | Polling de `df -P` y `df -Pi`; `du -sx /var/lib/docker /tmp /var/log` | Alta |
| Matar el servicio | `docker events` die/kill; contenedor ausente en `docker ps` | Stream de eventos + SLA checker | Alta |
| Backdoor o webshell | Archivo nuevo en el webroot, LISTEN nuevo, proceso persistente | `docker diff`, diff de `ss -tlnp`, polling de /proc | Alta |
| Persistencia (cron, systemd, authorized_keys) | Archivos de persistencia cambiados | FIM extendido (punto 3) | Alta |
| Cambiar contraseñas o meter usuarios | `/etc/shadow` o `/etc/passwd` cambian; auth.log | FIM + regex en auth.log (ya existente) | Alta |
| Matar el monitoreo del equipo | Los procesos del equipo desaparecen, falta el heartbeat | Dead-man switch (punto 7) | Alta si existe el heartbeat |
| Agotar conexiones o RAM (DoS de aplicación) | RAM o fds altos, OOM | `docker stats --no-stream`, eventos `oom` | Media |

- **Prevención de bajo riesgo que reduce el sabotaje**, a validar antes de aplicar para no romper el SLA: `pids_limit`, `mem_limit` y `cpus` en el docker-compose (equivalentes a `--pids-limit`, `--memory` y `--cpus`), y `restart: unless-stopped` o `always`. — documentado en [Docker docs: docker run](https://docs.docker.com/reference/cli/docker/container/run/) (pids-limit, memory, cpus, ulimit nproc/nofile, read-only, restart policies)
- Hay que guardar una **copia del store de flags y de la BD** fuera del contenedor (el `backup/` del repo), para restaurar si las borran, sin regenerar flags que no sean nuestras.

### Gaps
- No encontré write-ups públicos con estadísticas de qué hacen los atacantes después del RCE en A/D (frecuencia de sabotaje frente a robo). Muchos eventos (FAUST, ENOWARS, saarCTF) **prohíben** explícitamente el sabotaje o los DoS en sus reglas, pero no verifiqué el texto de esas reglas ni las del GCC Dubai 2026.

---

## 5. Monitoreo de recursos: CPU, RAM, disco, inodos, procesos, fds, docker stats y umbrales

### Takeaway
Un solo comando SSH cada 5-10 s que devuelva load, memoria, disco, inodos, número de procesos, fds y `docker stats --no-stream` basta. Los umbrales se fijan **relativos a la baseline** medida en la primera hora, más algunos absolutos (disco >90 %, inodos >90 %, procesos >3x la baseline).

### Cited Findings
- Docker permite limitar `--pids-limit` ("Tune container pids limit"), `--memory` (siempre un límite superior aplicado por cgroup), `--cpus`, y `--ulimit` con tipos como `nofile` y `nproc` (si se omite el hard limit se usa el soft para ambos). — [Docker docs: docker run](https://docs.docker.com/reference/cli/docker/container/run/)

### Inferences
- **Comando compuesto sugerido** (una sola invocación SSH, salida key=value para el dashboard):
  ```sh
  cat /proc/loadavg; nproc
  free -m | awk '/Mem/{print "mem_used="$3" mem_total="$2" mem_avail="$7}'
  df -P / /var/lib/docker 2>/dev/null; df -Pi / 2>/dev/null
  echo procs=$(ls -d /proc/[0-9]* | wc -l)
  cat /proc/sys/fs/file-nr          # fds asignados / libres / max
  docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemPerc}} {{.PIDs}}'
  ```
- **Umbrales de partida para un juego (ajustar tras la baseline):**
  - load1 > 2 × nproc durante más de 30 s;
  - MemAvailable < 10 %;
  - disco o inodos > 90 % (crítico > 97 %);
  - procesos > 3 × baseline o > 1000;
  - `file-nr` asignados > 80 % del máximo;
  - por contenedor: CPU > 90 % sostenido, Mem > 85 % del límite, PIDs > 3 × baseline.
- **Coste:** `docker stats --no-stream` tarda ~1-2 s porque muestrea. Si se ejecuta cada 5 s con muchos contenedores, mejor cada 15-30 s o leer los cgroups directamente (`/sys/fs/cgroup/system.slice/docker-<id>.scope/{cpu.stat,memory.current,pids.current}` en cgroup v2).
- **Atención:** bajo fork bomb o con el disco lleno, el SSH puede fallar al abrir sesiones nuevas (no puede hacer fork). Por eso conviene una conexión **ya abierta** (ControlMaster) y un watchdog local en el vulnbox que mande la alerta UDP por su cuenta (punto 7).

### Gaps
- No encontré umbrales "estándar" publicados para A/D. Los anteriores son una propuesta basada en práctica de operaciones, no una cita.

---

## 6. auditd, Falco y osquery: esfuerzo, overhead, instalación offline, reglas útiles. ¿Valen la pena para 8-10 h?

### Takeaway
**Por lo general no vale la pena instalarlos desde cero durante el juego.** Solo conviene si (a) ya vienen en el vulnbox, o (b) se llevan **preparados y probados** (imagen Falco en tarball, binario osquery, archivo de reglas auditd) y el kernel cumple los requisitos. El ROI más alto está en scripts de polling sin agente más pspy estático. Si hay que elegir uno, Falco aporta más señal para Docker; auditd es el más fácil si ya existe `auditctl`.

### Cited Findings
- auditd: el ruleset de Neo23x0 avisa que la sección de reglas de alto volumen puede desactivarse si genera demasiados eventos. Usa `-b 8192` y `-f 1`, y `-i` evita que rutas inexistentes aborten la carga de todo el ruleset. — [Neo23x0/auditd](https://github.com/Neo23x0/auditd/blob/master/audit.rules)
- Las reglas watch sobre rutas muy usadas (por ejemplo sockets del runtime) añaden un registro por cada uso o cambio y requieren rotación y espacio. — [Datadog default rule def-000-r7s](https://docs.datadoghq.com/security/default_rules/def-000-r7s/)
- Falco modern_ebpf: no necesita headers del kernel ni compilar driver (CO-RE). Imagen `falco-no-driver` con privilegios o con las capacidades CAP_SYS_BPF, CAP_SYS_PERFMON, CAP_SYS_RESOURCE y CAP_SYS_PTRACE. Requisito de kernel >=5.8 según docs anteriores. — [Falco blog](https://falco.org/blog/falco-modern-bpf-0-35-0/); [Falco kernel events](https://v0-38.falco.org/docs/event-sources/kernel); [issue #2792](https://github.com/falcosecurity/falco/issues/2792)
- osquery: queries útiles son `processes WHERE on_disk = 0` y `listening_ports` JOIN `processes`. Hay falsos positivos con binarios actualizados. — [Rapid7](https://www.rapid7.com/blog/post/2016/05/09/introduction-to-osquery-for-threat-detection-dfir/)

### Inferences
| Herramienta | Setup offline | Overhead | Ve dentro de Docker | Valor en A/D 8-10 h |
|---|---|---|---|---|
| Polling /proc + ss + FIM por SSH | Nada que instalar | Muy bajo | Sí (/proc del host) | **Alto**, base obligatoria |
| pspy64 estático | `scp` de ~4 MB | Bajo | Sí, como root en el host | **Alto** para procesos efímeros |
| execsnoop / bpftrace | Requiere bcc o bpftrace instalados (paquete + headers/BTF) | Bajo | Sí (con cgroup/mntns) | Alto si ya existen; si no, no instalar |
| Falco modern_ebpf | Llevar la imagen con `docker save` y hacer `docker load`; kernel >=5.8 | Bajo-medio | **Sí, con metadatos de contenedor** | Alto si se ensaya antes; hay que ajustar allowlists |
| auditd | Suele venir en Ubuntu Server o RHEL; si no, `apt` requiere internet | Medio (execve global) | Parcial (auid unset) | Medio: forense y FIM de persistencia en tiempo real |
| osquery | Paquete .deb o tarball (~decenas de MB) | Medio con queries frecuentes | Tablas docker_* | Bajo-medio: duplica lo que hacen los scripts |
| sysdig | Necesita driver o eBPF | Medio | Sí | Bajo: Falco cubre el caso de uso |

- **Recomendación práctica:**
  - Antes del evento, preparar un `tools/` con `pspy64`, la imagen de Falco en tarball (`falco-no-driver.tar`), un `audit.rules` reducido (solo el bloque de persistencia del punto 3, más execve con `-F auid!=unset` **no**, ya que eso excluye contenedores) y binarios estáticos de `busybox` y `ss` por si el vulnbox está muy recortado.
  - En la primera hora: `uname -r`, `ls /sys/kernel/btf/vmlinux`, `which auditctl`. Si el kernel es >=5.8 y hay BTF, lanzar Falco y redirigir su salida JSON (`-o json_output=true`) al bus de alertas UDP.
  - No invertir más de 20-30 min en esto. Si falla, quedarse con los scripts.
- **Ruleset Falco mínimo para A/D:** "Run shell untrusted", "Redirect STDOUT/STDIN to Network Connection in Container", "Netcat Remote Code Execution in Container", "Drop and execute new binary in container", "Execution from /dev/shm", "Fileless execution via memfd_create", "Read sensitive file untrusted" y "Clear Log Activities". Desactivar el resto para reducir ruido.

### Gaps
- No encontré mediciones de overhead de Falco, auditd u osquery publicadas para hardware comparable.
- No verifiqué el tamaño actual de la imagen falco-no-driver ni del paquete osquery en 2026.
- No verifiqué si Falco sigue publicando la imagen `falco-no-driver` con ese nombre en la versión de finales de 2026 (las imágenes se han ido reorganizando entre versiones).

---

## 7. "Monitorear al monitor": heartbeats, dead-man switch, ControlMaster, autossh, sincronía de reloj, límites de sesiones SSH

### Takeaway
Cada fuente de datos tiene que emitir un **heartbeat** con timestamp, y el dashboard tiene que marcar en rojo cualquier fuente sin heartbeat en más de 2-3 intervalos (dead-man switch): **la ausencia de datos es una alerta**. Para SSH: un único master multiplexado (ControlMaster + ControlPersist + ServerAliveInterval) con `ssh -O check` como sonda, reconexión automática con un bucle o autossh, y cuidado con `MaxSessions` (por defecto 10).

### Cited Findings
- `ControlMaster auto` reutiliza o crea el master. `ControlPersist <tiempo>` mantiene el master abierto. `ssh -O check` informa si el master vive. `-O stop` deja de aceptar sesiones nuevas. `-O exit` borra el socket y **termina inmediatamente todas las sesiones**. Si el socket desaparece, las consultas fallan con "No such file or directory". Quien pueda leer y escribir el socket abre sesiones sin autenticar, así que **no** debe estar en `/tmp`. — [OpenSSH Cookbook: Multiplexing](https://en.wikibooks.org/wiki/OpenSSH/Cookbook/Multiplexing)
- `MaxSessions` (sshd_config) limita las sesiones por conexión de red, **10 por defecto**, y las sesiones multiplexadas cuentan contra ese límite. Con `MaxSessions 1` se desactiva el multiplexing. — [OpenSSH Cookbook: Multiplexing](https://en.wikibooks.org/wiki/OpenSSH/Cookbook/Multiplexing); [linuxize](https://linuxize.com/post/ssh-multiplexing/)
- `ServerAliveInterval` de 30-60 s evita que se caigan las conexiones inactivas. — [Caltech HPC](https://www.hpc.caltech.edu/docs/documentation/faq/ssh-password.html); [Harvard RC](https://docs.rc.fas.harvard.edu/kb/using-ssh-controlmaster-for-single-sign-on)
- autossh vigila y reinicia sesiones ssh. Su man page sugiere que con un OpenSSH reciente puede bastar `ServerAliveInterval`. El poll por defecto es de 600 s. — [autossh(1) Arch](https://man.archlinux.org/man/autossh.1)

### Inferences
- **`~/.ssh/config` sugerido en la laptop:**
  ```
  Host vulnbox
    HostName <ip>
    User root
    IdentityFile ~/.ssh/ctf_ed25519
    ControlMaster auto
    ControlPath ~/.ssh/cm-%C
    ControlPersist 10m
    ServerAliveInterval 15
    ServerAliveCountMax 3
    ConnectTimeout 5
    BatchMode yes
  ```
  - Si hay más de ~8 monitores en paralelo (FIM, logs, procesos, red, recursos, docker events, pspy tail, etc.), se puede chocar con `MaxSessions 10`. Hay dos opciones: (a) subir `MaxSessions` en el `sshd_config` del vulnbox (cambio de bajo riesgo, pero hay que hacer `sshd -t` antes de recargar y **no cerrar la sesión actual** hasta comprobar), o (b) usar **dos masters** con ControlPath distintos (`Host vulnbox-mon` y `Host vulnbox-ops`) para que los operadores humanos no compitan con los monitores y para que un `-O exit` accidental no tumbe todo.
  - `MaxStartups` (conexiones sin autenticar simultáneas, por defecto `10:30:100`) también puede limitar si cada monitor abre su propia conexión sin multiplexar. Este valor por defecto viene de conocimiento general de sshd_config y no lo verifiqué en esta sesión.
- **Wrapper de reconexión:** cada monitor corre en un bucle del estilo `while true; do ssh vulnbox 'cmd'; echo "reconnect $(date)" >&2; sleep 2; done`. Para los streams (`docker events`, `tail -F`, pspy) es mejor `autossh -M 0 -o ServerAliveInterval=15` o el bucle anterior. Con `-M 0` autossh confía en ServerAlive en lugar de puertos de monitor (comportamiento documentado del man page; poll por defecto 600 s, conviene bajarlo con `AUTOSSH_POLL`).
- **Heartbeats y dead-man switch:**
  - (a) Cada script de monitoreo envía `HB <nombre> <ts>` al bus UDP en cada ciclo, aunque no haya alertas. El dashboard marca como STALE si `now - last_hb > 3 × intervalo`.
  - (b) Un **watchdog en el propio vulnbox** (cron cada minuto o bucle `nohup`) envía un heartbeat UDP hacia la laptop. Así, si la laptop pierde el SSH, se distingue entre "el vulnbox cayó" y "solo se cayó mi SSH".
  - (c) Un **canario de ruta completa**: cada N minutos se toca un archivo dentro del área vigilada por el FIM (o se escribe una línea con un patrón conocido en el log analizado) y se verifica que la alerta llega al dashboard en menos de X s. Es la única forma de probar de extremo a extremo que el pipeline sigue funcionando.
  - (d) `ssh -O check vulnbox` cada 10 s como indicador en el dashboard.
- **Reloj:** comparar `date +%s` del vulnbox con el de la laptop al inicio y periódicamente, y guardar el offset. Si hay drift, normalizar los timestamps en la laptop (usar la hora de recepción además de la hora reportada). No conviene cambiar la hora del vulnbox durante el juego, porque puede afectar a los tokens o flags con expiración del servicio.
- **Atacantes que matan el monitoreo:** si el rival obtiene root, puede matar pspy o Falco. El heartbeat lo detecta como STALE, y eso ya es señal de compromiso. Darle a los agentes nombres poco obvios ayuda poco como defensa. Es mejor tratar "monitor muerto" como alerta de severidad alta.
- **Los monitores no deben ser ruido para el FIM ni para el analizador:** las escrituras de logs propios no deben caer en directorios vigilados.

### Gaps
- No verifiqué en la fuente primaria (`sshd_config(5)`) el valor por defecto de `MaxStartups`.
- No encontré write-ups de A/D que describan específicamente dead-man switches. La propuesta es una práctica estándar de operaciones, sin cita.

---

## 8. Honeytokens y canarios en el vulnbox: utilidad en A/D

### Takeaway
Son útiles como **trampas de alta señal y casi cero falsos positivos** para detectar a alguien con shell que husmea (lee `/root/.ssh/id_rsa`, `.env`, `flag.txt` falsos). No detectan exploits que solo leen flags vía el bug de la aplicación. Un archivo canario leído = alguien tiene RCE o lectura arbitraria de archivos.

### Cited Findings
- Falco "Search Private Keys or Passwords" detecta grep de cabeceras de clave privada y find de `id_rsa`/`id_ed25519` (comportamiento típico de reconocimiento post-RCE), y "Read sensitive file untrusted" detecta lecturas de shadow, sudoers y pam.d por procesos no esperados. — [falco_rules.yaml](https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco_rules.yaml)
- La regla "Directory traversal monitored file read" de Falco detecta lecturas con `../` hacia `/etc`, `.ssh` o `id_rsa`, el patrón típico de path traversal en servicios web. — [falco_rules.yaml](https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco_rules.yaml)

### Inferences
- **Implementación sin herramientas extra:**
  - Crear archivos señuelo: `/root/.ssh/id_rsa_backup`, `/opt/<servicio>/.env.bak` con `DB_PASSWORD=...` falso, `/flag`, `/flag.txt`, `/home/<user>/flags_backup.txt`. Dentro de los contenedores, rutas que un atacante probaría con LFI: `/flag`, `/app/flag.txt`, `/tmp/flag`.
  - Detectar el **acceso** con `inotifywait -m -e open,access <archivos>` (paquete inotify-tools; puede no estar), o con auditd `-w <archivo> -p r -k honeytoken`, o con la condición `fd.name=...` de Falco. Sin herramientas, hacer polling del `atime` con `stat -c %X`, sabiendo que `relatime` solo actualiza el atime si es anterior al mtime o tiene más de 24 h: hay que hacer `touch -m` del archivo justo después de crearlo y comparar.
  - Credenciales señuelo: un usuario falso en una BD o un hash en un archivo de configuración. Si alguien intenta usarlo (auth.log, logs de la aplicación), es señal clara.
- **Precauciones en A/D:**
  - (a) **No** poner señuelos con formato de flag real dentro del store que lee el checker, porque podría confundir la lógica del servicio o del checker;
  - (b) las flags falsas en rutas obvias pueden "envenenar" los exploits automáticos de rivales que hacen submit masivo, lo cual es inofensivo para nosotros, pero hay que revisar si las reglas lo permiten;
  - (c) el escaneo masivo de los propios rivales puede tocar los señuelos legítimamente vía LFI. Eso no es un falso positivo: indica que el servicio tiene LFI, que es exactamente lo que hay que parchear.

### Gaps
- No encontré write-ups de A/D que midan la efectividad de honeytokens. Tampoco consulté la documentación de Canarytokens (Thinkst), que en cualquier caso depende de internet para el callback y es poco útil en una red de juego aislada.
- No verifiqué con documentación primaria el comportamiento exacto de `relatime` (mount(8)).

---

## 9. Reglas prácticas: qué NO hacer

### Takeaway
Nunca hay que automatizar acciones destructivas (kill, bloqueo por IP, reinicio) a partir de una detección heurística. En A/D el checker usa el servicio "de forma normal" y con NAT es indistinguible de un atacante. Cualquier bloqueo o kill mal calibrado baja el SLA más que el ataque que pretende frenar. Primero se alerta, luego decide un humano, y siempre se deja preparado el rollback.

### Cited Findings
- El gameserver usa el servicio como se pretende, guarda y recupera flags cada pocos minutos, y de eso depende el SLA. Con NAT, todo el tráfico entrante parece venir de 10.0.1.1. No se debe eliminar ni romper funcionalidad legítima. — [ENOWARS docs](https://enowars.github.io/docs/play/general)
- Las reglas de iptables demasiado amplias pueden coincidir con casi todos los paquetes, SSH incluido, y dejar al equipo fuera. Antes de tocar nada hay que hacer `iptables-save > dump` y tener preparado `iptables-restore`. — [HackMD A/D cheatsheet](https://hackmd.io/@Masamune/SyiHF1qcA)
- `ssh -O exit` termina de inmediato todas las sesiones multiplexadas, así que un "cleanup" mal hecho apaga todo el monitoreo. — [OpenSSH Cookbook](https://en.wikibooks.org/wiki/OpenSSH/Cookbook/Multiplexing)
- auditd con `-f 2` hace panic del kernel ante un fallo de auditoría, y Neo23x0 usa `-f 1`. En un vulnbox de juego, `-f 2` tumbaría la máquina entera. — [Neo23x0/auditd](https://github.com/Neo23x0/auditd/blob/master/audit.rules)

### Inferences
- **No hacer:**
  1. **No** bloquear por IP origen ni hacer rate-limit agresivo: con NAT se bloquea al checker.
  2. **No** matar automáticamente procesos "sospechosos". El `sh -c` puede ser el propio servicio, el worker de php-fpm o gunicorn puede ser el padre legítimo, y el healthcheck de Docker lanza shells. Matar el worker = caída del SLA. Si hay que matar, matar **el hijo concreto** (la shell, `nc`) por PID tras verificarlo a mano, nunca el padre ni un `pkill -f python`.
  3. **No** matar conexiones TCP establecidas al puerto del servicio (`ss -K`, `tcpkill`): una de ellas es la del checker.
  4. **No** reiniciar contenedores en bucle automático por una alerta: cada reinicio es un hueco de SLA y puede **borrar flags** si viven en la capa escribible y no en un volumen.
  5. **No** usar `auditd -f 2` ni Falco con acciones de respuesta automática (por ejemplo Falco Talon o hooks que matan).
  6. **No** poner el socket ControlPath en `/tmp`, ni dejar herramientas de monitoreo con credenciales por defecto (proxy en admin/admin).
  7. **No** cambiar la hora del sistema, el `sshd_config` sin `sshd -t` previo, ni los permisos del directorio de flags.
  8. **No** dejar que los propios monitores llenen el disco: rotar los logs de pspy, auditd y Falco o escribirlos fuera del vulnbox. Hay que vigilar el tamaño de `/var/log/audit/`.
  9. **No** confiar ciegamente en la ausencia de alertas: verificar con el canario de ruta completa (punto 7).
- **Sí hacer:** se alerta automáticamente y se actúa a mano. Hay que tener los comandos de respuesta preparados por PID o contenedor, y el rollback probado (el `patch/` y el hotpatch del repo).

### Gaps
- No verifiqué las reglas oficiales del GCC Cybersecurity Dubai 2026: si permiten el firewalling, si hay NAT, si el checker tiene IP fija y si el sabotaje o los DoS están prohibidos y penalizados. Hay que leerlas en cuanto se publiquen, porque cambian lo que es aceptable en este punto.
- No encontré una fuente primaria de FAUST ni de saarCTF con texto literal sobre el filtrado del checker (la búsqueda apuntó a https://2024.faustctf.net/information/rules/ pero no la consulté).
