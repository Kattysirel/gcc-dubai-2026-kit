# Lecciones, mecánicas de juego y monitoreo operativo en CTF Attack-Defense (para GCC Dubai 2026)

Fecha de investigación: 2026-12-04. Las fuentes son de 2021 a 2026. Cada una indica su año. Las de 2021 o antes se marcan como **[antigua]**.

---

## 1. Mecánicas de juego que importan para el monitoreo (ticks, vida del flag, SLA, checkers, APIs, red)

### Takeaway
Todos los motores usan rondas ("ticks") de entre 30 s y 15 min. El flag vive unas 5 a 10 rondas. Un checker hace check/put/get y devuelve estados tipo OK/MUMBLE/CORRUPT/DOWN. En casi todos los eventos el checker no se distingue del atacante (NAT o comportamiento de "usuario normal"). Por eso el monitoreo debe correlacionar por **ronda** y por **servicio**, y bloquear por IP es inútil o peligroso.

### Cited Findings
**Ticks y vida del flag**
- saarCTF 2025: tick de 2-3 min, un flag por tick, servicio y equipo, válido 10 ticks. El valor de offense de un flag solo se fija cuando expira. — [saarCTF rules](https://ctf.saarland/rules)
- FAUST CTF 2025: tick de 3 min. Cada tick el gameserver revisa cada servicio una vez y pone un flag nuevo. Los flags se pueden enviar hasta 5 ticks después de generados. — [FAUST CTF 2025 Rules](https://2025.faustctf.net/information/rules/)
- ForcAD (motor ruso de código abierto, C4T BuT S4D/pomo-mondreganto): `round_time` en segundos (ejemplo 30), `flag_lifetime` en rondas (ejemplo 5), `puts` y `gets` por ronda. Recomienda `round_time` ≥ 4× el timeout máximo del checker. Formato de flag por defecto `[A-Z0-9]{31}=`, y la primera letra es la inicial del servicio. — [ForcAD README](https://github.com/pomo-mondreganto/ForcAD)
- CyberChallenge.IT A/D 2026 (write-up de un equipo): tick de 120 s, flag válido 5 ticks (10 min), formato `[A-Z0-9]{31}=` (el de ForcAD). Había una API de flag IDs por equipo y por tick. El envío era HTTP PUT con cabecera `X-Team-Token`, con límite de 30 req/min. Unos 84 equipos, más un equipo NOP para probar exploits. — [Write-up CyberChallenge A/D 2026](https://gjinikr.github.io/2026/05/09/cyberchallenge-ad-2026/)
- Hackintro A/D (mayo 2026, 48 h, 20 equipos): ticks de 15 min. — [Report equipo 11](https://github.com/tsakos74456/attack-defence-ctf-competion-2026/blob/main/report.md)

**Checkers y estados**
- Acciones del checker en ForcAD:
  - CHECK: verifica que el servicio funcione (páginas, registro, login).
  - PUT: guarda el flag. Corre aunque CHECK falle.
  - GET: recupera un flag aleatorio de las últimas `flag_lifetime` rondas. No corre si CHECK falló.
- Códigos de estado en ForcAD:
  - 101 OK
  - 102 CORRUPT: el servicio funciona, pero no devolvió flags de rondas previas (solo en GET).
  - 103 MUMBLE: el servicio no funciona correctamente.
  - 104 DOWN: no se pudo conectar.
  - 110 CHECKER_ERROR: culpa del organizador.
  - En caso de fallo, el stdout del checker **se muestra en el scoreboard**.
  - Fuente: [ForcAD wiki – Writing a checker](https://github.com/pomo-mondreganto/ForcAD/wiki/Writing-a-checker)
- Estados en CTF Gameserver (FAUST):
  - OK
  - DOWN: no corre, timeout o conexión abortada.
  - FAULTY: responde pero se comporta mal.
  - FLAG_NOT_FOUND: funciona, pero no aparece el flag.
  - RECOVERING: funciona y recuperó al menos un flag, pero falta alguno de ticks anteriores.
  - Cada ejecución recupera el flag del tick actual y de los 5 anteriores.
  - Los checkers deben "actuar como usuarios normales" y no ser fáciles de distinguir de los atacantes.
  - Fuente: [CTF Gameserver – Checkers](https://ctf-gameserver.org/checkers/)
- FAUST 2025 SLA: un tick "up" cuenta 1, "recovering" cuenta 0.5, y el total se multiplica por √(número de equipos). — [FAUST Rules](https://2025.faustctf.net/information/rules/)
- Un setup de CBSCTF con ForcAD lista los estados OK, DOWN y CORRUPT. CORRUPT significa que el checker no puede recuperar un flag viejo. — [CBSCTF setup doc](https://docs.google.com/document/d/1EhUZn-oPJSjCb6tae3jmPKRIjhcZg8NMSt43MhC_pqw/export?format=pdf)

**Puntuación (por qué importa para monitorear)**
- saarCTF 2025: cada servicio puntúa Offense + Defense + SLA. Offense = 1 + (1/num_captures)^0.5 + (1/victim_position)^0.5. La pérdida de Defense crece con cuántos equipos roban tu flag y no puede superar lo ganado por SLA. — [saarCTF rules](https://ctf.saarland/rules)
- FAUST 2025:
  - Offense: 1 punto por flag más 1/(total de capturas de ese flag).
  - Defense: −(capturas)^0.75 por cada flag propio.
  - Las capturas del NOP team no cuentan.
  - Fuente: [FAUST Rules](https://2025.faustctf.net/information/rules/)
- ForcAD usa por defecto un sistema tipo Elo:
  - `game_hardness` va de 5 a 20 (default 10).
  - `inflation` define si atacar a un equipo con rating 0 da puntos.
  - `default_score` = 2500.
  - El código vive en `backend/scripts/create_functions.sql`.
  - Fuente: [ForcAD wiki – Rating system](https://github.com/pomo-mondreganto/ForcAD/wiki/Rating-system)
- ForcAD tiene la opción `volga_attacks_mode`: rechaza los flags de un atacante si su propio servicio está caído. — [ForcAD README](https://github.com/pomo-mondreganto/ForcAD)

**APIs de "attack info" / flag IDs / scoreboard**
- ForcAD expone `/api/client/attack_data` con datos públicos de ataque, solo para servicios con checker tag `pfr`. El scoreboard es web y tiene admin en `/admin/`. — [ForcAD README](https://github.com/pomo-mondreganto/ForcAD)
- FAUST publica los flag IDs y los equipos activos en `/competition/teams.json`. Los flag IDs solo se guardan mientras el servicio está up, y no todos los servicios los usan. — [FAUST 2025 Setup](https://2025.faustctf.net/information/setup/)
- **[antigua]** iCTF 2021 usaba el cliente `swpag-client`, con `get_game_status()`, `get_team_status()`, `get_service_list()` y `get_targets(service_id)` (IPs, puertos y flag IDs). Aceptaba como máximo 100 flags por llamada. — [iCTF 2021 howto](https://ictf.cs.ucsb.edu/archive/ictf_2021/competition_website/howto.html)

**Envío de flags (códigos de respuesta)**
- Protocolo de CTF Gameserver (TCP, un flag por línea):
  - OK: aceptado.
  - DUP: ya enviado.
  - OWN: flag propio.
  - OLD: expirado.
  - INV: inválido.
  - ERR: error interno, reintentar.
  - El cliente debe aceptar códigos futuros en mayúsculas.
  - Fuente: [CTF Gameserver – Submission](https://ctf-gameserver.org/submission/)

**Red**
- ENOWARS:
  - El router hace SNAT de todo el tráfico de juego. Todo el tráfico entrante parece venir de `10.0.1.1`, para ocultar si viene del gameserver o de otro equipo.
  - La red está cerrada la primera hora: tienes ~1 h con el vulnbox antes de que se abra.
  - Fuente: [ENOWARS docs – Play/General](https://enowars.github.io/docs/play/general/)
- FAUST 2025 (solo IPv6):
  - No hay firewall que filtre el acceso a la red del vulnbox.
  - Las conexiones bloqueadas por rate limit dan HTTP 429, RST o ICMP "administratively prohibited".
  - Fuente: [FAUST 2025 Setup](https://2025.faustctf.net/information/setup/)
- CTF Gameserver: el servidor de envío necesita ver las IPs reales, así que no aplica NAT ahí. — [ctf-gameserver.org](https://ctf-gameserver.org/)

### Inferences
- Para el equipo de 5 laptops, el monitoreo debe tener como eje temporal el **número de ronda**, no la hora de reloj. Todo evento (estado del checker, flag perdido, patch aplicado, restart) se debe etiquetar con la ronda para poder correlacionar "apliqué patch en R12 → MUMBLE en R13".
- Que el estado del servicio sea **CORRUPT** y no MUMBLE suele significar que se perdieron datos (flags viejos). Causas típicas: un patch que borra o migra la BD, un restart que limpia volúmenes, o un rival que borró datos. MUMBLE apunta a lógica o protocolo roto (por ejemplo, un patch demasiado agresivo). DOWN apunta a un proceso caído, un puerto cerrado o un firewall.
- Como el checker no se distingue por IP (SNAT o "usuario normal"), los bloqueos por IP o firewall son una fuente directa de DOWN/MUMBLE. Los filtros deben ser por contenido (payload) y probarse contra tráfico capturado al inicio, que es mayormente del checker.
- Con flags válidos 5 ticks, la farm debe enviar dentro de esa ventana. Los rechazos OLD masivos indican que la farm va atrasada.

### Gaps
- No se encontró una especificación pública de `attack.json` de saarCTF ni de ENOWARS en las páginas consultadas: las páginas de reglas no lo incluían.
- La fórmula exacta de SLA y Defense de saarCTF está en imágenes que no se pudieron extraer.
- La fórmula Elo exacta de ForcAD no está en la wiki; habría que leer el SQL.

---

## 2. Información pública sobre GCC (Global Coding Championship) Cybersecurity Dubai 2026

### Takeaway
**Sí hay información oficial** en gcc-world.com. El torneo es A/D de **6 horas** el **sábado 12-dic-2026 (13:00–19:00 GMT+4)**, con 20 selecciones nacionales y **5 servicios**. Los estados son **OK/MUMBLE/CORRUPT/DOWN**, y el SLA actúa como **multiplicador**. La organizan el Ministerio de Deporte de Rusia y la federación rusa de programación deportiva. No se publica ni la plataforma ni la fórmula exacta.

### Cited Findings
- Organizadores: el Ministerio de Deporte de la Federación Rusa y la federación de programación deportiva (fundada en 2021, más de 300 eventos al año). Dubai es su primer evento fuera de Rusia. — [gcc-world.com](https://gcc-world.com/)
- Fechas: 10–13 de diciembre de 2026, Dubai. El día de competición es el sábado 12-dic. Son 20 países invitados, un equipo por país, con 5 atletas más 1 coach. Los equipos traen sus propias laptops y herramientas, y el organizador provee red, game server y estaciones de trabajo. — [gcc-world.com](https://gcc-world.com/)
- Horario del día (GMT+4):
  - 10:30 ceremonia.
  - **11:00 se entregan las credenciales y se abre la red.**
  - **13:00 empieza el juego.**
  - 19:00 fin, luego debrief y premios.
  - Fuente: [gcc-world.com/format](https://gcc-world.com/format/)
- Juego:
  - **5 servicios idénticos por equipo** en un vulnbox propio, sobre una red de juego compartida por VPN.
  - El jury server reparte flags, corre el checker y lleva el scoreboard.
  - Hay flags nuevos cada ronda, y los anteriores siguen válidos "unas rondas más" (no dice cuántas).
  - Hay "decenas" de rondas en 6 h.
  - Se permite enviar flags en lote.
  - Fuente: [gcc-world.com/format](https://gcc-world.com/format/)
- Puntuación:
  - Attack (+) por flags rivales enviados.
  - Defense (−) por flags propios capturados.
  - **SLA = proporción de rondas con estado OK**, usado como multiplicador. **Solo OK puntúa.** Los estados son OK, MUMBLE, CORRUPT y DOWN.
  - "No puedes apagar un servicio: un servicio cerrado pierde puntos igual que uno roto."
  - La home lo resume como "defensa + ataque multiplicados por la disponibilidad".
  - La fórmula exacta "está fijada en el rulebook".
  - Fuentes: [format](https://gcc-world.com/format/), [home](https://gcc-world.com/)
- Patching: se permiten parches de código fuente o binarios. Advierten que "un restart puede costar una ronda". — [gcc-world.com/format](https://gcc-world.com/format/)
- Prohibido:
  - Interferir con la infraestructura o el jury server.
  - Sobrecargar la red.
  - Cualquier acción fuera del range.
  - Manipular el equipo de otros equipos.
  - Hay reglamento, panel de árbitros y apelaciones, pero el texto del reglamento no está enlazado.
  - Fuentes: [format](https://gcc-world.com/format/), [home](https://gcc-world.com/)
- Atención a la confusión de nombres: "GCC" también es el Global Cybersecurity Camp, y en Dubai también se hicieron las ICPC World Finals (15–20 nov 2026). Son eventos distintos. — [búsqueda: ICPC Dubai 2026](https://website-93b8677c.u.icpc.global/2026/), [Global Cybersecurity Camp](https://def.camp/global-cybersecurity-camp/)

### Inferences
- Los estados OK/MUMBLE/CORRUPT/DOWN, la fórmula "(ataque+defensa)×SLA" y el origen ruso del organizador coinciden con la familia Hackerdom/RuCTF/ForcAD. Es **probable (no confirmado)** que la plataforma sea ForcAD o algo derivado. Conviene tener la farm configurada con el protocolo `forcad_tcp`/HTTP con token **y** con alternativas, y practicar con un ForcAD local.
- Como el SLA **multiplica** el total, una ronda no-OK duele en proporción a todo el puntaje. En 6 h con "decenas" de rondas (si fueran ~60 rondas de 6 min, o 120 de 3 min), cada ronda perdida en un servicio es ~1-2 % del SLA de ese servicio. **El rol de monitoreo debe priorizar detectar no-OK propio en menos de 1 ronda.**
- Entre las 11:00 (red y credenciales) y las 13:00 (juego) hay ~2 h de preparación. Ahí se hacen el backup, la captura y las bases (ver sección 5).
- "No se puede apagar un servicio" implica que la estrategia de "cerrar el puerto" está descartada. Solo valen parches y filtros por contenido.

### Gaps
- No se encontró el rulebook, la longitud de ronda, la vida exacta del flag, el endpoint/protocolo de envío, si hay API de flag IDs/attack data, si el tráfico va con NAT, ni el nombre de la plataforma. Hay que preguntar a info@gcc-world.com o esperar el briefing.

---

## 3. Qué recomiendan los equipos top para monitoreo y defensa; cómo detectaron que los explotaban; errores

### Takeaway
El consenso es: captura de tráfico desde el primer segundo, más un analizador tipo **Tulip** con filtros **FLAG_OUT / FLAG_IN**, más mirar el scoreboard por ronda. La forma principal de detectar explotación es ver flags propios saliendo en el tráfico. Los errores clásicos son patches que rompen el checker, patches incompletos, patches lentos, no buscar backdoors y no documentar.

### Cited Findings
- Attacking-Lab wiki (estrategia):
  - Capturar tráfico apenas abre la red, porque el tráfico temprano es mayormente del checker y sirve para distinguirlo luego del tráfico de exploits.
  - La mayoría de los exploits se pueden robar del tráfico, y Tulip genera scripts pwntools que reproducen sesiones.
  - Ofuscar el tráfico propio.
  - "Superman defense": si el checker hace algo que solo él puede replicar (por ejemplo, una clave privada), se puede bloquear todo lo que no sea checker.
  - Priorizar el ataque porque la mayoría de las fórmulas lo favorecen.
  - Fuente: [Attacking-Lab – Strategy](https://wiki.attacking-lab.com/attack-defense/playing/strategy/)
- Attacking-Lab wiki (herramientas):
  - Tulip: DPI con búsqueda regex, tags y lectura de alertas de Suricata. Muestra volumen y tiempos de respuesta, y tiene "Copy as Pwntools".
  - Arkime: más pesado, para escala o tráfico no-TCP.
  - **pcap-broker**: convierte tcpdump en pub/sub para sacar el tráfico del vulnbox a otra máquina con casi cero overhead.
  - Tulip y Arkime soportan PCAP-over-IP.
  - Fuente: [Attacking-Lab – Monitoring](https://wiki.attacking-lab.com/attack-defense/playing/monitoring/)
- LosFuzzys (training 2025):
  - Toolchain: Tulip para monitoreo, Suricata para descartar tráfico, un exploit runner central y WireGuard.
  - En Tulip, filtro FlagOut y filtro por servicio.
  - Advertencias: **"los flags pueden ir en base64 para evadir filtros"**, y otros equipos envían tráfico aleatorio para confundir.
  - Flujo de defensa: detectar flags filtrados en Tulip, parchear y copiar el exploit para atacar.
  - Un parche roto pierde SLA.
  - Fuente: [LosFuzzys – Intro to A/D (PDF)](https://losfuzzys.net/resources/trainings/2025/intro_to_ad.pdf)
- SRLabs, DEF CON CTF Finals 2025:
  - El tráfico entrante sirvió para ver y reproducir exploits ajenos y descubrir vulnerabilidades no encontradas.
  - **El label `FLAG_OUT` de Tulip fue cómo notaron que les robaban flags.**
  - Arkime para tráfico no-TCP.
  - Un script corría los exploits contra todos los equipos cada tick y enviaba automáticamente (similar a ataka).
  - Los patches de los rivales son visibles y copiables, y algunos equipos meten **backdoors en sus parches**.
  - No tenían un sistema formal de alertas: la señal era el tag de Tulip.
  - Fuente: [SRLabs blog](https://srlabs.de/blog/competing-at-the-def-con-ctf-finals-2025)
- Hackintro A/D 2026, equipo 11 (6.º de 20):
  - Setup: tcpdump en el VM para los puertos 8000–8010, con un loop de rsync que traía PCAPs cada 30 s a Tulip y pkappa2 (pkappa2 para protocolos binarios).
  - Revisaban procesos con `ss -plantu` y `/proc`.
  - Detectaron un backdoor que corría como el usuario del servicio, disfrazado de `[kworker/u2:0]`. Se delató porque los kernel threads reales corren como root. Tenía un hijo `sleep 300` (exfiltración periódica).
  - Detectaron claves SSH no autorizadas en `authorized_keys` y pusieron un loop que limpiaba el archivo.
  - Errores:
    - Servicios nuevos parcheados 8 h tarde.
    - Un patch bcrypt incompleto.
    - Patches que dañaron el SLA.
    - Parchear sin entender el exploit.
    - Mala documentación de scripts.
  - Lecciones: automatizar exploits, preferir **patches mínimos**, preparar las herramientas antes, buscar backdoors y escanear CVEs en imágenes (Docker Scout).
  - Fuente: [Report equipo 11](https://github.com/tsakos74456/attack-defence-ctf-competion-2026/blob/main/report.md)
- CyberChallenge.IT A/D 2026:
  - Tulip y **Yampa** (proxy MITM) corriendo antes del inicio. Con Yampa escribían reglas DROP para payloads de exploit.
  - "Bloquear el puerto completo mata el SLA".
  - Probaban exploits contra el NOP team.
  - En el tick 1 solo 234 de 650 flags fueron aceptados (flags aún no válidos o ya enviados).
  - Fuente: [Write-up CyberChallenge 2026](https://gjinikr.github.io/2026/05/09/cyberchallenge-ad-2026/)
- FAUST CTF 2023 (bravosec): Tulip configurado con regex de flag, inicio de tick y longitud de tick, más Suricata y Wazuh. — [bravosec blog](https://blog.bravosec.net/posts/FAUST-CTF-2023/) (vía resumen de búsqueda; no se abrió la página completa)
- **[antigua, 2020]** SECCON 2020 A/D: vieron en el scoreboard que su servicio estaba caído y perdieron ~25 % del SLA. La causa fue un patch de query que dejó comillas alrededor de `%s` y crasheaba el server. — [csictf Medium](https://medium.com/csictf/cisco-seccon-2020-ad-ctf-2614b27f387a) (página 403 al abrirla; dato vía snippet de búsqueda)

### Inferences
- Señales a monitorear, por prioridad:
  1. Estado propio por servicio y ronda en el scoreboard (no-OK = incidente).
  2. FLAG_OUT: un flag propio aparece en una respuesta hacia una IP no-checker. Con NAT esto se correlaciona con payloads raros, no con IPs.
  3. "Flags perdidos por ronda" en el scoreboard, si lo muestra.
  4. Integridad del host: procesos nuevos, usuarios, `authorized_keys`, crontab, binarios modificados.
  5. Disco, CPU y RAM del vulnbox.
- Para FLAG_OUT robusto, buscar también las variantes base64, hex y URL-encoded del regex del flag.
- Errores operativos frecuentes:
  - Patch que rompe el checker (MUMBLE).
  - Firewall o bloqueo de IP que corta al checker (DOWN).
  - Restart que pierde una ronda.
  - Migrar o borrar la BD (CORRUPT).
  - Un rival que planta backdoors o claves.
  - Sin backup no hay rollback.
  - Los pcaps llenan el disco del vulnbox. pcap-broker o rsync existen precisamente para sacar las capturas fuera.

### Gaps
- No encontré post-mortems públicos y verificables de equipos top (saarsec, ENOFLAG, Bushwhackers, C4T BuT S4D, mhackeroni, Shellphish, Tower of Hanoi) que narren incidentes como "nos cambiaron la contraseña SSH" o "rm -rf de un rival". Esos escenarios están documentados aquí solo de forma parcial (las claves SSH y el backdoor del report de Hackintro).
- No hay charla verificada de "How to win A/D CTFs" en las fuentes consultadas.

---

## 4. Monitoreo del lado de ataque: dashboards de farm

### Takeaway
Las farms (DestructiveFarm, su fork S4DFarm de C4T BuT S4D, ExploitFarm y ataka) centralizan el envío y muestran el resultado del envío **por exploit y por equipo**. Así se ve qué exploit dejó de funcionar (porque el rival parcheó) y qué flags se rechazan (OLD/DUP/INV), lo que indica latencia de la farm o un exploit roto.

### Cited Findings
- DestructiveFarm:
  - Diseño: exploit → cliente (`start_sploit.py`) → servidor Flask → checksystem. El servidor monitorea el uso de cuota y muestra estadísticas de aceptados y rechazados en su UI web.
  - Fuente: [DestructiveFarm](https://github.com/DestructiveVoice/DestructiveFarm)
- Config por defecto de DestructiveFarm:
  - Protocolos `ructf_tcp`, `ructf_http`, `volgactf` y `forcad_tcp` (con token).
  - `SUBMIT_FLAG_LIMIT` = 50 por periodo y `SUBMIT_PERIOD` = 5 s.
  - `FLAG_LIFETIME` = 300 s: los flags más viejos se descartan sin enviar.
  - Hay que borrar `flags.sqlite` antes de cada competición.
  - Fuente: [DestructiveFarm config.py](https://raw.githubusercontent.com/DestructiveVoice/DestructiveFarm/master/server/config.py)
- S4DFarm: fork de DestructiveFarm reescrito por C4T BuT S4D. Tiene vistas "flags" y "teams" (según capturas del README) y corre con Docker Compose y Redis opcional. — [S4DFarm](https://github.com/C4T-BuT-S4D/S4DFarm)
- ExploitFarm (Pwnzer0tt1, 2024+):
  - Busca recolectar "tantos datos de los ataques como sea posible" para ver dónde fallan los exploits.
  - Grupos de ataque distribuidos entre máquinas.
  - Timeout por ejecución calculado según el tiempo disponible para atacar a todos.
  - Delay y límite de envío configurables (para respetar al organizador).
  - Submitter en Python personalizable.
  - Fuente: [ExploitFarm](https://github.com/Pwnzer0tt1/exploitfarm)
- ataka (OpenAttackDefenseTools):
  - Ataques centralizados que gestiona el capitán, con versionado de exploits y activar/desactivar por target.
  - Logs por ronda.
  - Los flag IDs se pasan al exploit en `TARGET_EXTRA`, con `TARGET_IP`.
  - Tiene un modo de emergencia que envía directo al gameserver.
  - Fuente: [ataka](https://github.com/OpenAttackDefenseTools/ataka)

### Inferences
- Métricas mínimas para el dashboard de farm (por ronda):
  - Aceptados, OLD, DUP, INV/ERR y "en cola" por exploit × equipo.
  - Latencia captura→envío.
  - Exploits con 0 aceptados en las últimas N rondas contra equipos donde antes funcionaban (indica que el rival parcheó).
  - Equipos donde el servicio está DOWN: no gastar tiempo ahí y, en modo volga, saber que no aceptan.
- Un pico de OLD significa que la farm va lenta o que hay un problema de reloj. Un pico de INV significa un regex mal o flags falsos plantados por rivales (honeyflags). Muchos DUP significan que se reenvía o que dos exploits sacan el mismo flag.
- Los estados de DestructiveFarm (QUEUED/SKIPPED/ACCEPTED/REJECTED) vienen de conocimiento previo y no se verificaron en esta sesión.

### Gaps
- No se pudo extraer de los READMEs la lista exacta de métricas y filtros de la UI de S4DFarm ni de DestructiveFarm. Habría que revisar el código.

---

## 5. Playbook de la primera hora (recomendado por equipos con experiencia)

### Takeaway
Las fuentes coinciden en un orden: acceso y backup → inventario de servicios → captura de tráfico desde que abre la red → herramientas listas → buscar fallos fáciles → farm lista para cuando haya exploit.

### Cited Findings
- Hacer inventario de cada servicio al inicio para asignar gente y prioridades (CTFNote). Buscar low-hanging fruit antes de que abra la red. Capturar tráfico apenas abre. — [Attacking-Lab – Strategy](https://wiki.attacking-lab.com/attack-defense/playing/strategy/)
- ENOWARS: ~1 h con el vulnbox antes de que abra la red. — [ENOWARS docs](https://enowars.github.io/docs/play/general/)
- CyberChallenge 2026: antes del inicio sacaron el código de los servicios del VM a local, levantaron Tulip y Yampa y prepararon el entorno Python. Probaban contra el NOP team. — [Write-up CyberChallenge 2026](https://gjinikr.github.io/2026/05/09/cyberchallenge-ad-2026/)
- Hackintro 2026: al inicio mapearon la red con fping/nmap, revisaron `sudo -l` y dejaron listos tcpdump más rsync hacia Tulip y pkappa2. — [Report equipo 11](https://github.com/tsakos74456/attack-defence-ctf-competion-2026/blob/main/report.md)
- **[antigua]** iCTF 2021: verificar la VPN (interfaz, ruta, ping al router) y el cliente de API antes de jugar. — [iCTF 2021 howto](https://ictf.cs.ucsb.edu/archive/ictf_2021/competition_website/howto.html)
- GCC 2026: credenciales y red a las 11:00, juego a las 13:00. — [gcc-world.com/format](https://gcc-world.com/format/)

### Inferences
Propuesta para GCC (5 laptops). Es una síntesis, no viene de una sola fuente.
- **T+0–5 min (11:00):**
  - Entrar al vulnbox y cambiar las contraseñas por defecto (si el reglamento lo permite).
  - Añadir la clave SSH del equipo.
  - **Backup completo** de `/` de servicios, binarios, BD y configs fuera del vulnbox (tar más hash).
  - Registrar puertos y procesos base (`ss -plantu`, `ps`, usuarios, crontab, `authorized_keys`).
- **T+5–15:**
  - Arrancar la captura (tcpdump con rotación por tiempo, enviada fuera del vulnbox).
  - Tulip configurado con la regex del flag, el inicio de ronda y la duración.
  - Baseline de FIM.
  - Poller del scoreboard y de la API (estado propio por servicio).
  - Configurar la farm con protocolo, token y regex, y probarla.
- **T+15–60:**
  - Leer los 5 servicios. Asignar 2 hunters a los servicios más prometedores.
  - El rol de defensa prepara un entorno de prueba local de cada servicio y un "checker casero" (un script que hace el flujo normal de usuario) para validar patches antes de aplicarlos.
- **Al abrir el juego (13:00):**
  - Guardar el tráfico de las primeras rondas como "baseline de checker".
  - Vigilar que las 5 casillas estén en OK.

### Gaps
- No se encontró un playbook por minuto publicado por un equipo top. Lo anterior es una síntesis.

---

## 6. Comunicación y alertas del equipo

### Takeaway
Las fuentes describen sobre todo coordinación por canal por servicio y notas compartidas. No encontré esquemas formales de severidad publicados por equipos top. Hay que diseñarlo internamente.

### Cited Findings
- DEF CON 2025 (SRLabs): un canal de Discord por challenge y CTFNote para documentar ideas y exploits. La distribución de tareas fue crítica. No había alertas formales: la señal era el tag `FLAG_OUT` de Tulip. — [SRLabs blog](https://srlabs.de/blog/competing-at-the-def-con-ctf-finals-2025)
- CTFNote para hacer el inventario y repartir. — [Attacking-Lab – Strategy](https://wiki.attacking-lab.com/attack-defense/playing/strategy/)
- La mala documentación costó tiempo: no encontraban los scripts de exploits y patches. — [Report equipo 11](https://github.com/tsakos74456/attack-defence-ctf-competion-2026/blob/main/report.md)

### Inferences
Diseño sugerido (no viene de una fuente):
- **Un solo timeline** con la ronda como clave, donde escriben todos los sensores y roles (patch aplicado, restart, alerta FLAG_OUT, cambio de estado).
- Severidades:
  - **CRIT:** servicio propio no-OK, host comprometido (proceso o clave nueva), disco > 90 %. Actúa defensa de inmediato.
  - **HIGH:** FLAG_OUT confirmado en un servicio. Monitoreo extrae el payload y se lo pasa a defensa (para parchear) y a los hunters (para replicar contra rivales).
  - **MED:** exploit propio con 0 aceptados (avisar al hunter dueño) o pico de OLD/INV en la farm (avisar a quien opera la farm).
  - **INFO:** cambios de ranking.
- Regla: **todo patch se anuncia antes y después**, con la ronda, para correlacionarlo con el estado del checker de la ronda siguiente, y se revierte si sale MUMBLE o CORRUPT.

### Gaps
- No encontré documentación pública de procesos de alerta de saarsec, Bushwhackers, mhackeroni, etc.

---

## 7. Reglas típicas: acciones prohibidas y consecuencias

### Takeaway
Las prohibiciones son casi universales: atacar la infraestructura, hacer DoS, compartir flags o exploits entre equipos, pertenecer a varios equipos y (en saarCTF) borrar flags en vulnboxes ajenos. GCC añade "acciones fuera del range" y "sobrecargar la red". Además, cerrar o apagar servicios no ayuda, porque cuenta como caído.

### Cited Findings
- saarCTF 2025 prohíbe:
  - Atacar cualquier cosa que no sean los vulnboxes rivales.
  - DoS (incluida la saturación con peticiones). Romper un servicio explotando una vulnerabilidad se desaconseja pero se permite si no causa picos de recursos.
  - **Borrar flags en vulnboxes hackeados.**
  - Colaborar o compartir flags o exploits.
  - Pertenecer a más de un equipo.
  - Abusar de bugs de la infraestructura.
  - Fuente: [saarCTF rules](https://ctf.saarland/rules)
- FAUST 2025 prohíbe:
  - Atacar la infraestructura o redes ajenas que no sean el vulnbox.
  - DoS.
  - Compartir flags o exploits.
  - Pertenecer a varios equipos.
  - Acosar a otros.
  - Fuente: [FAUST Rules](https://2025.faustctf.net/information/rules/)
- GCC 2026 prohíbe:
  - Interferir con la infraestructura o el jury server.
  - Sobrecargar la red.
  - Acciones fuera del range.
  - Manipular el equipo de otros.
  - Fuente: [gcc-world.com/format](https://gcc-world.com/format/)
- GCC 2026: "un servicio cerrado pierde puntos igual que uno roto". — [gcc-world.com/format](https://gcc-world.com/format/)
- Límites de envío como regla práctica: 30 req/min en CyberChallenge 2026 ([write-up](https://gjinikr.github.io/2026/05/09/cyberchallenge-ad-2026/)) y como máximo 100 flags por llamada en iCTF 2021 **[antigua]** ([howto](https://ictf.cs.ucsb.edu/archive/ictf_2021/competition_website/howto.html)).

### Inferences
- El autoescaneo del rol de monitoreo debe limitarse **a los vulnboxes de los equipos** (y al propio). Escanear el jury server o el gateway puede contar como "interferir con la infraestructura". Los escaneos agresivos pueden contar como "sobrecargar la red".
- Bloquear el checker por IP (o bloquear rangos) es, en la práctica, auto-sabotaje del SLA, y en algunos eventos además está prohibido.

### Gaps
- No encontré reglas públicas explícitas sobre "flag hoarding" (guardar flags para enviarlos tarde) ni las sanciones exactas (descalificación o penalización) en las fuentes consultadas. El reglamento de GCC no es público.
