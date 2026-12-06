# selfscan — diseño (paso 1)

Escáner contra **nuestro propio vulnbox**. Responde: *"¿qué ve y explota primero un rival?"*.
Se corre entre las 11:00 y las 13:00 del día de juego (red abierta, juego todavía sin empezar),
y de nuevo después de cada parche grande.

## Reglas que el escáner NUNCA rompe

1. **Solo lectura.** No modifica archivos, usuarios, servicios ni contenedores.
2. **Nada de firewall.** No toca `iptables`, `nftables`, `ufw` ni filtra tráfico, y el reporte
   nunca propone eso como solución. Se arregla **parchando código o configuración**.
3. **No mata ni reinicia nada.** Un proceso desconocido se reporta; puede ser del organizador
   (interferir con su monitoreo está prohibido).
4. **Sin tráfico de red extra.** Todo se mira desde adentro del vulnbox por SSH (`ss`,
   `docker ps`). El escaneo externo con nmap está **apagado por defecto** (`--externo`, suave y
   solo contra nuestra IP).
5. **Bajo impacto.** Corre con `nice`/`ionice`, con tiempos límite, para no afectar el SLA.
6. **"No pude revisarlo" nunca es verde.** Si falta permiso (root) o herramienta, el check sale
   en gris ⚪ y se dice por qué.

## Cómo se corre

```bash
python3 selfscan/selfscan.py usuario@ip-vulnbox            # todo
python3 selfscan/selfscan.py usuario@ip-vulnbox --code /srv/servicio1 /srv/servicio2
python3 selfscan/selfscan.py --local                          # corriendo dentro del vulnbox
```

- Python estándar + `ssh`. No instala nada en el vulnbox, no necesita internet.
- Una sola conexión SSH (multiplexada) para todo.
- Si hay `sudo` sin contraseña lo usa; si no, corre igual y marca en gris lo que no pudo ver.
- Las carpetas de código se detectan solas (labels de docker compose y montajes de los
  contenedores) y se pueden dar a mano con `--code`.

## Qué entrega

```
selfscan/resultados/2026-12-12_1105/
├── reporte.html      ← HTML + CSS básico, se abre con doble clic
├── hallazgos.json    ← para el dashboard y los monitores
├── crudo/            ← salida tal cual de cada comando (evidencia)
└── baseline/         ← la "foto inicial" contra la que comparan los monitores
```

En la terminal: semáforo en vivo, un renglón por hallazgo, con la **ruta completa** y el
comando para verlo.

| Color | Significa |
|---|---|
| 🔴 ROJO | Un rival lo puede usar ya. Atender antes de las 13:00. |
| 🟡 AMARILLO | Revisar a mano; puede ser normal o puede ser el bug. |
| 🟢 VERDE | Revisado y bien. |
| ⚪ GRIS | No se pudo revisar (falta root o herramienta). |

## Qué revisa — en el orden en que un rival lo explotaría

### RED — qué está expuesto

| ID | Qué mira | 🔴 | 🟡 |
|---|---|---|---|
| RED-01 | Puertos escuchando (`ss -tulpn`) | BD/caché/admin (3306, 5432, 6379, 27017, 11211, 9200, 5984…) en 0.0.0.0 o `::` | Puerto abierto que no está en `services.yaml` |
| RED-02 | Puertos publicados por Docker | BD publicada en 0.0.0.0 (Docker se salta ufw) | Cualquier puerto publicado que no sea un servicio |
| RED-03 | Conexiones salientes establecidas | — | Toda conexión saliente (queda en la baseline) |

### CTA — cuentas y acceso

| ID | Qué mira | 🔴 | 🟡 |
|---|---|---|---|
| CTA-01 | Usuarios con UID 0 | Cualquiera además de `root` | — |
| CTA-02 | Contraseñas vacías (`/etc/shadow`, root) | Cuenta con contraseña vacía | — |
| CTA-03 | Configuración de SSH (`sshd -T`) | `permitemptypasswords yes` | Login con contraseña o como root permitido |
| CTA-04 | Llaves en `authorized_keys` de todos los usuarios | — | Listar todas: una llave que no es nuestra = puerta trasera |
| CTA-05 | `sudo` sin contraseña | — | Usuario de servicio con `NOPASSWD` |
| CTA-06 | Usuarios con shell de login | — | Usuarios inesperados |

### PER — puertas traseras y persistencia

| ID | Qué mira | 🔴 | 🟡 |
|---|---|---|---|
| PER-01 | cron (sistema y usuarios) | Entrada que llama a `/tmp`, `/dev/shm`, `curl\|sh`, `nc`, base64 | Toda entrada no estándar |
| PER-02 | Unidades y timers de systemd en `/etc/systemd/system` | — | Unidades no estándar |
| PER-03 | `/etc/ld.so.preload` | Existe y no está vacío | — |
| PER-04 | Binarios SUID/SGID y capabilities | SUID en `/tmp`, home o carpeta de servicio | Fuera de la lista estándar |
| PER-05 | Procesos | Ejecutable en `/tmp`, `/dev/shm`, `/var/tmp` o borrado | Procesos con nombre de kernel (`[kworker]`) que no son del kernel |
| PER-06 | `rc.local`, `.bashrc`/`.profile` con comandos raros | Descarga o shell remota | Contenido no estándar |

### DOC — Docker

| ID | Qué mira | 🔴 | 🟡 |
|---|---|---|---|
| DOC-01 | Contenedor `--privileged` | Sí | — |
| DOC-02 | `docker.sock` montado dentro | Sí | — |
| DOC-03 | Red o PID del host | — | Sí |
| DOC-04 | Corre como root | — | Sí |
| DOC-05 | Sin límites (`pids`, memoria) | — | Sí (fork bomb = DOWN) |
| DOC-06 | `cap_add` peligrosas (SYS_ADMIN, NET_ADMIN…) | SYS_ADMIN | Otras |

### COD — código de los servicios

| ID | Qué mira | 🔴 | 🟡 |
|---|---|---|---|
| COD-01 | Secretos fijos (`SECRET_KEY`, JWT, contraseñas, llaves privadas, `.env`) | Secreto literal en el código | Posible secreto |
| COD-02 | Modo debug activo (`debug=True`, `FLASK_DEBUG`, `APP_DEBUG`…) | Sí | — |
| COD-03 | Semillas aleatorias fijas o predecibles (`random.seed(…)`, `srand(time…)`) | Semilla fija | Semilla por tiempo |
| COD-04 | Funciones peligrosas: `eval`, `exec`, `pickle`, `yaml.load`, `system`, `shell=True`, `render_template_string`, `unserialize`, SQL armado con texto… | — | Cada aparición, con archivo:línea |
| COD-05 | Archivos sensibles servibles (`.git`, `.bak`, `~`, dumps de BD) | Dentro de la carpeta web | Fuera de ella |
| COD-06 | Archivos con "flag" en el nombre y sus permisos | Legibles por todos | Listar |

### BIN — binarios

| ID | Qué mira | 🔴 | 🟡 |
|---|---|---|---|
| BIN-01 | Protecciones: NX, PIE, canary, RELRO | Sin NX | Falta PIE, canary o RELRO completo |
| BIN-02 | Usa funciones peligrosas | `gets` | `strcpy`, `sprintf`, `system`, `printf` con formato variable |

Los binarios se copian a `resultados/.../binarios/` (sirven también a Ataque) y se analizan en
la laptop con un lector de ELF propio, sin depender de `checksec` ni `readelf`.

### REC — recursos

| ID | Qué mira | 🔴 | 🟡 |
|---|---|---|---|
| REC-01 | Disco y inodos | > 90 % | > 80 % |
| REC-02 | Memoria disponible | < 5 % | < 15 % |

## Baseline (para los monitores)

Puertos, procesos, usuarios, `authorized_keys`, cron, systemd, SUID, contenedores y hashes del
código (en el mismo formato que `monitoring/fim_baseline.json`, así el FIM la usa directo).

## Lo que NO hace

- No arregla nada solo: cada hallazgo dice qué parchar, y lo decide una persona.
- No hace fuzzing ni ataques contra nuestros servicios en vivo (eso se hace contra una copia
  local, para no arriesgar el SLA).
- No bloquea, no filtra, no pone firewall.
