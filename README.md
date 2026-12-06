# GCC Cybersecurity Dubai 2026 — Kit del equipo

Kit técnico de preparación para el Attack-Defense CTF del Global Coding Championship.

## Reparto de las 5 máquinas

| Máquina | Rol | Usa |
|---|---|---|
| 1 y 2 | Ataque — buscan exploits | `flagfarm/exploits/` (plantillas HTTP y pwn/binario) |
| 3 | Ataque — flag farm (automatización) | `flagfarm/attack_runner.py` + `submitter.py` |
| 4 | Monitoreo / Análisis — **es la central de logs** | `monitoring/` (SLA, alertas, análisis de logs, dashboard) + `logs/collector_push.*` |
| 5 | Defensa — parcha y hace backups | `patch/` + `backup/` |

## Clona esto en cada PC

```powershell
git clone <URL-del-repo-privado> gcc-dubai-2026-kit
```

## Setup rápido

```powershell
.\setup.ps1
```
```bash
./setup.sh
```

## Qué hay aquí

| Carpeta | Para qué |
|---|---|
| [flagfarm/](flagfarm/) | Runner genérico + `recon.sh` (triage automático: dónde está la flag, funciones peligrosas, binarios y sus protecciones) + exploits (HTTP y pwn/binario) |
| [monitoring/](monitoring/) | SLA, integridad de archivos (FIM), bus de alertas entre las 5 máquinas, análisis de logs (app + sistema) y dashboard combinado |
| [logs/](logs/) | Servidor central de logs: la máquina 4 jala del vulnbox, las otras 4 se sincronizan contra ella |
| [backup/](backup/) | Backup y restauración rápida del vulnbox (Linux/SSH y Windows/PowerShell) |
| [patch/](patch/) | Reemplazo atómico de un archivo/binario sin reiniciar (evita contar como DOWN), y rollback rápido |
| [traffic/](traffic/) | Captura de tráfico y detector de flags en PCAP |
| [practice/](practice/) | Simulación local de una partida para entrenar sin red real |

## Cómo se conectan las 5 entre sí (antes de que abra la red del juego)

1. Todas copian `monitoring/secret.example.txt` → `secret.txt` con la MISMA frase secreta
   (se la pasan en persona o por un canal que ya usen, nunca por el repo).
2. Máquina 4 activa su servidor SSH (ver [logs/README.md](logs/README.md)) y les da su IP
   en la red local.
3. Máquina 4 corre `logs/collector_push.*` contra el vulnbox; las máquinas 1, 2, 3 y 5
   corren `logs/pull_from_central.*` contra la máquina 4.
4. Máquina 4 corre `monitoring/sla_monitor.py --alert-secret secret.txt`,
   `monitoring/log_analyzer.py --alert-secret secret.txt` y `monitoring/dashboard.py` para
   ver todo junto.
5. Máquina 5 (Defensa) deja corriendo `python monitoring/alerts.py listen --secret-file secret.txt`
   en una terminal, para enterarse al instante si algo cae o si detectan un ataque.

## Antes de que abra la red — checklist

- [ ] Las 5 tienen el repo clonado localmente (copia sin depender de internet/GitHub durante
  el juego — puede haber restricciones de IA/recursos autenticados).
- [ ] `setup.ps1`/`setup.sh` corrido en cada PC.
- [ ] `secret.txt` igual en las 5 máquinas.
- [ ] `flagfarm/config.example.yaml` → `config.yaml` llenado en cuanto el jurado dé IPs/protocolo.
- [ ] `monitoring/services.example.yaml` → `services.yaml` con los 5 servicios reales.
- [ ] Probar el flujo completo (push/pull de logs, alertas, hotpatch, backup) contra un
  objetivo de prueba propio — no el día del juego.

## Formato de flag y protocolo de envío

Aún no publicados por el organizador. `flagfarm/submitter.py` ya trae **HTTP** y **TCP de
líneas**; cuando confirmen el protocolo real, solo se ajusta `config.yaml`.

---

# Protocolo del equipo — qué hace cada rol

## Las 5 máquinas, en una frase cada una

| # | Rol | En una frase |
|---|---|---|
| 1 | Ataque — exploit hunter A | Busca el bug en 2-3 servicios |
| 2 | Ataque — exploit hunter B | Busca el bug en los otros 2-3 servicios |
| 3 | Ataque — flag farm | Dispara cada exploit confirmado contra los 19 rivales, cada ronda, sin parar |
| 4 | Monitoreo / Análisis | Vigila que los servicios propios estén bien y detecta si alguien ya entró |
| 5 | Defensa | Parcha sin reiniciar y guarda los backups |

## El principio de todo: las vulnerabilidades van en TODAS direcciones

No es "1 y 2 encuentran, 3 y 5 ejecutan". **Cualquiera puede encontrar un bug nuevo**, y en
cuanto lo encuentra, **lo avisa a todo el equipo**, no se lo guarda para su propia tarea:

```
1,2 (leyendo código para atacar)  ──┐
5 (leyendo código para parchar)    ──┼──> TODOS se enteran
4 (viendo un ataque que no conocían)──┘
                                        │
                                        ├──> va a 3: nuevo exploit para la granja
                                        └──> va a 5: nuevo parche que aplicar
```

Un bug que se descubre y solo se usa para una cosa (solo atacar, o solo parchar) es la
mitad del valor perdido: el mismo bug sirve para las dos cosas a la vez, porque las 20
vulnbox son idénticas.

## Cómo funciona la granja de ataques (máquina 3)

**La idea:** el exploit se escribe UNA vez, y desde ahí la máquina 3 lo dispara sola, cada
ronda, contra los 19 rivales — nadie vuelve a tocarlo a mano.

1. Máquina 1 o 2 encuentra el bug, escribe el exploit y lo prueba contra su propio vulnbox.
2. En cuanto funciona, lo deja en la carpeta de exploits de la máquina 3 (una función que
   recibe un target y devuelve la flag si la encuentra).
3. Desde ese momento, automático: cada ronda, máquina 3 corre ESE exploit (y todos los
   demás que ya tenga) contra las 19 IPs rivales en paralelo, junta las flags nuevas y las
   manda al jurado en lote.
4. Si un rival se parcha, ese exploit simplemente deja de darles flags de ÉSE rival — los
   demás siguen funcionando igual, nadie tiene que intervenir.
5. Mientras tanto, 1 y 2 quedan libres para buscar el siguiente bug — nunca se quedan
   "manteniendo" un exploit viejo.

## Protocolo de Defensa + Monitoreo (parchar sin perder puntos)

**Regla de oro:** nunca se reinicia un servicio para parcharlo. Se reemplaza el archivo/
binario en caliente (atómico), porque casi todo servicio de este tipo lanza un proceso
nuevo por conexión — reemplazar el archivo alcanza, el listener nunca se cae.

```
1. Defensa recibe un bug (de 1, 2, o lo encontró ella misma) → decide prioridad si hay varios
2. Defensa aplica el parche SIN reiniciar (reemplazo atómico del archivo)
3. Monitoreo verifica dos cosas:
     (a) el servicio sigue OK (SLA)
     (b) no cambió NADA más que lo que Defensa tocó a propósito (FIM = integridad de archivos)
4. ¿Verificado limpio?
     SÍ → Defensa guarda el backup "+1 parche" → Monitoreo guarda una SEGUNDA copia (respaldo)
     NO → hay una puerta trasera: investigar ANTES de borrar nada (ese archivo dice CÓMO
          entraron), avisar a Ataque (el mismo bug sirve contra rivales), Defensa limpia
          la causa real, se repite el paso 3
```

**Quién hace qué en los backups — para que no haya dudas:**
- El **Backup #0** (el original, antes de que nadie toque nada) lo toma Defensa apenas
  reciben el vulnbox — es el único 100% garantizado limpio.
- **Defensa** siempre crea y guarda el backup operativo (es quien lo necesita al instante
  para restaurar rápido).
- **Monitoreo** nunca crea un backup por su cuenta. Solo (a) certifica que está limpio antes
  de que valga como punto de restauración, y (b) guarda una segunda copia como respaldo, en
  caso de que la máquina de Defensa falle en medio del juego.

**Reglas de las alertas (para que sirvan de verdad, no sean ruido):**
- Toda alerta de un archivo/bug trae la **ruta completa y literal**, nunca descrita — se
  tiene que poder copiar y pegar directo, cero reescritura a mano.
- El FIM (`monitoring/fim.py`) vigila carpetas de código/binarios (`--rutas`), los lugares
  de persistencia del sistema (llaves SSH, cron, systemd, sudoers, ld.so.preload...) y lo
  que cambia ADENTRO de cada contenedor (`docker diff`). Las carpetas de datos que el
  checker escribe cada ronda (notas, uploads, base de datos) van aparte con `--datos`: ahí
  solo avisa si aparece algo ejecutable (`.php`, `#!`, ELF, permisos de ejecución, enlace a
  la flag). Otro ruido se marca una vez en `fim_normales.txt` (con comodines, p.ej.
  `docker web /var/lib/mysql/*`) — si no, la alerta se ahoga en falsos positivos.
- **Señuelos (`monitoring/trampas.py`): NADIE del equipo los abre** — ni `cat`, ni un backup
  que copie esa carpeta (Defensa: excluir las rutas de `trampas.py lista` en sus respaldos).
  Abrirlos dispara la alarma "hay un atacante adentro". La lista está en `trampas.py lista`.
- Cada alerta del FIM trae QUÉ cambió (las líneas del diff o el contenido del archivo
  nuevo) y deja en `monitoring/fim_evidencia/` el antes, el después y el diff. Esa copia
  del "antes" sirve para restaurar a mano y para que Ataque vea cómo entraron.
- Cuando Monitoreo certifica un parche limpio (paso 4 = SÍ), rehace la foto del FIM con
  `python monitoring/fim.py --ssh usuario@vulnbox --nueva-baseline`, así el parche deja de
  salir como alerta y cualquier cambio posterior sí salta.
- Toda alerta sale para las 5 máquinas a la vez, no solo para quien "debería" actuar —
  Ataque también necesita saber si Monitoreo o Defensa encontraron un bug nuevo.
