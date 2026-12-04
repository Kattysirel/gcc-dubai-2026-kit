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
