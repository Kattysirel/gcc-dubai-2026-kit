# GCC Cybersecurity Dubai 2026 — Kit del equipo

Kit técnico de preparación para el Attack-Defense CTF del Global Coding Championship.

## Clona esto en cada PC

```powershell
git clone <URL-del-repo-privado> gcc-dubai-2026-kit
```

## Setup rápido

```powershell
cd gcc-dubai-2026-kit
.\setup.ps1
```

```bash
cd gcc-dubai-2026-kit
./setup.sh
```

Instala `pyyaml`, `scapy` y `pwntools` (los tres requirements.txt del repo).

## Qué hay aquí

| Carpeta | Para qué |
|---|---|
| [flagfarm/](flagfarm/) | Runner genérico: ejecuta exploits contra todos los rivales cada ronda y envía flags por lotes (HTTP o TCP) |
| [monitoring/](monitoring/) | Chequeo de disponibilidad (SLA) de nuestros propios servicios |
| [backup/](backup/) | Backup y restauración rápida del vulnbox (Linux/SSH y Windows/PowerShell) |
| [patch/](patch/) | Reemplazo atómico de un archivo/binario del servicio, sin reiniciar (evita contar como DOWN) |
| [traffic/](traffic/) | Captura de tráfico (Linux y Windows) y detector de flags en PCAP |
| [practice/](practice/) | Simulación local de una partida para entrenar sin red real |

## Antes de que abra la red

- [ ] Las 5 tienen el repo clonado localmente (no solo en la nube: la IA y los recursos
  autenticados pueden estar restringidos durante el juego — lleven copia local).
- [ ] `setup.ps1`/`setup.sh` corrido en cada PC.
- [ ] `flagfarm/config.example.yaml` → copiar a `config.yaml` y llenar en cuanto el jurado dé
  IPs/protocolo.
- [ ] `monitoring/services.example.yaml` → copiar a `services.yaml` con los 5 servicios reales.
- [ ] Probar `backup/` y `traffic/` contra un objetivo de prueba propio.

## Formato de flag y protocolo de envío

Aún no publicados por el organizador (salen antes del día de juego). `flagfarm/submitter.py`
ya trae **HTTP** y **TCP de líneas** listos; cuando confirmen el protocolo real, solo se ajusta
`config.yaml`, no hay que tocar código.
