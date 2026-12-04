# GCC Cybersecurity Dubai 2026 — Kit del equipo

Kit de preparación y herramientas para el **Global Coding Championship — Cybersecurity, Dubai 2026**
(Attack-Defense CTF, 12 de diciembre de 2026, GEMS School of Research & Innovation, Dubai Sports City).

Fuentes oficiales usadas: [gcc-world.com/format](https://gcc-world.com/format/), el PDF
*"About the Event"* del organizador, y los anuncios del Discord oficial (Pavel Dmitrenko /
NikiHaker, nov. 2026). Resumen completo en [docs/rules_summary_es.md](docs/rules_summary_es.md).

## Clona esto cada compañera

```powershell
git clone <URL-del-repo-privado> gcc-dubai-2026-kit
```

Pide acceso de colaboradora en GitHub (repo privado) si todavía no te lo dieron.

## Qué hay aquí

| Carpeta | Para qué |
|---|---|
| [docs/](docs/) | Reglas resumidas, roles del equipo, frases útiles en inglés para el jurado |
| [flagfarm/](flagfarm/) | Runner genérico: ejecuta exploits contra todos los rivales cada ronda y envía flags por lotes |
| [monitoring/](monitoring/) | Chequeo de disponibilidad (SLA) de nuestros propios servicios |
| [backup/](backup/) | Backup y restauración rápida del vulnbox |
| [traffic/](traffic/) | Captura de tráfico y detector de flags en PCAP, para copiar ataques rivales |
| [practice/](practice/) | Simulación local de una partida para entrenar sin red real |

## ⚠️ Restricción de IA — léelo antes de la competencia

El organizador anunció (Discord, 11 nov. 2026) que durante el juego **solo se permite usar
chatbots de IA de una lista blanca que publican antes del evento**; está **prohibido usar
modelos de IA locales** y **prohibido usar cualquier recurso que requiera autenticación**
(incluye apps de mensajería y repos privados). Conclusión práctica:

- **Todo el código de este kit se prepara y se prueba ANTES del 12 de diciembre.**
- El día del juego, usar Claude (u otra IA no listada) para programar en vivo probablemente
  **no está permitido** — hay que llegar con el kit ya listo y entendido por las 5.
- No dependan de este repo privado de GitHub *durante* el juego, porque puede no estar
  autorizado como "recurso autenticado". Lleven una copia local (USB / clon ya hecho antes
  de que la red del concurso abra) en cada laptop.
- Esperen la lista blanca definitiva y el reglamento detallado, que el organizador publica
  "no más tarde del 11 de diciembre" (un día antes del juego).

## Checklist antes de viajar / antes de que abra la red (11:00 Dubái, 12 dic.)

- [ ] Las 5 tienen el repo clonado localmente (no solo en la nube)
- [ ] Probaron `practice/ctf_sim.py` juntas al menos una vez
- [ ] `flagfarm/config.example.yaml` copiado a `config.yaml` y entendido por quien hace automatización
- [ ] `monitoring/sla_monitor.py` probado contra un servicio de prueba propio
- [ ] `backup/backup.sh` probado (aunque sea contra una VM local)
- [ ] Roles asignados (ver [docs/ROLES.md](docs/ROLES.md)) y cada una sabe su responsabilidad
- [ ] Revisaron la lista blanca de IA y el reglamento final en cuanto salgan

## Formato de flag y protocolo de envío — todavía desconocidos

La página oficial y el PDF **no publican** aún el formato exacto de las flags ni el protocolo
de envío al jurado (HTTP, TCP de líneas, etc.) — el reglamento detallado sale el 11 de diciembre.
Por eso `flagfarm/submitter.py` trae **dos protocolos listos** (HTTP y TCP por líneas) que se
elige por configuración: cuando publiquen el reglamento, solo hay que ajustar `config.yaml`,
no reescribir código.
