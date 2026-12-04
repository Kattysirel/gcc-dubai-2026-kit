# Resumen de reglas oficiales (ES)

Fuentes: [gcc-world.com/format](https://gcc-world.com/format/) · PDF *"About the Event"* del
organizador · anuncios del Discord oficial del evento (Pavel Dmitrenko, NikiHaker — nov. 2026).

## El evento

- **Fechas:** 10–13 de diciembre de 2026, Dubai, UAE.
- **Día de competencia:** sábado 12 de diciembre.
  - 10 dic. (jue): llegada, verificación de documentos, registro de equipos.
  - 11 dic. (vie): excursión, briefing de reglas, prueba de conexión.
  - 12 dic. (sáb): competencia — apertura, 6 horas de juego, cierre y premiación.
  - 13 dic. (dom): salida.
- **Sede:** GEMS School of Research & Innovation, Dubai Sports City, UAE.
- **Idioma de trabajo:** inglés (materiales, briefings y jurado).
- **Horario del día de juego** (hora de Dubái, GMT+4): apertura 10:30 · credenciales y red
  abierta 11:00 · inicio del juego 13:00 · fin 19:00.

## Equipo

- 5 atletas (máximo en el área de competencia) + 1 coach/representante (2–6 personas en
  total incluyendo coach).
- Todos los atletas deben tener 18+ años el primer día de competencia (mismo requisito para
  el coach).
- Todas las atletas del equipo deben tener la misma nacionalidad.
- Un solo equipo por país; máximo 20 países/equipos.
- No se permiten cambios de integrantes después de la verificación de documentos (10 dic.).
- Participación, vuelos, alojamiento, comidas y traslados: cubiertos por los organizadores
  dentro de las fechas oficiales.

## Formato: CTF Attack-Defense clásico

- Cada equipo recibe un **vulnbox** idéntico con **5 servicios** idénticos, todos con las
  mismas vulnerabilidades.
- Hay un **servidor del jurado** (flags, checker, tabla) y una **red de juego compartida por
  VPN**; los rivales solo son alcanzables dentro de esa red.
- **Rondas de 1 a 5 minutos** (la página del formato dice "cada ronda"; el PDF precisa
  *"rounds last for 1 minute"* para la final de Dubái — confirmar el valor exacto cuando
  salga el reglamento final).
- Las flags se renuevan cada ronda y siguen siendo válidas por algunas rondas más.

### Qué pasa en cada ronda

1. **Jurado** coloca flags nuevas en los servicios de todos.
2. **Checker** verifica que cada servicio funcione y que la flag se pueda leer.
3. **Equipos**: parchan su lado, roban flags rivales y las envían al jurado.
4. **Tabla**: se recalculan los puntos de la ronda.

### Puntuación

- **+ Ataque:** flags rivales enviadas al jurado.
- **− Defensa:** flags propias robadas por rivales.
- **× Disponibilidad (SLA):** proporción de rondas en estado `OK`. Ejemplo oficial: 7 de 10
  rondas en `OK` → multiplicador 0.7.
- **Apagar el servicio no sirve**: un servicio caído se penaliza igual que uno roto.

### Estados del checker

| Estado | Significado |
|---|---|
| `OK` | Funciona y la flag se puede leer. El único estado que da puntos. |
| `MUMBLE` | Responde pero no según el protocolo esperado. |
| `CORRUPT` | Funciona, pero se perdieron flags viejas. |
| `DOWN` | No responde. |

## Prohibido (de los anuncios del organizador)

- Atacar la infraestructura de los organizadores o cualquier cosa fuera de los servidores
  designados de los rivales.
- Ataques DoS o tráfico de red excesivo.
- Borrar flags o interrumpir el servicio de otros equipos.
- Compartir flags, exploits o vulnerabilidades entre equipos.
- Recibir ayuda externa no autorizada.
- Interferir con los sistemas de monitoreo o con la competencia.
- Las pantallas de las participantes se grabarán durante la competencia.

Las violaciones pueden traer advertencias, pérdida de puntos, desconexión de la red o
descalificación.

## Restricción de inteligencia artificial

- Solo se permiten **chatbots de IA de una lista blanca**, que el organizador publicará antes
  del evento.
- **Prohibidos los modelos de IA locales.**
- **Prohibido usar cualquier recurso que requiera autenticación** (incluye apps de mensajería
  y repositorios privados) — esto probablemente incluye a este mismo repo de GitHub durante
  el juego: lleven una copia local.
- La lista completa de restricciones sale "una semana antes de la competencia".

## Apelaciones y premios

- Medallas de la Federación Rusa de Programación Deportiva para 1°, 2° y 3° lugar.
- Apelaciones: por escrito, en inglés, por la capitana o representante del equipo, dentro de
  los 30 minutos de publicados los resultados preliminares.

## Pendiente de publicar (antes del 11 de diciembre)

- Reglas de puntuación detalladas y fórmula/pesos exactos.
- Formato exacto de las flags.
- Procedimiento exacto de ronda (duración final, submission endpoint/protocolo).
- Lista blanca de IA y restricciones finales.

Cuando salga esa información, actualicen `flagfarm/config.yaml` — el código ya está armado
para no tener que reescribirse.
