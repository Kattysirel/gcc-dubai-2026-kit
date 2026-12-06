# Recetas de parches (A/D): cerrar el bug sin romper al checker

Regla de oro: **el parche más chico que cierra el camino del exploit y deja intacto el camino
del checker.** El checker usa la MISMA función que el exploit, pero de forma normal: guardar
una flag y leerla con su propio usuario/token. Nunca borrar la funcionalidad.

Flujo con las herramientas:

```bash
python3 defensa/parchar.py traer SERVICIO ruta/archivo        # copia de trabajo + .orig
# editar defensa/datos/trabajo/SERVICIO/ruta/archivo
python3 defensa/parchar.py aplicar SERVICIO ruta/archivo=defensa/datos/trabajo/SERVICIO/ruta/archivo --nota "qué arregla"
```
`aplicar` valida la sintaxis en el vulnbox, prueba con el checker y deshace solo si algo falla.

Antes de parchar: **entender el exploit** (en el tráfico, `traffic/ataques_capturados/` de
flagwatch, o leyendo el código). Parchar sin entender = parche incompleto (lección de equipos
que lo hicieron).

---

## Prioridad: qué mirar primero en cada servicio

1. Lo que lee/devuelve flags (notas, perfiles, archivos, mensajes): ¿quién puede leer qué?
2. Autenticación: login, registro, tokens, sesiones, "olvidé mi contraseña".
3. Todo lo que arma consultas, comandos o rutas con datos del usuario.
4. Secretos fijos en el código (JWT, SECRET_KEY, semillas): todos los equipos tienen el mismo.

---

## 1. Control de acceso / IDOR (el bug más común en A/D)

Síntoma: `GET /note/123` devuelve la nota aunque no sea tuya.

```python
# antes
note = db.get_note(note_id)
# después: además del id, el dueño
note = db.get_note(note_id)
if note is None or note.owner_id != current_user.id:
    abort(404)            # 404 y no 403: no confirmar que existe
```
PHP: `WHERE id = ? AND owner = ?` con el usuario de la sesión, nunca uno que venga en la request.
Cuidado: si el checker lee la flag con otro usuario (p.ej. compartiendo), respetar esa regla de
compartir: leer cómo la usa el checker en el tráfico de las primeras rondas.

## 2. Secretos fijos (JWT, SECRET_KEY de Flask/Django, semillas)

Todos los vulnbox traen la misma clave: cualquiera firma tokens como cualquier usuario.

```python
app.secret_key = "s3cr3t"                     # antes
app.secret_key = "<64 caracteres aleatorios>"  # después (python3 -c 'import secrets;print(secrets.token_hex(32))')
```
- Riesgo: invalida las sesiones/tokens ya emitidos. Si el checker reusa un token viejo para leer
  flags viejas, saldrá MUMBLE/CORRUPT unas rondas. Normalmente el checker inicia sesión de nuevo:
  `parchar.py aplicar` lo comprueba y deshace si no.
- Necesita recarga (`hup:gunicorn`) porque la clave se lee al arrancar.
- JWT: además, exigir el algoritmo: `jwt.decode(t, KEY, algorithms=["HS256"])` (cierra `alg: none`).
- Semillas: `random.seed(1234)` / `srand(time(0))` para tokens -> `secrets.token_hex()`.

## 3. SQL injection

```python
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")         # antes
cur.execute("SELECT * FROM users WHERE name = ?", (name,))         # después (sqlite: ?, mysql/pg: %s)
```
```php
$r = $db->query("SELECT * FROM notes WHERE id = $id");             // antes
$st = $db->prepare("SELECT * FROM notes WHERE id = ?"); $st->execute([$id]);  // después
```
```js
db.query(`SELECT * FROM u WHERE n = '${n}'`)                        // antes
db.query("SELECT * FROM u WHERE n = ?", [n])                        // después
```
Columnas/ORDER BY no se pueden parametrizar: lista blanca (`if col not in ("name","date")`).
Error clásico que rompió un servicio (SECCON 2020): dejar comillas alrededor del placeholder
(`'%s'`). Sin comillas.

## 4. Inyección de comandos

```python
os.system(f"ping -c1 {host}")                                         # antes
subprocess.run(["ping", "-c1", host], timeout=5)                      # después (sin shell)
```
```php
system("convert " . $f);                     // antes
system("convert " . escapeshellarg($f));     // después
```
Si hace falta shell: validar con regex estricta lo que de verdad se espera (`^[a-zA-Z0-9.-]+$`).

## 5. Path traversal / lectura de archivos

```python
path = os.path.join(UPLOADS, name)                                    # antes
path = os.path.realpath(os.path.join(UPLOADS, name))                  # después
if not path.startswith(os.path.realpath(UPLOADS) + os.sep):
    abort(404)
```
PHP: `basename($name)` si solo deben ser nombres de archivo. Ojo con `send_file`, `include`,
`require`, `file_get_contents`, `open()` con datos del usuario.

## 6. Subida de archivos

- Forzar nombre propio (`uuid4().hex + ".png"`), nunca el del usuario.
- Lista blanca de extensiones; nunca guardar en una carpeta que el servidor ejecute (`.php`).
- No servir con el content-type que manda el usuario.

## 7. Deserialización insegura

| Lenguaje | Peligroso | Reemplazo |
|---|---|---|
| Python | `pickle.loads`, `yaml.load` | `json.loads`, `yaml.safe_load` |
| PHP | `unserialize($_COOKIE[...])` | `json_decode`, o `unserialize($x, ['allowed_classes' => false])` |
| Java | `ObjectInputStream.readObject` | filtro de clases (`ObjectInputFilter`) |
| Node | `node-serialize`, `eval` | `JSON.parse` |

Si el formato pickle lo usa el checker (cookie que él guarda y devuelve), firmar: `hmac` sobre los
bytes y rechazar si no coincide, sin cambiar el formato.

## 8. SSTI (plantillas)

```python
render_template_string("Hola " + name)                 # antes
render_template_string("Hola {{ n }}", n=name)         # después
```

## 9. Lógica / cripto casera

- Comparar con `hmac.compare_digest`, no con `==` (timing) ni con `strcmp`/`==` suelto de PHP
  (`"0e123" == "0e456"` es true en PHP: usar `===` / `hash_equals`).
- Tokens de reseteo predecibles (md5(usuario), time()): `secrets.token_urlsafe(32)`.
- Registro que permite pisar un usuario existente (`INSERT OR REPLACE`): exigir que no exista.

## 10. Binarios (con `defensa/binparche.py`)

Primero: `binparche.py info BIN` (protecciones y funciones peligrosas) y
`binparche.py llamadas BIN FUNC` (dónde se usan).

| Bug | Parche mínimo |
|---|---|
| `read(0, buf, 0x200)` con `buf[0x40]` | en `llamadas BIN read`, cambiar `mov edx,0x200` por `mov edx,0x40` (`bytes ... --asm "mov edx, 0x40"`) |
| `printf(buf)` (format string) | si importa `puts`: cambiar el destino del `call printf@plt` por `puts@plt` (misma longitud). OJO: `puts` agrega `\n`; ver si el checker lo tolera |
| `gets(buf)` | si hay `read`/`fgets` importado y espacio, armar `read(0,buf,tam)`; si no cabe, es mejor un `scanf("%63s")` si el formato existe en el binario |
| `strcpy` sin límite | cambiar el tamaño de destino no es posible; buscar el `memcpy`/`strncpy` vecino o limitar la entrada antes (el `read` que la trae) |
| `system(input)` | cambiar `call system` por NOPs + `xor eax,eax` (si el resultado no importa al checker) |
| índice sin chequeo (`arr[i]`) | `cmp` + `ja` a la rama de error que ya exista (ver `ver BIN DIR`) |

Cada `bytes` exige `--viejo` (los bytes que deben estar ahí): imposible parchar en el lugar
equivocado. La salida va a otro archivo; el original nunca se toca.

---

## Cuando NO hay parche seguro

Si el único arreglo rompe lo que usa el checker: **no parchar** (perder la flag cuesta menos que
el SLA). Anotarlo en la bitácora y avisar al equipo; el exploit igual le sirve a Ataque.

## Tras un reset del vulnbox

```bash
python3 defensa/parchar.py reaplicar
```
Vuelve a poner los parches activos que se perdieron y avisa si alguien cambió el archivo.
