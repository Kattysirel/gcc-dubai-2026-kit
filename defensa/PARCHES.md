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

## 11. JWT a fondo (none, confusión de clave, jwk, kid)

Una sola línea cierra las cuatro variantes: algoritmo fijo y clave fija del servidor.

```python
data = jwt.decode(tok, options={"verify_signature": False})        # antes (o leer alg/jwk/kid del header)
data = jwt.decode(tok, SERVER_KEY, algorithms=["HS256"])            # después
```
```js
jwt.verify(tok, key)                                                 // antes
jwt.verify(tok, SERVER_KEY, { algorithms: ["HS256"] })               // después
```
- **Confusión RS256/HS256**: si el servicio usa RSA, `algorithms=["RS256"]` con la pública; nunca
  dejar que la pública sirva como secreto HMAC.
- **jwk / jku en el header**: ignorarlos; la clave sale del servidor, nunca del token.
- **kid**: usarlo solo como índice de un diccionario fijo (`KEYS[kid]`), nunca como ruta de
  archivo ni dentro de SQL.
- Mismo algoritmo que ya usa el checker: si firma HS256 y se exige RS256, MUMBLE.

## 12. NoSQL injection (Mongo)

```python
users.find_one({"user": req.json["user"], "pass": req.json["pass"]})       # antes: {"pass": {"$ne": 1}} entra
u, p = req.json.get("user"), req.json.get("pass")
if not isinstance(u, str) or not isinstance(p, str): abort(400)            # después
users.find_one({"user": u, "pass": p})
```
Node: `String(req.body.pass)` o rechazar objetos. Nunca `$where` con texto del usuario.

## 13. Mass-assignment / auth bypass por campos del cliente

```python
user.update(**request.json)                       # antes: manda {"role": "admin"}
user.update(**{k: v for k, v in request.json.items() if k in ("name", "bio")})   # después
```
Nunca decidir permisos con `role`, `is_admin`, `user_id` que vengan en el body, la query o una
cookie sin firmar: sacarlos de la sesión del servidor.

## 14. Cookie manipulable / sesión predecible

- Cookie tipo `user=alice` o base64/XOR de un JSON: firmarla (`itsdangerous`, o HMAC con
  `hmac.compare_digest` al verificar) **sin cambiar su contenido**, para que el checker siga
  funcionando tras iniciar sesión de nuevo.
- IDs de sesión `md5(usuario)`, contador o `time()`: `secrets.token_urlsafe(32)`.
- Igual que el secreto (sección 2): invalida las sesiones viejas; `aplicar` lo comprueba.

## 15. Confiar en cabeceras (X-Forwarded-For, X-Real-IP, Host)

```python
if request.headers.get("X-Forwarded-For") == "127.0.0.1": allow()     # antes
if request.remote_addr == "127.0.0.1": allow()                        # después
```
Si hay nginx delante, solo cuenta la IP que pone nginx, no la que trae el cliente.
Ojo: con un proxy local delante, `remote_addr` es siempre 127.0.0.1; entonces el "solo local"
debe cambiar por autenticación real.

## 16. Normalización de rutas (autorizar antes de normalizar)

Síntoma: `/admin` bloqueado pero `/Admin`, `//admin`, `/./admin`, `/admin/`, `/%61dmin` pasan.

```python
if request.path.startswith("/admin"): require_admin()                 # antes
p = posixpath.normpath(unquote(request.path)).lower()                 # después
if p == "/admin" or p.startswith("/admin/"): require_admin()
```
Mejor aún: poner el control dentro de la vista (decorador), no en un filtro por texto de ruta.

## 17. Lógica de negocio (cantidades, precios, saldos)

- Rechazar negativos, cero y desbordes: `if not (1 <= qty <= 100): abort(400)`.
- Precio y total siempre del servidor, nunca del formulario.
- Pasos obligatorios (pagar antes de recibir, verificar antes de reset): comprobar el estado en
  el servidor en cada paso.

## 18. Race condition / TOCTOU

```python
if user.balance >= amount:                         # antes: dos peticiones a la vez gastan dos veces
    user.balance -= amount
cur.execute("UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?",
            (amount, uid, amount))                 # después: atómico
if cur.rowcount == 0: abort(400)
```
Sin SQL: un `threading.Lock()` alrededor de comprobar+modificar. Cupones/canje de un solo uso:
`UPDATE ... WHERE used = 0` y mirar `rowcount`.

## 19. LDAP injection

```python
f"(&(uid={user})(userPassword={pw}))"                               # antes: user = "*)(uid=*"
from ldap3.utils.conv import escape_filter_chars                     # después
f"(&(uid={escape_filter_chars(user)})(userPassword={escape_filter_chars(pw)}))"
```
Rechazar `*` en campos que nunca lo llevan.

## 20. XPath injection

```python
root.xpath(f"//user[name='{n}' and pass='{p}']")                     # antes
root.xpath("//user[name=$n and pass=$p]", n=n, p=p)                  # después (lxml)
```

## 21. XXE (entidades externas en XML)

```python
etree.fromstring(data)                                               # antes
etree.fromstring(data, etree.XMLParser(resolve_entities=False, no_network=True))  # después (lxml)
# o: import defusedxml.ElementTree as ET; ET.fromstring(data)
```
PHP: no pasar `LIBXML_NOENT` ni `LIBXML_DTDLOAD`. Java: `factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`.

## 22. SSRF (el servidor pide URLs del usuario)

```python
r = requests.get(url)                                                # antes: http://127.0.0.1:5000/admin
host = urlparse(url).hostname                                        # después
ip = ipaddress.ip_address(socket.gethostbyname(host))
if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved: abort(400)
r = requests.get(url, allow_redirects=False, timeout=5)
```
Solo `http`/`https` (fuera `file://`, `gopher://`). `allow_redirects=False` porque una
redirección puede llevar a 127.0.0.1. Si el checker usa una URL interna a propósito, permitir
solo esa (lista blanca).

## 23. GraphQL

- Si el bug es que una query devuelve datos de otros: es un IDOR (sección 1) dentro del resolver.
- Introspección fuera (graphene: `validation_rules=[DisableIntrospection]`), salvo que el
  checker la use (mirar el tráfico).
- Limitar la profundidad o la cantidad de alias si el ataque es por consultas anidadas.

## 24. SSI / plantillas del lado del servidor viejas

No guardar texto del usuario en archivos `.shtml` ni en lo que el servidor procesa con SSI;
escapar `<!--#` (`html.escape`) antes de guardar.

## 25. Format string en lenguajes de alto nivel

```python
template = request.args["fmt"]; template.format(user=user)           # antes: "{user.__class__...}"
"Hola {name}".format(name=request.args["name"])                      # después: la plantilla es nuestra
```
Lo mismo con `%`: el usuario aporta valores, nunca la plantilla. (C/binarios: sección 10.)

## 26. Unicode / normalización

Síntoma: el filtro bloquea `admin`, pero `ａｄｍｉｎ` (ancho completo) o `admın` se normaliza
después a `admin`.

```python
u = unicodedata.normalize("NFKC", name).casefold()                   # normalizar PRIMERO
if u == "admin": abort(403)                                          # después validar/comparar
```
Guardar y comparar siempre la misma forma normalizada.

## 27. Parámetros duplicados (HPP)

Síntoma: `?user=me&user=admin`: el control lee el primero y la acción usa el último (o al revés).
Leer el parámetro **una sola vez**, en un solo sitio, y pasar ese valor; rechazar si viene
repetido (`len(request.args.getlist("user")) != 1`).

## 28. Verb tampering (GET/POST/HEAD/PUT)

```python
@app.route("/admin", methods=["GET", "POST"])
def admin():
    if request.method == "POST": require_admin()                      # antes: GET entra sin control
    require_admin()                                                   # después: en todos los métodos
```
PHP: no mezclar `$_GET`/`$_POST`/`$_REQUEST` entre el chequeo y la acción.

## 29. Argument injection (sin shell, pero con opciones)

```python
subprocess.run(["git", "clone", url])          # antes: url = "--upload-pack=touch /tmp/x"
if url.startswith("-"): abort(400)             # después
subprocess.run(["git", "clone", "--", url])
```
Vale para `curl`, `tar`, `find`, `zip`, `wget`, `ssh`: `--` antes de los datos del usuario y
rechazar los que empiecen con `-`.

## 30. Fuerza bruta / OTP / PIN corto

- Fallos por usuario en memoria (`dict` + tiempo): tras 5 fallos, rechazar unos segundos.
  **Por usuario, no por IP**: el checker y los rivales pueden compartir rango.
- OTP de 4 dígitos sin límite: invalidar el código tras 3–5 intentos fallidos.
- Contraseñas por defecto en el código (`admin/admin`): cambiarlas solo si el checker no las usa.

## 31. Endpoints "ocultos" y modo debug

- `/debug`, `/backup`, `/.git`, `/console` (Werkzeug), `/api/internal`: exigir autenticación o
  quitar la ruta si el checker no la usa (mirar el tráfico).
- `app.run(debug=True)` / `DEBUG = True`: ponerlo en `False` (la consola Werkzeug es ejecución de
  código directa). Necesita recarga (`hup`).
- Que "nadie conoce la ruta" no es una defensa: los rivales la sacan del mismo código fuente.

---

## Cuando NO hay parche seguro

Si el único arreglo rompe lo que usa el checker: **no parchar** (perder la flag cuesta menos que
el SLA). Anotarlo en la bitácora y avisar al equipo; el exploit igual le sirve a Ataque.

## Tras un reset del vulnbox

```bash
python3 defensa/parchar.py reaplicar
```
Vuelve a poner los parches activos que se perdieron y avisa si alguien cambió el archivo.
