"""Grupo COD — el código de nuestros servicios: lo que un rival busca primero.

Las carpetas se detectan solas (docker compose, montajes y la carpeta de trabajo de cada
contenedor) y se pueden dar a mano con --code. Un solo grep en el vulnbox hace de filtro
grueso; la clasificación fina se hace aquí con regex de Python.
"""
from __future__ import annotations

import re
import shlex

from checks_docker import inspeccionar
from nucleo import AMARILLO, GRIS, ROJO, VERDE, Ejecutor, Hallazgo

PODAR = ("node_modules", ".git", "vendor", "venv", ".venv", "site-packages", "dist-packages",
         "__pycache__", ".cache", ".npm", ".mypy_cache", "bower_components")
EXTENSIONES = ("py", "php", "phtml", "inc", "js", "mjs", "cjs", "ts", "rb", "go", "java", "kt", "c", "cc",
               "cpp", "h", "hpp", "rs", "pl", "sh", "lua", "ejs", "twig", "j2", "jinja", "jinja2", "html",
               "htm", "tpl", "erb", "yml", "yaml", "json", "ini", "conf", "cfg", "toml", "properties",
               "xml", "env", "sql", "cs", "ex", "exs", "scala", "swift", "pug", "hbs")
NO_CODIGO = ("/", "/etc", "/var/run/docker.sock", "/run/docker.sock", "/dev", "/proc", "/sys", "/run",
             "/var/lib/docker", "/etc/localtime", "/etc/timezone", "/tmp")
CARPETAS_TIPICAS = ("/srv", "/var/www", "/app", "/opt", "/services", "/home")
WEB = {"public", "static", "www", "htdocs", "html", "uploads", "upload", "assets", "media", "web",
       "wwwroot", "files", "dist", "public_html", "storage"}

# filtro grueso para grep -iE en el vulnbox (superconjunto de todo lo de abajo)
PREFILTRO = (r"secret|key|passw|pwd|token|debug|seed|srand|random|rand\(|uniqid|eval|exec|system|popen|"
             r"shell|passthru|proc_open|child_process|spawn|runtime|pickle|marshal|yaml|serializ|"
             r"objectinput|readobject|template|render|select|insert|update|delete|include|require|"
             r"extract|preg_replace|assert|parse_str|md5|sha1|\$where|\$ne|\$regex|innerhtml|"
             r"dangerously|safe|markup|gets|strcpy|strcat|printf|scanf|display_errors|node_env|"
             r"open\(|file_get_contents|readfile|send_?file|__import__|private key")

# (id, nivel, categoría, regex)
PATRONES: list[tuple[str, str, str, re.Pattern]] = [(i, n, c, re.compile(r)) for i, n, c, r in [
    ("COD-01", ROJO, "llave privada en el código", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("COD-01", ROJO, "secreto de firma fijo (JWT/sesión): se pueden falsificar tokens",
     r"(?i)\b\w*(secret_key|jwt_secret|secret|app_key|signing_key|session_key)\w*['\"]?\]?\s*[:=]\s*['\"][^'\"\s]{4,}['\"]"),
    ("COD-01", ROJO, "secreto con valor por defecto si falta la variable de entorno",
     r"(?i)(getenv|environ\.get|env|process\.env\.\w+\s*\|\|)\s*\(?\s*['\"]?\w*(secret|key|token)\w*['\"]?\s*,?\s*['\"][^'\"\s]{4,}['\"]"),
    ("COD-01", AMARILLO, "posible contraseña o token fijo",
     r"(?i)\b\w*(password|passwd|pwd|api_key|apikey|token|auth)\w*['\"]?\]?\s*[:=]\s*['\"][^'\"\s]{4,}['\"]"),
    ("COD-02", ROJO, "modo debug activo (consola de debug = ejecución de código / fuga de datos)",
     r"(?i)(\bdebug\s*[:=]\s*['\"]?(true|1|on)\b|app\.run\([^)]*debug\s*=\s*True|FLASK_DEBUG\s*[:=]\s*['\"]?1|"
     r"display_errors\s*[:=]\s*['\"]?on|WERKZEUG_DEBUG_PIN\s*=\s*off|NODE_ENV\s*[:=]\s*['\"]?development)"),
    ("COD-03", ROJO, "semilla aleatoria FIJA: los valores \"aleatorios\" se pueden predecir",
     r"(random\.seed\(\s*\d+|\bsrand\(\s*\d+|mt_srand\(\s*\d+|new Random\(\s*\d+|rand\.Seed\(\s*\d+|np\.random\.seed\(\s*\d+)"),
    ("COD-03", AMARILLO, "semilla aleatoria por hora: se puede adivinar",
     r"(random\.seed\(\s*(int\()?\s*time|\bsrand\(\s*(\(unsigned\)\s*)?time|mt_srand\(\s*time|rand\.Seed\(\s*time|seed\(\s*(int\()?\s*time)"),
    ("COD-03", AMARILLO, "azar NO criptográfico usado para un token/clave/sesión",
     r"(?i)(token|secret|session|passw|otp|nonce|reset|key|code|id)\w*\s*=.*(random\.(randint|choice|choices|random|getrandbits)|"
     r"Math\.random|mt_rand|\brand\(\)|uniqid\(|uuid1\()"),
    ("COD-04", AMARILLO, "ejecución de código (eval/exec)",
     r"(?<![\w.])(eval|exec|assert|Function|__import__|compile)\s*\(\s*(?![\"'])"),
    ("COD-04", AMARILLO, "comandos del sistema (inyección de comandos)",
     r"(os\.system|os\.popen|subprocess\.\w+\([^)]*shell\s*=\s*True|shell_exec|passthru|proc_open|\bpopen\(|"
     r"(?<![\w.])system\(|child_process|execSync|spawnSync|Runtime\.getRuntime\(\)\.exec|exec\.Command|`[^`]*\$\{)"),
    ("COD-04", AMARILLO, "deserialización insegura",
     r"(pickle\.loads?|cPickle|marshal\.loads|yaml\.load\((?![^)]*SafeLoader)|yaml\.unsafe_load|unserialize\(|"
     r"ObjectInputStream|readObject\(|Marshal\.load|node-serialize|jsonpickle\.decode|BinaryFormatter)"),
    ("COD-04", AMARILLO, "plantilla armada con datos del usuario (SSTI)",
     r"(render_template_string|Template\([^)]*(request|input|\+|f['\"])|\.from_string\(|ejs\.render\(|"
     r"res\.render\([^,]+req\.|createTemplate|Handlebars\.compile\([^)]*req)"),
    ("COD-04", AMARILLO, "SQL armado con texto (inyección SQL)",
     r"((execute|query|raw|exec|executescript)\s*\(\s*f['\"]|(execute|query|mysqli_query|pg_query|raw)\s*\([^)]*"
     r"(SELECT|INSERT|UPDATE|DELETE)[^)]*['\"]\s*(\+|%|\.|,\s*\$)|['\"](SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*"
     r"(\+|%\s|\.\s*\$|\.format)|f['\"](SELECT|INSERT|UPDATE|DELETE)\b|\$_(GET|POST|REQUEST|COOKIE)\[[^]]*\][^;]*(SELECT|WHERE))"),
    ("COD-04", AMARILLO, "archivo abierto con datos del usuario (LFI / path traversal)",
     r"((include|require)(_once)?\s*\(?\s*\$|file_get_contents\(\s*\$_|readfile\(\s*\$_|fopen\(\s*\$_|"
     r"open\([^)]*request\.|send_file\([^)]*request|send_from_directory\([^)]*request|sendFile\([^)]*req\.|"
     r"readFile(Sync)?\([^)]*req\.|os\.path\.join\([^)]*request)"),
    ("COD-04", AMARILLO, "PHP peligroso (extract, /e, comparación débil)",
     r"(extract\(\s*\$_|preg_replace\(\s*['\"].*/e['\"]|parse_str\(\s*\$_[A-Z]+\s*\)|(md5|sha1)\([^)]*\)\s*==[^=]|"
     r"==\s*(md5|sha1)\(|strcmp\(\s*\$_)"),
    ("COD-04", AMARILLO, "consulta NoSQL con objeto del usuario",
     r"(\$where|find(One)?\(\s*req\.(body|query|params)|\$regex\s*:\s*req\.)"),
    ("COD-04", AMARILLO, "HTML sin escapar (XSS)",
     r"(innerHTML\s*=|dangerouslySetInnerHTML|\|\s*safe\b|\{\{\{|<%-|Markup\(|mark_safe\(|\|raw\b)"),
    ("COD-04", ROJO, "C: gets() (desborde garantizado)", r"(?<![\w.])gets\s*\("),
    ("COD-04", AMARILLO, "C: copia sin límite o printf con formato variable",
     r"((?<![\w.])(strcpy|strcat|sprintf|vsprintf)\s*\(|scanf\s*\(\s*\"[^\"]*%s|(?<![\w.])printf\s*\(\s*[a-zA-Z_][\w\->.\[\]]*\s*\))"),
]]


def carpetas_codigo(ej: Ejecutor, extra: list[str]) -> list[str]:
    if hasattr(ej, "_carpetas"):
        return ej._carpetas
    dirs: list[str] = list(extra)
    conts, _ = inspeccionar(ej)
    for c in conts or []:
        lab = (c.get("Config") or {}).get("Labels") or {}
        wd = lab.get("com.docker.compose.project.working_dir")
        if wd:
            dirs.append(wd)
        for m in c.get("Mounts") or []:
            src = m.get("Source", "")
            if m.get("Type") == "bind" and src and not src.startswith(NO_CODIGO[1:]) and src not in NO_CODIGO:
                dirs.append(src)
        # el código que vive DENTRO de la imagen: carpeta de trabajo vista desde el host (root)
        merged = ((c.get("GraphDriver") or {}).get("Data") or {}).get("MergedDir")
        wdir = (c.get("Config") or {}).get("WorkingDir") or ""
        if merged and wdir not in ("", "/") and ej.tiene_root and (c.get("State") or {}).get("Running"):
            dirs.append(merged + wdir)
    rc, out, _ = ej.correr("cod_carpetas_tipicas",
                           "for d in " + " ".join(CARPETAS_TIPICAS) + "; do [ -d \"$d\" ] && echo \"$d\"; done",
                           root=False)
    if not dirs:  # sin docker ni --code: mirar las carpetas típicas
        dirs += out.split()
    # sin duplicados ni carpetas contenidas en otra
    limpias: list[str] = []
    for d in sorted(set(x.rstrip("/") or "/" for x in dirs), key=len):
        if not any(d == l or d.startswith(l + "/") for l in limpias):
            limpias.append(d)
    ej._carpetas = limpias
    ej.datos["carpetas_codigo"] = limpias
    return limpias


def _find(ej: Ejecutor, dirs: list[str], condicion: str, accion: str) -> str:
    podar = " -o ".join(f"-name {shlex.quote(n)}" for n in PODAR)
    return (f"find {' '.join(shlex.quote(d) for d in dirs)} \\( -type d \\( {podar} \\) -prune \\) -o "
            f"\\( {condicion}{ej.find_sin_senuelos()} {accion} \\) 2>/dev/null")


def _corto(ruta: str, dirs: list[str]) -> str:
    """Las rutas dentro de /var/lib/docker/overlay2/... se muestran como contenedor:ruta."""
    m = re.search(r"/overlay2/([0-9a-f]{12})[0-9a-f]*/merged(/.*)", ruta)
    return f"[imagen {m.group(1)}]{m.group(2)}" if m else ruta


def check_cod(ej: Ejecutor, extra: list[str]) -> list[Hallazgo]:
    dirs = carpetas_codigo(ej, extra)
    if not dirs:
        return [Hallazgo("COD-01", GRIS, "No se encontraron carpetas de código",
                         que_hacer="Pasarlas a mano con --code /ruta/servicio1 /ruta/servicio2")]
    hs: list[Hallazgo] = [Hallazgo("COD-00", VERDE, f"Carpetas de código revisadas: {len(dirs)}",
                                   evidencia=[_corto(d, dirs) for d in dirs])]
    nombres = " -o ".join(f"-name '*.{e}'" for e in EXTENSIONES) + " -o -name '.env*' -o -name 'Dockerfile*'"
    cmd = (_find(ej, dirs, f"-type f -size -1000k \\( {nombres} \\)", "-print0")
           + f" | xargs -0 -r grep -nIHiE {shlex.quote(PREFILTRO)} 2>/dev/null | cut -c1-400 | head -n 20000")
    rc, out, _ = ej.correr("cod_grep", cmd, timeout=300)
    por_cat: dict[tuple[str, str, str], list[str]] = {}
    for linea in out.splitlines():
        ruta, _, resto = linea.partition(":")
        num, _, texto = resto.partition(":")
        if not num.isdigit():
            continue
        t = texto.strip()
        if t.startswith(("#", "//", "*", "/*", "<!--")) and "PRIVATE KEY" not in t:
            continue  # comentario
        es_import = t.startswith(("import ", "from ", "require(", "use ", "#include"))
        for id_, nivel, cat, rx in PATRONES:
            if id_ == "COD-04" and es_import:
                continue
            if rx.search(t):
                por_cat.setdefault((id_, nivel, cat), []).append(f"{_corto(ruta, dirs)}:{num}: {t[:200]}")
                if id_ in ("COD-01",):
                    break  # una línea de secreto cuenta una vez
    if not ej.tiene_root:
        hs.append(Hallazgo("COD-00", GRIS, "Sin root: puede faltar código de carpetas sin permiso o dentro de imágenes"))
    for (id_, nivel, cat), ev in sorted(por_cat.items(), key=lambda x: (x[0][1] != ROJO, x[0][0])):
        hs.append(Hallazgo(
            id_, nivel, f"{len(ev)} — {cat}", evidencia=ev[:60] + ([f"… y {len(ev) - 60} más (ver crudo/cod_grep.txt)"]
                                                                   if len(ev) > 60 else []),
            detalle=("Lo que un rival busca primero leyendo el código. Cada línea dice archivo:línea. "
                     "Si se confirma, es bug para parchar Y exploit para Ataque contra los otros 19."),
            como_verlo="sed -n 'Np' ARCHIVO", que_hacer="Revisar cada línea; parchar el código (no firewall)."))
    for id_, txt in (("COD-01", "secretos fijos"), ("COD-02", "modo debug"), ("COD-03", "semillas aleatorias"),
                     ("COD-04", "funciones peligrosas")):
        if not any(k[0] == id_ for k in por_cat):
            hs.append(Hallazgo(id_, VERDE, f"Sin {txt} a la vista"))
    hs += _cod_05(ej, dirs) + _cod_06(ej, dirs)
    return hs


def _cod_05(ej: Ejecutor, dirs: list[str]) -> list[Hallazgo]:
    nombres = ("-name '*.bak' -o -name '*~' -o -name '*.swp' -o -name '*.sql' -o -name '*.sqlite*' -o -name '*.db' "
               "-o -name '*.orig' -o -name '*.old' -o -name '.env*' -o -name '.htpasswd' -o -name '*.dump' "
               "-o -name '*.tar*' -o -name '*.zip' -o -name '*.pem' -o -name '*.key' -o -name 'id_rsa*' "
               "-o -name 'backup*' -o -name '.DS_Store'")
    git = " ".join(shlex.quote(d) for d in dirs)
    cmd = (_find(ej, dirs, f"-type f \\( {nombres} \\)", "-printf '%m %s %p\\n'") + " | head -n 500; "
           f"find {git} -name .git -type d -prune -printf '%m 0 %p\\n' 2>/dev/null | head -n 50")
    rc, out, _ = ej.correr("cod_archivos_sensibles", cmd, timeout=180)
    rojos, amarillos = [], []
    for linea in out.splitlines():
        p = linea.split(" ", 2)
        if len(p) < 3:
            continue
        ruta = p[2]
        partes = set(ruta.lower().split("/"))
        (rojos if partes & WEB else amarillos).append(f"{_corto(ruta, dirs)}  (permisos {p[0]}, {p[1]} bytes)")
    hs: list[Hallazgo] = []
    if rojos:
        hs.append(Hallazgo("COD-05", ROJO, f"{len(rojos)} archivo(s) sensibles dentro de carpetas web",
                           detalle="Si la carpeta se sirve tal cual, un rival los descarga (.git = código entero, .db = flags).",
                           evidencia=rojos, como_verlo="curl -s http://NUESTRA_IP:PUERTO/RUTA | head",
                           que_hacer="Moverlos fuera de la carpeta servida o bloquearlos en la config del servidor web (no firewall)."))
    if amarillos:
        hs.append(Hallazgo("COD-05", AMARILLO, f"{len(amarillos)} archivo(s) sensibles (backups, bases, .git, llaves)",
                           evidencia=amarillos, que_hacer="Confirmar que ningún servicio los sirve."))
    if not hs:
        hs.append(Hallazgo("COD-05", VERDE, "Sin backups, .git ni bases de datos sueltas en el código"))
    return hs


def _cod_06(ej: Ejecutor, dirs: list[str]) -> list[Hallazgo]:
    lugares = " ".join(shlex.quote(d) for d in dirs)
    excl_cod = " ".join(f"! -name '*.{e}'" for e in ("py", "js", "ts", "php", "go", "c", "h", "rb", "css",
                                                    "html", "md", "svg", "png", "jpg", "java", "rs", "map", "pyc"))
    cmd = (f"find / -maxdepth 2 \\( -path /proc -o -path /sys -o -path /dev -o -path /run \\) -prune -o "
           f"-type f -iname '*flag*' {excl_cod}{ej.find_sin_senuelos()} "
           "-printf '%m %u %g %p\\n' 2>/dev/null; "
           f"find {lugares} /home /root /srv /var/www /app -maxdepth 6 -type f -iname '*flag*' {excl_cod}"
           f"{ej.find_sin_senuelos()} ! -path '*/node_modules/*' ! -path '*/__pycache__/*' ! -path '*/.git/*' -printf '%m %u %g %p\\n' 2>/dev/null | head -n 200")
    rc, out, _ = ej.correr("cod_flags", cmd, timeout=120)
    vistos, rojos, amarillos = set(), [], []
    for linea in out.splitlines():
        p = linea.split(" ", 3)
        if len(p) < 4 or p[3] in vistos:
            continue
        vistos.add(p[3])
        texto = f"{_corto(p[3], dirs)}  (permisos {p[0]}, {p[1]}:{p[2]})"
        legible_todos = p[0][-1:].isdigit() and int(p[0][-1]) & 4
        (rojos if legible_todos else amarillos).append(texto)
    hs: list[Hallazgo] = []
    if rojos:
        hs.append(Hallazgo("COD-06", ROJO, f"{len(rojos)} archivo(s) de flag legibles por CUALQUIER usuario",
                           detalle="Cualquier RCE o lectura de archivos como otro usuario (www-data, nobody) se lleva la flag.",
                           evidencia=rojos, como_verlo="ls -la RUTA",
                           que_hacer=("Restringir permisos al usuario del servicio (`chmod 640`/`chown`), comprobando "
                                      "antes que el checker y el servicio siguen pudiendo leerla (SLA).")))
    if amarillos:
        hs.append(Hallazgo("COD-06", AMARILLO, f"{len(amarillos)} archivo(s) con 'flag' en el nombre", evidencia=amarillos))
    if not hs:
        hs.append(Hallazgo("COD-06", VERDE, "No hay archivos con 'flag' en el nombre (probablemente van en la base de datos)"))
    return hs
