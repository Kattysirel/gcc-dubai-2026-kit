"""Grupos CTA (cuentas y acceso), PER (puertas traseras y persistencia) y REC (recursos).

Todo es solo lectura: cat/grep/find/stat sobre el vulnbox. Los señuelos de trampas.py
(ej.excluir) nunca se leen.
"""
from __future__ import annotations

import base64
import hashlib
import re
import shlex

from nucleo import AMARILLO, GRIS, ROJO, VERDE, Ejecutor, Hallazgo

# Lo que en un cron, un unit de systemd o un .bashrc huele a puerta trasera.
SOSPECHOSO = re.compile(
    r"/tmp/|/dev/shm|/var/tmp|/dev/tcp/|/dev/udp/|\bcurl\b[^|;]*\|\s*(ba|z)?sh|\bwget\b[^|;]*\|\s*(ba|z)?sh|"
    r"\bwget\b.*-O-?\s*-|\bnc\b|\bncat\b|\bsocat\b|base64\s+(-d|--decode)|bash\s+-i|sh\s+-i|"
    r"python[0-9.]*\s+-c|perl\s+-e|ruby\s+-e|php\s+-r|mkfifo|LD_PRELOAD|alias\s+sudo=", re.I)
# lo mismo en ERE para grep (en el vulnbox)
SOSPECHOSO_ERE = (r"/tmp/|/dev/shm|/var/tmp|/dev/tcp/|/dev/udp/|curl .*\| *(ba|z)?sh|wget .*\| *(ba|z)?sh|"
                  r"(^|[^[:alnum:]_])nc |ncat|socat|base64 +(-d|--decode)|bash +-i|sh +-i|"
                  r"python[0-9.]* +-c|perl +-e|ruby +-e|php +-r|mkfifo|LD_PRELOAD|alias +sudo=")

SHELLS_SIN_LOGIN = ("nologin", "false", "sync", "halt", "shutdown")


def _sin_root(id_: str, que: str) -> Hallazgo:
    return Hallazgo(id_, GRIS, f"Sin root: no se pudo revisar {que}",
                    que_hacer="Correr con un usuario que tenga `sudo` sin contraseña.")


def _case_sin_senuelos(ej: Ejecutor, var: str = "f") -> str:
    """Fragmento sh que salta los señuelos dentro de un `for f in ...; do`."""
    if not ej.excluir:
        return ""
    pat = "|".join(shlex.quote(s) for s in ej.excluir)
    return f'case "${var}" in {pat}) continue;; esac; '


# --------------------------------------------------------------------------------------
# Usuarios (de /etc/passwd, legible sin root)
# --------------------------------------------------------------------------------------
def usuarios(ej: Ejecutor) -> list[dict] | None:
    if not hasattr(ej, "_usuarios"):
        rc, out, _ = ej.correr("cta_passwd", "cat /etc/passwd", root=False)
        if rc != 0:
            ej._usuarios = None
        else:
            lista = []
            for linea in out.splitlines():
                p = linea.split(":")
                if len(p) >= 7 and p[2].isdigit():
                    lista.append({"nombre": p[0], "clave": p[1], "uid": int(p[2]), "gid": p[3],
                                  "home": p[5], "shell": p[6], "linea": linea})
            ej._usuarios = lista
        ej.datos["usuarios"] = ej._usuarios
    return ej._usuarios


def mi_usuario(ej: Ejecutor) -> str:
    if not hasattr(ej, "_yo"):
        rc, out, _ = ej.correr("cta_yo", "id -un", root=False)
        ej._yo = out.strip() if rc == 0 else ""
    return ej._yo


def es_de_servicio(u: dict) -> bool:
    return 0 < u["uid"] < 1000 or u["uid"] == 65534


def check_cta_01(ej: Ejecutor) -> list[Hallazgo]:
    us = usuarios(ej)
    if us is None:
        return [Hallazgo("CTA-01", GRIS, "No se pudo leer /etc/passwd")]
    otros = [u for u in us if u["uid"] == 0 and u["nombre"] != "root"]
    if not otros:
        return [Hallazgo("CTA-01", VERDE, "Solo root tiene UID 0")]
    return [Hallazgo(
        "CTA-01", ROJO, f"{len(otros)} usuario(s) además de root con UID 0: "
        + ", ".join(u["nombre"] for u in otros),
        detalle="Un segundo usuario con UID 0 es root con otro nombre: típico de puerta trasera.",
        evidencia=[u["linea"] for u in otros], como_verlo="awk -F: '$3==0' /etc/passwd",
        que_hacer=("Avisar a todo el equipo y guardar evidencia. Confirmar que no es del organizador "
                   "antes de tocarlo; si es una intrusión, bloquear esa cuenta (`usermod -L`) la "
                   "decide Defensa."))]


def check_cta_02(ej: Ejecutor) -> list[Hallazgo]:
    hs: list[Hallazgo] = []
    us = usuarios(ej) or []
    vacias_passwd = [u for u in us if u["clave"] == ""]
    if vacias_passwd:
        hs.append(Hallazgo(
            "CTA-02", ROJO, "Cuenta(s) SIN contraseña en /etc/passwd: "
            + ", ".join(u["nombre"] for u in vacias_passwd),
            detalle="El campo de contraseña está vacío: se entra sin clave (su, login).",
            evidencia=[u["linea"] for u in vacias_passwd], como_verlo="awk -F: '$2==\"\"' /etc/passwd",
            que_hacer="Poner `x` en ese campo o bloquear la cuenta (`passwd -l`), sin tocar las del organizador."))
    if not ej.tiene_root:
        hs.append(_sin_root("CTA-02", "/etc/shadow (contraseñas vacías)"))
        return hs
    rc, out, err = ej.correr("cta_shadow_vacias", "awk -F: '$2==\"\" {print $1}' /etc/shadow")
    if rc != 0:
        hs.append(Hallazgo("CTA-02", GRIS, "No se pudo leer /etc/shadow", detalle=err.strip()[:200]))
        return hs
    vacias = [x for x in out.split() if x]
    if vacias:
        hs.append(Hallazgo(
            "CTA-02", ROJO, "Cuenta(s) con contraseña VACÍA en /etc/shadow: " + ", ".join(vacias),
            detalle="Se puede entrar o hacer `su` a esa cuenta sin contraseña.",
            evidencia=vacias, como_verlo="sudo awk -F: '$2==\"\"' /etc/shadow",
            que_hacer="Bloquearla (`passwd -l USUARIO`) o ponerle contraseña; nunca la del organizador."))
    elif not vacias_passwd:
        hs.append(Hallazgo("CTA-02", VERDE, "Ninguna cuenta con contraseña vacía"))
    return hs


def check_cta_03(ej: Ejecutor) -> list[Hallazgo]:
    conf: dict[str, str] = {}
    fuente = "sshd -T"
    rc, out, _ = ej.correr("cta_sshd_T", "sshd -T 2>/dev/null || /usr/sbin/sshd -T")
    if rc == 0 and out.strip():
        for linea in out.splitlines():
            k, _, v = linea.partition(" ")
            conf.setdefault(k.lower(), v.strip().lower())
    else:
        fuente = "sshd_config"
        rc, out, _ = ej.correr("cta_sshd_config",
                               "cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null")
        if not out.strip():
            return [Hallazgo("CTA-03", GRIS, "No se pudo leer la configuración de SSH")]
        for linea in out.splitlines():
            linea = linea.strip()
            if not linea or linea.startswith("#"):
                continue
            if linea.lower().startswith("match "):
                break  # lo de los bloques Match ya no es global
            k, _, v = linea.partition(" ")
            conf.setdefault(k.lower(), v.strip().lower())  # sshd usa el PRIMER valor
    hs: list[Hallazgo] = []
    ev = [f"{k} {conf.get(k, '(por defecto)')}" for k in
          ("permitemptypasswords", "passwordauthentication", "permitrootlogin", "pubkeyauthentication")]
    if conf.get("permitemptypasswords") == "yes":
        hs.append(Hallazgo("CTA-03", ROJO, "SSH permite entrar con contraseña VACÍA",
                           evidencia=ev, como_verlo="sudo sshd -T | grep -i empty",
                           que_hacer="`PermitEmptyPasswords no` en sshd_config y `systemctl reload ssh`."))
    if conf.get("passwordauthentication", "yes") == "yes":
        hs.append(Hallazgo(
            "CTA-03", AMARILLO, "SSH acepta login con contraseña",
            detalle=("Si alguna cuenta tiene una contraseña por defecto o débil, un rival entra por SSH. "
                     "Puede ser necesario para el organizador: no cortarlo sin confirmar."),
            evidencia=ev, como_verlo=f"sudo sshd -T | grep -i password  (leído de {fuente})",
            que_hacer=("Cambiar las contraseñas por defecto de las cuentas del juego si las reglas lo "
                       "permiten. No cerrar el acceso que usa el organizador.")))
    if conf.get("permitrootlogin", "prohibit-password") == "yes":
        hs.append(Hallazgo("CTA-03", AMARILLO, "SSH permite entrar como root con contraseña",
                           evidencia=ev, como_verlo="sudo sshd -T | grep -i permitrootlogin",
                           que_hacer="`PermitRootLogin prohibit-password` si el organizador no lo necesita."))
    if not hs:
        hs.append(Hallazgo("CTA-03", VERDE, "SSH sin contraseñas vacías ni login por contraseña",
                           evidencia=ev))
    return hs


def _huella(llave_b64: str) -> str:
    try:
        d = hashlib.sha256(base64.b64decode(llave_b64)).digest()
        return "SHA256:" + base64.b64encode(d).decode().rstrip("=")
    except (ValueError, TypeError):
        return "?"


def check_cta_04(ej: Ejecutor) -> list[Hallazgo]:
    cmd = ("awk -F: '{print $6}' /etc/passwd | sort -u | while read h; do "
           "for f in \"$h/.ssh/authorized_keys\" \"$h/.ssh/authorized_keys2\"; do "
           + _case_sin_senuelos(ej) +
           "[ -f \"$f\" ] && { echo \"== $f\"; grep -vE '^[[:space:]]*(#|$)' \"$f\"; }; done; done")
    rc, out, _ = ej.correr("cta_authorized_keys", cmd)
    llaves = []
    archivo = "?"
    for linea in out.splitlines():
        if linea.startswith("== "):
            archivo = linea[3:]
            continue
        partes = linea.split()
        for i, p in enumerate(partes):
            if p.startswith(("ssh-", "ecdsa-", "sk-")) and i + 1 < len(partes):
                comentario = " ".join(partes[i + 2:]) or "(sin comentario)"
                opciones = " ".join(partes[:i])
                llaves.append({"archivo": archivo, "tipo": p, "huella": _huella(partes[i + 1]),
                               "comentario": comentario, "opciones": opciones})
                break
    ej.datos["authorized_keys"] = llaves
    hs: list[Hallazgo] = []
    if not ej.tiene_root:
        hs.append(_sin_root("CTA-04", "las authorized_keys de otros usuarios (solo se vieron las propias)"))
    if llaves:
        hs.append(Hallazgo(
            "CTA-04", AMARILLO, f"{len(llaves)} llave(s) SSH autorizadas: confirmar que todas son nuestras o del organizador",
            detalle="Una llave que nadie reconoce es una puerta trasera para entrar por SSH.",
            evidencia=[f"{k['archivo']}: {k['tipo']} {k['huella']} {k['comentario']}"
                       + (f"  [opciones: {k['opciones']}]" if k["opciones"] else "") for k in llaves],
            como_verlo="sudo cat /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys",
            que_hacer=("Comparar con las llaves del equipo (`ssh-keygen -lf ~/.ssh/id_*.pub`). Una "
                       "desconocida: avisar al equipo y guardar evidencia antes de quitarla.")))
    elif ej.tiene_root:
        hs.append(Hallazgo("CTA-04", VERDE, "No hay authorized_keys en ninguna cuenta"))
    return hs


GTFO = {"bash", "sh", "dash", "zsh", "ksh", "find", "vim", "vi", "nano", "less", "more", "man",
        "python", "python2", "python3", "perl", "ruby", "php", "node", "lua", "awk", "gawk", "nawk",
        "mawk", "cp", "mv", "tar", "zip", "unzip", "env", "nmap", "tee", "dd", "base64", "xxd",
        "openssl", "docker", "systemctl", "git", "make", "gdb", "strace", "cat", "head", "tail",
        "sed", "busybox", "socat", "nc", "ncat", "time", "timeout", "xargs", "chmod", "chown",
        "install", "rsync", "scp", "ssh", "pip", "pip3", "npm", "journalctl", "service", "apt",
        "apt-get", "dpkg", "mount", "crontab", "su", "sudo", "screen", "tmux", "ed", "ftp",
        "wget", "curl", "sqlite3", "mysql", "psql", "ln", "rm", "date", "nice", "watch", "stdbuf"}


def _base(ruta: str) -> str:
    return ruta.rsplit("/", 1)[-1]


def check_cta_05(ej: Ejecutor) -> list[Hallazgo]:
    if not ej.tiene_root:
        return [_sin_root("CTA-05", "/etc/sudoers")]
    rc, out, _ = ej.correr("cta_sudoers",
                           "for f in /etc/sudoers /etc/sudoers.d/*; do [ -f \"$f\" ] && "
                           "grep -HvE '^[[:space:]]*(#|$|Defaults)' \"$f\"; done")
    us = {u["nombre"]: u for u in (usuarios(ej) or [])}
    yo = mi_usuario(ej)
    rojos, amarillos = [], []
    for linea in out.splitlines():
        archivo, _, regla = linea.partition(":")
        if "NOPASSWD" not in regla or regla.lstrip().startswith(("#include", "@include")):
            continue
        quien = regla.split()[0] if regla.split() else "?"
        comandos = regla.split("NOPASSWD:", 1)[-1]
        cmds = [c.strip().split()[0] for c in comandos.split(",") if c.strip()]
        peligrosos = [c for c in cmds if c == "ALL" or _base(c) in GTFO or _base(c).startswith("python")]
        u = us.get(quien)
        servicio = u is not None and es_de_servicio(u)
        if quien not in (yo, "root", "%sudo", "%admin", "%wheel") and (servicio or peligrosos):
            rojos.append(f"{archivo}: {regla.strip()}")
        else:
            amarillos.append(f"{archivo}: {regla.strip()}")
    hs: list[Hallazgo] = []
    if rojos:
        hs.append(Hallazgo(
            "CTA-05", ROJO, f"{len(rojos)} regla(s) sudo sin contraseña que dan root a un usuario de servicio",
            detalle=("Si un rival consigue ejecutar código como ese usuario (p.ej. www-data por una "
                     "RCE web), con esto pasa a root. Los comandos tipo vim/find/python/tar dan shell."),
            evidencia=rojos, como_verlo="sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d/",
            que_hacer="Quitar esa regla (con `visudo -f`) si el servicio no la necesita para funcionar."))
    if amarillos:
        hs.append(Hallazgo("CTA-05", AMARILLO, f"{len(amarillos)} regla(s) sudo sin contraseña",
                           evidencia=amarillos, como_verlo="sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d/",
                           que_hacer="Confirmar que es de nuestro usuario o del organizador."))
    if not hs:
        hs.append(Hallazgo("CTA-05", VERDE, "Ninguna regla sudo sin contraseña"))
    return hs


def check_cta_06(ej: Ejecutor) -> list[Hallazgo]:
    us = usuarios(ej)
    if us is None:
        return [Hallazgo("CTA-06", GRIS, "No se pudo leer /etc/passwd")]
    con_shell = [u for u in us if not u["shell"].endswith(SHELLS_SIN_LOGIN) and u["shell"]]
    servicio = [u for u in con_shell if es_de_servicio(u)]
    personas = [u for u in con_shell if u not in servicio and u["uid"] != 0]
    hs: list[Hallazgo] = []
    if servicio:
        hs.append(Hallazgo(
            "CTA-06", AMARILLO, "Usuario(s) de servicio con shell de login: "
            + ", ".join(u["nombre"] for u in servicio),
            detalle=("Un usuario de sistema (uid < 1000) normalmente tiene /usr/sbin/nologin. Con "
                     "shell real, si alguien tiene su contraseña o llave, entra por SSH."),
            evidencia=[u["linea"] for u in servicio], como_verlo="getent passwd | grep -v nologin",
            que_hacer="Confirmar si el servicio lo necesita; si no, `usermod -s /usr/sbin/nologin USUARIO`."))
    if personas:
        hs.append(Hallazgo("CTA-06", AMARILLO, f"{len(personas)} usuario(s) con shell: confirmar que se esperan",
                           evidencia=[u["linea"] for u in personas],
                           como_verlo="getent passwd | grep -v nologin"))
    if not hs:
        hs.append(Hallazgo("CTA-06", VERDE, "Solo root tiene shell de login"))
    return hs


# --------------------------------------------------------------------------------------
# PER — puertas traseras y persistencia
# --------------------------------------------------------------------------------------
CRON_ESTANDAR = {"0anacron", "apt-compat", "dpkg", "logrotate", "man-db", "passwd", "bsdmainutils",
                 "sysstat", "popularity-contest", "apport", "update-notifier-common", ".placeholder",
                 "mlocate", "plocate", "e2scrub_all", "php", "certbot", "exim4-base", "aptitude", "ntp",
                 "debtags", "cracklib-runtime", "anacron", "raid-check", "0hourly", "sa-update",
                 "spamassassin", "chkrootkit", "rkhunter", "fstrim", "locate", "updatedb", "dnf-makecache"}


def check_per_01(ej: Ejecutor) -> list[Hallazgo]:
    if not ej.tiene_root:
        return [_sin_root("PER-01", "los cron de todos los usuarios")]
    rc, out, _ = ej.correr(
        "per_cron",
        "for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do "
        "[ -f \"$f\" ] && grep -HvE '^[[:space:]]*(#|$)' \"$f\"; done; "
        "for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do "
        "for f in \"$d\"/*; do [ -e \"$f\" ] && echo \"DIR:$f\"; done; done")
    rojos, amarillos, entradas = [], [], []
    for linea in out.splitlines():
        if linea.startswith("DIR:"):
            ruta = linea[4:]
            entradas.append(ruta)
            if _base(ruta) not in CRON_ESTANDAR:
                amarillos.append(f"script en {ruta}")
            continue
        archivo, _, regla = linea.partition(":")
        regla = regla.strip()
        entradas.append(f"{archivo}: {regla}")
        if re.match(r"^[A-Z_]+=", regla) or "run-parts" in regla or "anacron" in regla \
                or "e2scrub" in regla or "sessionclean" in regla or "debian-sa1" in regla:
            continue
        (rojos if SOSPECHOSO.search(regla) else amarillos).append(f"{archivo}: {regla}")
    ej.datos["cron"] = entradas
    hs: list[Hallazgo] = []
    if rojos:
        hs.append(Hallazgo("PER-01", ROJO, f"{len(rojos)} tarea(s) cron con pinta de puerta trasera",
                           detalle="Llaman a /tmp, descargan y ejecutan, abren una shell remota o decodifican base64.",
                           evidencia=rojos, como_verlo="sudo cat /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/*",
                           que_hacer=("Avisar a todo el equipo y guardar la evidencia (dice cómo entraron). "
                                      "Defensa la quita después de copiar el archivo.")))
    if amarillos:
        hs.append(Hallazgo("PER-01", AMARILLO, f"{len(amarillos)} tarea(s) cron no estándar: revisar",
                           evidencia=amarillos,
                           como_verlo="sudo cat /etc/crontab /etc/cron.d/*; sudo ls /var/spool/cron/crontabs/",
                           que_hacer="Puede ser del servicio (limpieza) o del organizador: confirmar qué hace cada una."))
    if not hs:
        hs.append(Hallazgo("PER-01", VERDE, "Cron sin tareas fuera de lo estándar"))
    return hs


def check_per_02(ej: Ejecutor) -> list[Hallazgo]:
    rc, out, _ = ej.correr(
        "per_systemd",
        "find /etc/systemd/system /usr/local/lib/systemd/system /root/.config/systemd/user "
        "/home/*/.config/systemd/user -maxdepth 2 -type f \\( -name '*.service' -o -name '*.timer' "
        "-o -name '*.path' -o -name '*.socket' -o -name '*.conf' \\)" + ej.find_sin_senuelos() +
        " -exec sh -c 'for f; do echo \"== $f\"; grep -E \"^(ExecStart|ExecStartPre|ExecStartPost|ExecStop|"
        "ExecReload|OnCalendar|OnBootSec|OnUnitActiveSec|Environment)\" \"$f\"; done' sh {} + 2>/dev/null")
    unidades: dict[str, list[str]] = {}
    actual = None
    for linea in out.splitlines():
        if linea.startswith("== "):
            actual = linea[3:]
            unidades[actual] = []
        elif actual:
            unidades[actual].append(linea.strip())
    ej.datos["systemd"] = unidades
    rojos = [f"{u}: {l}" for u, ls in unidades.items() for l in ls if SOSPECHOSO.search(l)]
    otros = [f"{u}: {'; '.join(ls)[:200] or '(sin ExecStart)'}" for u, ls in unidades.items()
             if not any(SOSPECHOSO.search(l) for l in ls)]
    hs: list[Hallazgo] = []
    if rojos:
        hs.append(Hallazgo("PER-02", ROJO, f"{len(rojos)} unidad(es) de systemd con pinta de puerta trasera",
                           evidencia=rojos, como_verlo="systemctl cat NOMBRE",
                           que_hacer="Avisar al equipo y guardar evidencia; no la detengas sin confirmar que no es del organizador."))
    if otros:
        hs.append(Hallazgo("PER-02", AMARILLO, f"{len(otros)} unidad(es) de systemd propias del sistema: revisar",
                           detalle="Lo instalado por paquetes vive en /lib/systemd; lo que está en /etc lo agregó alguien.",
                           evidencia=otros, como_verlo="ls -la /etc/systemd/system/; systemctl cat NOMBRE",
                           que_hacer="Suelen ser los servicios del juego o del organizador: confirmar cada una."))
    if not hs:
        hs.append(Hallazgo("PER-02", VERDE, "Ninguna unidad de systemd agregada a mano"))
    if not ej.tiene_root:
        hs.append(_sin_root("PER-02", "las unidades de usuario de otros usuarios"))
    return hs


def check_per_03(ej: Ejecutor) -> list[Hallazgo]:
    rc, out, _ = ej.correr("per_ld_so_preload",
                           "if [ -e /etc/ld.so.preload ]; then echo EXISTE; cat /etc/ld.so.preload; fi",
                           root=False)
    if "EXISTE" not in out:
        return [Hallazgo("PER-03", VERDE, "No existe /etc/ld.so.preload")]
    contenido = [l for l in out.splitlines()[1:] if l.strip() and not l.strip().startswith("#")]
    if not contenido:
        return [Hallazgo("PER-03", VERDE, "/etc/ld.so.preload existe pero está vacío")]
    return [Hallazgo(
        "PER-03", ROJO, "/etc/ld.so.preload carga librería(s) en TODOS los procesos",
        detalle="Técnica clásica de rootkit: esconde procesos y archivos o roba contraseñas.",
        evidencia=contenido, como_verlo="cat /etc/ld.so.preload; ls -la $(cat /etc/ld.so.preload)",
        que_hacer="Avisar al equipo y copiar la librería como evidencia. No la borres sin plan: puede romper procesos.")]


SUID_ESTANDAR = {"passwd", "chsh", "chfn", "gpasswd", "newgrp", "su", "sudo", "mount", "umount", "pkexec",
                 "fusermount", "fusermount3", "crontab", "ssh-agent", "expiry", "chage", "wall", "write",
                 "bsd-write", "at", "dotlockfile", "locate", "mlocate", "plocate", "ntfs-3g", "unix_chkpwd",
                 "pam_extrausers_chkpwd", "staprun", "Xorg.wrap", "newuidmap", "newgidmap", "ping", "ping6",
                 "traceroute6.iputils", "arping", "mount.nfs", "mount.cifs", "ksu", "dbus-daemon-launch-helper",
                 "ssh-keysign", "polkit-agent-helper-1", "dmcrypt-get-device", "pppd", "snap-confine",
                 "utempter", "postdrop", "postqueue", "exim4", "sudoedit", "vmware-user-suid-wrapper",
                 "chrome-sandbox", "mail-lock", "mail-unlock", "mail-touchlock", "screen", "lockdev",
                 "netreport", "usernetctl", "userhelper", "pam_timestamp_check", "mount.ecryptfs_private",
                 "lppasswd", "procmail", "doas", "sg", "cockpit-session", "Xorg"}
LUGARES_RAROS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/", "/root/", "/srv/", "/opt/", "/var/www/", "/app/")
CAPS_PELIGROSAS = ("cap_setuid", "cap_setgid", "cap_sys_admin", "cap_dac_override", "cap_dac_read_search",
                   "cap_sys_ptrace", "cap_sys_module", "cap_chown", "cap_fowner")


def check_per_04(ej: Ejecutor) -> list[Hallazgo]:
    rc, out, _ = ej.correr(
        "per_suid",
        "find / \\( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /var/lib/docker "
        "-o -path /var/lib/containerd -o -path /snap -o -path /mnt -o -path /media \\) -prune -o "
        "-type f \\( -perm -4000 -o -perm -2000 \\) -printf '%m %u %p\\n' 2>/dev/null", timeout=300)
    rc2, out2, _ = ej.correr("per_capabilities",
                             "getcap -r /usr /bin /sbin /opt /home /srv /var/www /tmp /root /app 2>/dev/null",
                             timeout=180)
    suid = [l.split(" ", 2) for l in out.splitlines() if l.count(" ") >= 2]
    ej.datos["suid"] = [l for l in out.splitlines()]
    rojos, amarillos = [], []
    for modo, dueno, ruta in suid:
        b = _base(ruta)
        texto = f"{modo} {dueno} {ruta}"
        if (ruta.startswith(LUGARES_RAROS) and b not in SUID_ESTANDAR) \
                or b in GTFO - {"su", "sudo", "mount", "crontab", "screen"} or b.startswith("python"):
            rojos.append(texto)
        elif b not in SUID_ESTANDAR:
            amarillos.append(texto)
    for linea in out2.splitlines():
        ruta, _, caps = linea.partition(" ")
        caps = caps.lower()
        if any(c in caps for c in CAPS_PELIGROSAS):
            rojos.append(f"capability {linea}")
        elif _base(ruta) not in ("ping", "mtr-packet", "gst-ptp-helper", "traceroute6.iputils", "arping",
                                 "clockdiff", "fping", "dumpcap", "mtr"):
            amarillos.append(f"capability {linea}")
    hs: list[Hallazgo] = []
    if rojos:
        hs.append(Hallazgo(
            "PER-04", ROJO, f"{len(rojos)} binario(s) SUID/capability que dan root",
            detalle=("SUID en un lugar raro o en un programa que abre shell (find, vim, python, bash…) "
                     "= cualquiera que ejecute código en el vulnbox pasa a root."),
            evidencia=rojos, como_verlo="find / -perm -4000 -type f 2>/dev/null; getcap -r / 2>/dev/null",
            que_hacer=("Avisar al equipo y copiar el binario como evidencia. Quitar el bit (`chmod u-s RUTA`) "
                       "o la capability (`setcap -r RUTA`) si el servicio no lo necesita.")))
    if amarillos:
        hs.append(Hallazgo("PER-04", AMARILLO, f"{len(amarillos)} SUID/SGID/capability fuera de la lista estándar",
                           evidencia=amarillos, como_verlo="ls -la RUTA",
                           que_hacer="Revisar cada uno: si es de un servicio del juego, puede ser el bug de escalada."))
    if not hs and suid:
        hs.append(Hallazgo("PER-04", VERDE, f"{len(suid)} SUID/SGID, todos estándar"))
    if not ej.tiene_root:
        hs.append(_sin_root("PER-04", "carpetas sin permiso de lectura (puede faltar algún SUID)"))
    return hs


def check_per_05(ej: Ejecutor) -> list[Hallazgo]:
    rc, out, _ = ej.correr(
        "per_procesos",
        "for p in /proc/[0-9]*; do pid=${p#/proc/}; e=$(readlink \"$p/exe\" 2>/dev/null); "
        "u=$(stat -c %U \"$p\" 2>/dev/null); c=$(tr '\\000' ' ' < \"$p/cmdline\" 2>/dev/null | cut -c1-200); "
        "echo \"$pid|$u|$e|$c\"; done", timeout=120)
    procesos = []
    rojos, amarillos = [], []
    sin_exe = 0
    for linea in out.splitlines():
        p = linea.split("|", 3)
        if len(p) < 4:
            continue
        pid, usuario, exe, cmd = p
        if not exe and not cmd.strip():
            continue  # hilo del kernel
        procesos.append({"pid": pid, "usuario": usuario, "exe": exe, "cmd": cmd.strip()})
        texto = f"pid {pid} ({usuario}) exe={exe or '?'} cmd={cmd.strip()[:150]}"
        if not exe:
            sin_exe += 1
        if exe.startswith(("/tmp/", "/dev/shm/", "/var/tmp/", "/memfd:")) or exe.endswith("(deleted)"):
            rojos.append(texto)
        elif cmd.startswith("[") and exe:
            amarillos.append(texto)
    ej.datos["procesos"] = procesos
    hs: list[Hallazgo] = []
    if rojos:
        hs.append(Hallazgo(
            "PER-05", ROJO, f"{len(rojos)} proceso(s) corriendo desde /tmp, memoria o un archivo BORRADO",
            detalle=("Un binario que se borró a sí mismo o corre desde /tmp o memfd es típico de malware. "
                     "Excepción: un programa actualizado por apt mientras corría también sale como (deleted)."),
            evidencia=rojos, como_verlo="ls -la /proc/PID/exe; cat /proc/PID/cmdline | tr '\\0' ' '",
            que_hacer=("NO matarlo todavía: copiar el binario (`cp /proc/PID/exe /root/evidencia_PID`), "
                       "avisar al equipo y decidir juntos. Puede ser del organizador.")))
    if amarillos:
        hs.append(Hallazgo("PER-05", AMARILLO, f"{len(amarillos)} proceso(s) con nombre de hilo del kernel pero con ejecutable",
                           detalle="Los hilos del kernel ([kworker]…) no tienen ejecutable; uno que sí lo tiene se está disfrazando.",
                           evidencia=amarillos, como_verlo="ls -la /proc/PID/exe"))
    if not hs:
        hs.append(Hallazgo("PER-05", VERDE, f"{len(procesos)} procesos, ninguno desde /tmp, memoria o borrado"))
    if sin_exe and not ej.tiene_root:
        hs.append(_sin_root("PER-05", f"el ejecutable de {sin_exe} proceso(s) de otros usuarios"))
    return hs


def check_per_06(ej: Ejecutor) -> list[Hallazgo]:
    cmd = ("{ echo /etc/rc.local; echo /etc/profile; echo /etc/bash.bashrc; echo /etc/environment; "
           "ls /etc/profile.d/*.sh 2>/dev/null; awk -F: '{print $6}' /etc/passwd | sort -u | while read h; do "
           "for n in .bashrc .profile .bash_profile .bash_login .bash_logout .zshrc .zprofile; do echo \"$h/$n\"; "
           "done; done; } | while read f; do " + _case_sin_senuelos(ej) +
           f"[ -f \"$f\" ] && grep -HnE {shlex.quote(SOSPECHOSO_ERE)} \"$f\"; done; "
           "[ -f /etc/rc.local ] && grep -HnvE '^[[:space:]]*(#|$|exit 0)' /etc/rc.local | sed 's/^/RCLOCAL:/'")
    rc, out, _ = ej.correr("per_shell_init", cmd)
    rojos, rclocal = [], []
    for linea in out.splitlines():
        if linea.startswith("RCLOCAL:"):
            rclocal.append(linea[8:])
        elif SOSPECHOSO.search(linea):
            rojos.append(linea)
    rclocal = [l for l in rclocal if not SOSPECHOSO.search(l)]
    hs: list[Hallazgo] = []
    if rojos:
        hs.append(Hallazgo("PER-06", ROJO, f"{len(rojos)} línea(s) sospechosas en archivos de inicio de shell/sistema",
                           detalle="Se ejecutan cada vez que alguien abre una shell o arranca el sistema.",
                           evidencia=rojos, como_verlo="grep -n PATRÓN ARCHIVO",
                           que_hacer="Avisar al equipo, guardar copia del archivo y luego quitar la línea."))
    if rclocal:
        hs.append(Hallazgo("PER-06", AMARILLO, "/etc/rc.local ejecuta comandos al arrancar",
                           evidencia=rclocal, como_verlo="cat /etc/rc.local"))
    if not hs:
        hs.append(Hallazgo("PER-06", VERDE, "Archivos de inicio (.bashrc, profile, rc.local) sin nada sospechoso"))
    if not ej.tiene_root:
        hs.append(_sin_root("PER-06", "los .bashrc de otros usuarios"))
    return hs


# --------------------------------------------------------------------------------------
# REC — recursos
# --------------------------------------------------------------------------------------
def check_rec(ej: Ejecutor) -> list[Hallazgo]:
    hs: list[Hallazgo] = []
    excl = "-x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs"
    for id_, nombre, flag in (("REC-01", "disco", "-P"), ("REC-01", "inodos", "-Pi")):
        rc, out, _ = ej.correr(f"rec_df_{nombre}", f"df {flag} {excl}", root=False)
        if rc != 0 and not out:
            hs.append(Hallazgo(id_, GRIS, f"No se pudo leer el uso de {nombre}"))
            continue
        for linea in out.splitlines()[1:]:
            p = linea.split()
            if len(p) < 6 or not p[4].rstrip("%").isdigit():
                continue
            uso = int(p[4].rstrip("%"))
            texto = f"{nombre} {p[5]} al {uso}% ({p[0]})"
            if uso > 90:
                hs.append(Hallazgo(id_, ROJO, texto, detalle="Lleno = el servicio no puede escribir flags = DOWN/MUMBLE.",
                                   como_verlo=f"df -h {p[5]}; sudo du -xh {p[5]} --max-depth=2 | sort -h | tail",
                                   que_hacer="Liberar espacio de logs viejos o imágenes de Docker sin uso (con cuidado)."))
            elif uso > 80:
                hs.append(Hallazgo(id_, AMARILLO, texto, como_verlo=f"df -h {p[5]}"))
    if not any(h.id == "REC-01" and h.nivel != VERDE for h in hs):
        hs.append(Hallazgo("REC-01", VERDE, "Disco e inodos por debajo del 80 %"))
    rc, out, _ = ej.correr("rec_meminfo", "cat /proc/meminfo", root=False)
    m = {l.split(":")[0]: int(l.split()[1]) for l in out.splitlines() if len(l.split()) >= 2 and l.split()[1].isdigit()}
    if "MemTotal" in m and "MemAvailable" in m:
        pct = 100 * m["MemAvailable"] / m["MemTotal"]
        texto = f"Memoria disponible: {pct:.0f}% ({m['MemAvailable'] // 1024} MB de {m['MemTotal'] // 1024} MB)"
        nivel = ROJO if pct < 5 else AMARILLO if pct < 15 else VERDE
        hs.append(Hallazgo("REC-02", nivel, texto, como_verlo="free -m; ps aux --sort=-rss | head"))
    else:
        hs.append(Hallazgo("REC-02", GRIS, "No se pudo leer /proc/meminfo"))
    return hs


CHECKS_CTA = [check_cta_01, check_cta_02, check_cta_03, check_cta_04, check_cta_05, check_cta_06]
CHECKS_PER = [check_per_01, check_per_02, check_per_03, check_per_04, check_per_05, check_per_06]
CHECKS_REC = [check_rec]
