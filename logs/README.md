# Carpeta compartida de logs (servidor central del equipo)

Idea: en vez de que cada una de las 5 se conecte por su cuenta al vulnbox a leer logs
(saturando la conexión y sin que las demás vean lo mismo), **una sola máquina del equipo
—la de Monitoreo/Análisis— mantiene una copia local y actualizada de los logs**, y las
otras 4 se sincronizan contra ELLA por SSH. Todas ven lo mismo, casi en tiempo real, sin
pelearse por la conexión al vulnbox.

```
   vulnbox (jurado)                 Máquina CENTRAL (Monitoreo/Análisis)        Las otras 4
   /var/log/servicioX.log  --push-->   logs/central/servicioX.log   <--pull--   copia local
```

## 1. Preparar la máquina central (la de Monitoreo/Análisis)

Necesita un servidor SSH corriendo para que las otras 4 se conecten a ELLA (no al vulnbox).

**Windows:**
```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
```

**Linux:** `sudo systemctl enable --now ssh` (casi siempre ya viene instalado/activo).

Avísenle a las otras 4 su IP en la red local y el usuario con el que se van a conectar.

## 2. En la máquina central: jalar logs del vulnbox sin parar

```powershell
.\collector_push.ps1 -Remote user@vulnbox-ip -RemotePaths "/var/log/servicio1.log,/var/log/servicio2.log"
```
```bash
./collector_push.sh user@vulnbox-ip /var/log/servicio1.log /var/log/servicio2.log
```

Esto deja los logs espejados en `logs/central/` cada pocos segundos.

## 3. En las otras 4 máquinas: jalar de la central

```powershell
.\pull_from_central.ps1 -Remote team@ip-de-la-central
```
```bash
./pull_from_central.sh team@ip-de-la-central
```

Esto deja `logs/central/` también en SU máquina, actualizándose solo. Desde ahí, cualquiera
puede correr `monitoring/log_analyzer.py logs/central/servicio1.log` localmente, sin tocar
el vulnbox ni la red del juego para nada que no sea atacar/defender.

## Notas

- `logs/central/` no se sube al repo (son datos del juego real, ver `.gitignore`).
- Si la sincronización se corta (se cae el wifi del venue), cada máquina sigue con la última
  copia que tenía — no es un fallo crítico, solo se atrasa.
- Esto es tráfico **entre sus propias 5 laptops**, nunca toca la red de juego ni a otros
  equipos — no hay problema de reglas aquí.
