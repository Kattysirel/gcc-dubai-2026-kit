# Reemplaza un archivo/binario del servicio EN CALIENTE, sin reiniciar el proceso que
# escucha el puerto. Ver patch/hotpatch.sh para la explicación completa de cuándo sirve
# esto (servicios que spawnean un proceso por conexión: xinetd, systemd Accept=yes, socat).
#
# Uso:
#   .\hotpatch.ps1 -Remote user@vulnbox -RemotePath /ruta/remota/del/binario -LocalFile .\binario_parchado
param(
    [Parameter(Mandatory=$true)][string]$Remote,
    [Parameter(Mandatory=$true)][string]$RemotePath,
    [Parameter(Mandatory=$true)][string]$LocalFile
)
$ErrorActionPreference = "Stop"

if (-not (Test-Path $LocalFile)) {
    Write-Error "No existe $LocalFile"
    exit 1
}

Write-Host "[*] Backup del archivo actual antes de parchar..."
try {
    & "$PSScriptRoot\..\backup\backup.ps1" -Remote $Remote -RemotePath $RemotePath
} catch {
    Write-Host "  (backup falló o es un archivo suelto, sigo igual)"
}

$tmpRemote = "$RemotePath.new.$PID"
Write-Host "[*] Subiendo $LocalFile -> ${Remote}:${tmpRemote} ..."
& scp -q $LocalFile "${Remote}:${tmpRemote}"

Write-Host "[*] Reemplazando atómicamente (mv, sin downtime si el servicio spawnea por conexión)..."
& ssh $Remote "chmod --reference='$RemotePath' '$tmpRemote' 2>/dev/null || chmod +x '$tmpRemote'; mv -f '$tmpRemote' '$RemotePath'"

Write-Host "[+] Parchado. Verifica con: python monitoring\sla_monitor.py --once"
