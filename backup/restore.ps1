# Restaura un backup hecho con backup.ps1 / backup.sh, desde Windows.
# Uso:
#   .\restore.ps1 -Archive .\backups\backup_xxx.tar.gz -Remote user@vulnbox-ip -RemoteDest /ruta/remota/destino
param(
    [Parameter(Mandatory=$true)][string]$Archive,
    [Parameter(Mandatory=$true)][string]$Remote,
    [Parameter(Mandatory=$true)][string]$RemoteDest
)
$ErrorActionPreference = "Stop"

if (-not (Test-Path $Archive)) {
    Write-Error "No existe $Archive"
    exit 1
}

Write-Host "[*] ¿Confirmas restaurar $Archive sobre ${Remote}:${RemoteDest} ? (puede costar una ronda si reinicia el servicio)"
$confirm = Read-Host "Escribe 'si' para continuar"
if ($confirm -ne "si") {
    Write-Host "Cancelado."
    exit 0
}

Write-Host "[*] Restaurando..."
Get-Content -Path $Archive -Encoding Byte -Raw | & ssh $Remote "mkdir -p `"$RemoteDest`" && tar xzf - -C `"$RemoteDest`""

Write-Host "[+] Restaurado. Verifica el servicio con monitoring\sla_monitor.py antes de avisar que ya está OK."
