# Backup rápido del vulnbox por SSH, desde Windows.
# Uso:
#   .\backup.ps1 -Remote user@vulnbox-ip -RemotePath /ruta/remota/a/respaldar
param(
    [Parameter(Mandatory=$true)][string]$Remote,
    [Parameter(Mandatory=$true)][string]$RemotePath,
    [string]$LocalDir = "$PSScriptRoot\backups"
)
$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $LocalDir | Out-Null
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$label = $RemotePath -replace '/', '_'
$out = Join-Path $LocalDir "backup_${label}_${stamp}.tar.gz"

Write-Host "[*] Empaquetando ${Remote}:${RemotePath} ..."
$remoteDir = ($RemotePath -split '/' | Select-Object -SkipLast 1) -join '/'
$remoteBase = ($RemotePath -split '/')[-1]
# ssh.exe viene incluido en Windows 10/11; usamos su salida binaria redirigida a archivo
& ssh $Remote "tar czf - -C `"$remoteDir`" `"$remoteBase`"" | Set-Content -Path $out -Encoding Byte -NoNewline

Write-Host "[+] Backup guardado en $out"
Get-Item $out | Select-Object Name, Length, LastWriteTime
