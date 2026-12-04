# Deshace el último parche: restaura el backup más reciente para esa ruta remota.
# Uso:
#   .\rollback.ps1 -Remote user@vulnbox -RemotePath /ruta/remota/del/archivo
param(
    [Parameter(Mandatory=$true)][string]$Remote,
    [Parameter(Mandatory=$true)][string]$RemotePath
)
$ErrorActionPreference = "Stop"

$label = $RemotePath -replace '/', '_'
$backupDir = Join-Path $PSScriptRoot "..\backup\backups"

$latest = Get-ChildItem -Path $backupDir -Filter "backup_${label}_*.tar.gz" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1

if (-not $latest) {
    Write-Error "No hay backups para $RemotePath en $backupDir"
    exit 1
}

Write-Host "[*] Último backup encontrado: $($latest.FullName)"
$remoteDest = ($RemotePath -split '/' | Select-Object -SkipLast 1) -join '/'
& "$PSScriptRoot\..\backup\restore.ps1" -Archive $latest.FullName -Remote $Remote -RemoteDest $remoteDest
