# Corre en cualquiera de las otras 4 máquinas. Se sincroniza contra logs\central\ de la
# máquina de Monitoreo/Análisis cada pocos segundos.
#
# Uso:
#   .\pull_from_central.ps1 -Remote team@ip-de-la-central
param(
    [Parameter(Mandatory=$true)][string]$Remote,
    [int]$IntervalSeconds = 5,
    [string]$RemoteKitPath = "gcc-dubai-2026-kit/logs/central/"
)
$ErrorActionPreference = "Continue"

$outDir = Join-Path $PSScriptRoot "central"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

Write-Host "[*] Sincronizando con ${Remote}:${RemoteKitPath} cada ${IntervalSeconds}s (Ctrl+C para detener)"

while ($true) {
    & scp -rq "${Remote}:${RemoteKitPath}*" $outDir 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "$(Get-Date -Format 'HH:mm:ss') sincronizado"
    } else {
        Write-Host "$(Get-Date -Format 'HH:mm:ss') no se pudo sincronizar (¿central caída? sigo intentando)"
    }
    Start-Sleep -Seconds $IntervalSeconds
}
