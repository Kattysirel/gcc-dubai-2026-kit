# Corre en la máquina CENTRAL (Monitoreo/Análisis). Jala logs del vulnbox cada pocos
# segundos y los deja espejados en logs\central\, listos para que las otras 4 los sincronicen.
#
# Uso:
#   .\collector_push.ps1 -Remote user@vulnbox-ip -RemotePaths "/var/log/servicio1.log,/var/log/servicio2.log"
param(
    [Parameter(Mandatory=$true)][string]$Remote,
    [Parameter(Mandatory=$true)][string]$RemotePaths,
    [int]$IntervalSeconds = 5
)
$ErrorActionPreference = "Continue"

$paths = $RemotePaths -split ","
$outDir = Join-Path $PSScriptRoot "central"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

Write-Host "[*] Jalando $($paths.Count) log(s) de $Remote cada ${IntervalSeconds}s hacia $outDir\ (Ctrl+C para detener)"

while ($true) {
    foreach ($remotePath in $paths) {
        $name = Split-Path $remotePath -Leaf
        $dest = Join-Path $outDir $name
        & scp -q "${Remote}:${remotePath}" $dest 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "$(Get-Date -Format 'HH:mm:ss') sincronizado $name"
        } else {
            Write-Host "$(Get-Date -Format 'HH:mm:ss') no se pudo sincronizar $name (¿vulnbox caído? sigo intentando)"
        }
    }
    Start-Sleep -Seconds $IntervalSeconds
}
