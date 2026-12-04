# Captura tráfico desde Windows usando dumpcap (instalado junto con Wireshark).
# Si no tienen Wireshark instalado, instálenlo antes del juego: trae dumpcap.exe.
#
# Uso:
#   .\capture.ps1 -Interface "Ethernet"        # nombre o número de interfaz
#   (correr dumpcap -D desde una consola para listar interfaces disponibles)
param(
    [Parameter(Mandatory=$true)][string]$Interface
)
$ErrorActionPreference = "Stop"

$outDir = Join-Path $PSScriptRoot "captures"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$dumpcap = Get-Command dumpcap.exe -ErrorAction SilentlyContinue
if (-not $dumpcap) {
    $dumpcap = "C:\Program Files\Wireshark\dumpcap.exe"
    if (-not (Test-Path $dumpcap)) {
        Write-Error "No se encontró dumpcap.exe. Instala Wireshark antes de la competencia."
        exit 1
    }
}

$pattern = Join-Path $outDir "cap_%Y%m%d_%H%M%S.pcap"
Write-Host "[*] Capturando en interfaz '$Interface', archivos de 300s en $outDir\ (Ctrl+C para detener)"
& $dumpcap -i "$Interface" -w $pattern -b duration:300
