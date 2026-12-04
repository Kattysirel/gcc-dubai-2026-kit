# Instala todas las dependencias del kit de una vez (Windows).
# Nota: pwntools (usado por flagfarm/exploits/example_exploit_pwn.py) es de Linux.
# En Windows puro falla seguido; si van a atacar servicios binarios, corran esa parte
# dentro de WSL (wsl --install) y usen setup.sh allí.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "[*] Instalando dependencias con py -3 ..."
py -3 -m pip install -r flagfarm/requirements.txt -r monitoring/requirements.txt -r traffic/requirements.txt

Write-Host "[+] Listo. Copia los *.example.yaml a su nombre real antes de usar:"
Write-Host "    flagfarm/config.example.yaml      -> flagfarm/config.yaml"
Write-Host "    monitoring/services.example.yaml  -> monitoring/services.yaml"
