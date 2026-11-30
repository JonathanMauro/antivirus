# Baixa o wireguard.dll oficial (WireGuardNT) usado pelo serviço da VPN.
#
# A DLL não é versionada no repositório. Este script baixa o pacote oficial,
# confere o SHA-256 fixado abaixo e a assinatura digital da WireGuard LLC e
# copia a DLL e a licença para app\src-tauri\bin\ (incluídas no instalador).
#
# Uso: powershell -ExecutionPolicy Bypass -File scripts\fetch-wireguard-nt.ps1

$ErrorActionPreference = 'Stop'

$Version = '1.1'
$ZipSha256 = 'DCEB30A9BC4BE48CCE0F74160FC88A585A2C2627366E8F846FC6658F9038DACE'
$DllSha256 = 'B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3'
$Url = "https://download.wireguard.com/wireguard-nt/wireguard-nt-$Version.zip"

$Root = Split-Path -Parent $PSScriptRoot
$Out = Join-Path $Root 'app\src-tauri\bin'
$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) "tkv-wgnt-$([guid]::NewGuid())"
New-Item -ItemType Directory -Force $Tmp | Out-Null

try {
    $Zip = Join-Path $Tmp 'wireguard-nt.zip'
    Write-Host "Baixando $Url"
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Zip

    $hash = (Get-FileHash -Algorithm SHA256 $Zip).Hash
    if ($hash -ne $ZipSha256) { throw "SHA-256 do pacote não confere: $hash" }

    Expand-Archive -Force $Zip (Join-Path $Tmp 'x')
    $Dll = Join-Path $Tmp 'x\wireguard-nt\bin\amd64\wireguard.dll'
    $hash = (Get-FileHash -Algorithm SHA256 $Dll).Hash
    if ($hash -ne $DllSha256) { throw "SHA-256 da DLL não confere: $hash" }

    $sig = Get-AuthenticodeSignature $Dll
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'CN=WireGuard LLC') {
        throw "assinatura inválida: $($sig.Status) $($sig.SignerCertificate.Subject)"
    }

    New-Item -ItemType Directory -Force $Out | Out-Null
    Copy-Item -Force $Dll (Join-Path $Out 'wireguard.dll')
    Copy-Item -Force (Join-Path $Tmp 'x\wireguard-nt\LICENSE.txt') (Join-Path $Out 'wireguard-nt-LICENSE.txt')
    Write-Host "OK: wireguard.dll $Version em $Out"
}
finally {
    Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
}
