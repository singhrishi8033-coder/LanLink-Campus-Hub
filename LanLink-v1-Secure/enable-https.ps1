# LanLink v1.1 - create a self-signed TLS keystore with a RANDOM password and register it in lanlink.properties.
# Usage: .\enable-https.ps1 [-Ip 192.168.x.x]
param([string]$Ip = "")
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
$props = Join-Path $PSScriptRoot "lanlink.properties"
$ks = "lanlink.p12"
$cer = "lanlink-cert.cer"

if (-not (Get-Command keytool -ErrorAction SilentlyContinue)) { Write-Host "keytool not found - install a JDK first." -ForegroundColor Red; exit 1 }

if (-not $Ip) {
    try {
        $cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null -and $_.NetAdapter.Status -eq "Up" } | Select-Object -First 1
        if ($cfg) { $Ip = $cfg.IPv4Address.IPAddress }
    } catch { }
}
$san = "dns:localhost,ip:127.0.0.1"
if ($Ip) { $san = "$san,ip:$Ip" } else { Write-Host "WARNING: could not detect LAN IP; run: .\enable-https.ps1 -Ip 192.168.x.x" -ForegroundColor Yellow }

# 32 hex chars from a cryptographic RNG
$bytes = New-Object byte[] 16
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$pass = ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""

if (Test-Path $ks) {
    Move-Item $ks ("$ks.bak." + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -Force
    Write-Host "Existing keystore backed up."
}

Write-Host "[LanLink v1.1] Generating PKCS12 TLS certificate ($ks) with SAN: $san" -ForegroundColor Cyan
$env:LANLINK_KS_PASS = $pass   # via environment so it never shows in the process list
keytool -genkeypair -alias lanlink -keyalg RSA -keysize 2048 -storetype PKCS12 -keystore $ks -validity 365 `
    -storepass:env LANLINK_KS_PASS -keypass:env LANLINK_KS_PASS `
    -dname "CN=LanLink-Campus-Hub, OU=CSE, O=University, L=Bhopal, ST=MP, C=IN" `
    -ext "san=$san" -ext "bc=ca:false" -ext "eku=serverAuth"
if ($LASTEXITCODE -ne 0) { Remove-Item Env:LANLINK_KS_PASS; Write-Host "keytool failed." -ForegroundColor Red; exit 1 }
if (Test-Path $cer) { Remove-Item $cer -Force }
keytool -exportcert -alias lanlink -keystore $ks -storepass:env LANLINK_KS_PASS -file $cer
$fp = (keytool -list -alias lanlink -keystore $ks -storepass:env LANLINK_KS_PASS 2>$null | Select-String -Pattern "SHA-?256" | Select-Object -First 1)
Remove-Item Env:LANLINK_KS_PASS

# Update tls.keystore / tls.password in place, keep every other key
$lines = @()
if (Test-Path $props) { $lines = @(Get-Content -LiteralPath $props | Where-Object { $_ -notmatch '^\s*(tls\.keystore|tls\.password)\s*[=:]' }) }
$lines += "tls.keystore=$ks"
$lines += "tls.password=$pass"
Set-Content -LiteralPath $props -Value $lines -Encoding ASCII

Write-Host ""
Write-Host "Done." -ForegroundColor Green
Write-Host "  Keystore    : $ks   (password stored in lanlink.properties - keep that file private)"
Write-Host "  Public cert : $cer  (safe to share)"
if ($fp) { Write-Host ("  " + $fp.ToString().Trim()) }
Write-Host @"

Next steps
  1. Start the hub with HTTPS:   .\start-lanlink.ps1 --https
  2. Open https://$(if ($Ip) { $Ip } else { '<laptop-ip>' }):8080  (port per lanlink.properties).
  3. Trust the certificate on each device:
     Android app    : open the hub - the LanLink app shows the fingerprint; compare it and tap "Trust & pin".
     Android Chrome : copy $cer to the phone > Settings > Security > Encryption & credentials > Install a certificate > CA certificate.
     iOS            : AirDrop/open $cer > Settings > Profile Downloaded > Install, then Settings > General > About > Certificate Trust Settings > enable.
     Windows        : double-click $cer > Install Certificate > Local Machine > "Trusted Root Certification Authorities".
  The service worker / installable PWA features only work over HTTPS (or localhost).
"@
