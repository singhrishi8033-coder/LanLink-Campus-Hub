$ErrorActionPreference = "Continue"
Set-Location -LiteralPath $PSScriptRoot
if (Test-Path out-test) { Remove-Item -Recurse -Force out-test }
New-Item -ItemType Directory -Force -Path out-test | Out-Null
$list = Join-Path $PSScriptRoot "out-test\sources.txt"
Get-ChildItem -Path src, test -Recurse -Filter *.java | ForEach-Object {
    '"' + ($_.FullName -replace '\\', '/') + '"'
} | Set-Content -Encoding ASCII $list
javac -encoding UTF-8 -d out-test "@$list"
if ($LASTEXITCODE -ne 0) { Write-Host "COMPILATION FAILED" -ForegroundColor Red; exit 1 }
Remove-Item $list -ErrorAction SilentlyContinue

$suites = @(
    "com.lanlink.security.CoreSecurityTest",
    "com.lanlink.service.FileServiceSecurityTest",
    "com.lanlink.service.ConcurrencyAndDoSTest",
    "com.lanlink.net.HttpSecurityTest"
)
$overall = 0
$summary = @()
foreach ($s in $suites) {
    Write-Host ""; Write-Host "=== $s ===" -ForegroundColor Cyan
    java -cp out-test $s
    if ($LASTEXITCODE -eq 0) { $summary += "PASS  $s" } else { $summary += "FAIL  $s"; $overall = 1 }
}
Write-Host ""; Write-Host "================ SUMMARY ================"
$summary | ForEach-Object { Write-Host $_ }
if ($overall -eq 0) { Write-Host "ALL SUITES PASSED" -ForegroundColor Green } else { Write-Host "SOME SUITES FAILED" -ForegroundColor Red }
exit $overall
