$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
New-Item -ItemType Directory -Force -Path out | Out-Null
Write-Host "[LanLink v1.1] Compiling Java sources (production only)..." -ForegroundColor Cyan
$list = Join-Path $PSScriptRoot "out\sources.txt"
# javac @argfile: quote each path so folders with spaces/apostrophes work
Get-ChildItem -Path src -Recurse -Filter *.java | ForEach-Object {
    '"' + ($_.FullName -replace '\\', '/') + '"'
} | Set-Content -Encoding ASCII $list
javac -encoding UTF-8 -d out "@$list"
if ($LASTEXITCODE -ne 0) { Write-Host "Compilation failed." -ForegroundColor Red; exit $LASTEXITCODE }
Remove-Item $list -ErrorAction SilentlyContinue
Write-Host "[LanLink v1.1] Launching Hardened Campus Hub..." -ForegroundColor Green
java -cp out com.lanlink.Main @args
