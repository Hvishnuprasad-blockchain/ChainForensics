$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
try {
    & .\.venv\Scripts\python.exe -m cf_v2
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
