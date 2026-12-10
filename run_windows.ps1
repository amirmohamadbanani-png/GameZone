$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path ".env")) {
    Copy-Item ".env.local.example" ".env"
    Write-Host "Created .env from local template. Replace all CHANGE_ME values, then run this script again."
    exit 1
}

if (-not (Test-Path ".venv")) {
    py -3 -m venv .venv
}
& ".\.venv\Scripts\Activate.ps1"
python -m pip install --upgrade pip
pip install -r requirements.txt

$env:APP_ENV = "production"
# This script binds only to localhost. Put a TLS reverse proxy in front before public deployment.
waitress-serve --listen=127.0.0.1:5000 app:app
