$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function New-Secret {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    return ([BitConverter]::ToString($bytes)).Replace("-", "").ToLower()
}

function New-OwnerCode {
    $alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    $bytes = New-Object byte[] 12
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $code = ""
    foreach ($b in $bytes) { $code += $alphabet[[int]$b % $alphabet.Length] }
    return $code
}

if (-not (Test-Path ".env")) {
    Copy-Item ".env.local.example" ".env"
    $content = Get-Content ".env" -Raw
    $content = $content -replace '(?m)^APP_ENV=.*$', 'APP_ENV=development'
    $content = $content -replace '(?m)^COOKIE_SECURE=.*$', 'COOKIE_SECURE=0'
    $content = $content -replace 'CHANGE_ME_TO_RANDOM_SECRET_AT_LEAST_32_CHARS', (New-Secret)
    $ownerCode = New-OwnerCode
    $content = $content -replace 'CHANGE_ME_TO_LONG_RANDOM_ONE_TIME_CODE', $ownerCode
    $content = $content -replace 'CHANGE_ME_TO_LONG_RANDOM_ADMIN_CODE', (New-Secret)
    $content = $content -replace 'CHANGE_ME_TO_LONG_RANDOM_SUPPORT_CODE', (New-Secret)
    Set-Content -Path ".env" -Value $content -Encoding UTF8
    Write-Host "Local .env created with random secrets."
    Write-Host ""
    Write-Host "YOUR 12-CHARACTER OWNER ACTIVATION CODE: $ownerCode" -ForegroundColor Yellow
    Write-Host "Save this code privately. You will enter it once to activate the first Owner account."
}

if (-not (Test-Path ".venv")) {
    Write-Host "Creating Python virtual environment..."
    py -3 -m venv .venv
}
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "Python 3 was not found. Install Python 3.10+ and enable 'Add Python to PATH'."
}

Write-Host "Installing GameZone dependencies (internet connection required on first run)..."
& $python -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "Could not upgrade pip." }
& $python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed. Check your internet connection." }

Write-Host ""
Write-Host "Starting GameZone at http://127.0.0.1:5000"
Write-Host "Keep this window open while using the site. Press Ctrl+C to stop."
& $python -m flask --app app run --host=127.0.0.1 --port=5000
