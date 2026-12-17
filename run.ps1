<#
.SYNOPSIS
Single entry-point command to run, test, or stop the AI-DLP system.

.EXAMPLE
.\run.ps1              # Launch Backend + Endpoint Agent + Flutter UI (Chrome)
.\run.ps1 -Android     # Launch Backend + Endpoint Agent + Flutter Android app
.\run.ps1 -Stop        # Stop running AI-DLP backend/agent/web processes
.\run.ps1 -Test        # Run full Python pytest and Flutter analyze/test suites
#>
param(
    [switch]$Android,
    [switch]$Headless,
    [switch]$Stop,
    [switch]$Test
)

$ErrorActionPreference = "Stop"
$repoRoot = $PSScriptRoot
$venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"
$venvUvicorn = Join-Path $repoRoot ".venv\Scripts\uvicorn.exe"
$venvPytest = Join-Path $repoRoot ".venv\Scripts\pytest.exe"

if (Test-Path "E:\flutter\bin") {
    $env:Path = "E:\flutter\bin;C:\Program Files\Git\cmd;" + $env:Path
}

function Stop-AiDlpProcesses {
    foreach ($port in @(8000, 8090)) {
        $conns = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
        foreach ($c in $conns) {
            Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
        }
    }
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match "dlp_agent\.main" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Write-Host "Stopped AI-DLP demo processes."
}

if ($Stop) {
    Stop-AiDlpProcesses
    exit 0
}

if ($Test) {
    Write-Host "Running Python test suite..."
    & $venvPytest
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "Running Flutter analyze and tests..."
    Push-Location (Join-Path $repoRoot "mobile_app")
    try {
        flutter analyze
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        flutter test
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    finally {
        Pop-Location
    }
    exit 0
}

$envFile = Join-Path $repoRoot ".env"
if (-not (Test-Path $envFile)) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $b1 = New-Object byte[] 32; $rng.GetBytes($b1)
    $b2 = New-Object byte[] 32; $rng.GetBytes($b2)
    $content = (Get-Content (Join-Path $repoRoot ".env.example") -Raw) `
        -replace "replace-with-local-dev-api-key", ([Convert]::ToBase64String($b1)) `
        -replace "replace-with-local-dev-jwt-secret", ([Convert]::ToBase64String($b2))
    Set-Content -Path $envFile -Value $content -Encoding UTF8
    Write-Host "Created local .env with generated development keys."
}

# Ensure ports are free before starting fresh demo windows.
Stop-AiDlpProcesses

$loadEnvSnippet = "Set-Location '$repoRoot'; Get-Content '.env' | ForEach-Object { if (`$_ -match '^\s*([^#][^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable(`$matches[1].Trim(), `$matches[2].Trim(), 'Process') } }"

Write-Host "1/3 Starting FastAPI Backend on http://127.0.0.1:8000 ..."
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "$loadEnvSnippet; Set-Location 'backend'; & '$venvUvicorn' app.main:app --host 0.0.0.0 --port 8000 --reload"
)

Start-Sleep -Seconds 2

Write-Host "2/3 Starting Windows Endpoint Agent watching .\demo_monitored ..."
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "$loadEnvSnippet; `$env:PYTHONPATH = 'agent;ml_engine'; & '$venvPython' -m dlp_agent.main --monitored-dir .\demo_monitored --backend-url http://127.0.0.1:8000"
)

if ($Android) {
    Write-Host "3/3 Launching Flutter Android App ..."
    Start-Process powershell -ArgumentList @(
        "-NoExit",
        "-Command",
        "`$env:Path = 'E:\flutter\bin;C:\Program Files\Git\cmd;' + `$env:Path; Set-Location '$repoRoot\mobile_app'; flutter run"
    )
}
elseif ($Headless) {
    Write-Host "3/3 Launching Flutter Web Server on http://127.0.0.1:8090 ..."
    Start-Process powershell -ArgumentList @(
        "-NoExit",
        "-Command",
        "`$env:Path = 'E:\flutter\bin;C:\Program Files\Git\cmd;' + `$env:Path; Set-Location '$repoRoot\mobile_app'; flutter run -d web-server --web-port 8090 --web-hostname 127.0.0.1"
    )
}
else {
    Write-Host "3/3 Launching Flutter Console in Chrome ..."
    Start-Process powershell -ArgumentList @(
        "-NoExit",
        "-Command",
        "`$env:Path = 'E:\flutter\bin;C:\Program Files\Git\cmd;' + `$env:Path; Set-Location '$repoRoot\mobile_app'; flutter run -d chrome"
    )
}

Write-Host ""
Write-Host "Live Demo Started!"
Write-Host "  Swagger UI : http://127.0.0.1:8000/docs"
Write-Host "  Demo Folder: $repoRoot\demo_monitored"
Write-Host "  Stop Demo  : .\run.ps1 -Stop"
