<#
.SYNOPSIS
Launch the AI-DLP FastAPI backend and Windows endpoint monitoring agent in separate windows.
#>
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $repoRoot ".env"
if (-not (Test-Path $envFile)) {
    throw ".env not found in $repoRoot. Copy .env.example to .env first."
}

$venvUvicorn = Join-Path $repoRoot ".venv\Scripts\uvicorn.exe"
$venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"

Write-Host "Starting AI-DLP FastAPI backend on http://127.0.0.1:8000 ..."
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$repoRoot'; Get-Content '.env' | ForEach-Object { if (`$_ -match '^\s*([^#][^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable(`$matches[1].Trim(), `$matches[2].Trim(), 'Process') } }; Set-Location 'backend'; & '$venvUvicorn' app.main:app --host 0.0.0.0 --port 8000 --reload"
)

Start-Sleep -Seconds 2

Write-Host "Starting AI-DLP Windows Endpoint Agent watching .\demo_monitored ..."
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$repoRoot'; Get-Content '.env' | ForEach-Object { if (`$_ -match '^\s*([^#][^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable(`$matches[1].Trim(), `$matches[2].Trim(), 'Process') } }; `$env:PYTHONPATH = 'agent;ml_engine'; & '$venvPython' -m dlp_agent.main --monitored-dir .\demo_monitored --backend-url http://127.0.0.1:8000"
)

Write-Host ""
Write-Host "Backend Swagger UI : http://127.0.0.1:8000/docs"
Write-Host "Flutter Web Demo   : cd mobile_app ; flutter run -d chrome"
