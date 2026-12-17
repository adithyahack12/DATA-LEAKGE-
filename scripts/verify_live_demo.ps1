<#
.SYNOPSIS
Self-contained live HTTP end-to-end verification for AI-DLP (Backend + Endpoint Agent + JWT Mobile Flow).
#>
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$pythonExe = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $pythonExe)) {
    throw "Virtual environment not found at $pythonExe"
}

$runDir = Join-Path $env:TEMP ("ai_dlp_live_" + [guid]::NewGuid().ToString("N"))
$demoDir = Join-Path $runDir "demo_monitored"
$dbPath = Join-Path $runDir "live_dlp.db"
New-Item -ItemType Directory -Force -Path $demoDir | Out-Null

$port = 8775
$baseUrl = "http://127.0.0.1:$port"
$apiKey = "live-demo-synthetic-api-key"
$jwtSecret = "live-demo-synthetic-jwt-secret"

$env:DLP_AGENT_API_KEY = $apiKey
$env:DLP_JWT_SECRET = $jwtSecret
$env:DLP_DATABASE_PATH = $dbPath
$env:DLP_BACKEND_URL = $baseUrl
$env:DLP_MONITORED_DIR = $demoDir
$env:PYTHONPATH = "$repoRoot\agent;$repoRoot\ml_engine"

$backendProc = Start-Process -FilePath $pythonExe `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "$port" `
    -WorkingDirectory (Join-Path $repoRoot "backend") `
    -PassThru -WindowStyle Hidden

$agentProc = $null
try {
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $health = Invoke-RestMethod -Uri "$baseUrl/health" -TimeoutSec 2
            if ($health.status -eq "ok") { $ready = $true; break }
        } catch {}
        Start-Sleep -Milliseconds 300
    }
    if (-not $ready) { throw "Backend failed health check on $baseUrl" }

    # Register and log in a synthetic mobile analyst user via JWT.
    $null = Invoke-RestMethod -Method Post -Uri "$baseUrl/api/v1/auth/register" `
        -ContentType "application/json" `
        -Body (@{ username = "demo_analyst"; password = "SyntheticPassword123" } | ConvertTo-Json)
    $login = Invoke-RestMethod -Method Post -Uri "$baseUrl/api/v1/auth/login" `
        -ContentType "application/json" `
        -Body (@{ username = "demo_analyst"; password = "SyntheticPassword123" } | ConvertTo-Json)
    $jwtHeaders = @{ Authorization = "Bearer $($login.access_token)" }

    $null = Invoke-RestMethod -Method Post -Uri "$baseUrl/api/v1/mobile/devices/register" `
        -Headers $jwtHeaders -ContentType "application/json" `
        -Body (@{ fcm_token = "demo-fcm-token-android-001"; platform = "android"; device_label = "Demo Phone" } | ConvertTo-Json)

    $agentLog = Join-Path $runDir "agent.log"
    $agentErr = Join-Path $runDir "agent.err.log"
    $agentProc = Start-Process -FilePath $pythonExe `
        -ArgumentList "-m", "dlp_agent.main", "--monitored-dir", $demoDir, "--backend-url", $baseUrl `
        -WorkingDirectory $repoRoot `
        -RedirectStandardOutput $agentLog `
        -RedirectStandardError $agentErr `
        -PassThru -WindowStyle Hidden

    $agentReady = $false
    for ($i = 0; $i -lt 50; $i++) {
        if ((Test-Path $agentErr) -and ((Get-Content $agentErr -Raw) -match "Monitoring demo folder")) {
            $agentReady = $true
            break
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $agentReady) {
        $errText = if (Test-Path $agentErr) { Get-Content $agentErr -Raw } else { "No stderr output" }
        throw "Agent did not become ready: $errText"
    }

    # Drop a synthetic confidential file containing PAN and Aadhaar-like structure and time detection.
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $sampleFile = Join-Path $demoDir "synthetic_payroll_kyc.txt"
    Set-Content -Path $sampleFile -Value "CONFIDENTIAL HR PAYROLL Salary INR 140000 PAN ABCPK1234F email employee@example.com" -Encoding UTF8

    $alerts = @()
    for ($i = 0; $i -lt 30; $i++) {
        $alerts = Invoke-RestMethod -Uri "$baseUrl/api/v1/alerts" -Headers $jwtHeaders
        if ($alerts.Count -ge 1) { break }
        Start-Sleep -Milliseconds 200
    }
    $sw.Stop()
    if ($alerts.Count -lt 1) {
        $errText = if (Test-Path $agentErr) { Get-Content $agentErr -Raw } else { "" }
        throw "No alert generated within timeout. Agent log: $errText"
    }

    $alertId = $alerts[0].id
    $ack = Invoke-RestMethod -Method Post -Uri "$baseUrl/api/v1/alerts/$alertId/action" `
        -Headers $jwtHeaders -ContentType "application/json" `
        -Body (@{ action = "simulate_block"; note = "Live verification test" } | ConvertTo-Json)

    $events = Invoke-RestMethod -Uri "$baseUrl/api/v1/events" -Headers $jwtHeaders
    $audits = Invoke-RestMethod -Uri "$baseUrl/api/v1/audit-logs" -Headers $jwtHeaders

    [PSCustomObject]@{
        live_detection_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
        alert_id = $alertId
        risk_score = $alerts[0].risk_score
        severity = $alerts[0].severity
        simulated_status = $ack.alert.status
        redacted_excerpt = $events[0].redacted_excerpt
        audit_entries = $audits.Count
    } | ConvertTo-Json -Depth 4
}
finally {
    if ($agentProc -and -not $agentProc.HasExited) { Stop-Process -Id $agentProc.Id -Force }
    if ($backendProc -and -not $backendProc.HasExited) { Stop-Process -Id $backendProc.Id -Force }
    Start-Sleep -Milliseconds 300
    if (Test-Path $runDir) { Remove-Item -Recurse -Force $runDir }
}
