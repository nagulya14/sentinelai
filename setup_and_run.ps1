<#
.SYNOPSIS
    SentinelAI one-command setup and launcher for Windows PowerShell 5.1+.
.DESCRIPTION
    Verifies Python >= 3.10, creates .venv if missing, installs pinned dependencies,
    safely initializes .env from .env.example (never overwrites an existing .env),
    starts FastAPI (127.0.0.1:8000) and Streamlit (127.0.0.1:8501), and verifies
    both health endpoints. Never prints secrets or modifies unrelated projects.
.PARAMETER CheckOnly
    Run environment, dependency, and configuration checks without starting servers.
.PARAMETER Stop
    Stop previously launched FastAPI and Streamlit processes recorded in .sentinelai.pids.
.PARAMETER NoBrowser
    Do not automatically open the dashboard URL in the default browser.
.PARAMETER ForceInstall
    Re-run pip install -r requirements.txt even if core imports already succeed.
#>

param(
    [switch]$CheckOnly,
    [switch]$Stop,
    [switch]$NoBrowser,
    [switch]$ForceInstall
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$PidFile = Join-Path $ProjectRoot ".sentinelai.pids"
$ApiHost = "127.0.0.1"
$ApiPort = 8000
$UiHost = "127.0.0.1"
$UiPort = 8501
$ApiUrl = "http://${ApiHost}:${ApiPort}"
$UiUrl = "http://${UiHost}:${UiPort}"

if ($Stop) {
    if (-not (Test-Path $PidFile)) {
        Write-Host "No .sentinelai.pids file found. No tracked SentinelAI services to stop."
        exit 0
    }
    $pidData = Get-Content $PidFile -Raw | ConvertFrom-Json
    foreach ($entry in @(@("FastAPI", $pidData.api_pid), @("Streamlit", $pidData.ui_pid))) {
        $svcName = $entry[0]
        $svcPid = $entry[1]
        if ($svcPid) {
            $proc = Get-Process -Id $svcPid -ErrorAction SilentlyContinue
            if ($proc) {
                Stop-Process -Id $svcPid -Force -ErrorAction SilentlyContinue
                Write-Host "Stopped $svcName (PID $svcPid)."
            } else {
                Write-Host "$svcName (PID $svcPid) is not running."
            }
        }
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    Write-Host "SentinelAI shutdown complete."
    exit 0
}

Write-Host "=== SentinelAI Setup & Launcher ===" -ForegroundColor Cyan
Write-Host "Project root: $ProjectRoot"

# 1. Verify Python >= 3.10
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) {
    Write-Error "Python was not found on PATH. Install Python 3.10 or newer and retry."
    exit 1
}
$verOutput = & python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"
$verParts = $verOutput.Trim().Split(".")
$major = [int]$verParts[0]
$minor = [int]$verParts[1]
if ($major -lt 3 -or ($major -eq 3 -and $minor -lt 10)) {
    Write-Error "Python 3.10+ is required. Found Python $verOutput."
    exit 1
}
Write-Host "[OK] Python $verOutput detected." -ForegroundColor Green

# 2. Create .venv if missing
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating virtual environment in .venv ..."
    & python -m venv (Join-Path $ProjectRoot ".venv")
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to create virtual environment."
        exit 1
    }
}
Write-Host "[OK] Virtual environment ready." -ForegroundColor Green

# 3. Install dependencies if missing or forced
$needInstall = $ForceInstall.IsPresent
if (-not $needInstall) {
    & $VenvPython -c "import fastapi, uvicorn, streamlit, pydantic, pydantic_settings, httpx, pytest; from google import genai" 2>$null
    if ($LASTEXITCODE -ne 0) {
        $needInstall = $true
    }
}
if ($needInstall) {
    Write-Host "Installing dependencies from requirements.txt ..."
    & $VenvPython -m pip install -r (Join-Path $ProjectRoot "requirements.txt")
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Dependency installation failed."
        exit 1
    }
}
Write-Host "[OK] Python dependencies verified." -ForegroundColor Green

# 4. Ensure directories exist
New-Item -ItemType Directory -Force -Path (Join-Path $ProjectRoot "data\uploads") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $ProjectRoot "outputs") | Out-Null

# 5. Safe .env check (NEVER overwrite existing .env, NEVER print secrets)
$EnvPath = Join-Path $ProjectRoot ".env"
$EnvExamplePath = Join-Path $ProjectRoot ".env.example"
if (-not (Test-Path $EnvPath)) {
    if (Test-Path $EnvExamplePath) {
        Copy-Item $EnvExamplePath $EnvPath
        Write-Host "[INFO] Created .env from .env.example. Update SENTINEL_APPROVAL_AUTH_TOKEN and optional GEMINI_API_KEY before production use." -ForegroundColor Yellow
    } else {
        Write-Error ".env.example is missing."
        exit 1
    }
} else {
    Write-Host "[OK] Existing .env preserved (not modified)." -ForegroundColor Green
}

# 6. Safe non-secret config check
$runtimeSummary = & $VenvPython -c "import json; from sentinelai.config import Settings; s = Settings().safe_summary(); print(json.dumps({'resolved_runtime_mode': s['resolved_runtime_mode'], 'gemini_key_set': s['gemini_api_key_configured'], 'approval_token_set': s['approval_auth_token_configured']}))"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Configuration check failed. Verify .env syntax."
    exit 1
}
Write-Host "[OK] Configuration check (non-secret): $runtimeSummary" -ForegroundColor Green

if ($CheckOnly) {
    Write-Host "CheckOnly complete. No servers were started." -ForegroundColor Green
    exit 0
}

# 7. Stop stale tracked processes if any
if (Test-Path $PidFile) {
    Write-Host "Stopping previously tracked SentinelAI processes ..."
    & $PSCommandPath -Stop | Out-Null
}

# 8. Start FastAPI backend
Write-Host "Starting FastAPI backend at $ApiUrl ..."
$ApiLogOut = Join-Path $ProjectRoot "outputs\fastapi_stdout.log"
$ApiLogErr = Join-Path $ProjectRoot "outputs\fastapi_stderr.log"
$apiProc = Start-Process -FilePath $VenvPython `
    -ArgumentList @("-m", "uvicorn", "sentinelai.api.app:create_app", "--factory", "--host", $ApiHost, "--port", "$ApiPort") `
    -WorkingDirectory $ProjectRoot `
    -RedirectStandardOutput $ApiLogOut `
    -RedirectStandardError $ApiLogErr `
    -PassThru `
    -WindowStyle Hidden

$apiReady = $false
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $resp = Invoke-WebRequest -Uri "$ApiUrl/health" -UseBasicParsing -TimeoutSec 2
        if ($resp.StatusCode -eq 200) {
            $apiReady = $true
            break
        }
    } catch {
        if ($apiProc.HasExited) {
            break
        }
    }
}
if (-not $apiReady) {
    if (-not $apiProc.HasExited) {
        Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue
    }
    Write-Error "FastAPI failed to start on $ApiUrl. Inspect outputs\fastapi_stderr.log."
    exit 1
}
Write-Host "[OK] FastAPI backend is healthy (PID $($apiProc.Id))." -ForegroundColor Green

# 9. Start Streamlit dashboard
Write-Host "Starting Streamlit dashboard at $UiUrl ..."
$env:SENTINEL_API_URL = $ApiUrl
$UiLogOut = Join-Path $ProjectRoot "outputs\streamlit_stdout.log"
$UiLogErr = Join-Path $ProjectRoot "outputs\streamlit_stderr.log"
$uiProc = Start-Process -FilePath $VenvPython `
    -ArgumentList @("-m", "streamlit", "run", "sentinelai/ui/dashboard.py", "--server.address", $UiHost, "--server.port", "$UiPort", "--server.headless", "true") `
    -WorkingDirectory $ProjectRoot `
    -RedirectStandardOutput $UiLogOut `
    -RedirectStandardError $UiLogErr `
    -PassThru `
    -WindowStyle Hidden

$uiReady = $false
for ($i = 0; $i -lt 50; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $resp = Invoke-WebRequest -Uri "$UiUrl/_stcore/health" -UseBasicParsing -TimeoutSec 2
        if ($resp.StatusCode -eq 200) {
            $uiReady = $true
            break
        }
    } catch {
        if ($uiProc.HasExited) {
            break
        }
    }
}
if (-not $uiReady) {
    if (-not $uiProc.HasExited) {
        Stop-Process -Id $uiProc.Id -Force -ErrorAction SilentlyContinue
    }
    if (-not $apiProc.HasExited) {
        Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue
    }
    Write-Error "Streamlit dashboard failed to start on $UiUrl. Inspect outputs\streamlit_stderr.log."
    exit 1
}
Write-Host "[OK] Streamlit dashboard is healthy (PID $($uiProc.Id))." -ForegroundColor Green

# 10. Save PIDs & print instructions
@{
    api_pid = $apiProc.Id
    ui_pid  = $uiProc.Id
    api_url = $ApiUrl
    ui_url  = $UiUrl
} | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8

Write-Host ""
Write-Host "SentinelAI is running (advisory-only mode):" -ForegroundColor Cyan
Write-Host "  Dashboard : $UiUrl"
Write-Host "  API       : $ApiUrl"
Write-Host "  API Docs  : $ApiUrl/docs"
Write-Host "  Health    : $ApiUrl/health"
Write-Host ""
Write-Host "To stop both services:" -ForegroundColor Yellow
Write-Host "  .\setup_and_run.ps1 -Stop"

if (-not $NoBrowser) {
    Start-Process $UiUrl | Out-Null
}
