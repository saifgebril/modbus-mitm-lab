<#
  start_lab.ps1 - one-click start for the CPS Project #28 lab + control-room GUI.
  Starts Docker Desktop if needed, brings up all containers, waits for the
  dashboard, resets the tank to a clean level, and opens the GUI in the browser.

  Usage:  right-click > Run with PowerShell, or in a terminal:  .\start_lab.ps1
#>
$ErrorActionPreference = "Stop"
$proj = $PSScriptRoot
$gui  = "http://127.0.0.1:8080"
Set-Location $proj

function Wait-For($label, $test, $timeoutSec) {
  Write-Host -NoNewline "Waiting for $label "
  for ($i = 0; $i -lt $timeoutSec; $i++) {
    if (& $test) { Write-Host " ready."; return $true }
    Write-Host -NoNewline "."; Start-Sleep 2
  }
  Write-Host " TIMED OUT."; return $false
}

# 1. Docker engine
Write-Host "== CPS Project #28 - starting lab ==" -ForegroundColor Cyan
$dockerUp = { try { docker info *> $null; $LASTEXITCODE -eq 0 } catch { $false } }
if (-not (& $dockerUp)) {
  Write-Host "Docker not running - launching Docker Desktop..."
  $dd = "$Env:ProgramFiles\Docker\Docker\Docker Desktop.exe"
  if (Test-Path $dd) { Start-Process $dd } else { Write-Host "Could not find Docker Desktop; start it manually." -ForegroundColor Yellow }
  if (-not (Wait-For "Docker engine" $dockerUp 90)) { Write-Host "Docker did not start. Open Docker Desktop and re-run." -ForegroundColor Red; exit 1 }
}

# 1b. Lab TLS certificates (keys are git-ignored) - generate on first run so compose can mount them
if (-not (Test-Path "$proj\certs\plc.key")) {
  Write-Host "Generating lab TLS certificates (first run only)..."
  docker run --rm -v "${proj}\certs:/certs" -w /certs python:3.12-slim sh -c "pip install -q cryptography && python gen_certs.py" | Out-Null
}

# 2. Containers
Write-Host "Bringing up containers (plc, hmi, attacker, monitor, dashboard)..."
docker compose up -d | Out-Null

# 3. Clean PLC state so the tank starts at 50 (avoids stale-overflow alerts)
docker restart plc | Out-Null

# 4. Dashboard healthy?
$guiUp = { try { (Invoke-WebRequest $gui -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200 } catch { $false } }
if (-not (Wait-For "control-room GUI" $guiUp 40)) { Write-Host "Dashboard did not answer on 8080. Check: docker logs dashboard" -ForegroundColor Red; exit 1 }

# 5. Reset the tank to a pristine baseline
try { Invoke-RestMethod "$gui/api/tank/reset" -Method Post -TimeoutSec 5 | Out-Null } catch {}

# 6. Open it
Write-Host "All up. Opening the control room: $gui" -ForegroundColor Green
Start-Process $gui
Write-Host ""
Write-Host "In the GUI: click 'Start detector', then 'Start demo' and step through, or"
Write-Host "use the attack-scenario buttons. 'Stop & heal' cleans up. Run .\stop_lab.ps1 when done."
