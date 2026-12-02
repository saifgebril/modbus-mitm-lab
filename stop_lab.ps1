<#
  stop_lab.ps1 - stop the CPS Project #28 lab.
  Stops the containers (keeps the images and built state so the next start is fast).
  Add -Down to remove the containers/network entirely.
#>
param([switch]$Down)
Set-Location $PSScriptRoot
if ($Down) {
  Write-Host "Removing containers and network..."
  docker compose down
} else {
  Write-Host "Stopping containers (run .\start_lab.ps1 to resume)..."
  docker compose stop
}
Write-Host "Done."
