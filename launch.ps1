# Start VulnMapAI and open the browser at its access link. Windows PowerShell.
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  Write-Error "Docker is not installed. Install Docker Desktop, then run this again."
  exit 1
}
try { docker info *> $null } catch { Write-Error "Docker is not running. Start Docker Desktop, then run this again."; exit 1 }

# Build the image from this checkout the first time (no image is published to pull).
if (-not (docker image inspect vulnmapai:latest 2>$null)) {
  Write-Host "Building VulnMapAI (first run only; this takes a few minutes)…"
  docker compose build
}

Write-Host "Starting VulnMapAI…"
docker compose up -d

Write-Host -NoNewline "Waiting for it to come up"
for ($i = 0; $i -lt 60; $i++) {
  try { Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:1337/api/health" -TimeoutSec 2 *> $null; Write-Host " ready."; break } catch { Write-Host -NoNewline "."; Start-Sleep 1 }
}

$logs = docker compose logs vulnmapai 2>$null
$url = ($logs | Select-String -Pattern 'http://127\.0\.0\.1:1337/auth\?token=[A-Za-z0-9_-]+' | ForEach-Object { $_.Matches.Value } | Select-Object -Last 1)
if (-not $url) { $url = "http://127.0.0.1:1337/engage" }

Write-Host "Open VulnMapAI at:`n  $url"
Start-Process $url
