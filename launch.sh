#!/usr/bin/env bash
# Start VulnMapAI and open the browser at its access link. macOS and Linux.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is not installed. Install Docker Desktop (or Docker Engine), then run this again." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker is installed but not running. Start Docker, then run this again." >&2
  exit 1
fi

compose() { if docker compose version >/dev/null 2>&1; then docker compose "$@"; else docker-compose "$@"; fi; }

# Build the image from this checkout the first time (no image is published to pull).
if ! docker image inspect vulnmapai:latest >/dev/null 2>&1; then
  echo "Building VulnMapAI (first run only; this takes a few minutes)…"
  compose build
fi

echo "Starting VulnMapAI…"
compose up -d

echo -n "Waiting for it to come up"
url=""
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:1337/api/health" >/dev/null 2>&1; then echo " ready."; break; fi
  echo -n "."; sleep 1
done

# The access link (local token) is printed once at startup; read it back from the logs.
url=$(compose logs vulnmapai 2>/dev/null | grep -o 'http://127.0.0.1:1337/auth?token=[A-Za-z0-9_-]*' | tail -1 || true)
[ -z "$url" ] && url="http://127.0.0.1:1337/engage"

echo "Open VulnMapAI at:"
echo "  $url"
if command -v open >/dev/null 2>&1; then open "$url"; elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$url" >/dev/null 2>&1 || true; fi
