#!/usr/bin/env bash
# Install a dashboard-issued Cloudflare Tunnel token on the VPS and wire compose.
#
# The token is written root-only (mode 0400, owned by uid 65532 so the nonroot
# cloudflared container can read it), never placed in .env, git, or image layers.
#
# Usage (as root on the VPS):
#   printf '%s' '<TUNNEL_TOKEN>' | ./scripts/setup-tunnel.sh
#   ./scripts/setup-tunnel.sh <TUNNEL_TOKEN>          # token visible in argv
#   CLOUDFLARE_TUNNEL_TOKEN_FILE=/path/to/token ./scripts/setup-tunnel.sh
#
# Prerequisite in Cloudflare dashboard (Zero Trust → Networks → Tunnels):
#   Create a Docker tunnel, copy its token, and add a Public Hostname:
#     aegisct.elder.tk → HTTP → web:8090
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TOKEN_FILE="${CLOUDFLARE_TUNNEL_TOKEN_FILE:-/root/.aegis-cloudflared-token}"

if [ $# -ge 1 ]; then
  TOKEN="$1"
elif [ ! -t 0 ]; then
  TOKEN="$(cat)"
else
  printf 'Paste the tunnel token, then press Enter: ' >&2
  read -rs TOKEN
  printf '\n' >&2
fi

# A token is base64 of a JSON credentials blob; reject accidental junk early.
if [ -z "$TOKEN" ] || ! printf '%s' "$TOKEN" | base64 -d >/dev/null 2>&1; then
  echo "[tunnel] token looks invalid (expected base64)" >&2
  exit 1
fi

install -d -m 0700 "$(dirname "$TOKEN_FILE")"
umask 077
printf '%s' "$TOKEN" > "$TOKEN_FILE"
chmod 0400 "$TOKEN_FILE"
chown 65532:65532 "$TOKEN_FILE"

# Persist the path (not the token) in .env for compose interpolation.
if [ -f .env ]; then
  if grep -q '^CLOUDFLARE_TUNNEL_TOKEN_FILE=' .env; then
    sed -i "s|^CLOUDFLARE_TUNNEL_TOKEN_FILE=.*|CLOUDFLARE_TUNNEL_TOKEN_FILE=$TOKEN_FILE|" .env
  else
    printf '\nCLOUDFLARE_TUNNEL_TOKEN_FILE=%s\n' "$TOKEN_FILE" >> .env
  fi
  chmod 600 .env
else
  echo "[tunnel] no .env found; set CLOUDFLARE_TUNNEL_TOKEN_FILE=$TOKEN_FILE manually" >&2
fi

# --no-deps avoids recreating the rest of the stack when only the tunnel changed.
docker compose up -d --no-deps --force-recreate cloudflared >/dev/null
for _ in $(seq 1 30); do
  if docker compose logs --since=40s cloudflared 2>&1 | grep -q 'Registered tunnel connection'; then
    echo "[tunnel] connected to Cloudflare; token: $TOKEN_FILE (0400, uid 65532)"
    exit 0
  fi
  sleep 1
done

echo "[tunnel] container started but no 'Registered tunnel connection' yet:" >&2
docker compose logs --tail=15 cloudflared >&2
exit 1
