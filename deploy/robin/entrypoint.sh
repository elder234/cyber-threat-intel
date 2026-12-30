#!/bin/bash
# Boot Robin's bundled Tor, wait for real circuits (not just an open SOCKS
# port), then serve the Aegis JSON bridge. All logging goes to stderr; stdout
# is reserved for nothing in particular (no stdio MCP transport here).
set -euo pipefail

export ROBIN_TOR_LOG="${ROBIN_TOR_LOG:-$HOME/tor-notices.log}"
: > "$ROBIN_TOR_LOG" 2>/dev/null || export ROBIN_TOR_LOG=""

if [ -n "$ROBIN_TOR_LOG" ]; then
  tor --Log "notice file $ROBIN_TOR_LOG" &
else
  tor &
fi

if [ -n "$ROBIN_TOR_LOG" ]; then
  echo "Waiting for Tor bootstrap..." >&2
  if ! timeout 120 bash -c '
    until grep -q "Bootstrapped 100%" "$0" 2>/dev/null; do sleep 2; done
  ' "$ROBIN_TOR_LOG"; then
    echo "WARNING: Tor did not report Bootstrapped 100% within 120s; bridge will report 'starting'." >&2
  fi
fi

echo "Starting Aegis Robin bridge on port ${ROBIN_BRIDGE_PORT:-8502}..." >&2
exec python3 /app/aegis_bridge.py
