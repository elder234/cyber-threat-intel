#!/bin/sh
# Start Tor and wait until circuits are actually usable before reporting ready.
# The SOCKS port opens ~20s before Tor finishes bootstrapping; a collector that
# connects in that window sees a "starting" Tor as a dead source.
set -eu

LOG=/var/log/tor/notices.log
: > "$LOG"

tor \
  --DataDirectory /var/lib/tor \
  --SocksPort 0.0.0.0:9050 \
  --Log "notice file $LOG" &

PID=$!

# Wait up to 120s for Bootstrapped 100%. On failure, exit so compose's restart
# policy retries with the cached consensus rather than silently serving a
# half-bootstrapped proxy.
i=0
while [ "$i" -lt 60 ]; do
  if grep -q "Bootstrapped 100%" "$LOG" 2>/dev/null; then
    echo "Tor bootstrapped 100% — SOCKS listening on 0.0.0.0:9050 (internal only)."
    wait "$PID"
    exit $?
  fi
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "Tor exited before bootstrapping." >&2
    cat "$LOG" >&2 || true
    exit 1
  fi
  sleep 2
  i=$((i + 1))
done

echo "Tor did not finish bootstrapping within 120s." >&2
kill "$PID" 2>/dev/null || true
exit 1
