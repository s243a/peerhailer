#!/bin/sh
# Bring a peerhailer node up after a boot, on a machine with no service manager
# (e.g. a non-systemd Puppy Linux with kernel-mode Tailscale). Idempotent: it
# skips whatever is already running, so it is safe to re-run.
#
#   sh scripts/peerhailer-up.sh        relay/destination role only
#   sh scripts/peerhailer-up.sh ui     also serve --ui (the control API and page)
#
# Environment (all optional):
#   EXPECT_ID  start of this node's fingerprint; strict mode: refuse to start on
#              a missing/unreadable identity or a fingerprint mismatch
#   PORT       daemon port (default 7645)
#   REPO       peerhailer checkout (default: the one this script lives in)
#
# See docs/deploy-minimal-linux.md, "No service manager".

REPO=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}
PORT=${PORT:-7645}
EXPECT_ID=${EXPECT_ID:-}
export EXPECT_ID
HAIL="node $REPO/bin/hail.js"
UI=""; [ "$1" = "ui" ] && UI="--ui"
STRICT=""; [ -n "$EXPECT_ID" ] && STRICT="--refuse-new-identity"

# 1. tailscaled, if not already up; then wait until tailscale0 has an address,
#    so the daemon's bind below does not fail with "no address to bind".
if ! tailscale status >/dev/null 2>&1; then
  mkdir -p /var/lib/tailscale /var/run/tailscale
  setsid tailscaled --state=/var/lib/tailscale/tailscaled.state \
    --socket=/var/run/tailscale/tailscaled.sock >/var/log/tailscaled.log 2>&1 </dev/null &
  sleep 2
fi
tailscale up >/dev/null 2>&1 || true
i=0; while [ -z "$(ip -4 -o addr show tailscale0 2>/dev/null)" ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i+1)); done
echo "[up] tailscale: $(tailscale ip -4 2>/dev/null || echo DOWN)"

# 2. Identity check: did the last save keep the key peers pin? EXPECT_ID makes
#    this strict and is checked inside the CLI before identity migration or
#    directory persistence. It is exported, so daemon startup enforces it again.
if ! ID=$($HAIL status $STRICT); then
  echo "[up] ERROR: identity could not be loaded; daemon not started" >&2
  exit 1
fi
ID=$(printf '%s\n' "$ID" | sed -n 's/^key:[[:space:]]*//p')
echo "[up] identity: $ID"
if [ -n "$EXPECT_ID" ]; then
  case "$ID" in
    "$EXPECT_ID"*) echo "[up]   ok: peers still pin this key" ;;
    *)
      echo "[up] ERROR: expected $EXPECT_ID..., got $ID; daemon not started" >&2
      exit 1
      ;;
  esac
fi

# 3. The daemon, unless one is already running. Check the process, not the
#    port: minimal systems (Puppy) may have no `ss`, and without --ui the daemon
#    listens only on the tailnet address, so a loopback probe would miss it.
if pgrep -f "bin/hail.js daemon" >/dev/null 2>&1; then
  echo "[up] daemon: already running (pid $(pgrep -f "bin/hail.js daemon" | head -1))"
else
  setsid sh -c "exec $HAIL daemon --hail-on-tls tailscale0 --port $PORT --route $STRICT $UI \
    >\$HOME/hail-daemon.log 2>&1 </dev/null" &
  sleep 2
fi
tail -n 4 "$HOME/hail-daemon.log"
echo "[up] peers:"; $HAIL peers $STRICT
