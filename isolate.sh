#!/bin/bash
# Run a command in a network namespace whose only way off this machine is the
# gateway's audited egress proxy.
#
#   ./isolate.sh ./gwc view            drive the gateway with no network at all
#   ./isolate.sh curl http://...       reaches only what the allowlist allows
#   ./isolate.sh --no-relay <cmd>      no way out whatsoever
#
# How, and why in two stages. `unshare --user --net` is available to an
# unprivileged user, but bringing loopback up inside the new namespace needs
# CAP_NET_ADMIN, which a process keeps across exec only if its effective uid is
# 0 -- so stage one maps our uid to root and brings `lo` up. Running as root
# then breaks everything that looks at $HOME or /run/user/$(id -u), so stage
# two nests a second user namespace mapping us back to our real uid, which the
# first namespace sees as 0. The net namespace is inherited, loopback is up,
# and the command runs as itself (gateway/inside.sh).
#
# What is NOT isolated, stated plainly: the filesystem is shared -- that is how
# the unix sockets to the vault, the verifier and the proxy still work -- and so
# is the process table. This closes the network, which is the channel §3.16 is
# about. It is not a sandbox.
#
# On this machine the browser cannot go inside: Chromium is a snap, and
# snap-confine refuses to run in a nested user namespace ("cannot fstatat() in
# canonical tools directory"). See docs/IMPLEMENTATION-PLAN.md §3.25. A
# deployment that wants the browser isolated uses a non-snap Chromium, or a
# root-created veth pair into the proxy.
set -e
cd "$(dirname "$0")"
RELAY=1
[ "$1" = "--no-relay" ] && { RELAY=0; shift; }
[ $# -gt 0 ] || { echo "usage: ./isolate.sh [--no-relay] <command> [args...]"; exit 2; }

PORT="${RELAY_PORT:-${EGRESS_PORT:-8721}}"
export RELAY_PORT="$PORT" RELAY="$RELAY"
if [ "$RELAY" = 1 ]; then
  export http_proxy="http://127.0.0.1:$PORT" https_proxy="http://127.0.0.1:$PORT"
else
  unset http_proxy https_proxy
fi

exec unshare --user --map-root-user --net -- /bin/sh -c '
  ip link set lo up
  exec unshare --user --map-users=1000:0:1 --map-groups=1000:0:1 -- \
       "$(dirname "$0")/gateway/inside.sh" "$@"
' "$0" "$@"
