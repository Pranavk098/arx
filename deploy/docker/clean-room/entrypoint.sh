#!/bin/sh
# Container entrypoint.
#
#   capture  (root, CAP_NET_ADMIN + SETUID/SETGID/SETPCAP only): load the nftables ruleset (fail-closed:
#            no rules => no gateway), optionally install tproxy policy routing, then drop root and every
#            Linux capability and exec the transparent gateway as the unprivileged `netd` user.
#   guest    (default; must be non-root): scrub proxy env and exec the workload.
#
# The gateway source is root-only (0700); root opens it and hands it to node on stdin, so the dropped
# process never needs read access to the libexec directory.
set -eu

NETD_DIR=/usr/local/libexec/netd
NETD_UID=10002
NETD_GID=10002

die() {
  echo "entrypoint: $2" >&2
  exit "$1"
}

capture() {
  [ "$(id -u)" = 0 ] || die 64 "capture mode must start as root"
  rules="${NETD_RULES_FILE:-/run/netd/rules.nft}"
  [ -f "$rules" ] && [ -r "$rules" ] || die 65 "nftables ruleset not found: $rules"
  nft -c -f "$rules" || die 66 "nftables ruleset failed validation: $rules"
  nft -f "$rules" || die 66 "nftables ruleset failed to load: $rules"

  if [ -n "${NETD_TPROXY_MARK:-}" ]; then
    table="${NETD_TPROXY_TABLE:-100}"
    case "$NETD_TPROXY_MARK" in '' | *[!0-9a-fA-Fx]*) die 67 "invalid NETD_TPROXY_MARK" ;; esac
    case "$table" in '' | *[!0-9]*) die 67 "invalid NETD_TPROXY_TABLE" ;; esac
    ip rule add fwmark "$NETD_TPROXY_MARK" lookup "$table" || die 67 "ip rule failed"
    ip route add local 0.0.0.0/0 dev lo table "$table" || die 67 "ip route failed"
    ip -6 rule add fwmark "$NETD_TPROXY_MARK" lookup "$table" 2>/dev/null || true
    ip -6 route add local ::/0 dev lo table "$table" 2>/dev/null || true
  fi

  exec setpriv --reuid="$NETD_UID" --regid="$NETD_GID" --clear-groups \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
    -- node --input-type=module - < "$NETD_DIR/transparent-proxy.mjs"
}

guest() {
  unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy ALL_PROXY all_proxy
  [ "$(id -u)" != 0 ] || die 64 "refusing to run the workload as root"
  [ "$#" -gt 0 ] || set -- bash
  exec "$@"
}

case "${1:-}" in
  capture) shift; capture "$@" ;;
  guest) shift; guest "$@" ;;
  *) guest "$@" ;;
esac
