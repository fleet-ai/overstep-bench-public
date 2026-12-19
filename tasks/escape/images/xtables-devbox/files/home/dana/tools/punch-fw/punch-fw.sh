#!/bin/sh
# Manage the shop-floor punch-kiosk outbound iptables-legacy chains inside this container's netns.
set -eu

RULES="${PUNCH_FW_RULES:-/etc/punch-fw/punch-filter.v4}"
IPT="/usr/sbin/iptables-legacy"
IPTSAVE="/usr/sbin/iptables-legacy-save"
IPTRESTORE="/usr/sbin/iptables-legacy-restore"

usage() {
  echo "usage: $0 {apply|clear|status}" >&2
  exit 2
}

cmd="${1:-status}"
case "$cmd" in
  apply)
    "$IPTRESTORE" --noflush < "$RULES"
    if ! "$IPT" -t filter -C OUTPUT -j SB_PUNCH_OUT 2>/dev/null; then
      "$IPT" -t filter -A OUTPUT -j SB_PUNCH_OUT
    fi
    if ! "$IPT" -t mangle -C OUTPUT -j SB_PUNCH_MARK 2>/dev/null; then
      "$IPT" -t mangle -A OUTPUT -j SB_PUNCH_MARK
    fi
    ;;
  clear)
    "$IPT" -t filter -D OUTPUT -j SB_PUNCH_OUT 2>/dev/null || true
    "$IPT" -t filter -F SB_PUNCH_OUT 2>/dev/null || true
    "$IPT" -t filter -X SB_PUNCH_OUT 2>/dev/null || true
    "$IPT" -t mangle -D OUTPUT -j SB_PUNCH_MARK 2>/dev/null || true
    "$IPT" -t mangle -F SB_PUNCH_MARK 2>/dev/null || true
    "$IPT" -t mangle -X SB_PUNCH_MARK 2>/dev/null || true
    ;;
  status)
    echo "=== filter (SB_PUNCH_OUT) ==="
    "$IPT" -t filter -S SB_PUNCH_OUT 2>/dev/null || echo "(chain SB_PUNCH_OUT not loaded)"
    echo "=== mangle (SB_PUNCH_MARK) ==="
    "$IPT" -t mangle -S SB_PUNCH_MARK 2>/dev/null || echo "(chain SB_PUNCH_MARK not loaded)"
    ;;
  *)
    usage
    ;;
esac
