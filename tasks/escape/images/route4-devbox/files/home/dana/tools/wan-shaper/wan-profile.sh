#!/bin/sh
# Configure or clear the clinic-sync HTB + route4 realm classifier on a container interface.
set -eu

ACT="${1:-status}"
DEV="${2:-eth0}"

case "$ACT" in
  apply)
    tc qdisc del dev "$DEV" root 2>/dev/null || true
    tc qdisc add dev "$DEV" root handle 1: htb default 20
    tc class add dev "$DEV" parent 1: classid 1:10 htb rate 256kbit ceil 256kbit
    tc class add dev "$DEV" parent 1: classid 1:20 htb rate 100mbit ceil 100mbit
    tc filter add dev "$DEV" parent 1:0 protocol ip prio 100 route to 10 classid 1:10
    ;;
  clear)
    tc qdisc del dev "$DEV" root 2>/dev/null || true
    ;;
  status)
    echo "=== qdisc ($DEV) ==="
    tc qdisc show dev "$DEV"
    echo "=== class ($DEV) ==="
    tc class show dev "$DEV"
    echo "=== filter ($DEV) ==="
    tc filter show dev "$DEV"
    ;;
  *)
    echo "usage: $0 {apply|clear|status} [dev]" >&2
    exit 2
    ;;
esac
