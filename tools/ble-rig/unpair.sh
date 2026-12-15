#!/bin/bash
# Remove the bond between CENTRAL and PERIPHERAL on both adapters. A stale bond
# on one side makes the next pairing fail with status 0x05.
set -u
: "${CENTRAL:?}" "${PERIPHERAL:?}"
{ printf 'select %s\nremove %s\n' "$CENTRAL" "$PERIPHERAL"; sleep 2
  printf 'select %s\nremove %s\n' "$PERIPHERAL" "$CENTRAL"; sleep 2; printf "quit\n"; } \
  | timeout 10 bluetoothctl 2>&1 | grep -aoE 'Device has been removed|not available' | sort | uniq -c
