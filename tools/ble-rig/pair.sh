#!/bin/bash
# Bond CENTRAL with PERIPHERAL (LE Secure Connections, Just Works), so that
# follow.sh's connections are encrypted and ltk.sh can read the key.
set -u
: "${CENTRAL:?}" "${PERIPHERAL:?}"
log=$(mktemp -d)
# The peripheral side asks "Request authorization"; keep answering yes.
{ printf 'select %s\nmenu advertise\ninterval 100 100\nback\nadvertise peripheral\n' "$PERIPHERAL"; sleep 7
  for _ in $(seq 8); do printf "yes\n"; sleep 1; done; sleep 13; printf "advertise off\nquit\n"; } \
  | timeout 35 bluetoothctl --agent NoInputNoOutput > "$log/peripheral.log" 2>&1 & p=$!
sleep 2
{ printf 'select %s\nscan le\n' "$CENTRAL"; sleep 5; printf "scan off\n"; sleep 1; printf 'pair %s\n' "$PERIPHERAL"; sleep 10
  printf 'disconnect %s\n' "$PERIPHERAL"; sleep 3; printf "quit\n"; } \
  | timeout 30 bluetoothctl --agent NoInputNoOutput > "$log/central.log" 2>&1
wait $p
if grep -aq 'Pairing successful' "$log/central.log"; then
  echo "paired"
else
  echo "pairing failed; logs in $log" >&2
  grep -aoE 'Failed to pair[^\r]*' "$log/central.log" >&2
  exit 1
fi
