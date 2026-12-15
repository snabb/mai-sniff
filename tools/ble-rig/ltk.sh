#!/bin/bash
# Print the LTK of CENTRAL's bond with PERIPHERAL in mai-sniff's --ltk order.
# Needs root to read BlueZ's storage, through passwordless sudo.
#
# BlueZ stores keys least significant byte first; --ltk wants the spec's most
# significant first. A Secure Connections key is under [PeripheralLongTermKey]
# even on the central; a legacy pairing's key used by the central is under
# [LongTermKey].
set -euo pipefail
: "${CENTRAL:?}" "${PERIPHERAL:?}"
info=/var/lib/bluetooth/$CENTRAL/$PERIPHERAL/info
key() { sudo -n awk -v s="[$1]" '$0==s{f=1;next} /^\[/{f=0} f&&/^Key=/{sub("Key=","");print}' "$info"; }
k=$(key PeripheralLongTermKey)
[ -n "$k" ] || k=$(key LongTermKey)
[ ${#k} -eq 32 ] || { echo "no LTK in $info" >&2; exit 1; }
echo "$k" | fold -w2 | tac | tr -d '\n'
echo
