#!/bin/bash
# Connection-following test: PERIPHERAL advertises, CENTRAL connects and
# disconnects N times, and every sniffer in SNIFFERS captures meanwhile.
#
# Usage: follow.sh OUTDIR legacy|ext1m|ext2m|extcoded [capture ble args...]
# Env: N (connections, default 8), plus common.sh's variables.
# Writes OUTDIR/<name>.pcapng and <name>.log per sniffer, the bluetoothctl logs,
# and hci.btsnoop when passwordless sudo allows btmon.
set -u
here=$(dirname "$0")
. "$here/common.sh"
[ $# -ge 2 ] || { echo "usage: $0 OUTDIR legacy|ext1m|ext2m|extcoded [capture args...]" >&2; exit 2; }
out=$1; mode=$2; shift 2
N=${N:-8}
case $mode in
  legacy)   adv="menu advertise\ninterval 100 100\nback\nadvertise peripheral" ;;
  ext1m)    adv="menu advertise\ninterval 100 100\nsecondary 1M\nback\nadvertise peripheral" ;;
  ext2m)    adv="menu advertise\ninterval 100 100\nsecondary 2M\nback\nadvertise peripheral" ;;
  # A Coded secondary moves the primary channels to Coded too: capture with --phy coded.
  extcoded) adv="menu advertise\ninterval 100 100\nsecondary Coded\nback\nadvertise peripheral" ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac
mkdir -p "$out"
dur=$((N * 7 + 25))

pids=()
if sudo -n true 2>/dev/null; then
  sudo -n timeout -s INT $dur btmon -w "$out/hci.btsnoop" > /dev/null 2>&1 & pids+=($!)
fi
for s in $SNIFFERS; do
  name=${s%%=*}; pat=${s#*=}
  on_sniff_host "cd $SNIFF_DIR && : > $name.pcapng && timeout -s INT $dur ./mai-sniff capture ble \
    --port \$(ls /dev/serial/by-id/*$pat*) -q -w $name.pcapng $* 2>&1 | tail -2" > "$out/$name.log" 2>&1 & pids+=($!)
done
sleep 4

{ printf 'select %s\n%b\n' "$PERIPHERAL" "$adv"; sleep $((N * 7 + 12)); printf "advertise off\nquit\n"; } \
  | timeout $((N * 7 + 20)) bluetoothctl > "$out/peripheral.log" 2>&1 & pids+=($!)
sleep 2
{ printf 'select %s\nscan le\n' "$CENTRAL"; sleep 5; printf "scan off\n"; sleep 1
  for _ in $(seq "$N"); do printf 'connect %s\n' "$PERIPHERAL"; sleep 4; printf 'disconnect %s\n' "$PERIPHERAL"; sleep 3; done
  printf "quit\n"; } | timeout $((N * 7 + 15)) bluetoothctl > "$out/central.log" 2>&1
wait "${pids[@]}"

echo "central: $(grep -c 'Connection successful' "$out/central.log") of $N connections reported successful"
status=0
for s in $SNIFFERS; do
  name=${s%%=*}
  # mai-sniff writes the file header as soon as the capture starts.
  if ! fetch "$SNIFF_DIR/$name.pcapng" "$out/$name.pcapng" || [ ! -s "$out/$name.pcapng" ]; then
    echo "$name: NO CAPTURE" >&2
    status=1
  fi
  echo "$name: $(tail -1 "$out/$name.log")"
done
exit $status
