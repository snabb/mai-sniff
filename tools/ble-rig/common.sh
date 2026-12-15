# Sourced by the rig scripts: configuration from the environment.
# shellcheck shell=bash

: "${CENTRAL:?set CENTRAL to the address of the BlueZ adapter that connects}"
: "${PERIPHERAL:?set PERIPHERAL to the address of the BlueZ adapter that advertises}"
# Where the sniffers are attached: an ssh destination, or empty for this machine.
SNIFF_HOST=${SNIFF_HOST:-}
# Directory holding the mai-sniff binary on that machine.
SNIFF_DIR=${SNIFF_DIR:-.}
# Sniffers to run side by side, as name=pattern, the pattern matching one
# /dev/serial/by-id name (e.g. "a=SLZB-07p10 b=SLZB-07Mg24").
SNIFFERS=${SNIFFERS:?set SNIFFERS to name=by-id-pattern pairs}

on_sniff_host() {
  if [ -n "$SNIFF_HOST" ]; then
    ssh -o BatchMode=yes "$SNIFF_HOST" "$1"
  else
    bash -c "$1"
  fi
}

fetch() { # remote path, local path
  if [ -n "$SNIFF_HOST" ]; then
    scp -q "$SNIFF_HOST:$1" "$2"
  elif ! [ "$1" -ef "$2" ]; then
    cp "$1" "$2"
  fi
}
