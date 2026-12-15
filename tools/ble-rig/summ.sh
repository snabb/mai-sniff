#!/bin/bash
# Summarise each capture in a follow.sh output directory: connection requests
# to PERIPHERAL, connections and PDUs seen, and LTK decryption results.
#
# Usage: summ.sh OUTDIR
set -u
: "${PERIPHERAL:?set PERIPHERAL to the address of the adapter that advertises}"
adv=0x8e89bed6
for p in "$1"/*.pcapng; do
  q() { tshark -r "$p" "$@" 2>/dev/null; }
  req=$(q -Y "btle.advertising_header.pdu_type == 5 \
    && btle.advertising_address == $PERIPHERAL" | wc -l)
  conns=$(q -Y "btle.access_address != $adv" -T fields -e btle.access_address | sort -u | wc -l)
  pdus=$(q -Y "btle.access_address != $adv" | wc -l)
  term=$(q -Y 'btle.control_opcode == 0x02' | wc -l)
  mic=$(q -Y "btle.access_address != $adv" -T fields -e btle_rf.flags.mic_checked -e btle_rf.flags.mic_valid \
    | awk '$1=="True"||$1=="1"{c++; if($2=="True"||$2=="1")v++} END{printf "%d checked, %d valid", c, v}')
  echo "$(basename "$p" .pcapng): connection requests $req, connections $conns, data PDUs $pdus," \
    "LL_TERMINATE_IND $term, MIC $mic"
done
