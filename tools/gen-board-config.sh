#!/bin/sh
# Regenerate a board's SysConfig output into its generated/ directory.
#
# Usage: SYSCONFIG=/path/to/sysconfig_cli.sh SIMPLELINK_SDK_DIR=/path/to/sdk \
#        tools/gen-board-config.sh firmware/targets/cc13x2-cc26x2/boards/zbdongle-p
set -eu

board=${1:?usage: $0 <board directory>}
: "${SYSCONFIG:?set SYSCONFIG to sysconfig_cli.sh}"
: "${SIMPLELINK_SDK_DIR:?set SIMPLELINK_SDK_DIR to the SDK checkout}"

script=$(ls "$board"/sysconfig/*.syscfg)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$SYSCONFIG" --compiler gcc \
    --product "$SIMPLELINK_SDK_DIR/.metadata/product.json" \
    --script "$script" --output "$tmp"

# Only the C the build compiles; the linker and ROV files target TI's own
# build flow.
mkdir -p "$board/generated"
for f in ti_devices_config.c ti_drivers_config.c ti_drivers_config.h \
         ti_radio_config.c ti_radio_config.h; do
    # Trailing whitespace and blank lines at EOF, so commits stay clean.
    sed -e 's/[[:space:]]*$//' -e ':a' -e '/^\n*$/{$d;N;ba' -e '}' \
        "$tmp/$f" >"$board/generated/$f"
done
