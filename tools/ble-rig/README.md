# BLE test rig

Scripts for testing connection following and LTK decryption on real hardware,
with one or more sniffers capturing side by side. Two BlueZ adapters on the
test machine provide the traffic: one advertises (the peripheral), the other
connects to it (the central). The sniffers can be attached to the same machine
or to another one reached over ssh.

Needs `bluetoothctl`, `tshark`, and for `ltk.sh` (and optional `btmon`
recording) passwordless sudo. The central adapter needs the LE features the
test uses; for extended advertising the peripheral needs a controller that
supports it.

## Configuration

All scripts read the environment:

| Variable | Meaning |
|---|---|
| `CENTRAL` | Address of the adapter that connects, e.g. from `bluetoothctl list` |
| `PERIPHERAL` | Address of the adapter that advertises |
| `SNIFFERS` | Space-separated `name=pattern` pairs; the pattern matches one `/dev/serial/by-id` name |
| `SNIFF_HOST` | ssh destination where the sniffers are attached; empty for this machine |
| `SNIFF_DIR` | Directory holding the `mai-sniff` binary there (default `.`) |
| `N` | Connections per `follow.sh` run (default 8) |

```sh
export CENTRAL=AA:AA:AA:AA:AA:AA PERIPHERAL=BB:BB:BB:BB:BB:BB
export SNIFF_HOST=user@sniffer-host SNIFF_DIR=/tmp/sniff-test
export SNIFFERS="ti=SLZB-07p10 efr=SLZB-07Mg24"
```

## Scripts

| Script | What it does |
|---|---|
| `follow.sh OUTDIR MODE [ARGS...]` | The peripheral advertises (`legacy`, `ext1m`, `ext2m` or `extcoded`); the central connects `N` times; each sniffer runs `mai-sniff capture ble ARGS...` meanwhile. Writes one pcapng and log per sniffer. |
| `summ.sh OUTDIR` | Per capture: connection requests to the peripheral, connections and data PDUs seen, terminations, MICs checked and valid. |
| `pair.sh` | Bonds the central with the peripheral (Secure Connections, Just Works). |
| `ltk.sh` | Prints the bond's LTK in the order `--ltk` takes. |
| `unpair.sh` | Removes the bond on both adapters. |

Only the bond between the two test adapters is touched; other bonds on the
same adapters are left alone.

## Examples

Legacy advertising, chased with `--target`:

```sh
./follow.sh out/legacy legacy --target "$PERIPHERAL" --follow-connections
./summ.sh out/legacy
```

Extended advertising with a Coded secondary channel. The primary channels
move to Coded too, so the sniffers must listen on Coded:

```sh
N=6 ./follow.sh out/coded extcoded --phy coded --follow-connections
```

LTK decryption. Once bonded, every connection is encrypted:

```sh
./pair.sh
./follow.sh out/ltk legacy --target "$PERIPHERAL" --follow-connections --ltk "$(./ltk.sh)"
./summ.sh out/ltk
./unpair.sh
```

A sniffer decrypts a connection only if it received the `LL_ENC_RSP`.
Connections where it missed that PDU show 0 MICs checked.

## Caveats

- Some peripherals put a bogus AuxPtr, 60 ms to seconds ahead, in the
  first `ADV_EXT_IND` after advertising is enabled. A sniffer that follows it
  is deaf until the window, and so misses connections. This is the
  peripheral's fault, not the sniffer's.
- A peripheral may terminate the first encrypted connection after pairing
  right after `LL_ENC_REQ`; BlueZ's retry then succeeds.
- A bond left on only one side makes the next pairing fail with status 0x05:
  run `unpair.sh` first.
