# mai-ccsniff

Bluetooth LE and IEEE 802.15.4 sniffer for TI CC26xx USB dongles, in Rust:
firmware for the dongle and a host tool that captures to the terminal, a
pcapng file or Wireshark.

Status: early. Supports the SONOFF ZBDongle-P and the SMLIGHT SLZB-07p10.

## Features

- Bluetooth LE advertising on 1M, 2M or Coded PHY, hopping over the primary
  advertising channels 37, 38 and 39 or staying on one, and following
  extended advertising to its secondary channel packets.
- Following one advertiser through its advertising events, by its address
  or by its Identity Resolving Key (IRK).
- Following a connection from its `CONNECT_IND` or `AUX_CONNECT_REQ` to its
  end, through channel map, connection parameter and PHY updates, and
  decrypting it given its Long Term Key (LTK).
- IEEE 802.15.4 (Zigbee, Thread) on one channel, without acknowledging
  anything, and an energy scan of channels 11 to 26.
- Filtering on the dongle by CRC, signal strength, address and PDU type.
- Flashing and backup over USB through the chip's ROM bootloader, without a
  debug probe.

## Limitations

- The dongle has one radio, so it listens on one channel at a time. While it
  follows a connection, it misses most advertising.
- If the two directions of a connection use different PHYs, only the
  central's packets are received.
- Without the LTK, connection updates sent after encryption starts cannot be
  read, so the connection is lost at the first one. The terminal output
  marks encrypted PDUs, but Wireshark decodes them as if they were plaintext.
- Following a legacy advertiser misses most of its `SCAN_RSP`s, as the
  dongle has moved on to the next channel.

## Hardware

| Board | Chip | Status |
|---|---|---|
| SONOFF ZBDongle-P | CC2652P | supported |
| SMLIGHT SLZB-07p10 | CC2674P10 | supported |

## Installing

[Releases](https://github.com/snabb/mai-ccsniff/releases) have the host tool
for Linux (x86_64 and aarch64, statically linked) and the firmware. Put
`mai-ccsniff` on the `PATH`, for example in `~/.local/bin`. Opening the
dongle's serial port needs membership of its group, usually `dialout`.

Flashing replaces whatever firmware the dongle runs now, such as a Zigbee
coordinator or another sniffer. Save it first, so that it can be written back:

```sh
mai-ccsniff backup old.hex                # the whole flash
mai-ccsniff flash ccsniff-zbdongle-p.hex  # or ccsniff-slzb-07p10.hex
mai-ccsniff info                          # the firmware answers
mai-ccsniff flash old.hex                 # back to the old firmware
```

Flashing uses the chip's ROM bootloader, entered by toggling the USB serial
bridge's DTR and RTS lines. `flash` refuses an image whose CCFG would disable
the bootloader backdoor (DIO15, active low on both dongles), since that
would leave the dongle reachable only through cJTAG.

The dongle is found under `/dev/serial/by-id`. When several are attached,
pass `--board` (`zbdongle-p` or `slzb-07p10`) to pick the only one of that
kind, or `--port`; give `--board` with `--port` if the port has no
recognisable by-id name. Opening the SLZB-07p10's port restarts its firmware.

## Usage

```sh
mai-ccsniff capture ble                         # print packets, hopping 37/38/39
mai-ccsniff capture ble --dwell 300             # 300 ms on each channel
mai-ccsniff capture ble --channel 38            # stay on one channel
mai-ccsniff capture ble --channel 37 --no-aux   # without following extended advertising
mai-ccsniff capture ble --phy coded             # Coded primary advertising (S2 and S8)
mai-ccsniff capture ble --target 00:00:5e:00:53:01   # follow one advertiser
mai-ccsniff capture ble --irk <32 hex digits>   # one using private addresses
mai-ccsniff capture ble --follow-connections    # follow connections to their end
mai-ccsniff capture ble --follow-connections --ltk <32 hex digits>  # and decrypt them
mai-ccsniff capture ble -w adv.pcapng           # and save the packets
mai-ccsniff capture ble -w - | wireshark -k -i -
mai-ccsniff capture 802154 --channel 15 -w wpan.pcapng
mai-ccsniff scan                                # signal strength on 802.15.4 channels 11-26
mai-ccsniff info                                # ask the firmware to identify itself
mai-ccsniff chip                                # chip and boot configuration
```

`mai-ccsniff help <command>` describes each option.

Wireshark decrypts Zigbee and Thread traffic given the network key.

## Filters

The dongle filters packets before sending them, so that the serial link
carries only what is wanted:

- Packets with a bad CRC (FCS for 802.15.4) are left out unless `--bad-crc`
  is given.
- `--min-rssi <dBm>` leaves out weaker packets. For BLE it doesn't apply to a
  followed connection.
- `--address` (BLE, repeatable, up to 8) keeps only advertising channel
  packets carrying that address, or an address the given IRK resolves, in
  any address field: AdvA, TargetA, ScanA or InitA. Extended advertising PDUs
  without an address (`ADV_EXT_IND`, `AUX_CHAIN_IND`) are kept by the
  advertising set and data ID (ADI) of one with, so the first `ADV_EXT_IND`
  after the data changes is left out.
- `--types` (BLE) keeps only the given advertising channel PDU types, as
  `ADV_IND,SCAN_RSP,CONNECT_IND`; secondary channel ones are named `AUX_…`.

```sh
mai-ccsniff capture ble --min-rssi -60          # only nearby devices
mai-ccsniff capture ble --address 00:00:5e:00:53:01 --follow-connections  # one device's
mai-ccsniff capture ble --types ADV_IND,CONNECT_IND
```

With `--follow-connections`, only connections whose `CONNECT_IND` or
`AUX_CONNECT_REQ` passes the filters are followed, and all of a followed
connection's packets are kept. The pcapng interface description lists the
filters in effect, and the closing counters say how many packets were left
out.

802.15.4 capture has no address filtering, so it sees every frame on the
channel.

## Keys

`--irk` takes an Identity Resolving Key and follows the advertiser whose
resolvable private addresses it resolves. `--ltk` takes the Long Term Key
a connection is encrypted with, and decrypts the connections followed from
their next encryption start, so the capture must begin before it. Both are
most significant octet first, as the Core specification writes keys.
Decrypted PDUs reach Wireshark as plaintext, flagged as decrypted.

On Linux, BlueZ keeps the keys of each device paired with the computer in
`/var/lib/bluetooth/<adapter>/<device>/info`, readable by root:

| Section | Key |
|---|---|
| `[IdentityResolvingKey]` | the device's IRK, if it uses private addresses |
| `[PeripheralLongTermKey]` (also `[SlaveLongTermKey]`) | after LE Secure Connections pairing, the LTK, `EDiv` and `Rand` zero; after legacy pairing, the LTK when the computer is the peripheral |
| `[LongTermKey]` | after legacy pairing, the LTK when the computer is the central |

The computer's own IRK, used when BlueZ's `Privacy` setting is on, is in
`/var/lib/bluetooth/<adapter>/identity`, and the kernel shows it as the third
field of `/sys/kernel/debug/bluetooth/hci<N>/identity`.

BlueZ and the kernel write keys least significant octet first, so reverse the
octets:

```sh
key=$(sudo sed -n '/^\[IdentityResolvingKey\]/,/^Key=/s/^Key=//p' \
    /var/lib/bluetooth/<adapter>/<device>/info)
mai-ccsniff capture ble --irk "$(echo "$key" | fold -w2 | tac | tr -d '\n')"
```

Keys of devices paired with each other, rather than with the computer, have to
come from one of those devices.

## Wireshark

`mai-ccsniff` is also a Wireshark extcap. Link it into the personal extcap
directory and each dongle appears as two interfaces, BLE and 802.15.4, named
after the board and the start of its USB serial number
(`zbdongle-p-01234567-ble`, `zbdongle-p-01234567-802154`). The channel is in
their capture options and the filters are on a Filters tab.

```sh
mkdir -p ~/.local/lib/wireshark/extcap
ln -s ~/.local/bin/mai-ccsniff ~/.local/lib/wireshark/extcap/
```

Set `MAI_CCSNIFF_EXTCAP_LOG=/path/to/file` to collect diagnostics; Wireshark
treats anything on an extcap's stderr as an error.

Where `tshark` is confined by AppArmor (Ubuntu), its profile must allow
running the binary the link points to and listing `/dev/serial/by-id`. Add
to `/etc/apparmor.d/local/tshark`, then run
`sudo apparmor_parser -r /etc/apparmor.d/tshark`:

```
owner @{HOME}/.local/bin/mai-ccsniff mrix,
/dev/serial/by-id/ r,
```

## Building

The host tool:

```sh
cargo build --release -p mai-ccsniff    # target/release/mai-ccsniff
```

The firmware needs the
[SimpleLink CC13xx/CC26xx SDK](https://github.com/TexasInstruments/simplelink-lowpower-f2-sdk)
at tag `lpf2-8.33.00.16`, `arm-none-eabi-gcc` and libclang:

```sh
export SIMPLELINK_SDK_DIR=~/src/simplelink-lowpower-f2-sdk

# ZBDongle-P
rustup target add thumbv7em-none-eabihf
(cd firmware/targets/cc13x2-cc26x2 && cargo build --release)
mai-ccsniff flash target/thumbv7em-none-eabihf/release/ccsniff-zbdongle-p

# SLZB-07p10
rustup target add thumbv8m.main-none-eabihf
(cd firmware/targets/cc13x4-cc26x4 && cargo build --release)
mai-ccsniff flash target/thumbv8m.main-none-eabihf/release/ccsniff-slzb-07p10
```

`flash` takes ELF, Intel HEX or an image from `backup`. Each board's
SysConfig output is committed in its `boards/<board>/generated/` directory;
regenerate it with `tools/gen-board-config.sh` after editing the board's
`.syscfg` file.

## Sources

The protocol handling is written from the Bluetooth Core Specification 6.3
and IEEE 802.15.4, and the radio and bootloader handling from TI's
CC13x2/CC26x2 and CC13x4/CC26x4 Technical Reference Manuals (SWCU185, SWCU194)
and SimpleLink SDK.

mai-ccsniff is not affiliated with or endorsed by Texas Instruments, SONOFF
(ITEAD) or SMLIGHT.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

The firmware includes TI SimpleLink SDK code under the BSD-3-Clause licence,
and both binaries include Rust crates; their notices are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). After changing dependencies,
regenerate its crate section with `uv run tools/gen-notices.py`; CI fails
while it is stale.
