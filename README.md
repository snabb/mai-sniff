# mai-sniff

Bluetooth LE and IEEE 802.15.4 (Zigbee, Thread) sniffer for inexpensive USB
dongles. It consists of firmware for the dongle and a Linux command line tool
that prints packets, writes pcapng files and works as a Wireshark capture
interface.

- **Bluetooth LE advertising**, legacy and extended, on the 1M and Coded
  PHYs, with secondary channel packets on any PHY.
- **Bluetooth LE connections**, followed from the connection request to the
  end, and decrypted if you have the Long Term Key.
- **IEEE 802.15.4** on one channel, and a signal strength scan of all 16
  channels.
- **Filters** on the dongle by signal strength, address and packet type.
- **Flashing over USB**, without a separate debug probe.

## Supported hardware

| Board | Chip | `--board` name | Flashed through |
|---|---|---|---|
| SONOFF ZBDongle-P | TI CC2652P | `zbdongle-p` | ROM bootloader |
| SMLIGHT SLZB-07p10 | TI CC2674P10 | `slzb-07p10` | ROM bootloader |
| SMLIGHT SLZB-07Mg24 | Silicon Labs EFR32MG24 | `slzb-07mg24` | Gecko Bootloader |
| Seeed Studio XIAO MG24, XIAO MG24 Sense | Silicon Labs EFR32MG24 | `xiao-mg24` | onboard debug probe, with [probe-rs](https://probe.rs) |

The host tool runs on Linux, with prebuilt binaries for x86_64 and aarch64.

## Quick start

### 1. Install the host tool

Download the host tool for your computer and the firmware for your board from
[Releases](https://github.com/snabb/mai-sniff/releases), then:

```sh
tar -xzf mai-sniff-v*-x86_64-unknown-linux-musl.tar.gz    # or aarch64
install -Dm755 mai-sniff-v*-linux-musl/mai-sniff ~/.local/bin/mai-sniff
tar -xzf mai-sniff-firmware-*.tar.gz
```

`~/.local/bin` must be on your `PATH`. To use the dongle's serial port without
root, join the group that owns it, usually `dialout`, and log in again:

```sh
sudo usermod -aG dialout "$USER"
```

To build from source instead, see [Development](docs/development.md).

### 2. Flash the dongle

Flashing replaces the firmware on the dongle, such as a Zigbee coordinator's.
Plug the dongle in, change to the unpacked firmware directory and run the
commands for your board:

**ZBDongle-P and SLZB-07p10**

```sh
mai-sniff backup ~/old-firmware.hex         # to be able to go back
mai-sniff flash mai-sniff-zbdongle-p.hex    # or mai-sniff-slzb-07p10.hex
```

**SLZB-07Mg24**, which first needs [a udev rule](docs/flashing.md#smlight-slzb-07mg24)

```sh
mai-sniff flash mai-sniff-slzb-07mg24.gbl
```

**XIAO MG24**, which needs probe-rs: this stops with a message giving the
`probe-rs` command to run

```sh
mai-sniff flash mai-sniff-xiao-mg24.elf
```

Then check that the firmware answers:

```sh
mai-sniff info
```

[Flashing](docs/flashing.md) has the details for each board and how to restore
the old firmware.

### 3. Capture

```sh
mai-sniff capture ble
```

```
    0.000000 ch37  -58 dBm  ADV_IND         00:00:5e:00:53:01  "Sensor" mfr 0x0499
    0.000412 ch37  -71 dBm  SCAN_REQ        00:00:5e:00:53:01  scanned by 40:00:5e:00:53:a0r
```

Ctrl-C stops the capture. An `r` after an address marks it as random.

## Examples

```sh
# Bluetooth LE
mai-sniff capture ble -w ble.pcapng                  # print and save packets
mai-sniff capture ble -w - | wireshark -k -i -       # watch live in Wireshark
mai-sniff capture ble --min-rssi -60                 # only nearby devices
mai-sniff capture ble --target 00:00:5e:00:53:01 --follow-connections
                                                     # one device and its connections
# IEEE 802.15.4
mai-sniff scan                                       # find busy channels
mai-sniff capture 802154 --channel 15 -w wpan.pcapng
```

`mai-sniff help capture ble` describes every option. To start captures from
Wireshark itself, [install mai-sniff as an extcap](docs/usage.md#wireshark).

## Limitations

- The dongle listens on one channel at a time. While it follows a connection,
  it misses most advertising.
- It only receives. It sends no scan requests, so it sees scan responses only
  when another device asks for them.
- An encrypted connection can be followed without its key only until its first
  channel map, timing or PHY change.
- If the two directions of a connection use different PHYs, only the central's
  packets are received.

## Documentation

- [Flashing](docs/flashing.md): each board's requirements, backup and restore
- [Usage](docs/usage.md): capture modes, filters, keys and Wireshark
- [Troubleshooting](docs/troubleshooting.md)
- [Development](docs/development.md): building, code layout and adding a board

## Sources

The protocol handling is written from the Bluetooth Core Specification 6.3 and
IEEE 802.15.4. The radio and bootloader handling is written from:

- TI's CC13x2/CC26x2 and CC13x4/CC26x4 Technical Reference Manuals (SWCU185,
  SWCU194) and SimpleLink SDK
- Silicon Labs' EFR32xG24 Reference Manual, Gecko Bootloader user guide (UG489)
  and Simplicity SDK
- Seeed Studio's XIAO MG24 schematic

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. The binaries include third-party
code under other licences; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

mai-sniff is not affiliated with or endorsed by Texas Instruments, Silicon
Labs, SONOFF (ITEAD), SMLIGHT or Seeed Studio.
