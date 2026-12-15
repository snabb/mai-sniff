# Flashing

`mai-sniff flash` writes the firmware over USB. It takes the files in the
firmware archive of a [release](https://github.com/snabb/mai-sniff/releases) or
[a firmware you built](development.md#firmware). Use the host tool and the
firmware from the same release: they refuse to work together if their protocol
versions differ.

If several dongles are attached, add `--board` or `--port`; see
[Choosing the dongle](usage.md#choosing-the-dongle).

| Board | Backup | Files `flash` takes |
|---|---|---|
| [ZBDongle-P, SLZB-07p10](#sonoff-zbdongle-p-and-smlight-slzb-07p10) | `mai-sniff backup` | `.hex`, ELF, or a backup |
| [SLZB-07Mg24](#smlight-slzb-07mg24) | not possible | `.gbl`, `.hex`, ELF |
| [XIAO MG24](#seeed-studio-xiao-mg24) | with probe-rs | `.elf`, `.hex`, with probe-rs |

## SONOFF ZBDongle-P and SMLIGHT SLZB-07p10

```sh
mai-sniff backup old-firmware.hex
mai-sniff flash mai-sniff-zbdongle-p.hex    # or mai-sniff-slzb-07p10.hex
mai-sniff info
```

The backup holds the whole flash, including settings such as a Zigbee
coordinator's network. Name it `.hex`: the SLZB-07p10 can't be backed up in
another format. To go back:

```sh
mai-sniff flash old-firmware.hex
```

**Don't unplug the dongle while flashing.** An interrupted flash can normally
be repeated, but losing power at the moment the chip's boot configuration
(CCFG) is erased can disable the USB bootloader.

`flash` refuses an image that would disable the bootloader, since the dongle
could then be reached only through cJTAG. `mai-sniff chip` shows the chip and
its current boot configuration without changing anything.

## SMLIGHT SLZB-07Mg24

Flashing drives two GPIO lines of the dongle's USB serial bridge, which many
systems let only root do. To give the `dialout` group access, create
`/etc/udev/rules.d/70-mai-sniff.rules`:

```
SUBSYSTEM=="gpio", ATTRS{idVendor}=="10c4", ATTRS{product}=="SMLIGHT SLZB-07Mg24", GROUP="dialout", MODE="0660"
```

and load it:

```sh
sudo udevadm control --reload && sudo udevadm trigger
```

Then flash:

```sh
mai-sniff flash mai-sniff-slzb-07mg24.gbl
mai-sniff info
```

This uses the Gecko Bootloader that SMLIGHT installed. `flash` never overwrites
the bootloader, so a failed flash can always be repeated.

The bootloader cannot read the flash, so there is no backup. To go back, flash
one of SMLIGHT's firmware images (GBL files) with `mai-sniff flash`, or use
SMLIGHT's [web flasher](https://smlight.tech/flasher/).

Capturing doesn't use the GPIO lines. Only `flash`, `chip` and `reset` do.

## Seeed Studio XIAO MG24

The board is flashed through its onboard debug probe with
[probe-rs](https://probe.rs). Install probe-rs and, for access without root,
its [udev rules](https://probe.rs/docs/getting-started/probe-setup/).

`mai-sniff` doesn't run probe-rs. For this board, its `backup`, `flash` and
`reset` commands stop with a message giving the `probe-rs` command to run, with
your board's USB serial number filled in so that no other attached probe is
used:

```sh
mai-sniff backup old-firmware.bin
mai-sniff flash mai-sniff-xiao-mg24.elf
mai-sniff reset
```

The printed commands look like this:

```sh
probe-rs read --chip EFR32MG24B220F1536IM48 --probe 2886:0062:<serial> b8 0x8000000 1572864 --format binary --output 'old-firmware.bin'
probe-rs download --chip EFR32MG24B220F1536IM48 --probe 2886:0062:<serial> 'mai-sniff-xiao-mg24.elf'
probe-rs reset --chip EFR32MG24B220F1536IM48 --probe 2886:0062:<serial>
```

Run them in that order, then check with `mai-sniff info`.

probe-rs erases only the flash pages it writes, which leaves the bootloader of
the Arduino core in place. Uploading an Arduino sketch replaces mai-sniff
again.
