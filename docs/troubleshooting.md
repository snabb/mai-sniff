# Troubleshooting

## Finding and opening the dongle

**`no supported dongle found under /dev/serial/by-id`**: check that
`ls /dev/serial/by-id` lists the dongle. If its name there differs from what
`mai-sniff` expects, give both `--port` and `--board`.

**`several dongles found`**: [pick one](usage.md#choosing-the-dongle) with
`--board` or `--port`.

**`give the … dongle's --port`**: `--board` matches no attached dongle, or more than
one.

**`Permission denied` on the serial port**: your user is not in the port's
group, usually `dialout`, or you have not logged in again since joining it.

**The port is busy or locked**: another program is using the dongle, such as
Zigbee2MQTT, Home Assistant or another capture. Stop it first.

**`no answer from the firmware`**: the dongle runs other firmware. Flash
mai-sniff, or if you already have, try `mai-sniff reset` or replug the dongle.

**`the firmware speaks protocol version …`**: the host tool and the firmware are
from different versions. [Flash](flashing.md) the firmware that came with the
host tool.

## Flashing

**`starting the ROM bootloader on …; is the backdoor enabled in the flashed
CCFG?`** (ZBDongle-P, SLZB-07p10): the chip did not enter its bootloader. Replug
the dongle and try again. If `mai-sniff chip` keeps failing the same way, the
firmware on the dongle has probably disabled the bootloader, and the chip can be
reached only through cJTAG.

**Errors during `backup` or `flash`** (ZBDongle-P, SLZB-07p10): try a lower line
rate, such as `--bsl-baud 115200`. The default is 500000. After a failed
`flash`, the dongle stays in its bootloader: run `flash` again.

**`refusing to flash this image`**: the image would disable the bootloader or
not boot. Check that it is for your board.

**`driving the CP210x GPIO lines on …`** (SLZB-07Mg24): your user cannot access
the GPIO lines. Add [the udev rule](flashing.md#smlight-slzb-07mg24).

**`… fall outside the application space`** (SLZB-07Mg24): the image is for
another board, or includes a bootloader. Use an application-only image.

## Capturing

**Few or no 802.15.4 packets**: check the channel. `mai-sniff scan` shows where
there are signals, but Wi-Fi is among them.

**A BLE device is missing**: it may advertise on the Coded PHY; try
`--phy coded`. A connected device usually stops advertising.

**Connections are missed**: while hopping, the dongle is often on another
channel when the connection request is sent. Use `--target` with the
peripheral's address.

**`--ltk` decrypts nothing**: the capture must include the start of encryption,
so start it before the devices connect. Check that the key is
[most significant octet first](usage.md#keys) and from the current pairing. Pairing
again changes the key.

**Wireshark shows nonsense in a connection**: the connection is encrypted.
Wireshark decodes the packets as plaintext unless `--ltk` is given.

**Many packets `dropped` in the last line**: there is more traffic than the
serial link carries. Use [filters](usage.md#filters) to reduce it.

## Wireshark

**No mai-sniff interfaces**: run the link by hand. It should list the dongles:

```sh
~/.local/lib/wireshark/extcap/mai-sniff --extcap-interfaces
```

If it does, choose *Capture → Refresh Interfaces*. If only `tshark` lacks the
interfaces, see [tshark on Ubuntu](usage.md#tshark-on-ubuntu).

**A capture fails or stays empty**: start Wireshark with a log file for
`mai-sniff` and look there for the firmware version, settings and packet counts:

```sh
MAI_SNIFF_EXTCAP_LOG=/tmp/mai-sniff.log wireshark
```
