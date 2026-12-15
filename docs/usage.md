# Usage

- [Choosing the dongle](#choosing-the-dongle)
- [Bluetooth LE](#bluetooth-le): advertising, one advertiser, connections
- [IEEE 802.15.4](#ieee-802154)
- [Output](#output)
- [Filters](#filters)
- [Keys](#keys)
- [Antenna](#antenna)
- [Wireshark](#wireshark)

`mai-sniff help <command>` describes every option.

## Choosing the dongle

With one supported dongle attached, `mai-sniff` finds it under
`/dev/serial/by-id`. With several, pick one:

```sh
mai-sniff info --board slzb-07p10    # the only one of its kind
mai-sniff info --port /dev/ttyUSB1
```

If the port has no `/dev/serial/by-id` name that tells what it is, give both.
Board names are in the README's
[hardware table](../README.md#supported-hardware).

Opening the SLZB-07p10's port restarts its firmware.

## Bluetooth LE

### Advertising

By default the dongle hops over the primary advertising channels 37, 38 and 39,
and follows extended advertising to its secondary channel packets.

```sh
mai-sniff capture ble                         # 100 ms on each channel
mai-sniff capture ble --dwell 300             # 300 ms on each channel
mai-sniff capture ble --channel 38            # stay on one channel
mai-sniff capture ble --channel 37 --no-aux   # and don't follow extended advertising
mai-sniff capture ble --phy coded             # advertising on the Coded PHY (S2 and S8)
```

Devices advertise on the primary channels with either the 1M or the Coded PHY,
and the dongle listens for one of them at a time.

### One advertiser

`--target` follows one device through its advertising events instead of hopping.
This catches far more of its packets and connection requests.

```sh
mai-sniff capture ble --target 00:00:5e:00:53:01
mai-sniff capture ble --irk <32 hex digits>    # a device using private addresses
```

`--irk` takes the device's Identity Resolving Key; see [Keys](#keys).

Most of a legacy advertiser's scan responses are missed, since the dongle has
moved on to the next channel. Packets of devices that visit the channels in
random order are also partly missed.

`--target` chooses what to listen for. To choose what to keep while hopping, use
the [`--address` filter](#filters).

### Connections

`--follow-connections` follows a connection from its `CONNECT_IND` or
`AUX_CONNECT_REQ` to its end, so the capture must be running when the devices
connect. Add `--target` with the peripheral's address for the best chance of
hearing the request.

```sh
mai-sniff capture ble --target 00:00:5e:00:53:01 --follow-connections
```

The dongle follows one connection at a time, and resumes capturing advertising
when it ends.

To decrypt the connection, add its Long Term Key:

```sh
mai-sniff capture ble --target 00:00:5e:00:53:01 --follow-connections --ltk <32 hex digits>
```

Decryption begins when the connection next starts encryption, so the capture
must include that. Without the key:

- The connection is lost when its channel map, timing or PHY changes after
  encryption has started, because the dongle can't read the change.
- The terminal output marks packets as encrypted, but Wireshark decodes them as
  if they were plaintext.

## IEEE 802.15.4

```sh
mai-sniff scan                                 # signal strength on channels 11 to 26
mai-sniff capture 802154 --channel 15
```

`scan` shows the strongest signal on each channel, which helps to find busy
ones. It measures Wi-Fi and other signals too, not only 802.15.4. `--sweeps`
makes it run longer, to catch networks with little traffic.

A capture stays on its channel and shows every frame there, whatever its
address. The dongle acknowledges nothing. Wireshark can decrypt Zigbee and
Thread traffic if you give it the network key.

## Output

`capture` prints a line per packet. `-w` also writes the packets to a pcapng
file, and `-q` turns the printing off.

```sh
mai-sniff capture ble -q -w ble.pcapng
mai-sniff capture ble -w - | wireshark -k -i -
```

```
    1.204518 ch38  -70 dBm  CONNECT_IND     00:00:5e:00:53:01  connected by 40:00:5e:00:53:a0r aa 0x12345678 interval 30000us
    1.236240 ch5   -70 dBm  C>P sn0 nesn0  LL_VERSION_IND
    1.236690 ch5   -59 dBm  P>C sn0 nesn1  empty
```

The columns are the seconds since the first packet, channel, signal strength and
a summary. `2M`, `S2` or `S8` after the signal strength is the PHY, if not 1M.
`r` after an address means that it is random. `C>P` is from the central to the
peripheral, `P>C` the other way.

The last line counts packets received with good and bad CRCs, dropped because
the dongle could not send them fast enough, and left out by filters. The dongle
reports these counts once a second, so they can be slightly behind the number of
packets shown.

## Filters

The dongle filters packets before sending them over its serial link. The pcapng
file's interface description records the filters used.

| Option | Keeps |
|---|---|
| `--min-rssi <dBm>` | packets at least this strong |
| `--bad-crc` | also packets with a bad CRC (FCS for 802.15.4), which are otherwise left out |
| `--address <address or IRK>` | BLE advertising channel packets with this address in any address field; repeatable, up to 8 |
| `--types <types>` | BLE advertising channel packets of these types, comma separated |

```sh
mai-sniff capture ble --min-rssi -60
mai-sniff capture ble --address 00:00:5e:00:53:01 --address 00:00:5e:00:53:02
mai-sniff capture ble --types ADV_IND,CONNECT_IND
```

The types are `ADV_IND`, `ADV_DIRECT_IND`, `ADV_NONCONN_IND`, `ADV_SCAN_IND`,
`SCAN_REQ`, `SCAN_RSP`, `CONNECT_IND` and `ADV_EXT_IND`, and on secondary
channels `AUX_ADV_IND`, `AUX_CHAIN_IND`, `AUX_SCAN_REQ`, `AUX_SCAN_RSP`,
`AUX_CONNECT_REQ` and `AUX_CONNECT_RSP`.

With `--follow-connections`, only connections whose request passes the filters
are followed. A followed connection's own packets are then all kept, except
those with a bad CRC.

Extended advertising packets often carry no address. `--address` recognises
them by the advertising data they belong to, once it has seen a packet with the
address. The first `ADV_EXT_IND` after the data changes is therefore left out.

## Keys

| Key | Option | Use |
|---|---|---|
| Identity Resolving Key (IRK) | `--irk`, `--address` | recognise a device that uses resolvable private addresses |
| Long Term Key (LTK) | `--ltk` | decrypt a connection |

Both are 32 hex digits, most significant octet first, as the Bluetooth
specification writes them.

### Keys of devices paired with a Linux computer

BlueZ keeps them in `/var/lib/bluetooth/<adapter>/<device>/info`, readable by
root:

| Section | Key |
|---|---|
| `[IdentityResolvingKey]` | the device's IRK, if it uses private addresses |
| `[PeripheralLongTermKey]` (or `[SlaveLongTermKey]`) | the LTK after LE Secure Connections pairing, or after legacy pairing when the computer is the peripheral |
| `[LongTermKey]` | the LTK after legacy pairing when the computer is the central |

BlueZ writes keys least significant octet first, so the octets must be reversed.
Set `section` to the one you need:

```sh
section=IdentityResolvingKey
key=$(sudo sed -n "/^\[$section\]/,/^Key=/s/^Key=//p" \
    "/var/lib/bluetooth/<adapter>/<device>/info" | fold -w2 | tac | tr -d '\n')
mai-sniff capture ble --irk "$key"
```

The computer's own IRK, used when BlueZ's `Privacy` setting is on, is in
`/var/lib/bluetooth/<adapter>/identity`, also least significant octet first.

Keys of two devices paired with each other have to come from one of them.

## Antenna

The XIAO MG24 can switch between its onboard ceramic antenna, the default, and
its U.FL socket, which needs an antenna attached. `capture` and `scan` take the
choice, which holds for that one command:

```sh
mai-sniff capture ble --antenna external
```

The other boards have no switch and refuse the option.

## Wireshark

Link `mai-sniff` into Wireshark's personal extcap directory to start captures
from Wireshark:

```sh
mkdir -p ~/.local/lib/wireshark/extcap
ln -s ~/.local/bin/mai-sniff ~/.local/lib/wireshark/extcap/
```

If your version uses another directory, it is listed as *Personal Extcap path*
under *Help → About Wireshark → Folders*.

After a restart, or *Capture → Refresh Interfaces*, each dongle appears as two
interfaces, named after the board and the start of its USB serial number:

- `zbdongle-p-01234567-ble`
- `zbdongle-p-01234567-802154`

Their capture options offer the channel and the other settings of the command
line, with the filters on a *Filters* tab.

### tshark on Ubuntu

Ubuntu confines `tshark` with AppArmor, which keeps it from running extcaps in
your home directory. Wireshark itself is not affected. To allow `mai-sniff`, add
to `/etc/apparmor.d/local/tshark`:

```
owner @{HOME}/.local/lib/wireshark/extcap/{,*} r,
owner @{HOME}/.local/bin/mai-sniff mrix,
/dev/serial/by-id/ r,
/dev/ttyUSB[0-9]* rwk,
/dev/ttyACM[0-9]* rwk,
owner @{HOME}/.config/wireshark/{,**} r,
```

and reload the profile:

```sh
sudo apparmor_parser -r /etc/apparmor.d/tshark
```

The second rule must name the file that the link in the extcap directory points
to. The last one lets `tshark` read your Wireshark settings, such as Zigbee
keys.
