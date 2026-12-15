// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};

/// Bumped on any incompatible change to the messages below.
pub const PROTO_VERSION: u16 = 12;

/// Host to device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostMessage {
    /// Ask for [`DeviceMessage::Hello`].
    GetHello,
    /// Receive BLE packets until [`HostMessage::Stop`], replacing any running
    /// capture.
    StartBle(BleRx),
    /// Stop receiving.
    Stop,
    /// Receive IEEE 802.15.4 frames until [`HostMessage::Stop`], replacing
    /// any running capture.
    StartIeee802154(Ieee802154Rx),
    /// Stop any capture, measure the strongest signal on an IEEE 802.15.4
    /// channel and answer with [`DeviceMessage::Energy`].
    EnergyScan(EnergyScan),
}

/// An antenna, on boards with a switch between two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Antenna {
    /// Part of the board: a ceramic chip, a PCB trace or a soldered wire.
    Onboard,
    /// On the board's antenna connector.
    External,
}

/// An energy-detect measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnergyScan {
    /// Channel, 11 to 26.
    pub channel: u8,
    /// How long to listen, at most [`EnergyScan::MAX_DURATION_US`].
    pub duration_us: u32,
    /// Antenna; `None` is the onboard one. Ignored on boards without a switch.
    pub antenna: Option<Antenna>,
}

impl EnergyScan {
    /// The device does nothing else meanwhile, so this is capped.
    pub const MAX_DURATION_US: u32 = 1_000_000;
}

/// What to receive in an IEEE 802.15.4 capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ieee802154Rx {
    /// 2.4 GHz O-QPSK channel, 11 to 26.
    pub channel: u8,
    /// Keep frames with a bad FCS too.
    pub bad_fcs: bool,
    /// Leave out frames weaker than this, in dBm; `i8::MIN` keeps all.
    pub min_rssi_dbm: i8,
    /// Antenna; `None` is the onboard one. Ignored on boards without a switch.
    pub antenna: Option<Antenna>,
}

impl Ieee802154Rx {
    /// Valid channels.
    pub const CHANNELS: core::ops::RangeInclusive<u8> = 11..=26;

    /// Frames with a good FCS on `channel`.
    pub const fn new(channel: u8) -> Self {
        Self {
            channel,
            bad_fcs: false,
            min_rssi_dbm: i8::MIN,
            antenna: None,
        }
    }
}

/// What to receive in a BLE capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleRx {
    /// Link Layer channel index, 0 to 39 (37 to 39 are the primary
    /// advertising channels).
    pub channel: u8,
    /// PHY to listen on.
    pub phy: BlePhy,
    /// Access address to sync on.
    pub access_address: u32,
    /// CRC initial value, 24 bits.
    pub crc_init: u32,
    /// Follow AuxPtr fields to the secondary channel packets of extended
    /// advertising, then come back.
    pub follow_aux: bool,
    /// Follow the first connection set up by a kept `CONNECT_IND` or
    /// `AUX_CONNECT_REQ`, until it ends, then come back.
    pub follow_connections: bool,
    /// Hop over the primary advertising channels 37, 38 and 39 from
    /// `channel`, this many milliseconds on each; 0 stays on `channel`.
    /// Hopping waits while AuxPtr or a connection is being followed.
    pub hop_dwell_ms: u16,
    /// Follow this advertiser from channel to channel through each of its
    /// advertising events, from 37 up, rather than hopping; and only its
    /// connections.
    pub target: Option<BleTarget>,
    /// Decrypt followed connections with this Long Term Key, most
    /// significant octet first.
    pub ltk: Option<[u8; 16]>,
    /// Keep packets with a bad CRC too.
    pub bad_crc: bool,
    /// Leave out packets weaker than this, in dBm, except those of a
    /// followed connection; `i8::MIN` keeps all.
    pub min_rssi_dbm: i8,
    /// Keep only advertising channel PDUs that carry one of these in an
    /// address field (AdvA, TargetA, ScanA, InitA), or extended advertising
    /// PDUs without one that share an ADI with such a PDU; none keeps all.
    pub addresses: [Option<BleTarget>; BleRx::MAX_ADDRESSES],
    /// Advertising channel PDU kinds to keep, bit n for the nth
    /// `sniff_ble::AdvKind`.
    pub adv_kinds: u16,
    /// Antenna; `None` is the onboard one. Ignored on boards without a switch.
    pub antenna: Option<Antenna>,
}

impl BleRx {
    /// Access address of advertising channel packets.
    pub const ADVERTISING_ACCESS_ADDRESS: u32 = 0x8e89_bed6;
    /// CRC initial value of advertising channel packets.
    pub const ADVERTISING_CRC_INIT: u32 = 0x55_5555;
    /// The most [`BleRx::addresses`].
    pub const MAX_ADDRESSES: usize = 8;

    /// Primary advertising channel `channel` on `phy`.
    pub const fn advertising(channel: u8, phy: BlePhy) -> Self {
        Self {
            channel,
            phy,
            access_address: Self::ADVERTISING_ACCESS_ADDRESS,
            crc_init: Self::ADVERTISING_CRC_INIT,
            follow_aux: true,
            follow_connections: true,
            hop_dwell_ms: 0,
            target: None,
            ltk: None,
            bad_crc: false,
            min_rssi_dbm: i8::MIN,
            addresses: [None; Self::MAX_ADDRESSES],
            adv_kinds: u16::MAX,
            antenna: None,
        }
    }
}

/// An advertiser to follow or keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BleTarget {
    /// Its address, least significant octet first.
    Address([u8; 6]),
    /// The IRK its resolvable private addresses are made with, most
    /// significant octet first.
    Irk([u8; 16]),
}

/// A BLE PHY to listen on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlePhy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded; the receiver detects S=2 or S=8 per packet.
    LeCoded,
}

/// The PHY a packet arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BleRxPhy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded, S=8 (coding indicator 0).
    LeCodedS8,
    /// LE Coded, S=2 (coding indicator 1).
    LeCodedS2,
}

/// Who sent a data channel packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BleDirection {
    /// Not a connection packet, or the event's first packet was missed.
    Unknown,
    /// Central to peripheral.
    CentralToPeripheral,
    /// Peripheral to central.
    PeripheralToCentral,
}

/// Device to host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceMessage<'a> {
    /// Firmware identity, sent at boot and on [`HostMessage::GetHello`].
    #[serde(borrow)]
    Hello(Hello<'a>),
    /// A received BLE packet.
    #[serde(borrow)]
    BlePacket(BlePacket<'a>),
    /// Capture counters, sent about once a second while capturing.
    Stats(Stats),
    /// A received IEEE 802.15.4 frame.
    #[serde(borrow)]
    Ieee802154Packet(Ieee802154Packet<'a>),
    /// Answer to [`HostMessage::EnergyScan`].
    Energy(Energy),
}

/// Result of an [`EnergyScan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Energy {
    /// Channel measured.
    pub channel: u8,
    /// Strongest signal seen, in dBm; `None` if the scan was refused (bad
    /// channel or duration, or a radio error).
    pub max_rssi_dbm: Option<i8>,
}

/// Firmware identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello<'a> {
    /// The sender's [`PROTO_VERSION`].
    pub proto_version: u16,
    /// Firmware crate version.
    pub firmware_version: &'a str,
    /// Board name, e.g. `zbdongle-p`.
    pub board: &'a str,
    /// Chip name, e.g. `CC2652P`.
    pub chip: &'a str,
}

/// A received BLE packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlePacket<'a> {
    /// Start of the packet in nanoseconds on the device's clock, which starts
    /// at an arbitrary point. Resolution is the radio timer's: 250 ns on TI,
    /// 1 µs on Silicon Labs.
    pub timestamp_ns: u64,
    /// Link Layer channel index.
    pub channel: u8,
    /// PHY the packet arrived on.
    pub phy: BleRxPhy,
    /// Signal strength in dBm.
    pub rssi_dbm: i8,
    /// Whether the CRC matched.
    pub crc_ok: bool,
    /// Access address the receiver synced on.
    pub access_address: u32,
    /// Sender, for a packet of a followed connection.
    pub direction: BleDirection,
    /// What the payload of a data channel PDU was.
    pub crypt: BleCrypt,
    /// PDU (2-byte header and payload) followed by the 3 received CRC bytes,
    /// de-whitened, in air order. A decrypted PDU holds the plaintext, its
    /// Length without the MIC; the CRC is the received one.
    pub pdu_and_crc: &'a [u8],
}

/// What the payload of a data channel PDU was on air.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BleCrypt {
    /// In the clear, or not known to be encrypted.
    Plain,
    /// Encrypted and left so.
    Encrypted,
    /// Encrypted, and decrypted with a valid MIC.
    Decrypted,
}

/// A received IEEE 802.15.4 frame. The receiver does no address filtering
/// and sends no acknowledgements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ieee802154Packet<'a> {
    /// Start of the frame (preamble) in nanoseconds on the device's clock,
    /// as for [`BlePacket::timestamp_ns`].
    pub timestamp_ns: u64,
    /// Channel.
    pub channel: u8,
    /// Signal strength in dBm.
    pub rssi_dbm: i8,
    /// Whether the FCS matched.
    pub fcs_ok: bool,
    /// Link quality, 0 to 63; higher is cleaner. The receiver's correlation
    /// over the frame on TI, RAIL's LQI divided by 4 on Silicon Labs.
    pub correlation: u8,
    /// PSDU: MAC header, payload and the 2-byte FCS.
    pub psdu: &'a [u8],
}

/// Capture counters since the last start command.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Packets received with a good CRC.
    pub crc_ok: u32,
    /// Packets received with a bad CRC.
    pub crc_bad: u32,
    /// Packets lost because the receive queue was full.
    pub dropped: u32,
    /// Packets received but left out by the capture's filters.
    pub filtered: u32,
}

/// Encoding or decoding failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecError;

/// Encode `message` into `buf`, returning the used prefix.
pub fn encode<'b, T: Serialize>(
    message: &T,
    buf: &'b mut [u8],
) -> Result<&'b mut [u8], CodecError> {
    postcard::to_slice(message, buf).map_err(|_| CodecError)
}

/// Decode one message occupying all of `bytes`.
pub fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, CodecError> {
    postcard::from_bytes(bytes).map_err(|_| CodecError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_round_trips() {
        let hello = DeviceMessage::Hello(Hello {
            proto_version: PROTO_VERSION,
            firmware_version: "0.1.0",
            board: "zbdongle-p",
            chip: "CC2652P",
        });
        let mut buf = [0u8; 64];
        let bytes = encode(&hello, &mut buf).unwrap();
        assert_eq!(decode::<DeviceMessage>(bytes).unwrap(), hello);
    }

    #[test]
    fn ble_packet_round_trips() {
        let pdu = [0x40, 0x06, 1, 2, 3, 4, 5, 6, 0xaa, 0xbb, 0xcc];
        let packet = DeviceMessage::BlePacket(BlePacket {
            timestamp_ns: 123_456_789_250,
            channel: 37,
            phy: BleRxPhy::LeCodedS2,
            rssi_dbm: -87,
            crc_ok: true,
            access_address: BleRx::ADVERTISING_ACCESS_ADDRESS,
            direction: BleDirection::Unknown,
            crypt: BleCrypt::Plain,
            pdu_and_crc: &pdu,
        });
        let mut buf = [0u8; 64];
        let bytes = encode(&packet, &mut buf).unwrap();
        assert_eq!(decode::<DeviceMessage>(bytes).unwrap(), packet);
    }

    #[test]
    fn largest_ble_packet_fits() {
        let pdu = [0xffu8; 2 + 255 + 3];
        let packet = DeviceMessage::BlePacket(BlePacket {
            timestamp_ns: u64::MAX,
            channel: 39,
            phy: BleRxPhy::Le2M,
            rssi_dbm: i8::MIN,
            crc_ok: false,
            access_address: u32::MAX,
            direction: BleDirection::PeripheralToCentral,
            crypt: BleCrypt::Plain,
            pdu_and_crc: &pdu,
        });
        let mut buf = [0u8; crate::MAX_MESSAGE_LEN];
        assert!(encode(&packet, &mut buf).is_ok());
    }

    #[test]
    fn largest_start_ble_round_trips() {
        let message = HostMessage::StartBle(BleRx {
            hop_dwell_ms: u16::MAX,
            target: Some(BleTarget::Irk([0xff; 16])),
            ltk: Some([0xff; 16]),
            bad_crc: true,
            min_rssi_dbm: -70,
            addresses: [Some(BleTarget::Irk([0xff; 16])); BleRx::MAX_ADDRESSES],
            adv_kinds: 0x2a,
            antenna: Some(Antenna::External),
            ..BleRx::advertising(39, BlePhy::LeCoded)
        });
        let mut buf = [0u8; crate::MAX_MESSAGE_LEN];
        let bytes = encode(&message, &mut buf).unwrap();
        assert_eq!(decode::<HostMessage>(bytes).unwrap(), message);
    }

    #[test]
    fn largest_ieee802154_packet_fits() {
        let psdu = [0xffu8; 127];
        let packet = DeviceMessage::Ieee802154Packet(Ieee802154Packet {
            timestamp_ns: u64::MAX,
            channel: 26,
            rssi_dbm: i8::MIN,
            fcs_ok: false,
            correlation: 63,
            psdu: &psdu,
        });
        let mut buf = [0u8; crate::MAX_MESSAGE_LEN];
        let bytes = encode(&packet, &mut buf).unwrap();
        assert_eq!(decode::<DeviceMessage>(bytes).unwrap(), packet);
    }

    #[test]
    fn trailing_bytes_still_decode_the_message() {
        // postcard ignores trailing input; framing delimits messages instead.
        let mut buf = [0u8; 8];
        let len = encode(&HostMessage::GetHello, &mut buf).unwrap().len();
        assert_eq!(
            decode::<HostMessage>(&buf[..len]).unwrap(),
            HostMessage::GetHello
        );
    }
}
