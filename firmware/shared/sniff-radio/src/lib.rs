// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the mai-sniff firmware application needs from a board: a radio
//! that receives BLE and IEEE 802.15.4 packets ([`Radio`]) and a byte link
//! to the host ([`Link`]).

#![no_std]

/// PHY to listen on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlePhy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded; S=2 and S=8 are told apart per packet.
    LeCoded,
}

/// PHY a packet arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleRxPhy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded, S=8.
    LeCodedS8,
    /// LE Coded, S=2.
    LeCodedS2,
}

/// What to receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleConfig {
    /// Link Layer channel index, 0 to 39.
    pub channel: u8,
    /// PHY.
    pub phy: BlePhy,
    /// Access address.
    pub access_address: u32,
    /// CRC initial value, 24 bits.
    pub crc_init: u32,
    /// Listen on the primary advertising channels in turn, starting from
    /// `channel`, each until [`Radio::advance_ring`].
    pub ring: bool,
}

/// A one-off reception, such as for the packet an AuxPtr points to or a
/// connection event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleWindow {
    /// Link Layer channel index, 0 to 39.
    pub channel: u8,
    /// PHY.
    pub phy: BlePhy,
    /// Access address.
    pub access_address: u32,
    /// CRC initial value, 24 bits.
    pub crc_init: u32,
    /// Listen from here, on [`Radio::now_ns`]'s clock.
    pub start_ns: u64,
    /// Give up here unless a packet has synced.
    pub end_ns: u64,
}

/// A received BLE packet.
#[derive(Debug)]
pub struct BlePacket<'a> {
    /// Packet start, in nanoseconds on [`Radio::now_ns`]'s clock.
    pub timestamp_ns: u64,
    /// Link Layer channel index.
    pub channel: u8,
    /// PHY.
    pub phy: BleRxPhy,
    /// Signal strength in dBm.
    pub rssi_dbm: i8,
    /// Whether the CRC matched.
    pub crc_ok: bool,
    /// PDU header, payload and the 3 CRC bytes.
    pub pdu_and_crc: &'a [u8],
}

/// What to receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ieee802154Config {
    /// Channel, 11 to 26.
    pub channel: u8,
}

/// A received frame.
#[derive(Debug)]
pub struct Ieee802154Packet<'a> {
    /// Frame start, in nanoseconds on [`Radio::now_ns`]'s clock.
    pub timestamp_ns: u64,
    /// Channel.
    pub channel: u8,
    /// Signal strength in dBm.
    pub rssi_dbm: i8,
    /// Whether the FCS matched.
    pub fcs_ok: bool,
    /// Link quality, 0 to 63; higher is cleaner.
    pub correlation: u8,
    /// PSDU: MAC header, payload and the 2-byte FCS.
    pub psdu: &'a [u8],
}

/// What to receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Config {
    /// Bluetooth LE.
    Ble(BleConfig),
    /// IEEE 802.15.4 (2.4 GHz O-QPSK).
    Ieee802154(Ieee802154Config),
}

/// A received packet, borrowed from the radio's queue.
#[derive(Debug)]
pub enum Packet<'a> {
    /// Bluetooth LE.
    Ble(BlePacket<'a>),
    /// IEEE 802.15.4.
    Ieee802154(Ieee802154Packet<'a>),
}

/// Receive counters since [`Radio::start`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Packets with a good CRC.
    pub crc_ok: u32,
    /// Packets with a bad CRC.
    pub crc_bad: u32,
    /// Packets lost to a full queue.
    pub dropped: u32,
}

/// A packet receiver, polled from the main loop.
pub trait Radio {
    /// Windows [`Radio::listen_ble`] may queue at once.
    const MAX_WINDOWS: usize;

    /// Now, in nanoseconds since an arbitrary point. Call at least every few
    /// minutes so that timestamps extend correctly.
    fn now_ns(&mut self) -> u64;

    /// Start receiving with `config`, replacing any running reception.
    fn start(&mut self, config: &Config);

    /// Stop receiving. Queued packets are discarded.
    fn stop(&mut self);

    /// Queue `window` after any windows already queued. BLE's continuous
    /// reception pauses meanwhile and resumes once the last one ends.
    /// Packets keep arriving in order through [`Radio::next_packet`].
    /// Returns `false`, changing nothing, unless BLE is being received,
    /// fewer than [`Radio::MAX_WINDOWS`] windows are queued and `window` has
    /// not ended.
    fn listen_ble(&mut self, window: &BleWindow) -> bool;

    /// Move BLE's continuous reception to `channel`, keeping the packets
    /// already received. Returns `false`, changing nothing, unless BLE is
    /// being received and no window is queued.
    fn set_ble_channel(&mut self, channel: u8) -> bool;

    /// Move [`BleConfig::ring`] reception on to the next primary channel.
    /// Returns `false` unless ring reception runs and the move was taken;
    /// one asked for while the radio moves between channels may be lost, so
    /// check [`Radio::ring_channel`] afterwards.
    fn advance_ring(&mut self) -> bool;

    /// The channel ring reception listens on; `None` unless
    /// [`BleConfig::ring`] reception runs, or while the radio moves between
    /// channels.
    fn ring_channel(&mut self) -> Option<u8>;

    /// Windows queued and not yet ended.
    fn pending_windows(&mut self) -> usize;

    /// Measure the strongest signal on 802.15.4 `channel` (11 to 26) over
    /// `duration_us`, blocking meanwhile. Stops any reception first. `None`
    /// if the radio refused.
    fn energy_scan(&mut self, channel: u8, duration_us: u32) -> Option<i8>;

    /// Whether a reception is running.
    fn is_running(&self) -> bool;

    /// The configuration of the last [`Radio::start`].
    fn config(&self) -> Option<&Config>;

    /// Hand the oldest received packet to `f` and free it.
    fn next_packet<R>(&mut self, f: impl FnOnce(&Packet<'_>) -> R) -> Option<R>;

    /// Counters since [`Radio::start`]. Call often: some radios' own
    /// counters are narrow and wrap.
    fn counters(&mut self) -> Counters;
}

/// The byte link to the host. Neither direction blocks for long.
pub trait Link {
    /// Write all of `bytes`, waiting only while the transmit buffer is full.
    fn write(&mut self, bytes: &[u8]);

    /// Whatever has arrived, possibly nothing.
    fn read(&mut self, buf: &mut [u8]) -> usize;
}
