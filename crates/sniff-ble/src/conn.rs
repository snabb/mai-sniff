// SPDX-License-Identifier: MIT OR Apache-2.0

//! Connections (Vol 6 Part B §4.5): connection setup PDUs, channel
//! selection, the LL control PDUs that move a connection, and a follower
//! that predicts each connection event from the packets heard.

use crate::adv::{Address, AdvPdu, AdvPduType};
use crate::encryption::{Crypt, Crypto, Encryption};

/// 1.25 ms, the unit of connection timing parameters.
const UNIT_NS: u64 = 1_250_000;
/// Assumed accuracy of the sniffer's own clock.
const OWN_CLOCK_PPM: u64 = 50;
/// Added to the window widening for timestamp rounding on both sides.
const GUARD_NS: u64 = 50_000;
/// Free time between one event's window and the next one's, for the radio
/// to switch channel.
const SWITCH_NS: u64 = 600_000;
/// T_IFS: each packet of an event starts this long after the previous ends.
const T_IFS_NS: u64 = 150_000;
/// Allowed beyond T_IFS before a packet is taken to have been missed in
/// between. Below the shortest packet (44 µs on LE 2M) plus T_IFS.
const IFS_SLACK_NS: u64 = 100_000;

/// The 37 general-purpose channels and which are used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelMap(u64);

impl ChannelMap {
    /// From the 5-octet ChM field; bits above channel 36 are ignored.
    pub fn from_bytes(bytes: [u8; 5]) -> Self {
        let [a, b, c, d, e] = bytes;
        Self(u64::from_le_bytes([a, b, c, d, e, 0, 0, 0]) & ((1 << 37) - 1))
    }

    /// Whether `channel` is used.
    pub fn is_used(self, channel: u8) -> bool {
        channel < 37 && self.0 & (1 << channel) != 0
    }

    /// Number of used channels.
    pub fn count(self) -> u8 {
        self.0.count_ones() as u8
    }

    /// The `index`th used channel in ascending order: the remapping table.
    fn used(self, index: u8) -> u8 {
        (0..37)
            .filter(|&c| self.is_used(c))
            .nth(usize::from(index))
            .unwrap_or(0)
    }
}

/// Channel Selection Algorithm #1 (§4.5.8.2): the unmapped channel and the
/// channel used, given the previous event's unmapped channel.
pub fn csa1(last_unmapped: u8, hop: u8, map: ChannelMap) -> (u8, u8) {
    let unmapped = (last_unmapped + hop) % 37;
    let channel = if map.is_used(unmapped) || map.count() == 0 {
        unmapped
    } else {
        map.used(unmapped % map.count())
    };
    (unmapped, channel)
}

/// Channel Selection Algorithm #2 (§4.5.8.3): the channel of event
/// `counter` for a connection whose access address gives `channel_id`.
pub fn csa2(counter: u16, channel_id: u16, map: ChannelMap) -> u8 {
    let prn_e = csa2_prn_e(counter, channel_id);
    let unmapped = (prn_e % 37) as u8;
    if map.is_used(unmapped) || map.count() == 0 {
        return unmapped;
    }
    let index = (u32::from(map.count()) * u32::from(prn_e)) >> 16;
    map.used(index as u8)
}

/// CSA #2's channelIdentifier.
pub fn csa2_channel_id(access_address: u32) -> u16 {
    (access_address >> 16) as u16 ^ access_address as u16
}

fn csa2_prn_e(counter: u16, channel_id: u16) -> u16 {
    // PERM reverses the bits of each octet; MAM is 17a + b mod 2^16.
    let perm = |x: u16| {
        u16::from((x as u8).reverse_bits()) | u16::from(((x >> 8) as u8).reverse_bits()) << 8
    };
    let mut x = counter ^ channel_id;
    for _ in 0..3 {
        x = perm(x).wrapping_mul(17).wrapping_add(channel_id);
    }
    x ^ channel_id
}

/// Whether connInterval, transmitWindowOffset and connSupervisionTimeout are
/// in their ranges (§2.3.3.1, §4.5.2), so that a malformed request cannot
/// hold the sniffer for minutes.
fn timing_valid(interval: u16, win_offset: u16, timeout: u16) -> bool {
    (6..=3200).contains(&interval) && win_offset <= interval && (10..=3200).contains(&timeout)
}

/// The LLData of a `CONNECT_IND` or `AUX_CONNECT_REQ` (§2.3.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlData {
    /// Access address of the connection.
    pub access_address: u32,
    /// CRC initial value, 24 bits.
    pub crc_init: u32,
    /// transmitWindowSize in 1.25 ms units.
    pub win_size: u8,
    /// transmitWindowOffset in 1.25 ms units.
    pub win_offset: u16,
    /// connInterval in 1.25 ms units.
    pub interval: u16,
    /// connPeripheralLatency in events.
    pub latency: u16,
    /// connSupervisionTimeout in 10 ms units.
    pub timeout: u16,
    /// Channel map.
    pub channel_map: ChannelMap,
    /// hopIncrement for CSA #1.
    pub hop: u8,
    /// Central's sleep clock accuracy field, 0 (worst) to 7.
    pub sca: u8,
}

impl LlData {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; 22] = bytes.get(..22)?.try_into().ok()?;
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        Some(Self {
            access_address: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            crc_init: u32::from_le_bytes([b[4], b[5], b[6], 0]),
            win_size: b[7],
            win_offset: u16_at(8),
            interval: u16_at(10),
            latency: u16_at(12),
            timeout: u16_at(14),
            channel_map: ChannelMap::from_bytes([b[16], b[17], b[18], b[19], b[20]]),
            hop: b[21] & 0x1f,
            sca: b[21] >> 5,
        })
    }

    /// Whether the timing parameters are in their ranges; do not follow the
    /// connection otherwise.
    pub fn timing_valid(&self) -> bool {
        timing_valid(self.interval, self.win_offset, self.timeout)
    }

    /// Worst-case accuracy of the central's clock in ppm (Table 2.11).
    pub fn central_ppm(&self) -> u32 {
        [500, 250, 150, 100, 75, 50, 30, 20][usize::from(self.sca & 7)]
    }
}

/// A `CONNECT_IND`, or an `AUX_CONNECT_REQ` on a secondary channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectInd {
    /// Initiator.
    pub init_a: Address,
    /// Advertiser.
    pub adv_a: Address,
    /// ChSel: the initiator supports CSA #2.
    pub ch_sel: bool,
    /// Connection parameters.
    pub ll: LlData,
}

impl AdvPdu<'_> {
    /// The connection request this PDU carries, if any.
    pub fn connect_ind(&self) -> Option<ConnectInd> {
        if self.pdu_type != AdvPduType::ConnectInd {
            return None;
        }
        Some(ConnectInd {
            init_a: self.peer_address()?,
            adv_a: self.adv_address()?,
            ch_sel: self.ch_sel,
            ll: LlData::parse(self.payload.get(12..)?)?,
        })
    }
}

/// The ChSel bits of recently heard connectable advertisers. A connection
/// uses CSA #2 only if both its `CONNECT_IND` and the advertiser's own PDU
/// set ChSel, and the advertiser's PDU just before the `CONNECT_IND` is
/// sometimes lost, so its earlier ones are remembered.
#[derive(Debug, Clone, Default)]
pub struct Advertisers {
    entries: [Option<(Address, bool)>; 32],
    next: usize,
}

impl Advertisers {
    /// Remember `pdu`'s advertiser if it is connectable legacy advertising.
    pub fn note(&mut self, pdu: &AdvPdu<'_>) {
        if !matches!(pdu.pdu_type, AdvPduType::AdvInd | AdvPduType::AdvDirectInd) {
            return;
        }
        let Some(a) = pdu.adv_address() else {
            return;
        };
        if let Some(e) = self.entries.iter_mut().flatten().find(|(b, _)| *b == a) {
            e.1 = pdu.ch_sel;
            return;
        }
        self.entries[self.next] = Some((a, pdu.ch_sel));
        self.next = (self.next + 1) % self.entries.len();
    }

    /// Whether the connection `request` sets up uses CSA #2. An advertiser
    /// not heard before is assumed to support it, as nearly all since
    /// Bluetooth 5.0 do.
    pub fn csa2(&self, request: &ConnectInd) -> bool {
        request.ch_sel
            && self
                .entries
                .iter()
                .flatten()
                .find(|(a, _)| *a == request.adv_a)
                .is_none_or(|(_, ch_sel)| *ch_sel)
    }
}

/// A PHY a connection runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded.
    LeCoded,
}

impl Phy {
    /// From an LL_PHY_UPDATE_IND field: the lowest set bit, `None` for 0.
    fn from_bits(bits: u8) -> Option<Self> {
        match bits.trailing_zeros() {
            0 => Some(Self::Le1M),
            1 => Some(Self::Le2M),
            2 => Some(Self::LeCoded),
            _ => None,
        }
    }

    /// Preamble and access address: how long after a packet starts the
    /// receiver syncs.
    pub fn sync_ns(self) -> u64 {
        match self {
            Self::Le1M => 40_000,
            Self::Le2M => 24_000,
            Self::LeCoded => 336_000,
        }
    }
}

/// How long a packet with a `pdu_len`-byte PDU lasts on the air (Vol 6
/// Part B §2.1, §2.2); LE Coded with S=8 when `s8`, else S=2.
pub fn air_time_ns(phy: Phy, s8: bool, pdu_len: usize) -> u64 {
    let bits = (pdu_len as u64 + 3) * 8;
    match phy {
        Phy::Le1M => (1 + 4 + 3 + pdu_len as u64) * 8_000,
        Phy::Le2M => (2 + 4 + 3 + pdu_len as u64) * 4_000,
        Phy::LeCoded => {
            let s = if s8 { 8 } else { 2 };
            // Preamble, access address, CI and TERM1 at S=8, then PDU, CRC
            // and TERM2 at S.
            (80 + 256 + 16 + 24 + (bits + 3) * s) * 1000
        }
    }
}

/// An LL Control PDU this crate decodes (§2.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// LL_CONNECTION_UPDATE_IND.
    ConnectionUpdate(ConnectionUpdate),
    /// LL_CHANNEL_MAP_IND.
    ChannelMap {
        /// New map.
        map: ChannelMap,
        /// Event it applies from.
        instant: u16,
    },
    /// LL_TERMINATE_IND.
    Terminate {
        /// Error code.
        error: u8,
    },
    /// LL_PHY_UPDATE_IND.
    PhyUpdate {
        /// New central-to-peripheral PHY, `None` for unchanged.
        c_to_p: Option<Phy>,
        /// New peripheral-to-central PHY, `None` for unchanged.
        p_to_c: Option<Phy>,
        /// Event it applies from.
        instant: u16,
    },
    /// Any other opcode.
    Other(u8),
}

/// The parameters of an LL_CONNECTION_UPDATE_IND.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionUpdate {
    /// transmitWindowSize in 1.25 ms units.
    pub win_size: u8,
    /// transmitWindowOffset in 1.25 ms units.
    pub win_offset: u16,
    /// connInterval in 1.25 ms units.
    pub interval: u16,
    /// connPeripheralLatency in events.
    pub latency: u16,
    /// connSupervisionTimeout in 10 ms units.
    pub timeout: u16,
    /// Event it applies from.
    pub instant: u16,
}

/// Name of an LL Control PDU opcode (§2.4.2).
pub fn control_name(opcode: u8) -> &'static str {
    const NAMES: [&str; 0x2a] = [
        "LL_CONNECTION_UPDATE_IND",
        "LL_CHANNEL_MAP_IND",
        "LL_TERMINATE_IND",
        "LL_ENC_REQ",
        "LL_ENC_RSP",
        "LL_START_ENC_REQ",
        "LL_START_ENC_RSP",
        "LL_UNKNOWN_RSP",
        "LL_FEATURE_REQ",
        "LL_FEATURE_RSP",
        "LL_PAUSE_ENC_REQ",
        "LL_PAUSE_ENC_RSP",
        "LL_VERSION_IND",
        "LL_REJECT_IND",
        "LL_PERIPHERAL_FEATURE_REQ",
        "LL_CONNECTION_PARAM_REQ",
        "LL_CONNECTION_PARAM_RSP",
        "LL_REJECT_EXT_IND",
        "LL_PING_REQ",
        "LL_PING_RSP",
        "LL_LENGTH_REQ",
        "LL_LENGTH_RSP",
        "LL_PHY_REQ",
        "LL_PHY_RSP",
        "LL_PHY_UPDATE_IND",
        "LL_MIN_USED_CHANNELS_IND",
        "LL_CTE_REQ",
        "LL_CTE_RSP",
        "LL_PERIODIC_SYNC_IND",
        "LL_CLOCK_ACCURACY_REQ",
        "LL_CLOCK_ACCURACY_RSP",
        "LL_CIS_REQ",
        "LL_CIS_RSP",
        "LL_CIS_IND",
        "LL_CIS_TERMINATE_IND",
        "LL_POWER_CONTROL_REQ",
        "LL_POWER_CONTROL_RSP",
        "LL_POWER_CHANGE_IND",
        "LL_SUBRATE_REQ",
        "LL_SUBRATE_IND",
        "LL_CHANNEL_REPORTING_IND",
        "LL_CHANNEL_STATUS_IND",
    ];
    NAMES
        .get(usize::from(opcode))
        .copied()
        .unwrap_or("LL_CONTROL")
}

/// A data physical channel PDU (§2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataPdu<'a> {
    /// LLID: 1 continuation or empty, 2 start of an L2CAP message, 3 control.
    pub llid: u8,
    /// NESN.
    pub nesn: bool,
    /// SN.
    pub sn: bool,
    /// MD: more data follows in this event.
    pub md: bool,
    /// Payload after the header and any CTEInfo, as long as the header says
    /// (or what was captured, if shorter).
    pub payload: &'a [u8],
}

impl<'a> DataPdu<'a> {
    /// Parse a PDU: header, optional CTEInfo, payload. Bytes past the
    /// header's length (such as a trailing CRC) are ignored.
    pub fn parse(pdu: &'a [u8]) -> Option<Self> {
        let [h0, len, rest @ ..] = pdu else {
            return None;
        };
        // CP: a CTEInfo octet follows the header and is not in the length.
        let rest = if h0 & 0x20 != 0 { rest.get(1..)? } else { rest };
        Some(Self {
            llid: h0 & 3,
            nesn: h0 & 0x04 != 0,
            sn: h0 & 0x08 != 0,
            md: h0 & 0x10 != 0,
            payload: &rest[..usize::from(*len).min(rest.len())],
        })
    }

    /// The control PDU, for LLID 3.
    pub fn control(&self) -> Option<Control> {
        if self.llid != 3 {
            return None;
        }
        let (&opcode, p) = self.payload.split_first()?;
        let u16_at =
            |i: usize| -> Option<u16> { Some(u16::from_le_bytes([*p.get(i)?, *p.get(i + 1)?])) };
        Some(match opcode {
            0x00 => Control::ConnectionUpdate(ConnectionUpdate {
                win_size: *p.first()?,
                win_offset: u16_at(1)?,
                interval: u16_at(3)?,
                latency: u16_at(5)?,
                timeout: u16_at(7)?,
                instant: u16_at(9)?,
            }),
            0x01 => Control::ChannelMap {
                map: ChannelMap::from_bytes(p.get(..5)?.try_into().ok()?),
                instant: u16_at(5)?,
            },
            0x02 => Control::Terminate { error: *p.first()? },
            0x18 => Control::PhyUpdate {
                c_to_p: Phy::from_bits(*p.first()?),
                p_to_c: Phy::from_bits(*p.get(1)?),
                instant: u16_at(2)?,
            },
            other => Control::Other(other),
        })
    }
}

/// Who sent a data channel packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Not known: the event's first packet was not heard.
    Unknown,
    /// From the central.
    CentralToPeripheral,
    /// From the peripheral.
    PeripheralToCentral,
}

/// A connection event to listen to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnEvent {
    /// connEventCounter.
    pub counter: u16,
    /// Data channel index.
    pub channel: u8,
    /// PHY the central sends on.
    pub phy: Phy,
    /// Listen from here.
    pub start_ns: u64,
    /// Give up waiting for a packet here.
    pub end_ns: u64,
}

/// Why a connection stopped being followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// LL_TERMINATE_IND.
    Terminated,
    /// Nothing heard for the supervision timeout.
    Lost,
}

#[derive(Debug, Clone, Copy)]
enum Csa {
    One { hop: u8, last_unmapped: u8 },
    Two { channel_id: u16 },
}

/// An event planned and not yet over, to tell which event a packet is in.
#[derive(Debug, Clone, Copy)]
struct Planned {
    counter: u16,
    start_ns: u64,
    /// The central's first packet starts in here, if heard at all.
    anchor_ns: (u64, u64),
}

/// The event of the last packet heard.
#[derive(Debug, Clone, Copy)]
struct Current {
    counter: u16,
    /// Packets heard in it so far, while the turn is known: its first was
    /// the central's and none since was missed.
    index: Option<u8>,
    /// End of the last packet, unless its CRC failed, which leaves its
    /// length in doubt.
    end_ns: Option<u64>,
}

/// Follows one connection: call [`Connection::next_event`] for each event
/// in turn, a little ahead of time, and [`Connection::on_packet`] for each
/// packet received on it.
///
/// Without the LTK, encrypted LL Control PDUs cannot be read, so a channel
/// map or parameter update after encryption starts loses the connection, and
/// its end is only noticed at the supervision timeout.
#[derive(Debug, Clone)]
pub struct Connection {
    /// Access address.
    pub access_address: u32,
    /// CRC initial value.
    pub crc_init: u32,
    map: ChannelMap,
    csa: Csa,
    phy: Phy,
    interval_ns: u64,
    timeout_ns: u64,
    central_ppm: u64,
    /// The central's first packet of event `ref_counter` started within
    /// `ref_window_ns` after `ref_ns`; later events follow at the interval.
    ref_counter: u16,
    ref_ns: u64,
    ref_window_ns: u64,
    /// Last anchor point heard, or the connection request's end.
    last_sync_ns: u64,
    /// For the supervision timeout: the last good packet of an event whose
    /// anchor was heard. Packets off the predicted timing do not count, so
    /// a connection whose timing was lost (an update missed) ends rather
    /// than being followed blind on stray hits.
    last_heard_ns: u64,
    /// Given up as lost after this if nothing is heard (§4.5.2: six
    /// events), so that a failed setup does not hold the sniffer for the
    /// whole supervision timeout.
    establish_by_ns: Option<u64>,
    /// Counter of the event [`Connection::next_event`] plans next.
    next: u16,
    /// More than any radio queues windows, as packets of events already over
    /// may still be waiting to be read.
    planned: [Option<Planned>; 8],
    current: Option<Current>,
    map_update: Option<(u16, ChannelMap)>,
    update: Option<ConnectionUpdate>,
    phy_update: Option<(u16, Phy)>,
    ended: Option<Ended>,
    encryption: Encryption,
}

impl Connection {
    /// Follow the connection `request` sets up. `end_ns` is when the packet
    /// carrying it ended; `aux` is for an AUX_CONNECT_REQ, `phy` the PHY it
    /// came on. `csa2` is whether both sides support CSA #2; an
    /// AUX_CONNECT_REQ always uses it.
    pub fn new(request: &ConnectInd, end_ns: u64, aux: bool, phy: Phy, csa2: bool) -> Self {
        let ll = &request.ll;
        let delay_ns = match (aux, phy) {
            (false, _) => UNIT_NS,
            (true, Phy::LeCoded) => 3 * UNIT_NS,
            (true, _) => 2 * UNIT_NS,
        };
        let csa = if csa2 || aux {
            Csa::Two {
                channel_id: csa2_channel_id(ll.access_address),
            }
        } else {
            Csa::One {
                hop: ll.hop,
                last_unmapped: 0,
            }
        };
        Self {
            access_address: ll.access_address,
            crc_init: ll.crc_init,
            map: ll.channel_map,
            csa,
            phy: if aux { phy } else { Phy::Le1M },
            interval_ns: u64::from(ll.interval) * UNIT_NS,
            timeout_ns: u64::from(ll.timeout) * 10_000_000,
            central_ppm: u64::from(ll.central_ppm()),
            ref_counter: 0,
            ref_ns: end_ns + delay_ns + u64::from(ll.win_offset) * UNIT_NS,
            ref_window_ns: u64::from(ll.win_size) * UNIT_NS,
            last_sync_ns: end_ns,
            last_heard_ns: end_ns,
            establish_by_ns: Some(
                end_ns
                    + delay_ns
                    + u64::from(ll.win_offset) * UNIT_NS
                    + u64::from(ll.win_size) * UNIT_NS
                    + 6 * u64::from(ll.interval) * UNIT_NS,
            ),
            next: 0,
            planned: [None; 8],
            current: None,
            map_update: None,
            update: None,
            phy_update: None,
            ended: None,
            encryption: Encryption::default(),
        }
    }

    /// Whether the connection uses CSA #2.
    pub fn csa2(&self) -> bool {
        matches!(self.csa, Csa::Two { .. })
    }

    /// Connection interval in nanoseconds.
    pub fn interval_ns(&self) -> u64 {
        self.interval_ns
    }

    /// The central's first packet of `counter` starts in this span, before
    /// widening, unless a connection update intervenes.
    fn anchor_span(&self, counter: u16) -> (u64, u64) {
        let k = u64::from(counter.wrapping_sub(self.ref_counter));
        let earliest = self.ref_ns + k * self.interval_ns;
        (earliest, earliest + self.ref_window_ns)
    }

    /// Plan the next connection event.
    pub fn next_event(&mut self) -> ConnEvent {
        let n = self.next;
        self.next = n.wrapping_add(1);
        if let Some((instant, map)) = self.map_update
            && instant == n
        {
            self.map = map;
            self.map_update = None;
        }
        if let Some((instant, phy)) = self.phy_update
            && instant == n
        {
            self.phy = phy;
            self.phy_update = None;
        }
        if let Some(u) = self.update
            && u.instant == n
        {
            // §5.1.1: connIntervalOLD + transmitWindowOffset after the
            // anchor of the event before the instant.
            let (earliest, latest) = self.anchor_span(n.wrapping_sub(1));
            self.ref_counter = n;
            self.ref_ns = earliest + self.interval_ns + u64::from(u.win_offset) * UNIT_NS;
            self.ref_window_ns = latest - earliest + u64::from(u.win_size) * UNIT_NS;
            self.interval_ns = u64::from(u.interval) * UNIT_NS;
            self.timeout_ns = u64::from(u.timeout) * 10_000_000;
            // The supervision timer restarts at the instant.
            self.last_heard_ns = self.last_heard_ns.max(self.ref_ns);
            self.update = None;
        }
        let channel = match &mut self.csa {
            Csa::One { hop, last_unmapped } => {
                let (unmapped, channel) = csa1(*last_unmapped, *hop, self.map);
                *last_unmapped = unmapped;
                channel
            }
            Csa::Two { channel_id } => csa2(n, *channel_id, self.map),
        };
        let (earliest, latest) = self.anchor_span(n);
        // §4.5.7, with the sniffer's clock in place of the peripheral's.
        let widening = (self.central_ppm + OWN_CLOCK_PPM)
            * latest.saturating_sub(self.last_sync_ns)
            / 1_000_000
            + GUARD_NS;
        let start_ns = earliest.saturating_sub(widening);
        // Stay for the whole event; the next one is at least an interval on.
        let end_ns = (earliest + self.interval_ns)
            .saturating_sub(widening + SWITCH_NS)
            .max(latest + widening + self.phy.sync_ns());
        let planned = Planned {
            counter: n,
            start_ns,
            anchor_ns: (start_ns, latest + widening),
        };
        self.planned.rotate_left(1);
        self.planned[self.planned.len() - 1] = Some(planned);
        ConnEvent {
            counter: n,
            channel,
            phy: self.phy,
            start_ns,
            end_ns,
        }
    }

    /// Account for a packet heard on the connection, from `t_ns` to
    /// `end_ns` (see [`air_time_ns`]): re-anchor on the central's first
    /// packet of an event, and pick up updates and termination from LL
    /// Control PDUs. Returns who sent it: the central and the peripheral
    /// take turns, so the turn is lost after a packet is missed.
    pub fn on_packet(
        &mut self,
        t_ns: u64,
        end_ns: u64,
        pdu: &mut [u8],
        crc_ok: bool,
        crypto: &mut impl Crypto,
    ) -> (Direction, Crypt) {
        let Some(event) = self
            .planned
            .iter()
            .rev()
            .flatten()
            .find(|p| p.start_ns <= t_ns)
            .copied()
        else {
            return (Direction::Unknown, Crypt::Plain);
        };
        let index = match self.current {
            Some(c) if c.counter == event.counter => {
                let missed = c
                    .end_ns
                    .is_some_and(|end| t_ns > end + T_IFS_NS + IFS_SLACK_NS);
                c.index.filter(|_| !missed)
            }
            _ => {
                // First packet of the event: the central's, if on time. A
                // bad CRC still has a good access address, so good timing.
                let (lo, hi) = event.anchor_ns;
                let on_time = (lo..=hi).contains(&t_ns);
                // An update applied while planning ahead moved the reference
                // to its instant; events before that keep the old interval.
                let before_reference = (event.counter.wrapping_sub(self.ref_counter) as i16) < 0;
                if on_time && !before_reference {
                    self.ref_counter = event.counter;
                    self.ref_ns = t_ns;
                    self.ref_window_ns = 0;
                    self.last_sync_ns = t_ns;
                }
                on_time.then_some(0)
            }
        };
        self.current = Some(Current {
            counter: event.counter,
            index: index.map(|i| i.wrapping_add(1)),
            end_ns: crc_ok.then_some(end_ns),
        });
        let direction = match index {
            None => Direction::Unknown,
            Some(i) if i % 2 == 0 => Direction::CentralToPeripheral,
            Some(_) => Direction::PeripheralToCentral,
        };
        if !crc_ok {
            return (direction, Crypt::Plain);
        }
        if index.is_some() {
            self.last_heard_ns = self.last_heard_ns.max(t_ns);
            self.establish_by_ns = None;
        }
        let (crypt, direction) = self.encryption.on_packet(crypto, direction, pdu);
        // Ciphertext could pass for any of the PDUs below.
        if crypt == Crypt::Encrypted {
            return (direction, crypt);
        }
        let Some(control) = DataPdu::parse(pdu).and_then(|d| d.control()) else {
            return (direction, crypt);
        };
        // Updates come from the central; one heard from an unknown sender
        // is still believed, as a peripheral never sends them. One whose
        // instant is already planned, such as a retransmission, would wait
        // for the counter to come round again.
        let next = self.next;
        let due = |instant: u16| instant.wrapping_sub(next) as i16 >= 0;
        match control {
            Control::ConnectionUpdate(u)
                if due(u.instant) && timing_valid(u.interval, u.win_offset, u.timeout) =>
            {
                self.update = Some(u)
            }
            Control::ChannelMap { map, instant } if due(instant) => {
                self.map_update = Some((instant, map))
            }
            Control::PhyUpdate {
                c_to_p: Some(phy),
                instant,
                ..
            } if due(instant) => self.phy_update = Some((instant, phy)),
            Control::Terminate { .. } => self.ended = Some(Ended::Terminated),
            _ => {}
        }
        (direction, crypt)
    }

    /// Decrypt its PDUs with `ltk` (most significant octet first), from the
    /// next encryption start on.
    pub fn set_ltk(&mut self, ltk: [u8; 16]) {
        self.encryption = Encryption::with_ltk(ltk);
    }

    /// Whether the connection is over, as of `now_ns`.
    pub fn ended(&self, now_ns: u64) -> Option<Ended> {
        self.ended.or_else(|| {
            let lost = now_ns.saturating_sub(self.last_heard_ns) > self.timeout_ns
                || self.establish_by_ns.is_some_and(|t| now_ns > t);
            lost.then_some(Ended::Lost)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(bits: u64) -> ChannelMap {
        ChannelMap(bits)
    }

    /// Vol 6 Part C §3: access address 0x8E89BED6.
    const ID: u16 = 0x305f;

    #[test]
    fn csa2_channel_identifier() {
        assert_eq!(csa2_channel_id(0x8e89_bed6), ID);
    }

    #[test]
    fn csa2_sample_data_1() {
        let all = map((1 << 37) - 1);
        for (counter, prn_e, channel) in
            [(0, 56857, 25), (1, 1685, 20), (2, 38301, 6), (3, 27475, 21)]
        {
            assert_eq!(csa2_prn_e(counter, ID), prn_e);
            assert_eq!(csa2(counter, ID, all), channel);
        }
    }

    #[test]
    fn csa2_sample_data_2() {
        let nine = map(0b11110_00000000_11100000_00000110_00000000);
        assert_eq!(nine.count(), 9);
        for (counter, channel) in [(6, 23), (7, 9), (8, 34)] {
            assert_eq!(csa2(counter, ID, nine), channel);
        }
    }

    #[test]
    fn csa2_sample_data_3() {
        let three = map(0b110 | 1 << 8);
        for (counter, channel) in [(11, 1), (12, 2), (13, 2)] {
            assert_eq!(csa2(counter, ID, three), channel);
        }
    }

    #[test]
    fn csa1_remaps_unused_channels() {
        // Channels 0 to 9 used; hop 7.
        let ten = map(0x3ff);
        assert_eq!(csa1(0, 7, ten), (7, 7));
        // 14 is unused: 14 mod 10 = 4.
        assert_eq!(csa1(7, 7, ten), (14, 4));
        assert_eq!(csa1(35, 7, ten), (5, 5));
    }

    /// CONNECT_IND: InitA, AdvA, AA 0x50654c24, CRCInit 0x1f2e3d, WinSize 2,
    /// WinOffset 3, Interval 24 (30 ms), Latency 0, Timeout 72 (720 ms),
    /// all 37 channels, hop 9, SCA 5.
    fn connect_ind_pdu() -> [u8; 36] {
        let mut pdu = [0u8; 36];
        pdu[0] = 0x05 | 0x20 | 0x40; // CONNECT_IND, ChSel, TxAdd
        pdu[1] = 34;
        pdu[2..8].copy_from_slice(&[1, 2, 3, 4, 5, 0xc6]);
        pdu[8..14].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        let ll = &mut pdu[14..];
        ll[..4].copy_from_slice(&0x5065_4c24u32.to_le_bytes());
        ll[4..7].copy_from_slice(&[0x3d, 0x2e, 0x1f]);
        ll[7] = 2;
        ll[8..10].copy_from_slice(&3u16.to_le_bytes());
        ll[10..12].copy_from_slice(&24u16.to_le_bytes());
        ll[14..16].copy_from_slice(&72u16.to_le_bytes());
        ll[16..21].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x1f]);
        ll[21] = 9 | 5 << 5;
        pdu
    }

    #[test]
    fn connect_ind_fields() {
        let pdu = connect_ind_pdu();
        let c = AdvPdu::parse(&pdu).unwrap().connect_ind().unwrap();
        assert!(c.ch_sel);
        assert!(c.init_a.random);
        assert_eq!(c.adv_a.bytes, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(c.ll.access_address, 0x5065_4c24);
        assert_eq!(c.ll.crc_init, 0x1f_2e3d);
        assert_eq!((c.ll.win_size, c.ll.win_offset), (2, 3));
        assert_eq!((c.ll.interval, c.ll.latency, c.ll.timeout), (24, 0, 72));
        assert_eq!(c.ll.channel_map.count(), 37);
        assert_eq!((c.ll.hop, c.ll.sca, c.ll.central_ppm()), (9, 5, 50));
        assert!(AdvPdu::parse(&pdu[..20]).unwrap().connect_ind().is_none());
    }

    /// For connections without keys, which never decrypt.
    struct NoKeys;

    impl crate::Aes128 for NoKeys {
        fn encrypt(&mut self, _: &[u8; 16], _: &mut [u8; 16]) {
            unreachable!()
        }
    }

    impl crate::Ccm for NoKeys {
        fn decrypt(
            &mut self,
            _: &[u8; 16],
            _: &[u8; 13],
            _: u8,
            _: &[u8],
            _: &[u8; 4],
            _: &mut [u8],
        ) -> bool {
            unreachable!()
        }
    }

    /// A good packet on LE 1M.
    fn hear(conn: &mut Connection, t: u64, pdu: &[u8]) -> Direction {
        let end = t + air_time_ns(Phy::Le1M, false, pdu.len());
        conn.on_packet(t, end, &mut pdu.to_vec(), true, &mut NoKeys)
            .0
    }

    fn follow() -> Connection {
        let pdu = connect_ind_pdu();
        let c = AdvPdu::parse(&pdu).unwrap().connect_ind().unwrap();
        Connection::new(&c, 1_000_000_000, false, Phy::Le1M, false)
    }

    #[test]
    fn first_event_spans_the_transmit_window() {
        let mut conn = follow();
        let e = conn.next_event();
        // CONNECT_IND end + 1.25 ms + 3 × 1.25 ms, window 2.5 ms.
        let earliest = 1_000_000_000 + 5_000_000;
        assert_eq!(e.counter, 0);
        assert_eq!(e.channel, 9);
        assert!(e.start_ns < earliest && e.start_ns > earliest - 100_000);
        assert!(e.end_ns > earliest + 2_500_000);
        assert!(e.end_ns < earliest + 30_000_000);
    }

    #[test]
    fn anchor_and_direction_follow_the_central() {
        let mut conn = follow();
        let e0 = conn.next_event();
        // Planned before the anchor below is heard.
        let _e1 = conn.next_event();
        let anchor = e0.start_ns + 1_000_000;
        let empty = [0x01, 0x00];
        assert_eq!(
            hear(&mut conn, anchor, &empty),
            Direction::CentralToPeripheral
        );
        assert_eq!(
            hear(&mut conn, anchor + 230_000, &empty),
            Direction::PeripheralToCentral
        );
        // Event 2 is planned from the new anchor: one interval on, ±widening.
        let e2 = conn.next_event();
        let expected = anchor + 2 * 30_000_000;
        assert!(e2.start_ns < expected && expected - e2.start_ns < 60_000 + 6_000);
        assert_eq!(
            hear(&mut conn, expected + 10_000, &empty),
            Direction::CentralToPeripheral
        );
    }

    #[test]
    fn packets_of_a_past_event_keep_their_turn_while_planning_ahead() {
        let mut conn = follow();
        let e0 = conn.next_event();
        for _ in 0..3 {
            conn.next_event();
        }
        let anchor = e0.start_ns + 1_000_000;
        let empty = [0x01, 0x00];
        hear(&mut conn, anchor, &empty);
        // The radio's queue is refilled before the next packet is read.
        conn.next_event();
        assert_eq!(
            hear(&mut conn, anchor + 230_000, &empty),
            Direction::PeripheralToCentral
        );
    }

    #[test]
    fn out_of_range_timing_is_not_followed() {
        let ll = AdvPdu::parse(&connect_ind_pdu())
            .unwrap()
            .connect_ind()
            .unwrap()
            .ll;
        assert!(ll.timing_valid());
        for bad in [
            LlData { interval: 0, ..ll },
            LlData {
                interval: 0xffff,
                ..ll
            },
            LlData {
                win_offset: 25,
                ..ll
            },
            LlData {
                timeout: 0xffff,
                ..ll
            },
        ] {
            assert!(!bad.timing_valid(), "{bad:?}");
        }
        let mut conn = follow();
        let e0 = conn.next_event();
        // Interval 0xffff, instant 2.
        let ind = [0x03, 12, 0x00, 1, 2, 0, 0xff, 0xff, 0, 0, 100, 0, 2, 0];
        hear(&mut conn, e0.start_ns + 1_000_000, &ind);
        assert!(conn.update.is_none());
    }

    #[test]
    fn a_missed_packet_loses_the_turn() {
        let mut conn = follow();
        let e0 = conn.next_event();
        let anchor = e0.start_ns + 1_000_000;
        let empty = [0x01, 0x00];
        // Empty PDUs last 80 µs on LE 1M.
        assert_eq!(
            hear(&mut conn, anchor, &empty),
            Direction::CentralToPeripheral
        );
        assert_eq!(
            hear(&mut conn, anchor + 230_000, &empty),
            Direction::PeripheralToCentral
        );
        // One 80 µs packet and two T_IFS unheard in between.
        assert_eq!(
            hear(&mut conn, anchor + 690_000, &empty),
            Direction::Unknown
        );
        assert_eq!(
            hear(&mut conn, anchor + 920_000, &empty),
            Direction::Unknown
        );
    }

    #[test]
    fn channel_map_update_applies_at_the_instant() {
        let mut conn = follow();
        let e0 = conn.next_event();
        // LL_CHANNEL_MAP_IND: channels 0 and 1 only, instant 3.
        let ind = [0x03, 8, 0x01, 0x03, 0, 0, 0, 0, 3, 0];
        hear(&mut conn, e0.start_ns + 100_000, &ind);
        let channels: std::vec::Vec<u8> = (1..6).map(|_| conn.next_event().channel).collect();
        assert!(channels[2..].iter().all(|&c| c < 2), "{channels:?}");
        assert!(channels[..2].iter().any(|&c| c >= 2), "{channels:?}");
    }

    #[test]
    fn connection_update_moves_the_anchor() {
        let mut conn = follow();
        let e0 = conn.next_event();
        let anchor = e0.start_ns + 1_000_000;
        // Interval 40 (50 ms), offset 2, size 1, instant 2.
        let mut ind = [0x03, 12, 0x00, 1, 2, 0, 40, 0, 0, 0, 100, 0, 2, 0];
        ind[1] = 12;
        hear(&mut conn, anchor, &ind);
        let _e1 = conn.next_event();
        let e2 = conn.next_event();
        // Anchor of event 1 + 30 ms + 2.5 ms.
        let window = anchor + 30_000_000 + 30_000_000 + 2_500_000;
        assert!(e2.start_ns < window && window - e2.start_ns < 100_000);
        let e3 = conn.next_event();
        // Less the widening, which grows with time since the anchor.
        assert!((49_990_000..=50_000_000).contains(&(e3.start_ns - e2.start_ns)));
    }

    #[test]
    fn anchor_before_the_instant_keeps_the_update() {
        let mut conn = follow();
        let e0 = conn.next_event();
        let anchor = e0.start_ns + 1_000_000;
        // Interval 40 (50 ms), offset 2, size 1, instant 2.
        let ind = [0x03, 12, 0x00, 1, 2, 0, 40, 0, 0, 0, 100, 0, 2, 0];
        hear(&mut conn, anchor, &ind);
        // Planned past the instant before event 1's anchor is heard.
        let _e1 = conn.next_event();
        let e2 = conn.next_event();
        hear(&mut conn, anchor + 30_000_000, &[0x01, 0]);
        let e3 = conn.next_event();
        assert!((49_990_000..=50_000_000).contains(&(e3.start_ns - e2.start_ns)));
    }

    #[test]
    fn update_heard_after_its_instant_was_planned_is_dropped() {
        let mut conn = follow();
        let e0 = conn.next_event();
        let anchor = e0.start_ns + 1_000_000;
        // Interval 40 (50 ms), offset 2, size 1, instant 2.
        let ind = [0x03, 12, 0x00, 1, 2, 0, 40, 0, 0, 0, 100, 0, 2, 0];
        hear(&mut conn, anchor, &ind);
        let _e1 = conn.next_event();
        let _e2 = conn.next_event();
        assert!(conn.update.is_none());
        // Retransmitted in event 1, planned along with the instant already.
        hear(&mut conn, anchor + 30_000_000, &ind);
        assert!(conn.update.is_none());
    }

    #[test]
    fn terminate_and_supervision_timeout_end_it() {
        let mut conn = follow();
        let e0 = conn.next_event();
        assert_eq!(conn.ended(e0.start_ns), None);
        // Never established: 1.25 + 3.75 + 2.5 ms, then six 30 ms intervals.
        assert_eq!(conn.ended(1_000_000_000 + 187_000_000), None);
        assert_eq!(conn.ended(1_000_000_000 + 188_000_000), Some(Ended::Lost));
        let heard = e0.start_ns + 100_000;
        hear(&mut conn, heard, &[0x01, 0]);
        // Off the predicted timing: not counted.
        let e1 = conn.next_event();
        hear(&mut conn, e1.start_ns + 5_000_000, &[0x01, 0]);
        assert_eq!(conn.ended(heard + 720_000_000), None);
        assert_eq!(conn.ended(heard + 721_000_000), Some(Ended::Lost));
        hear(&mut conn, e0.start_ns + 100_000, &[0x03, 2, 0x02, 0x13]);
        assert_eq!(conn.ended(e0.start_ns), Some(Ended::Terminated));
    }

    #[test]
    fn advertisers_remember_ch_sel() {
        let pdu = connect_ind_pdu();
        let request = AdvPdu::parse(&pdu).unwrap().connect_ind().unwrap();
        let mut advertisers = Advertisers::default();
        assert!(advertisers.csa2(&request), "unknown advertiser");
        // ADV_IND from the advertiser without ChSel.
        let mut adv_ind = [0u8; 8];
        adv_ind[0] = 0x00;
        adv_ind[1] = 6;
        adv_ind[2..8].copy_from_slice(&request.adv_a.bytes);
        advertisers.note(&AdvPdu::parse(&adv_ind).unwrap());
        assert!(!advertisers.csa2(&request));
        adv_ind[0] = 0x20;
        advertisers.note(&AdvPdu::parse(&adv_ind).unwrap());
        assert!(advertisers.csa2(&request));
    }

    /// An LL Control PDU from the central with `payload`.
    fn control(payload: &[u8]) -> std::vec::Vec<u8> {
        let mut pdu = std::vec![0x03, payload.len() as u8];
        pdu.extend_from_slice(payload);
        pdu
    }

    #[test]
    fn encrypted_control_pdus_are_not_read() {
        let mut conn = follow();
        let e0 = conn.next_event();
        let anchor = e0.start_ns + 1_000_000;
        let mut enc_req = [0u8; 23];
        enc_req[0] = 0x03;
        hear(&mut conn, anchor, &control(&enc_req));
        let mut enc_rsp = [0u8; 13];
        enc_rsp[0] = 0x04;
        hear(&mut conn, anchor + 200_000, &control(&enc_rsp));
        // From the peripheral, plain.
        hear(&mut conn, anchor + 30_000_000, &[0x01, 0]);
        hear(&mut conn, anchor + 30_200_000, &control(&[0x05]));
        // Ciphertext that reads as LL_TERMINATE_IND, with its MIC.
        hear(
            &mut conn,
            anchor + 60_000_000,
            &control(&[0x02, 0x13, 1, 2, 3, 4]),
        );
        assert_eq!(conn.ended(anchor + 60_000_000), None);
    }

    #[test]
    fn data_pdu_header_and_cte_info() {
        let d = DataPdu::parse(&[0x1e, 2, 0xaa, 0xbb, 0xcc]).unwrap();
        assert_eq!((d.llid, d.nesn, d.sn, d.md), (2, true, true, true));
        assert_eq!(d.payload, [0xaa, 0xbb]);
        let cte = DataPdu::parse(&[0x22, 1, 0x55, 0xaa]).unwrap();
        assert_eq!(cte.payload, [0xaa]);
    }

    #[test]
    fn air_times() {
        // CONNECT_IND on LE 1M: 1 + 4 + 36 + 3 octets.
        assert_eq!(air_time_ns(Phy::Le1M, false, 36), 352_000);
        assert_eq!(air_time_ns(Phy::Le2M, false, 36), 180_000);
        // An empty PDU at S=8: 376 µs, then 5 octets and TERM2 at 64 µs a bit.
        assert_eq!(
            air_time_ns(Phy::LeCoded, true, 2),
            376_000 + 43 * 64_000 / 8
        );
    }
}
