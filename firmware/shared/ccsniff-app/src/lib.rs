// SPDX-License-Identifier: MIT OR Apache-2.0

//! The mai-ccsniff firmware application. Board crates describe their
//! hardware in a [`Board`] and hand over to [`run`].

#![no_std]

use core::ffi::c_void;

use ccsniff_ble::{
    Address, AdvFilter, AdvPacket, AdvPdu, AdvPduType, Advertisers, AuxPhy, Connection, Crypt,
    Decision, Direction, Identity, IdentityMatch, Phy,
};
use ccsniff_proto::framing::{self, Framed};
use ccsniff_proto::{
    BleCrypt, BleDirection, BlePacket, BlePhy, BleRx, BleRxPhy, BleTarget, DeviceMessage, Energy,
    EnergyScan, Hello, HostMessage, Ieee802154Packet, Ieee802154Rx, MAX_MESSAGE_LEN, PROTO_VERSION,
    Stats,
};
use simplelink_rf as rf;
use simplelink_sys as sys;

/// Within both the CP2102N's and the older CP2102's range.
pub const BAUD: u32 = 921_600;

unsafe extern "C" {
    /// SysConfig-generated: `Power_init`, `GPIO_init`.
    fn Board_init();
}

/// What the application needs to know about a board.
pub struct Board {
    /// Name reported to the host, e.g. `zbdongle-p`.
    pub name: &'static str,
    /// Chip name reported to the host, e.g. `CC2652P`.
    pub chip: &'static str,
    /// The board crate's version.
    pub firmware_version: &'static str,
    /// SysConfig's index of the UART2 instance to the USB bridge.
    pub uart: u8,
    /// That UART's pins, for polled output before the driver takes over.
    pub uart_pins: simplelink_rt::DebugUart,
    /// SysConfig's BLE 1M mode and radio setup.
    pub ble: rf::Setup,
    /// SysConfig's IEEE 802.15.4 mode and radio setup.
    pub ieee802154: rf::Setup,
}

const STATS_INTERVAL_NS: u64 = 1_000_000_000;
/// T_IFS: a reply starts this long after the packet it answers.
const T_IFS_NS: u64 = 150_000;
/// An AUX_CONNECT_REQ PDU: header, InitA, AdvA and LLData.
const AUX_CONNECT_REQ_LEN: usize = 2 + 6 + 6 + 22;
/// An AUX_CONNECT_RSP PDU: header, extended header length and flags, AdvA
/// and TargetA.
const AUX_CONNECT_RSP_LEN: usize = 2 + 2 + 6 + 6;
/// A UART read restarts the driver's RX DMA, which costs about 25 µs; the
/// RX ring buffer holds far more than the host sends in this time.
const UART_READ_INTERVAL_NS: u64 = 1_000_000;

/// A framed message.
type Frame = [u8; MAX_MESSAGE_LEN + framing::OVERHEAD];

struct Uart(sys::UART2_Handle);

impl Uart {
    fn open(index: u8) -> Self {
        let mut params = sys::UART2_Params::default();
        // SAFETY: plain C calls; `params` outlives `UART2_open`, which copies it.
        let handle = unsafe {
            sys::UART2_Params_init(&mut params);
            params.baudRate = BAUD;
            // The main loop polls, so reads must not block.
            params.readMode = sys::UART2_Mode_NONBLOCKING;
            params.writeMode = sys::UART2_Mode_NONBLOCKING;
            params.readReturnMode = sys::UART2_ReadReturnMode_PARTIAL;
            sys::UART2_open(index, &mut params)
        };
        assert!(!handle.is_null(), "UART2_open failed");
        Self(handle)
    }

    /// Waits only while the driver's TX ring is full.
    fn write(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let mut n = 0;
            // SAFETY: non-blocking mode copies into the driver's ring buffer
            // before returning.
            unsafe {
                sys::UART2_write(self.0, bytes.as_ptr().cast::<c_void>(), bytes.len(), &mut n);
            }
            bytes = &bytes[n.min(bytes.len())..];
        }
    }

    /// Whatever has arrived, possibly nothing.
    fn read(&mut self, buf: &mut [u8]) -> usize {
        let mut n = 0;
        // SAFETY: non-blocking mode copies out of the driver's ring buffer
        // before returning.
        let status = unsafe {
            sys::UART2_read(self.0, buf.as_mut_ptr().cast::<c_void>(), buf.len(), &mut n)
        };
        // An error (framing, overrun, nothing to read) still reports the
        // bytes read before it.
        let _ = status;
        n
    }
}

/// Frame `message` into `frame`, returning its length.
fn encode(message: &DeviceMessage, frame: &mut Frame) -> usize {
    let mut payload = [0u8; MAX_MESSAGE_LEN];
    let payload = ccsniff_proto::encode(message, &mut payload).expect("message fits");
    framing::frame(payload, frame).expect("frame fits")
}

fn send(uart: &mut Uart, message: &DeviceMessage) {
    let mut frame = [0u8; MAX_MESSAGE_LEN + framing::OVERHEAD];
    let len = encode(message, &mut frame);
    uart.write(&frame[..len]);
}

/// The first frame in `buf`, if complete: its message if it decodes, and
/// how many bytes to drop.
fn next_message(buf: &[u8]) -> Option<(Option<HostMessage>, usize)> {
    match framing::unframe(buf) {
        Framed::Message {
            offset,
            len,
            consumed,
        } => Some((
            ccsniff_proto::decode(&buf[offset..offset + len]).ok(),
            consumed,
        )),
        Framed::Corrupt { discard } => Some((None, discard)),
        Framed::NeedMore { discard } => (discard > 0).then_some((None, discard)),
    }
}

/// A connection event window ends this long before now at the latest, or
/// it is skipped as missed.
const LATE_NS: u64 = 500_000;

/// Capture state beyond the radio's.
#[derive(Default)]
struct Capture {
    /// Follow AuxPtr fields of received advertising PDUs.
    follow_aux: bool,
    /// Follow connections set up by CONNECT_IND or AUX_CONNECT_REQ.
    follow_connections: bool,
    /// Hopping over the primary advertising channels.
    hop: Option<Hop>,
    /// Following one advertiser over the primary advertising channels.
    chase: Option<Chase>,
    /// Recent connectable advertisers, for the CSA of a CONNECT_IND.
    advertisers: Advertisers,
    /// The connection being followed. Meanwhile the packets on channels 0
    /// to 36 are its own, except those of the AUX_CONNECT_REQ that set it
    /// up and the AUX_CONNECT_RSP, until `advertising_until_ns`.
    connection: Option<Connection>,
    advertising_until_ns: u64,
    /// For the connections followed.
    ltk: Option<[u8; 16]>,
    /// Keep packets with a bad CRC or FCS.
    bad_crc: bool,
    /// Leave out packets weaker than this, except those of a followed
    /// connection.
    min_rssi_dbm: i8,
    /// For advertising channel packets.
    filter: Option<AdvFilter>,
    /// Packets left out.
    filtered: u32,
}

/// Where a packet's decrypted PDU and CRC go: the longest PDU, CTEInfo and
/// the CRC.
const DECRYPTED_LEN: usize = 2 + 1 + 255 + 3;

/// What [`Capture::on_packet`] made of a packet.
struct Seen {
    /// Send it to the host.
    keep: bool,
    direction: BleDirection,
    crypt: BleCrypt,
    /// Where to listen next for an AuxPtr.
    window: Option<rf::BleWindow>,
    /// The length of the decrypted PDU and CRC written in place of the
    /// packet's.
    decrypted: Option<usize>,
}

impl Seen {
    fn plain(keep: bool, window: Option<rf::BleWindow>) -> Self {
        Self {
            keep,
            direction: BleDirection::Unknown,
            crypt: BleCrypt::Plain,
            window,
            decrypted: None,
        }
    }
}

/// AES on the crypto engine; the main loop is its only user.
struct CryptoEngine;

impl ccsniff_ble::Aes128 for CryptoEngine {
    fn encrypt(&mut self, key: &[u8; 16], block: &mut [u8; 16]) {
        // SAFETY: the pointers are valid for 16 bytes; one caller context.
        let status = unsafe { sys::simplelink_aes128_encrypt(key.as_ptr(), block.as_mut_ptr()) };
        assert_eq!(status, 0, "AES engine error");
    }
}

impl ccsniff_ble::Ccm for CryptoEngine {
    fn decrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: u8,
        ciphertext: &[u8],
        mic: &[u8; 4],
        plaintext: &mut [u8],
    ) -> bool {
        assert_eq!(ciphertext.len(), plaintext.len());
        // SAFETY: the pointers are valid for their lengths; one caller
        // context.
        let status = unsafe {
            sys::simplelink_aes128_ccm_decrypt(
                key.as_ptr(),
                nonce.as_ptr(),
                aad,
                ciphertext.as_ptr(),
                ciphertext.len(),
                mic.as_ptr(),
                plaintext.as_mut_ptr(),
            )
        };
        assert!(status >= 0, "AES engine error");
        status == 1
    }
}

/// Primary advertising channel hopping.
struct Hop {
    channel: u8,
    dwell_ns: u64,
    next_ns: u64,
}

/// Following one advertiser through its advertising events, which visit
/// the primary channels in turn, so as to hear any CONNECT_IND to it.
///
/// Since Core 5.1 the order within an event may be random, as Shelly BLU
/// devices do. Waiting on the next channel for two gaps catches the next PDU
/// in either order, and that channel's successor is then the one left.
///
/// An extended advertiser's AUX_CONNECT_REQ comes on the secondary channel
/// its ADV_EXT_INDs all point to, so hearing any of them is enough.
struct Chase {
    target: IdentityMatch,
    /// Where the radio listens.
    channel: u8,
    /// When to move on, the target having been heard here: once a reply to
    /// it would have synced.
    move_at_ns: Option<u64>,
    /// When to move on without having heard the target here: once a reply
    /// would have synced had it come two gaps after the last.
    give_up_ns: Option<u64>,
    /// When and where the target was last heard.
    last_heard: Option<(u64, u8)>,
    /// From the start of the target's PDU until a reply to it would have
    /// synced.
    reply_ns: u64,
    /// The longest gap seen between the target's PDUs on successive
    /// channels, not counting those delayed by a SCAN_RSP.
    gap_ns: Option<u64>,
    /// A SCAN_REQ to the target was heard since its last PDU: the SCAN_RSP
    /// delays the next PDU by an unknown time.
    scanned: bool,
    /// When the last trigger to move on was sent.
    advanced_ns: u64,
    /// Bit n: the target advertises set n with extended advertising.
    sets: u16,
}

impl Chase {
    /// Where to wait for an event: where it starts in ascending order.
    const FIRST: u8 = 37;
    /// The longest gap between the PDUs of an advertising event (Vol 6
    /// Part B §4.4.2.2), and some.
    const EVENT_GAP_NS: u64 = 10_500_000;
    /// Beyond the nominal sync time: stopping earlier lost CONNECT_INDs.
    const SYNC_MARGIN_NS: u64 = 50_000;

    fn new(target: Identity, channel: u8) -> Self {
        Self {
            target: IdentityMatch::new(target),
            channel,
            move_at_ns: None,
            give_up_ns: None,
            last_heard: None,
            reply_ns: 0,
            gap_ns: None,
            scanned: false,
            advanced_ns: 0,
            sets: 0,
        }
    }

    fn is_target(&mut self, address: &Address) -> bool {
        self.target.matches(&mut CryptoEngine, address)
    }

    fn next(channel: u8) -> u8 {
        if channel == 39 { 37 } else { channel + 1 }
    }

    fn on_packet(&mut self, p: &rf::BlePacket, pdu: &[u8], phy: Phy, end_ns: u64) {
        if !p.crc_ok || p.channel < 37 {
            return;
        }
        let Some(adv) = AdvPdu::parse(pdu) else {
            return;
        };
        if !adv.adv_address().is_some_and(|a| self.is_target(&a)) {
            return;
        }
        let t = p.timestamp_ns;
        if adv.pdu_type == AdvPduType::ScanReq {
            if p.channel == self.channel {
                // No CONNECT_IND can follow.
                self.move_at_ns = Some(t);
                self.scanned = true;
            } else if self.last_heard.is_some_and(|(_, c)| c == p.channel)
                && Self::next(p.channel) == self.channel
            {
                // Received while stopping, the move already made.
                self.scanned = true;
                self.give_up_ns = None;
            }
            return;
        }
        let legacy = matches!(
            adv.pdu_type,
            AdvPduType::AdvInd
                | AdvPduType::AdvDirectInd
                | AdvPduType::AdvNonconnInd
                | AdvPduType::AdvScanInd
        );
        if !legacy || p.channel != self.channel {
            return;
        }
        if let Some((last, channel)) = self.last_heard {
            let gap = t.saturating_sub(last);
            if Self::next(channel) == self.channel && gap < Self::EVENT_GAP_NS && !self.scanned {
                self.gap_ns = Some(self.gap_ns.unwrap_or(0).max(gap));
            }
        }
        // Stopping the radio once a reply would have synced lets it finish
        // receiving that reply first.
        self.reply_ns = end_ns + T_IFS_NS + phy.sync_ns() + Self::SYNC_MARGIN_NS - t;
        self.move_at_ns = Some(t + self.reply_ns);
        self.give_up_ns = None;
        self.scanned = false;
        self.last_heard = Some((t, self.channel));
    }

    /// Whether the AuxPtr of extended advertising PDU `pdu` may lead to the
    /// target: its AdvA says, or else its set, once the target's are known.
    /// Others' auxiliary packets would take the radio off the primary channel.
    fn wants_aux(&mut self, pdu: &[u8]) -> bool {
        let Some(ext) = AdvPdu::parse(pdu).and_then(|adv| adv.extended()) else {
            return false;
        };
        let set = ext.header.adi.map(|adi| 1u16 << (adi >> 12));
        match ext.header.adv_a {
            Some(a) if self.is_target(&a) => {
                self.sets |= set.unwrap_or(0);
                true
            }
            Some(_) => false,
            None => self.sets == 0 || set.is_none_or(|set| self.sets & set != 0),
        }
    }

    /// Move on to the next channel; right after the target was heard, expect
    /// it there within two gaps.
    fn advance(&mut self, radio: &mut rf::Radio) {
        if !radio.advance_ring() {
            return;
        }
        let channel = Self::next(self.channel);
        self.channel = channel;
        self.advanced_ns = radio.now_ns();
        self.give_up_ns = None;
        if channel != Self::FIRST
            && !self.scanned
            && let (Some((t, heard)), Some(gap)) = (self.last_heard, self.gap_ns)
            && Self::next(heard) == channel
        {
            self.give_up_ns = Some(t + 2 * gap + self.reply_ns);
        }
    }

    /// Take the radio's word for the channel when it differs from what the
    /// triggers sent should have made it: one may have been lost.
    fn resync(&mut self, radio: &mut rf::Radio, now: u64) {
        if let Some(channel) = radio.ring_channel()
            && channel != self.channel
            && now.saturating_sub(self.advanced_ns) > 1_000_000
        {
            self.channel = channel;
        }
    }
}

/// `pdu`'s PHY and when it ended.
fn air(p: &rf::BlePacket, pdu: &[u8]) -> (Phy, u64) {
    let (phy, s8) = match p.phy {
        rf::BleRxPhy::Le1M => (Phy::Le1M, false),
        rf::BleRxPhy::Le2M => (Phy::Le2M, false),
        rf::BleRxPhy::LeCodedS8 => (Phy::LeCoded, true),
        rf::BleRxPhy::LeCodedS2 => (Phy::LeCoded, false),
    };
    (
        phy,
        p.timestamp_ns + ccsniff_ble::air_time_ns(phy, s8, pdu.len()),
    )
}

impl Capture {
    /// Account for `p`, decrypting it into `decrypted`. May start following
    /// a connection.
    fn on_packet(&mut self, p: &rf::BlePacket, decrypted: &mut [u8; DECRYPTED_LEN]) -> Seen {
        let pdu_len = p.pdu_and_crc.len().saturating_sub(3);
        let pdu = &p.pdu_and_crc[..pdu_len];
        let ours = self.is_connection_packet(p);
        if self.connection.is_some() && !ours {
            return Seen::plain(self.decide(p, pdu).keep, None);
        }
        let keep_crc = p.crc_ok || self.bad_crc;
        if let Some(c) = &mut self.connection {
            let (_, end_ns) = air(p, pdu);
            let buf = &mut decrypted[..p.pdu_and_crc.len()];
            buf.copy_from_slice(p.pdu_and_crc);
            let (direction, crypt) = c.on_packet(
                p.timestamp_ns,
                end_ns,
                &mut buf[..pdu_len],
                p.crc_ok,
                &mut CryptoEngine,
            );
            let direction = match direction {
                Direction::Unknown => BleDirection::Unknown,
                Direction::CentralToPeripheral => BleDirection::CentralToPeripheral,
                Direction::PeripheralToCentral => BleDirection::PeripheralToCentral,
            };
            let (crypt, decrypted) = match crypt {
                Crypt::Plain => (BleCrypt::Plain, None),
                Crypt::Encrypted => (BleCrypt::Encrypted, None),
                Crypt::Decrypted => {
                    // Without the MIC, the received CRC after it.
                    let len = pdu_len - 4;
                    buf.copy_within(pdu_len.., len);
                    (BleCrypt::Decrypted, Some(len + 3))
                }
            };
            return Seen {
                keep: keep_crc,
                direction,
                crypt,
                window: None,
                decrypted,
            };
        }
        let decision = self.decide(p, pdu);
        let wanted = decision.follow_aux
            && self
                .chase
                .as_mut()
                .is_none_or(|chase| p.crc_ok && chase.wants_aux(pdu));
        let window = if self.follow_aux && wanted {
            aux_window(p, self.follow_connections)
        } else {
            None
        };
        if let Some(chase) = &mut self.chase {
            let (phy, end_ns) = air(p, pdu);
            chase.on_packet(p, pdu, phy, end_ns);
        }
        if self.follow_connections && p.crc_ok {
            self.watch_connections(p, pdu, decision.keep);
        }
        Seen::plain(decision.keep, window)
    }

    /// Whether to keep `p`, which is not a followed connection's, and
    /// whether its AuxPtr may lead to a kept packet.
    fn decide(&mut self, p: &rf::BlePacket, pdu: &[u8]) -> Decision {
        let keep_crc = p.crc_ok || self.bad_crc;
        let Some(filter) = &mut self.filter else {
            return Decision {
                keep: keep_crc && p.rssi_dbm >= self.min_rssi_dbm,
                follow_aux: true,
            };
        };
        let (phy, _) = air(p, pdu);
        let decision = filter.decide(
            &mut CryptoEngine,
            &AdvPacket {
                pdu,
                crc_ok: p.crc_ok,
                channel: p.channel,
                phy,
                coded_s8: p.phy == rf::BleRxPhy::LeCodedS8,
                t_ns: p.timestamp_ns,
                rssi_dbm: p.rssi_dbm,
            },
        );
        Decision {
            keep: keep_crc && decision.keep,
            ..decision
        }
    }

    /// Whether `p`, received while a connection is followed, is one of its.
    fn is_connection_packet(&self, p: &rf::BlePacket) -> bool {
        p.channel <= 36 && p.timestamp_ns > self.advertising_until_ns
    }

    /// Note connectable advertisers, and follow the connection `pdu` sets
    /// up if it is a `kept` CONNECT_IND or AUX_CONNECT_REQ.
    fn watch_connections(&mut self, p: &rf::BlePacket, pdu: &[u8], kept: bool) {
        let Some(adv) = AdvPdu::parse(pdu) else {
            return;
        };
        self.advertisers.note(&adv);
        let Some(request) = adv.connect_ind().filter(|_| kept) else {
            return;
        };
        if let Some(chase) = &mut self.chase
            && !chase.is_target(&request.adv_a)
        {
            return;
        }
        // On a secondary channel, an AUX_CONNECT_REQ.
        let aux = p.channel <= 36;
        let csa2 = aux || self.advertisers.csa2(&request);
        let (phy, end_ns) = air(p, pdu);
        let mut connection = Connection::new(&request, end_ns, aux, phy, csa2);
        if let Some(ltk) = self.ltk {
            connection.set_ltk(ltk);
        }
        self.connection = Some(connection);
        // The connection's first packet comes milliseconds later.
        self.advertising_until_ns = if aux {
            end_ns + T_IFS_NS + ccsniff_ble::air_time_ns(phy, true, AUX_CONNECT_RSP_LEN)
        } else {
            0
        };
    }

    /// Move to the next primary advertising channel when the dwell time is
    /// up, unless AuxPtr or a connection is being followed.
    fn hop(&mut self, radio: &mut rf::Radio) {
        let Some(hop) = &mut self.hop else {
            return;
        };
        let now = radio.now_ns();
        if self.connection.is_some() || now < hop.next_ns {
            return;
        }
        let channel = if hop.channel == 39 {
            37
        } else {
            hop.channel + 1
        };
        if radio.set_ble_channel(channel) {
            hop.channel = channel;
            hop.next_ns = now + hop.dwell_ns;
        }
    }

    /// Move on after the target was heard, or was not heard in time; back
    /// to [`Chase::FIRST`] after a pause.
    fn chase(&mut self, radio: &mut rf::Radio) {
        let Some(chase) = &mut self.chase else {
            return;
        };
        if self.connection.is_some() {
            chase.move_at_ns = None;
            chase.give_up_ns = None;
            return;
        }
        let now = radio.now_ns();
        chase.resync(radio, now);
        if let Some(at) = chase.move_at_ns.take() {
            // Spinning: the UART write next would overshoot. Bounded against
            // a timestamp far off.
            let until = at.min(now + 1_000_000);
            while radio.now_ns() < until {}
            chase.advance(radio);
        } else if chase.give_up_ns.is_some_and(|t| now >= t) {
            chase.advance(radio);
        } else if chase.channel != Chase::FIRST
            && chase
                .last_heard
                .is_none_or(|(t, _)| now.saturating_sub(t) > Chase::EVENT_GAP_NS)
            // A trigger sent while the radio moves between receivers is lost.
            && radio.ring_channel() == Some(chase.channel)
        {
            chase.advance(radio);
            chase.give_up_ns = None;
        }
    }

    /// Keep the radio's window queue filled with the followed connection's
    /// next events, and stop following once it is over.
    fn follow(&mut self, radio: &mut rf::Radio) {
        let Some(c) = &mut self.connection else {
            return;
        };
        let now = radio.now_ns();
        if c.ended(now).is_some() {
            // Its windows still queued may hear it, as the peripheral's
            // acknowledgement of LL_TERMINATE_IND.
            if radio.pending_windows() == 0 {
                self.connection = None;
            }
            return;
        }
        // Bounded: after a long stall the supervision timeout ends it anyway.
        for _ in 0..16 {
            if radio.pending_windows() == rf::Radio::MAX_WINDOWS {
                break;
            }
            let e = c.next_event();
            if e.end_ns <= now + LATE_NS {
                continue;
            }
            radio.listen_ble(&rf::BleWindow {
                channel: e.channel,
                phy: match e.phy {
                    Phy::Le1M => rf::BlePhy::Le1M,
                    Phy::Le2M => rf::BlePhy::Le2M,
                    Phy::LeCoded => rf::BlePhy::LeCoded,
                },
                access_address: c.access_address,
                crc_init: c.crc_init,
                start_ns: e.start_ns,
                end_ns: e.end_ns,
            });
        }
    }
}

fn handle(
    board: &Board,
    uart: &mut Uart,
    radio: &mut rf::Radio,
    capture: &mut Capture,
    message: HostMessage,
) {
    if !matches!(message, HostMessage::GetHello) {
        *capture = Capture::default();
    }
    if let HostMessage::StartBle(rx) = message {
        // AuxPtr and CONNECT_IND only exist in advertising PDUs, and a
        // CONNECT_IND is only followed from the primary channels.
        let advertising = rx.access_address == BleRx::ADVERTISING_ACCESS_ADDRESS;
        capture.follow_aux = rx.follow_aux && advertising;
        capture.ltk = rx.ltk;
        capture.bad_crc = rx.bad_crc;
        capture.min_rssi_dbm = rx.min_rssi_dbm;
        capture.filter = advertising.then(|| {
            AdvFilter::new(
                rx.min_rssi_dbm,
                rx.adv_kinds,
                rx.addresses.iter().flatten().map(|&t| identity(t)),
            )
        });
        let primary = advertising && rx.channel > 36;
        capture.follow_connections = rx.follow_connections && primary;
        let dwell_ns = u64::from(rx.hop_dwell_ms) * 1_000_000;
        capture.chase = rx
            .target
            .filter(|_| primary)
            .map(|target| Chase::new(identity(target), rx.channel));
        capture.hop = (primary && dwell_ns > 0 && capture.chase.is_none()).then(|| Hop {
            channel: rx.channel,
            dwell_ns,
            next_ns: radio.now_ns() + dwell_ns,
        });
    }
    match message {
        HostMessage::GetHello => send(uart, &hello(board)),
        HostMessage::StartBle(rx) => radio.start(&rf::Config::Ble(rf::BleConfig {
            channel: rx.channel,
            phy: match rx.phy {
                BlePhy::Le1M => rf::BlePhy::Le1M,
                BlePhy::Le2M => rf::BlePhy::Le2M,
                BlePhy::LeCoded => rf::BlePhy::LeCoded,
            },
            access_address: rx.access_address,
            crc_init: rx.crc_init,
            ring: capture.chase.is_some(),
        })),
        // Out of range would program a frequency outside the band.
        HostMessage::StartIeee802154(rx) if Ieee802154Rx::CHANNELS.contains(&rx.channel) => {
            capture.bad_crc = rx.bad_fcs;
            capture.min_rssi_dbm = rx.min_rssi_dbm;
            radio.start(&rf::Config::Ieee802154(rf::Ieee802154Config {
                channel: rx.channel,
            }));
        }
        HostMessage::StartIeee802154(_) => {}
        HostMessage::Stop => radio.stop(),
        HostMessage::EnergyScan(scan) => {
            let valid = Ieee802154Rx::CHANNELS.contains(&scan.channel)
                && scan.duration_us <= EnergyScan::MAX_DURATION_US;
            let max_rssi_dbm = if valid {
                radio.energy_scan(scan.channel, scan.duration_us)
            } else {
                None
            };
            send(
                uart,
                &DeviceMessage::Energy(Energy {
                    channel: scan.channel,
                    max_rssi_dbm,
                }),
            );
        }
    }
}

fn identity(target: BleTarget) -> Identity {
    match target {
        BleTarget::Address(address) => Identity::Address(address),
        BleTarget::Irk(irk) => Identity::Irk(irk),
    }
}

/// Where to listen for the packet `p`'s AuxPtr points to, if any.
/// With `replies`, a connectable auxiliary packet's window lasts until an
/// AUX_CONNECT_REQ to it and the AUX_CONNECT_RSP would have started.
fn aux_window(p: &rf::BlePacket, replies: bool) -> Option<rf::BleWindow> {
    if !p.crc_ok {
        return None;
    }
    let pdu = &p.pdu_and_crc[..p.pdu_and_crc.len().saturating_sub(3)];
    let extended = AdvPdu::parse(pdu)?.extended()?;
    let aux = extended.header.aux_ptr?;
    let window = aux.window()?;
    let reply_ns = if replies && extended.adv_mode & 1 != 0 {
        let phy = match aux.phy {
            AuxPhy::Le1M => Phy::Le1M,
            AuxPhy::Le2M => Phy::Le2M,
            _ => Phy::LeCoded,
        };
        // Its length is not known yet: allow for the longest.
        ccsniff_ble::air_time_ns(phy, true, 2 + 255)
            + 2 * T_IFS_NS
            + ccsniff_ble::air_time_ns(phy, true, AUX_CONNECT_REQ_LEN)
    } else {
        0
    };
    // Secondary advertising channels are the general-purpose ones.
    if aux.channel > 36 {
        return None;
    }
    Some(rf::BleWindow {
        channel: aux.channel,
        phy: match aux.phy {
            AuxPhy::Le1M => rf::BlePhy::Le1M,
            AuxPhy::Le2M => rf::BlePhy::Le2M,
            AuxPhy::LeCoded => rf::BlePhy::LeCoded,
            AuxPhy::Reserved(_) => return None,
        },
        access_address: BleRx::ADVERTISING_ACCESS_ADDRESS,
        crc_init: BleRx::ADVERTISING_CRC_INIT,
        start_ns: p.timestamp_ns + u64::from(window.start_us) * 1000,
        end_ns: p.timestamp_ns + u64::from(window.end_us) * 1000 + reply_ns,
    })
}

/// Frame `packet` into `frame`, returning its length.
fn encode_packet(
    frame: &mut Frame,
    access_address: u32,
    seen: &Seen,
    decrypted: &[u8],
    packet: &rf::Packet,
) -> usize {
    let message = match packet {
        rf::Packet::Ble(p) => DeviceMessage::BlePacket(BlePacket {
            timestamp_ns: p.timestamp_ns,
            channel: p.channel,
            phy: match p.phy {
                rf::BleRxPhy::Le1M => BleRxPhy::Le1M,
                rf::BleRxPhy::Le2M => BleRxPhy::Le2M,
                rf::BleRxPhy::LeCodedS8 => BleRxPhy::LeCodedS8,
                rf::BleRxPhy::LeCodedS2 => BleRxPhy::LeCodedS2,
            },
            rssi_dbm: p.rssi_dbm,
            crc_ok: p.crc_ok,
            access_address,
            direction: seen.direction,
            crypt: seen.crypt,
            pdu_and_crc: match seen.decrypted {
                Some(len) => &decrypted[..len],
                None => p.pdu_and_crc,
            },
        }),
        rf::Packet::Ieee802154(p) => DeviceMessage::Ieee802154Packet(Ieee802154Packet {
            timestamp_ns: p.timestamp_ns,
            channel: p.channel,
            rssi_dbm: p.rssi_dbm,
            fcs_ok: p.fcs_ok,
            correlation: p.correlation,
            psdu: p.psdu,
        }),
    };
    encode(&message, frame)
}

fn hello(board: &Board) -> DeviceMessage<'static> {
    DeviceMessage::Hello(Hello {
        proto_version: PROTO_VERSION,
        firmware_version: board.firmware_version,
        board: board.name,
        chip: board.chip,
    })
}

/// Run the firmware on `board`.
///
/// # Safety
///
/// Call once, first thing from the board's entry point. `board.ble` and
/// `board.ieee802154` must point at the board's SysConfig radio statics (as
/// [`rf::Radio::new`] requires), `ble` at a `CMD_BLE5_RADIO_SETUP`.
/// `board.uart_pins` must meet [`simplelink_rt::debug_init`]'s contract.
pub unsafe fn run(board: &Board) -> ! {
    // SAFETY: per the contract of `run`; interrupts are not enabled yet.
    unsafe { simplelink_rt::debug_init(board.uart_pins) };
    // Last early-UART line: Board_init's GPIO_init takes the TX pin back.
    simplelink_rt::debug_write(b"\r\nboot\r\n");
    // SAFETY: once, before anything else uses the drivers.
    unsafe {
        Board_init();
        sys::NoRTOS_start();
    }
    simplelink_rt::debug_release();
    let mut uart = Uart::open(board.uart);
    // Plain text first, readable on a terminal while bringing a board up.
    uart.write(b"\r\nmai-ccsniff ");
    uart.write(board.firmware_version.as_bytes());
    uart.write(b" on ");
    uart.write(board.name.as_bytes());
    uart.write(b"\r\n");
    send(&mut uart, &hello(board));

    // SAFETY: per the contract of `run`; after Board_init.
    let mut radio = unsafe { rf::Radio::new(board.ble, board.ieee802154) };
    let mut next_stats = 0;
    let mut capture = Capture::default();
    let mut frame = [0u8; MAX_MESSAGE_LEN + framing::OVERHEAD];
    let mut decrypted = [0u8; DECRYPTED_LEN];

    // A polling loop rather than sleeping: the dongle is USB powered, and the
    // TI drivers offer no race-free way to wait for "UART or radio".
    let mut rx = [0u8; MAX_MESSAGE_LEN + framing::OVERHEAD];
    let mut len = 0;
    let mut next_read = 0;
    loop {
        if radio.now_ns() >= next_read {
            next_read = radio.now_ns() + UART_READ_INTERVAL_NS;
            if len == rx.len() {
                len = 0;
            }
            len += uart.read(&mut rx[len..]);
            while let Some((message, consumed)) = next_message(&rx[..len]) {
                if let Some(message) = message {
                    handle(board, &mut uart, &mut radio, &mut capture, message);
                }
                rx.copy_within(consumed..len, 0);
                len -= consumed;
            }
        }

        let access_address = match radio.config() {
            Some(rf::Config::Ble(c)) => c.access_address,
            _ => 0,
        };
        let drained = radio.next_packet(|p| {
            let seen = match p {
                rf::Packet::Ble(b) => capture.on_packet(b, &mut decrypted),
                rf::Packet::Ieee802154(f) => Seen::plain(
                    (f.fcs_ok || capture.bad_crc) && f.rssi_dbm >= capture.min_rssi_dbm,
                    None,
                ),
            };
            let access_address = match (&capture.connection, p) {
                (Some(c), rf::Packet::Ble(b)) if capture.is_connection_packet(b) => {
                    c.access_address
                }
                _ => access_address,
            };
            let len = if seen.keep {
                encode_packet(&mut frame, access_address, &seen, &decrypted, p)
            } else {
                capture.filtered += 1;
                0
            };
            (len, seen.window)
        });
        // Before the UART write, which takes longer than many AuxPtr
        // offsets and connection intervals.
        capture.follow(&mut radio);
        capture.hop(&mut radio);
        capture.chase(&mut radio);
        if let Some((len, window)) = drained {
            if let Some(window) = window {
                radio.listen_ble(&window);
            }
            uart.write(&frame[..len]);
        }

        // Also keeps the radio timer extension current.
        let now = radio.now_ns();
        if radio.is_running() && now >= next_stats {
            let c = radio.counters();
            send(
                &mut uart,
                &DeviceMessage::Stats(Stats {
                    crc_ok: c.crc_ok,
                    crc_bad: c.crc_bad,
                    dropped: c.dropped,
                    filtered: capture.filtered,
                }),
            );
            next_stats = now + STATS_INTERVAL_NS;
        }
    }
}
