// SPDX-License-Identifier: MIT OR Apache-2.0

//! `capture ble` and `capture 802154`: print packets as they arrive and
//! optionally write pcapng.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::Args;
use sniff_ble::{
    ADVERTISING_ACCESS_ADDRESS, AdvFilter, AdvKind, AdvPdu, AdvPduType, Control, Crypt, DataPdu,
    Direction, Encryption, Identity, MAX_IDENTITIES, Phy, RxPhy,
};
use sniff_proto::{
    Antenna, BlePacket, BleRx, DeviceMessage, Ieee802154Packet, Ieee802154Rx, Stats,
};

use crate::board::Dongle;
use crate::device::Device;
use crate::pcap::{self, linktype};
use crate::wpan;
use crate::{
    check_antenna, parse_address, parse_adv_kind, parse_antenna, parse_identity, parse_key,
    parse_phy,
};

/// Options of both protocols.
#[derive(Args)]
pub struct Output {
    /// Write pcapng to this file, or `-` for stdout (for `wireshark -k -i -`).
    #[arg(short, long)]
    write: Option<PathBuf>,
    /// Keep packets with a bad CRC (FCS for 802.15.4), which the dongle
    /// leaves out by default.
    #[arg(long)]
    bad_crc: bool,
    /// Leave out packets weaker than this many dBm; for BLE, not those of a
    /// followed connection.
    #[arg(long, allow_hyphen_values = true)]
    min_rssi: Option<i8>,
    /// Antenna to receive with, on boards that can switch (XIAO MG24):
    /// `onboard`, part of the board, or `external`, on its connector.
    /// Onboard by default.
    #[arg(long, value_parser = parse_antenna)]
    antenna: Option<Antenna>,
    /// Don't print packets.
    #[arg(short, long)]
    quiet: bool,
}

/// Options of `capture ble`.
#[derive(Args)]
pub struct BleArgs {
    /// Stay on this Link Layer channel index (37, 38 and 39 are the primary
    /// advertising channels) rather than hopping over 37, 38 and 39.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=39))]
    channel: Option<u8>,
    /// Milliseconds on each primary advertising channel when hopping.
    #[arg(long, default_value_t = 100, conflicts_with = "channel",
          value_parser = clap::value_parser!(u16).range(1..))]
    dwell: u16,
    /// Rather than hopping, follow the advertiser with this address
    /// (aa:bb:cc:dd:ee:ff), and with --follow-connections only its
    /// connections: a legacy advertiser
    /// from channel to channel through each of its advertising events, an
    /// extended one from channel 37 to its secondary channel packets, others'
    /// being skipped. A legacy advertiser's SCAN_RSPs are mostly missed, the
    /// dongle having moved on, and so are PDUs of advertisers that visit the
    /// channels in random order.
    #[arg(long, value_parser = parse_address, conflicts_with_all = ["channel", "dwell"])]
    target: Option<[u8; 6]>,
    /// As --target, the advertiser whose resolvable private addresses this
    /// IRK resolves: 32 hex digits, most significant first as the Core
    /// specification writes keys. BlueZ stores keys least significant first.
    #[arg(long, value_parser = parse_key, conflicts_with_all = ["channel", "dwell", "target"])]
    irk: Option<[u8; 16]>,
    /// Decrypt followed connections with this Long Term Key, 32 hex digits
    /// most significant first, from their next encryption start.
    #[arg(long, value_parser = parse_key, requires = "follow_connections")]
    ltk: Option<[u8; 16]>,
    /// PHY: `1m`, `2m` or `coded`.
    #[arg(long, value_parser = parse_phy, default_value = "1m")]
    phy: Phy,
    /// Stay on --channel rather than following extended advertising to its
    /// secondary channel packets.
    #[arg(long)]
    no_aux: bool,
    /// Follow the connections that CONNECT_IND and AUX_CONNECT_REQ packets
    /// set up, to their end. Meanwhile most advertising is missed and
    /// hopping pauses.
    #[arg(long)]
    follow_connections: bool,
    /// Keep only advertising channel packets carrying this address
    /// (aa:bb:cc:dd:ee:ff) or an address this IRK (32 hex digits) resolves,
    /// in any address field; extended advertising PDUs without an address
    /// go by the ADI of one with. Up to 8; with --follow-connections, only
    /// their connections are followed.
    #[arg(long = "address", value_name = "ADDRESS_OR_IRK", value_parser = parse_identity)]
    addresses: Vec<Identity>,
    /// Keep only advertising channel packets of these PDU types, comma
    /// separated, as ADV_IND,SCAN_RSP,CONNECT_IND; secondary channel ones are
    /// AUX_ADV_IND, AUX_CHAIN_IND, AUX_SCAN_REQ, AUX_SCAN_RSP, AUX_CONNECT_REQ
    /// and AUX_CONNECT_RSP.
    #[arg(long, value_delimiter = ',', value_parser = parse_adv_kind)]
    types: Vec<AdvKind>,
    #[command(flatten)]
    output: Output,
}

/// Options of `capture 802154`.
#[derive(Args)]
pub struct Ieee802154Args {
    /// Channel, 11 to 26 (2405 to 2480 MHz).
    #[arg(long, value_parser = clap::value_parser!(u8).range(11..=26))]
    channel: u8,
    #[command(flatten)]
    output: Output,
}

impl BleArgs {
    /// The capture asked for.
    pub fn target(&self) -> Result<Target> {
        let target = match (self.target, self.irk) {
            (Some(address), _) => Some(Identity::Address(address)),
            (_, Some(irk)) => Some(Identity::Irk(irk)),
            (None, None) => None,
        };
        let mut rx = BleRx {
            channel: self.channel.unwrap_or(37),
            phy: self.phy,
            follow_aux: !self.no_aux,
            follow_connections: self.follow_connections,
            hop_dwell_ms: if self.channel.is_none() && target.is_none() {
                self.dwell
            } else {
                0
            },
            target,
            ltk: self.ltk,
            bad_crc: self.output.bad_crc,
            min_rssi_dbm: self.output.min_rssi.unwrap_or(i8::MIN),
            antenna: self.output.antenna,
            ..BleRx::advertising(0, Phy::Le1M)
        };
        if self.addresses.len() > MAX_IDENTITIES {
            bail!("at most {} addresses and IRKs", MAX_IDENTITIES);
        }
        for (slot, &address) in rx.addresses.iter_mut().zip(&self.addresses) {
            *slot = Some(address);
        }
        if !self.types.is_empty() {
            rx.adv_kinds = self.types.iter().fold(0, |bits, k| bits | k.bit());
        }
        let connects = AdvKind::ConnectInd.bit() | AdvKind::AuxConnectReq.bit();
        if rx.follow_connections && rx.adv_kinds & connects == 0 {
            bail!("following connections needs CONNECT_IND or AUX_CONNECT_REQ among the PDU types");
        }
        Ok(Target::Ble(rx))
    }
}

impl Ieee802154Args {
    /// The capture asked for.
    pub fn target(&self) -> Target {
        Target::Ieee802154(Ieee802154Rx {
            bad_fcs: self.output.bad_crc,
            min_rssi_dbm: self.output.min_rssi.unwrap_or(i8::MIN),
            antenna: self.output.antenna,
            ..Ieee802154Rx::new(self.channel)
        })
    }
}

/// The pcapng interface description's account of the filters.
fn describe_filters(bad_crc: bool, min_rssi_dbm: i8, rx: Option<&BleRx>) -> String {
    let mut out = String::from(if bad_crc {
        ", bad CRC kept"
    } else {
        ", good CRC only"
    });
    if min_rssi_dbm > i8::MIN {
        let _ = write!(out, ", at least {min_rssi_dbm} dBm");
    }
    let Some(rx) = rx else {
        return out;
    };
    let addresses: Vec<String> = rx
        .addresses
        .iter()
        .flatten()
        .map(|a| match *a {
            Identity::Address(bytes) => sniff_ble::Address {
                bytes,
                random: false,
            }
            .to_string(),
            // Not the key itself: captures get shared.
            Identity::Irk(_) => "an IRK's".into(),
        })
        .collect();
    if !addresses.is_empty() {
        let _ = write!(out, ", only addresses {}", addresses.join(", "));
    }
    if rx.adv_kinds != AdvFilter::ALL_KINDS {
        let kinds: Vec<_> = AdvKind::ALL
            .iter()
            .filter(|k| rx.adv_kinds & k.bit() != 0)
            .map(|k| k.name())
            .collect();
        let _ = write!(out, ", only {}", kinds.join(", "));
    }
    out
}

/// What to capture.
#[derive(Debug, Clone, Copy)]
pub enum Target {
    Ble(BleRx),
    Ieee802154(Ieee802154Rx),
}

impl Target {
    /// Human-readable capture settings, also the pcapng interface description.
    pub fn describe(&self) -> String {
        let mut out = match self {
            Target::Ble(rx) => format!(
                "BLE {}, {:?}{}{}{}",
                if let Some(target) = rx.target {
                    match target {
                        Identity::Address(bytes) => format!(
                            "channels 37, 38 and 39 following advertiser {}",
                            sniff_ble::Address {
                                bytes,
                                random: false
                            }
                        ),
                        // Not the key itself: captures get shared.
                        Identity::Irk(_) => {
                            "channels 37, 38 and 39 following the advertiser of an IRK".into()
                        }
                    }
                } else if rx.hop_dwell_ms > 0 {
                    format!(
                        "channels 37, 38 and 39 hopping, {} ms each",
                        rx.hop_dwell_ms
                    )
                } else {
                    format!(
                        "channel {} ({} MHz)",
                        rx.channel,
                        sniff_ble::frequency_mhz(rx.channel)
                    )
                },
                rx.phy,
                match (rx.follow_aux, rx.follow_connections) {
                    (true, true) => ", following AuxPtr and connections",
                    (true, false) => ", following AuxPtr",
                    (false, true) => ", following connections",
                    (false, false) => "",
                },
                if rx.ltk.is_some() {
                    ", decrypting with an LTK"
                } else {
                    ""
                },
                describe_filters(rx.bad_crc, rx.min_rssi_dbm, Some(rx)),
            ),
            Target::Ieee802154(rx) => format!(
                "IEEE 802.15.4 channel {} ({} MHz), O-QPSK 250 kb/s, no address filter{}",
                rx.channel,
                ieee802154_frequency_mhz(rx.channel),
                describe_filters(rx.bad_fcs, rx.min_rssi_dbm, None).replace("CRC", "FCS"),
            ),
        };
        out.push_str(match self.antenna() {
            Some(Antenna::Onboard) => ", onboard antenna",
            Some(Antenna::External) => ", external antenna",
            None => "",
        });
        out
    }

    /// The antenna asked for.
    pub fn antenna(&self) -> Option<Antenna> {
        match self {
            Target::Ble(rx) => rx.antenna,
            Target::Ieee802154(rx) => rx.antenna,
        }
    }

    fn start(&self, device: &mut Device) -> Result<(), crate::device::Error> {
        match self {
            Target::Ble(rx) => device.start_ble(rx),
            Target::Ieee802154(rx) => device.start_ieee802154(rx),
        }
    }
}

/// Centre frequency of a 2.4 GHz O-QPSK channel (11 to 26).
pub fn ieee802154_frequency_mhz(channel: u8) -> u32 {
    2405 + 5 * (u32::from(channel) - 11)
}

/// A received packet of either protocol.
pub enum Packet<'a> {
    Ble(BlePacket<'a>),
    Ieee802154(Ieee802154Packet<'a>),
}

impl Packet<'_> {
    fn timestamp_ns(&self) -> u64 {
        match self {
            Packet::Ble(p) => p.timestamp_ns,
            Packet::Ieee802154(p) => p.timestamp_ns,
        }
    }
}

/// Maps the device's clock onto wall-clock time, anchored at the first
/// packet so that intervals between packets keep the radio timer's precision.
#[derive(Default)]
pub struct Clock {
    anchor: Option<(u64, u64)>,
}

impl Clock {
    /// Wall-clock nanoseconds since the Unix epoch of a device timestamp.
    pub fn wall_ns(&mut self, device_ns: u64) -> u64 {
        let (device0, wall0) = *self.anchor.get_or_insert_with(|| {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            (device_ns, now.as_nanos() as u64)
        });
        wall0.wrapping_add(device_ns.wrapping_sub(device0))
    }

    /// Seconds since the first packet.
    pub fn relative_s(&self, device_ns: u64) -> f64 {
        self.anchor.map_or(0.0, |(device0, _)| {
            device_ns.wrapping_sub(device0) as f64 * 1e-9
        })
    }
}

/// Set by Ctrl-C, SIGTERM or SIGHUP; Wireshark stops an extcap with SIGTERM.
pub fn stop_signal() -> Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    ctrlc::set_handler(move || flag.store(true, Ordering::Relaxed))
        .context("installing the signal handler")?;
    Ok(stop)
}

/// Capture `target` until `stop` is set or `on_packet` fails, handing each
/// packet over with its wall-clock time and the seconds since the first
/// packet. Returns the device's last counters.
pub fn stream(
    device: &mut Device,
    target: &Target,
    stop: &AtomicBool,
    mut on_packet: impl FnMut(&Packet<'_>, u64, f64) -> io::Result<()>,
) -> Result<Stats> {
    // A capture left running, its host killed, sends on until stopped. The
    // answer to Hello follows its last packet, so none ends up in this one.
    device.stop()?;
    device.hello()?;
    target.start(device)?;
    let mut clock = Clock::default();
    let mut stats = Stats::default();
    let result = loop {
        if stop.load(Ordering::Relaxed) {
            break Ok(());
        }
        let step = device.recv(Duration::from_millis(200), |message| {
            let packet = match message {
                DeviceMessage::BlePacket(p) => Packet::Ble(p),
                DeviceMessage::Ieee802154Packet(p) => Packet::Ieee802154(p),
                DeviceMessage::Stats(s) => {
                    stats = s;
                    return Ok(());
                }
                DeviceMessage::Hello(_) | DeviceMessage::Energy(_) => return Ok(()),
            };
            let t = packet.timestamp_ns();
            let wall = clock.wall_ns(t);
            on_packet(&packet, wall, clock.relative_s(t))
        });
        match step {
            Ok(Some(Ok(()))) | Ok(None) => {}
            // The pcapng reader went away: a normal end.
            Ok(Some(Err(e))) if e.kind() == io::ErrorKind::BrokenPipe => break Ok(()),
            Ok(Some(Err(e))) => break Err(e.into()),
            Err(e) => break Err(e.into()),
        }
    };
    // Best effort: the firmware also replaces a capture on the next start.
    let _ = device.stop();
    result.map(|()| stats)
}

/// `capture ble`: run until Ctrl-C.
pub fn ble(dongle: &Dongle, args: &BleArgs) -> Result<()> {
    run(dongle, &args.target()?, &args.output)
}

/// `capture 802154`: run until Ctrl-C.
pub fn ieee802154(dongle: &Dongle, args: &Ieee802154Args) -> Result<()> {
    run(dongle, &args.target(), &args.output)
}

fn run(dongle: &Dongle, target: &Target, args: &Output) -> Result<()> {
    check_antenna(dongle.board, target.antenna())?;
    let stop = stop_signal()?;
    let (mut device, _hello) = Device::open(dongle)
        .with_context(|| format!("talking to the firmware on {}", dongle.path.display()))?;
    let description = target.describe();

    let mut pcap = match &args.write {
        None => None,
        Some(path) => {
            let out: Box<dyn Write> = if path == Path::new("-") {
                Box::new(io::stdout().lock())
            } else {
                Box::new(
                    File::create(path).with_context(|| format!("creating {}", path.display()))?,
                )
            };
            Some(PcapSink::new(out, target)?)
        }
    };
    // pcapng on stdout leaves no room for text there.
    let print = !args.quiet && args.write.as_deref() != Some(Path::new("-"));

    eprintln!("capturing {description}; Ctrl-C stops");
    let mut shown = 0u64;
    let mut lines = Lines::default();
    let stats = stream(&mut device, target, &stop, |packet, wall, t| {
        if let Some(sink) = pcap.as_mut() {
            sink.write(packet, wall)?;
        }
        if print {
            println!("{}", lines.line(t, packet));
        }
        shown += 1;
        Ok(())
    })?;
    eprintln!(
        "{shown} packets; device counted {} with good CRC, {} bad, {} dropped, {} filtered out; link {:?}",
        stats.crc_ok,
        stats.crc_bad,
        stats.dropped,
        stats.filtered,
        device.link_errors()
    );
    Ok(())
}

/// A pcapng stream with one interface.
pub struct PcapSink<W: Write> {
    writer: pcap::Writer<W>,
    id: u32,
}

impl<W: Write> PcapSink<W> {
    /// Write the headers, describing `target` in the interface block.
    pub fn new(out: W, target: &Target) -> io::Result<Self> {
        let (linktype, snaplen) = match target {
            Target::Ble(_) => (linktype::BLUETOOTH_LE_LL_WITH_PHDR, pcap::BLE_SNAPLEN),
            Target::Ieee802154(_) => (linktype::IEEE802_15_4_TAP, pcap::IEEE802154_SNAPLEN),
        };
        let mut writer = pcap::Writer::new(out)?;
        let id = writer.interface(linktype, "mai-sniff", &target.describe(), snaplen)?;
        Ok(Self { writer, id })
    }

    /// Append `packet` at wall-clock time `wall_ns`.
    pub fn write(&mut self, packet: &Packet<'_>, wall_ns: u64) -> io::Result<()> {
        let record = match packet {
            Packet::Ble(p) => pcap::btle_rf(p),
            Packet::Ieee802154(p) => pcap::wpan_tap(p),
        };
        self.writer.packet(self.id, wall_ns, &record)
    }
}

/// One line per packet: time, channel, signal, then a summary.
#[derive(Default)]
pub struct Lines {
    /// The connection being shown and whether its PDUs are encrypted.
    access_address: u32,
    encryption: Encryption,
    /// A PDU of the connection was decrypted.
    decrypting: bool,
}

fn ieee802154_line(t: f64, packet: &Ieee802154Packet<'_>) -> String {
    let mut out = format!(
        "{t:12.6} ch{:<2} {:>4} dBm",
        packet.channel, packet.rssi_dbm
    );
    if !packet.fcs_ok {
        out.push_str(" FCS!");
    }
    let Some(h) = wpan::Header::parse(packet.psdu) else {
        let _ = write!(out, "  (truncated, {} bytes)", packet.psdu.len());
        return out;
    };
    let _ = write!(out, "  {:<8}", h.frame_type.name());
    if let Some(seq) = h.seq {
        let _ = write!(out, " seq {seq:<3}");
    }
    let end = |pan: Option<u16>, addr: Option<wpan::Address>| match (pan, addr) {
        (Some(pan), Some(a)) => format!("{pan:04x}/{a}"),
        (Some(pan), None) => format!("{pan:04x}/-"),
        (None, Some(a)) => a.to_string(),
        (None, None) => String::new(),
    };
    let src = end(h.src_pan, h.src);
    let dst = end(h.dst_pan, h.dst);
    if !src.is_empty() || !dst.is_empty() {
        let _ = write!(out, " {} -> {}", or_dash(&src), or_dash(&dst));
    }
    if h.security {
        out.push_str(" secured");
    }
    if h.ack_request {
        out.push_str(" ack-req");
    }
    let _ = write!(out, " {}B", packet.psdu.len());
    out
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// Append a data channel PDU's summary to `out`.
fn data_line(out: &mut String, direction: Direction, pdu: &[u8], plain: bool) {
    out.push_str(match direction {
        Direction::Unknown => "  ?>?",
        Direction::CentralToPeripheral => "  C>P",
        Direction::PeripheralToCentral => "  P>C",
    });
    let Some(d) = DataPdu::parse(pdu) else {
        out.push_str(" (short)");
        return;
    };
    let _ = write!(
        out,
        " sn{} nesn{}{}",
        u8::from(d.sn),
        u8::from(d.nesn),
        if d.md { " md" } else { "" }
    );
    if !plain {
        let kind = match d.llid {
            3 => "LL control",
            2 => "L2CAP",
            _ => "L2CAP continuation",
        };
        let _ = write!(out, "  {kind} encrypted {} bytes", d.payload.len());
        return;
    }
    match (d.llid, d.control()) {
        (_, Some(control)) => {
            let opcode = d.payload[0];
            let _ = write!(out, "  {}", sniff_ble::control_name(opcode));
            match control {
                Control::ConnectionUpdate(u) => {
                    let _ = write!(
                        out,
                        " interval {}us instant {}",
                        u32::from(u.interval) * 1250,
                        u.instant
                    );
                }
                Control::ChannelMap { map, instant } => {
                    let _ = write!(out, " {} channels instant {instant}", map.count());
                }
                Control::PhyUpdate {
                    c_to_p,
                    p_to_c,
                    instant,
                } => {
                    let _ = write!(out, " {c_to_p:?}/{p_to_c:?} instant {instant}");
                }
                Control::Terminate { error } => {
                    let _ = write!(out, " error 0x{error:02x}");
                }
                Control::Other(_) => {}
            }
        }
        (1, None) if d.payload.is_empty() => out.push_str("  empty"),
        (1, None) => {
            let _ = write!(out, "  L2CAP continuation {} bytes", d.payload.len());
        }
        (2, None) => {
            let _ = write!(out, "  L2CAP {} bytes", d.payload.len());
        }
        _ => {
            let _ = write!(out, "  LLID {} {} bytes", d.llid, d.payload.len());
        }
    }
}

impl Lines {
    /// Packets must come in order, as received.
    pub fn line(&mut self, t: f64, packet: &Packet<'_>) -> String {
        match packet {
            Packet::Ble(p) => self.ble_line(t, p),
            Packet::Ieee802154(p) => ieee802154_line(t, p),
        }
    }

    /// Whether data PDU `pdu` of `packet` is plain.
    fn plain(&mut self, packet: &BlePacket<'_>, pdu: &[u8]) -> bool {
        if packet.access_address != self.access_address {
            self.access_address = packet.access_address;
            self.encryption = Encryption::default();
            self.decrypting = false;
        }
        let tracked = match DataPdu::parse(pdu) {
            Some(d) if packet.crc_ok => self.encryption.on_pdu(&d),
            _ => !self.encryption.active(),
        };
        // The firmware's view, once it has keys, also covers pauses.
        match packet.crypt {
            Crypt::Decrypted => {
                self.decrypting = true;
                true
            }
            Crypt::Encrypted => false,
            Crypt::Plain => self.decrypting || tracked,
        }
    }

    fn ble_line(&mut self, t: f64, packet: &BlePacket<'_>) -> String {
        let mut out = format!(
            "{t:12.6} ch{:<2} {:>4} dBm",
            packet.channel, packet.rssi_dbm
        );
        match packet.phy {
            RxPhy::Le1M => {}
            RxPhy::Le2M => out.push_str(" 2M"),
            RxPhy::LeCodedS8 => out.push_str(" S8"),
            RxPhy::LeCodedS2 => out.push_str(" S2"),
        }
        if !packet.crc_ok {
            out.push_str(" CRC!");
        }
        let pdu = &packet.pdu_and_crc[..packet.pdu_and_crc.len().saturating_sub(3)];
        if packet.access_address != ADVERTISING_ACCESS_ADDRESS {
            let plain = self.plain(packet, pdu);
            data_line(&mut out, packet.direction, pdu, plain);
            if packet.crypt == Crypt::Decrypted {
                out.push_str("  (decrypted)");
            }
            return out;
        }
        let Some(adv) = AdvPdu::parse(pdu) else {
            out.push_str("  (empty)");
            return out;
        };
        let name = packet.kind.map_or("reserved", AdvKind::name);
        let _ = write!(out, "  {name:<15}");
        if let Some(a) = adv.adv_address() {
            let _ = write!(out, " {a}{}", if a.random { "r" } else { " " });
        }
        if let Some(p) = adv.peer_address() {
            let verb = match adv.pdu_type {
                AdvPduType::ScanReq => "scanned by",
                AdvPduType::ConnectInd => "connected by",
                _ => "to",
            };
            let _ = write!(out, " {verb} {p}{}", if p.random { "r" } else { "" });
        }
        if let Some(c) = adv.connect_ind() {
            let _ = write!(
                out,
                " aa 0x{:08x} interval {}us",
                c.ll.access_address,
                u32::from(c.ll.interval) * 1250
            );
        }
        if let Some(ext) = adv.extended() {
            if let Some(adi) = ext.header.adi {
                let _ = write!(out, " set {} did {}", adi >> 12, adi & 0xfff);
            }
            if let Some(aux) = ext.header.aux_ptr {
                let phy = match aux.phy {
                    Some(Phy::Le1M) => "1M",
                    Some(Phy::Le2M) => "2M",
                    Some(Phy::LeCoded) => "coded",
                    None => "?",
                };
                let _ = write!(out, " aux ch{} {phy} +{}us", aux.channel, aux.offset_us);
            }
        }
        if let Some(ad) = adv.adv_data() {
            if let Some(name) = ad.local_name() {
                let _ = write!(out, " \"{}\"", String::from_utf8_lossy(name).escape_debug());
            }
            if let Some(company) = ad.company_id() {
                let _ = write!(out, " mfr 0x{company:04x}");
            }
        }
        out
    }
}
