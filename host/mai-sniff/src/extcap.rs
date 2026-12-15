// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wireshark extcap mode, entered when Wireshark runs this binary from its
//! extcap directory:
//!
//! ```sh
//! ln -s "$PWD/target/release/mai-sniff" ~/.local/lib/wireshark/extcap/
//! ```
//!
//! stdout carries the extcap protocol, then pcapng; Wireshark shows anything
//! on stderr as a capture error, so diagnostics go to the file named by
//! `MAI_SNIFF_EXTCAP_LOG` and only fatal errors reach stderr.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail};
use sniff_host::board::{self, Dongle};
use sniff_host::device::Device;
use sniff_host::pcap::linktype;
use sniff_proto::{Antenna, BlePhy, BleRx, BleTarget, Ieee802154Rx};

use crate::capture::{self, PcapSink, Target};

/// Appended to a port's path to name its 802.15.4 interface; the bare path
/// is the BLE one. Two interfaces rather than a protocol option because the
/// channel lists differ and Wireshark saves options per interface.
const BLE_SUFFIX: &str = "-ble";
const IEEE802154_SUFFIX: &str = "-802154";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Ble,
    Ieee802154,
}

/// The dongle and protocol an interface value names: the dongle's
/// [`Dongle::short_name`], the full path being too long for Wireshark's
/// interface list.
fn interface(value: &str) -> Result<(&str, Protocol)> {
    if let Some(name) = value.strip_suffix(BLE_SUFFIX) {
        Ok((name, Protocol::Ble))
    } else if let Some(name) = value.strip_suffix(IEEE802154_SUFFIX) {
        Ok((name, Protocol::Ieee802154))
    } else {
        bail!("{value}: not one of this extcap's interfaces")
    }
}

/// The attached dongle called `name`.
fn dongle(name: &str) -> Result<Dongle> {
    board::find()
        .into_iter()
        .find(|d| d.short_name().as_deref() == Some(name))
        .with_context(|| format!("no dongle {name} attached"))
}

/// Whether `args` (without the program name) are an extcap invocation.
pub fn is_extcap(args: &[String]) -> bool {
    args.iter()
        .any(|a| a.starts_with("--extcap-") || a == "--capture")
}

/// Options taking a value. The capture dialog's `call=` names use
/// underscores, which Wireshark needs to derive preference names.
const VALUE_OPTIONS: &[&str] = &[
    "--extcap-interface",
    "--fifo",
    "--extcap-control-in",
    "--extcap-control-out",
    "--extcap-capture-filter",
    "--extcap-reload-option",
    "--channel",
    "--phy",
    "--dwell",
    "--target",
    "--irk",
    "--ltk",
    "--min_rssi",
    "--addresses",
    "--types",
    "--antenna",
];
const FLAG_OPTIONS: &[&str] = &[
    "--extcap-interfaces",
    "--extcap-dlts",
    "--extcap-config",
    "--extcap-version",
    "--capture",
    "--debug",
    "--bad_crc",
    "--no_aux",
    "--follow_connections",
];

struct Options {
    values: HashMap<&'static str, String>,
    flags: Vec<&'static str>,
}

impl Options {
    /// Unknown options are errors: a mistyped option must not quietly give
    /// a capture of something else.
    fn parse(args: &[String]) -> Result<Self> {
        let mut values = HashMap::new();
        let mut flags = Vec::new();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            // Wireshark passes `--extcap-version=4.4`.
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (arg.as_str(), None),
            };
            if let Some(&known) = VALUE_OPTIONS.iter().find(|&&o| o == name) {
                let value = match inline {
                    Some(v) => v,
                    None => args
                        .next()
                        .with_context(|| format!("{name} needs a value"))?
                        .clone(),
                };
                values.insert(known, value);
            } else if let Some(&known) = FLAG_OPTIONS.iter().find(|&&o| o == name) {
                flags.push(known);
            } else {
                bail!("unknown option {arg}");
            }
        }
        Ok(Self { values, flags })
    }

    /// The protocol of `--extcap-interface`; BLE when absent, as for an
    /// older Wireshark that asks without naming one.
    fn protocol(&self) -> Result<Protocol> {
        self.get("--extcap-interface")
            .map_or(Ok(Protocol::Ble), |v| Ok(interface(v)?.1))
    }

    fn has(&self, flag: &str) -> bool {
        self.flags.contains(&flag)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// `--min_rssi`; the dialog's default -128 keeps all.
    fn min_rssi(&self) -> Result<i8> {
        match self.get("--min_rssi").filter(|t| !t.is_empty()) {
            None => Ok(i8::MIN),
            Some(text) => text
                .parse()
                .with_context(|| format!("--min_rssi must be -128 to 127 dBm, not {text}")),
        }
    }

    fn antenna(&self) -> Result<Option<Antenna>> {
        self.get("--antenna")
            .map(|t| crate::parse_antenna(t).map_err(anyhow::Error::msg))
            .transpose()
    }

    fn target(&self, protocol: Protocol) -> Result<Target> {
        let channel = |default: u8, range: std::ops::RangeInclusive<u8>| match self.get("--channel")
        {
            None => Ok(default),
            Some(text) => match text.parse::<u8>() {
                Ok(n) if range.contains(&n) => Ok(n),
                _ => bail!(
                    "--channel must be {} to {}, not {text}",
                    range.start(),
                    range.end()
                ),
            },
        };
        match protocol {
            Protocol::Ble => {
                let phy = match self.get("--phy").unwrap_or("1m") {
                    "1m" => BlePhy::Le1M,
                    "2m" => BlePhy::Le2M,
                    "coded" => BlePhy::LeCoded,
                    other => bail!("--phy must be 1m, 2m or coded, not {other}"),
                };
                let hop = matches!(self.get("--channel"), None | Some("hop"));
                let dwell = match self.get("--dwell") {
                    None => 100,
                    Some(text) => match text.parse::<u16>() {
                        Ok(n) if n > 0 => n,
                        _ => bail!("--dwell must be 1 to 65535 ms, not {text}"),
                    },
                };
                // Wireshark may pass an emptied text field.
                let text = |name| self.get(name).filter(|t| !t.is_empty());
                let target = match (text("--target"), text("--irk")) {
                    (Some(_), Some(_)) => bail!("--target and --irk exclude each other"),
                    (Some(text), None) => Some(BleTarget::Address(
                        crate::parse_address(text).map_err(anyhow::Error::msg)?,
                    )),
                    (None, Some(text)) => Some(BleTarget::Irk(
                        crate::parse_key(text).map_err(anyhow::Error::msg)?,
                    )),
                    (None, None) => None,
                };
                let ltk = text("--ltk")
                    .map(|t| crate::parse_key(t).map_err(anyhow::Error::msg))
                    .transpose()?;
                let follow_connections = self.has("--follow_connections");
                if ltk.is_some() && !follow_connections {
                    bail!("--ltk decrypts followed connections: add --follow_connections");
                }
                // Following a target overrides the channel selector.
                let channel = if hop || target.is_some() {
                    37
                } else {
                    channel(37, 0..=39)?
                };
                let list = |name| {
                    text(name)
                        .unwrap_or("")
                        .split([',', ' '])
                        .filter(|t| !t.is_empty())
                };
                let addresses = list("--addresses")
                    .map(|t| crate::parse_identity(t).map_err(anyhow::Error::msg))
                    .collect::<Result<Vec<_>>>()?;
                let kinds = list("--types")
                    .map(|t| crate::parse_adv_kind(t).map_err(anyhow::Error::msg))
                    .collect::<Result<Vec<_>>>()?;
                let mut rx = BleRx {
                    target,
                    follow_aux: !self.has("--no_aux"),
                    follow_connections,
                    ltk,
                    hop_dwell_ms: if hop && target.is_none() { dwell } else { 0 },
                    bad_crc: self.has("--bad_crc"),
                    min_rssi_dbm: self.min_rssi()?,
                    antenna: self.antenna()?,
                    ..BleRx::advertising(channel, phy)
                };
                capture::set_ble_filters(&mut rx, &addresses, &kinds)?;
                Ok(Target::Ble(rx))
            }
            Protocol::Ieee802154 => {
                if self.get("--phy").is_some()
                    || self.get("--dwell").is_some()
                    || self.get("--target").is_some()
                    || self.get("--irk").is_some()
                    || self.get("--ltk").is_some()
                    || self.has("--no_aux")
                    || self.has("--follow_connections")
                    || self.get("--addresses").is_some_and(|t| !t.is_empty())
                    || self.get("--types").is_some_and(|t| !t.is_empty())
                {
                    bail!(
                        "--phy, --dwell, --target, --irk, --ltk, --no_aux, --follow_connections, --addresses and --types are BLE options"
                    );
                }
                Ok(Target::Ieee802154(Ieee802154Rx {
                    bad_fcs: self.has("--bad_crc"),
                    min_rssi_dbm: self.min_rssi()?,
                    antenna: self.antenna()?,
                    ..Ieee802154Rx::new(channel(11, Ieee802154Rx::CHANNELS)?)
                }))
            }
        }
    }
}

/// The capture dialog for `protocol`, with a choice of antenna if the board
/// has an `antenna_switch`.
fn config(protocol: Protocol, antenna_switch: bool) -> String {
    let (mut out, number) = match protocol {
        Protocol::Ble => (ble_config(), 12),
        Protocol::Ieee802154 => (ieee802154_config(), 3),
    };
    if antenna_switch {
        out.push_str(&format!(
            "arg {{number={number}}}{{call=--antenna}}{{display=Antenna}}{{type=selector}}\
             {{tooltip=Part of the board, or on its antenna connector}}\n\
             value {{arg={number}}}{{value=onboard}}{{display=Onboard}}{{default=true}}\n\
             value {{arg={number}}}{{value=external}}{{display=External}}{{default=false}}\n"
        ));
    }
    out
}

fn ieee802154_config() -> String {
    let mut out = String::from(
        "arg {number=0}{call=--channel}{display=Channel}{type=selector}\
         {tooltip=2.4 GHz O-QPSK channel}\n",
    );
    for channel in Ieee802154Rx::CHANNELS {
        out.push_str(&format!(
            "value {{arg=0}}{{value={channel}}}{{display={channel} ({} MHz)}}{{default={}}}\n",
            capture::ieee802154_frequency_mhz(channel),
            channel == 11
        ));
    }
    out.push_str(
        "arg {number=1}{call=--bad_crc}{display=Keep frames with a bad FCS}{type=boolflag}\n",
    );
    out.push_str(MIN_RSSI_ARG.replace("NUMBER", "2").as_str());
    out
}

fn ble_config() -> String {
    let mut out = String::new();
    out.push_str(
        "arg {number=0}{call=--channel}{display=Channel}{type=selector}\
         {tooltip=Primary advertising channel, or all three in turn}\n\
         value {arg=0}{value=hop}{display=37, 38 and 39 in turn}{default=true}\n",
    );
    for (channel, mhz, default) in [(37, 2402, false), (38, 2426, false), (39, 2480, false)] {
        out.push_str(&format!(
            "value {{arg=0}}{{value={channel}}}{{display={channel} ({mhz} MHz)}}{{default={default}}}\n"
        ));
    }
    out.push_str(
        "arg {number=1}{call=--phy}{display=PHY}{type=selector}\
         {tooltip=Primary advertising uses LE 1M or LE Coded}\n\
         value {arg=1}{value=1m}{display=LE 1M}{default=true}\n\
         value {arg=1}{value=coded}{display=LE Coded}{default=false}\n\
         arg {number=2}{call=--bad_crc}{display=Keep packets with a bad CRC}{type=boolflag}\n\
         arg {number=3}{call=--no_aux}{display=Stay on the primary channel}{type=boolflag}\
         {tooltip=Don't follow extended advertising to its secondary channel packets}\n\
         arg {number=4}{call=--follow_connections}{display=Follow connections}{type=boolflag}\
         {tooltip=Follow the connection a CONNECT_IND or AUX_CONNECT_REQ sets up; most advertising is missed meanwhile}\n\
         arg {number=5}{call=--dwell}{display=Dwell time (ms)}{type=integer}{range=1,10000}\
         {default=100}{tooltip=Time on each channel when hopping}\n\
         arg {number=6}{call=--target}{display=Follow advertiser}{type=string}\
         {tooltip=Address aa:bb:cc:dd:ee:ff to follow across channels 37, 38 and 39 instead of hopping}\n\
         arg {number=7}{call=--irk}{display=Follow advertiser by IRK}{type=string}\
         {tooltip=IRK as 32 hex digits, most significant first: follow the advertiser whose private addresses it resolves}\n\
         arg {number=8}{call=--ltk}{display=Decrypt with LTK}{type=string}\
         {tooltip=LTK as 32 hex digits, most significant first: decrypt followed connections from their next encryption start}\n",
    );
    out.push_str(MIN_RSSI_ARG.replace("NUMBER", "9").as_str());
    out.push_str(
        "arg {number=10}{call=--addresses}{display=Only addresses}{type=string}{group=Filters}\
         {tooltip=Up to 8 addresses aa:bb:cc:dd:ee:ff or IRKs (32 hex digits, most significant first), comma separated: keep only advertising packets carrying one, and follow only their connections}\n\
         arg {number=11}{call=--types}{display=Only PDU types}{type=string}{group=Filters}\
         {tooltip=Comma separated, as ADV_IND,SCAN_RSP,CONNECT_IND; also ADV_DIRECT_IND, ADV_NONCONN_IND, ADV_SCAN_IND, SCAN_REQ, ADV_EXT_IND, AUX_ADV_IND, AUX_CHAIN_IND, AUX_SCAN_REQ, AUX_SCAN_RSP, AUX_CONNECT_REQ, AUX_CONNECT_RSP}\n",
    );
    out
}

/// The minimum RSSI field; `NUMBER` is its argument number.
const MIN_RSSI_ARG: &str = "arg {number=NUMBER}{call=--min_rssi}{display=Minimum RSSI (dBm)}\
    {type=integer}{range=-128,20}{default=-128}{group=Filters}\
    {tooltip=Leave out weaker packets; -128 keeps all}\n";

fn version_line() -> String {
    format!(
        "extcap {{version={}}}{{display=mai-sniff BLE and 802.15.4 sniffer}}",
        env!("CARGO_PKG_VERSION")
    )
}

/// Run an extcap invocation.
pub fn main(args: &[String]) -> Result<()> {
    let options = Options::parse(args)?;
    if options.has("--extcap-interfaces") {
        println!("{}", version_line());
        // Wireshark shows each as "display: value".
        for name in board::find().iter().filter_map(Dongle::short_name) {
            println!("interface {{value={name}{BLE_SUFFIX}}}{{display=mai-sniff BLE}}");
            println!("interface {{value={name}{IEEE802154_SUFFIX}}}{{display=mai-sniff 802.15.4}}");
        }
    } else if options.has("--extcap-version") {
        println!("{}", version_line());
    } else if options.has("--extcap-dlts") {
        match options.protocol()? {
            Protocol::Ble => println!(
                "dlt {{number={}}}{{name=BLUETOOTH_LE_LL_WITH_PHDR}}{{display=Bluetooth LE Link Layer with RF header}}",
                linktype::BLUETOOTH_LE_LL_WITH_PHDR
            ),
            Protocol::Ieee802154 => println!(
                "dlt {{number={}}}{{name=IEEE802_15_4_TAP}}{{display=IEEE 802.15.4 with TAP header}}",
                linktype::IEEE802_15_4_TAP
            ),
        }
    } else if options.has("--extcap-config") {
        let antenna_switch = options
            .get("--extcap-interface")
            .and_then(|value| interface(value).ok())
            .and_then(|(name, _)| board::by_short_name(name))
            .is_some_and(|board| board.antenna_switch);
        print!("{}", config(options.protocol()?, antenna_switch));
    } else if options.has("--capture") {
        let value = options
            .get("--extcap-interface")
            .context("--capture needs --extcap-interface")?;
        let (name, protocol) = interface(value)?;
        let fifo = options.get("--fifo").context("--capture needs --fifo")?;
        capture(&dongle(name)?, Path::new(fifo), options.target(protocol)?)?;
    } else {
        bail!("no extcap operation given");
    }
    Ok(())
}

fn capture(dongle: &Dongle, fifo: &Path, target: Target) -> Result<()> {
    crate::check_antenna(dongle.board, target.antenna())?;
    let description = target.describe();
    let mut log =
        std::env::var_os("MAI_SNIFF_EXTCAP_LOG").and_then(|path| std::fs::File::create(path).ok());
    let mut note = |text: &str| {
        if let Some(file) = log.as_mut() {
            let _ = writeln!(file, "{text}");
        }
    };

    let stop = capture::stop_signal()?;
    let (mut device, hello) = Device::open(dongle)
        .with_context(|| format!("talking to the firmware on {}", dongle.path.display()))?;
    note(&format!(
        "firmware {} on {} ({}); {description}",
        hello.firmware_version, hello.board, hello.chip
    ));

    // Wireshark creates the fifo; never create one in its place. Any other
    // path is written as a regular file, for running this by hand.
    let is_fifo = std::fs::metadata(fifo).is_ok_and(|m| {
        use std::os::unix::fs::FileTypeExt;
        m.file_type().is_fifo()
    });
    let out = OpenOptions::new()
        .write(true)
        .create(!is_fifo)
        .truncate(!is_fifo)
        .open(fifo)
        .with_context(|| format!("opening {}", fifo.display()))?;
    let mut sink = PcapSink::new(out, &target)?;

    let stats = capture::stream(&mut device, &target, &stop, |packet, wall, _| {
        sink.write(packet, wall)
    })?;
    note(&format!(
        "device counted {} with good CRC, {} bad, {} dropped, {} filtered out; link {:?}",
        stats.crc_ok,
        stats.crc_bad,
        stats.dropped,
        stats.filtered,
        device.link_errors()
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sniff_ble::AdvKind;

    fn fields(line: &str) -> HashMap<String, String> {
        line.split('{')
            .skip(1)
            .filter_map(|f| f.trim_end().trim_end_matches('}').split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    const PROTOCOLS: [Protocol; 2] = [Protocol::Ble, Protocol::Ieee802154];

    #[test]
    fn dialog_options_are_accepted() {
        for line in PROTOCOLS
            .iter()
            .flat_map(|&p| {
                config(p, true)
                    .lines()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|l| l.starts_with("arg "))
        {
            let line = line.as_str();
            let call = &fields(line)["call"];
            assert!(
                !call[2..].contains('-'),
                "{call}: Wireshark needs underscores"
            );
            assert!(
                VALUE_OPTIONS.contains(&call.as_str()) || FLAG_OPTIONS.contains(&call.as_str()),
                "{call} is offered but not accepted"
            );
        }
    }

    #[test]
    fn each_selector_has_one_default_and_valid_values() {
        for protocol in PROTOCOLS {
            for antenna_switch in [false, true] {
                selector_defaults(protocol, antenna_switch);
            }
        }
    }

    fn selector_defaults(protocol: Protocol, antenna_switch: bool) {
        let config = config(protocol, antenna_switch);
        assert_eq!(config.contains("--antenna"), antenna_switch);
        for line in config.lines().filter(|l| l.contains("type=selector")) {
            let arg = &fields(line)["number"];
            let values: Vec<_> = config
                .lines()
                .filter(|l| l.starts_with("value ") && fields(l)["arg"] == *arg)
                .map(fields)
                .collect();
            assert_eq!(values.iter().filter(|v| v["default"] == "true").count(), 1);
            for v in values {
                let call = fields(line)["call"].clone();
                let args = [call, v["value"].clone()].map(String::from);
                Options::parse(&args).unwrap().target(protocol).unwrap();
            }
        }
    }

    #[test]
    fn interface_values_name_dongle_and_protocol() {
        let name = "zbdongle-p-01234567";
        assert_eq!(
            interface(&format!("{name}{BLE_SUFFIX}")).unwrap(),
            (name, Protocol::Ble)
        );
        assert_eq!(
            interface(&format!("{name}{IEEE802154_SUFFIX}")).unwrap(),
            (name, Protocol::Ieee802154)
        );
        assert!(interface(name).is_err());
    }

    #[test]
    fn a_target_overrides_the_channel_selector() {
        for channel in ["hop", "38"] {
            let args = ["--channel", channel, "--target", "00:00:5E:00:53:01"].map(String::from);
            let Target::Ble(rx) = Options::parse(&args)
                .unwrap()
                .target(Protocol::Ble)
                .unwrap()
            else {
                panic!("not BLE");
            };
            assert_eq!(
                (rx.channel, rx.hop_dwell_ms, rx.target),
                (
                    37,
                    0,
                    Some(BleTarget::Address([0x01, 0x53, 0x00, 0x5e, 0x00, 0x00]))
                )
            );
        }
    }

    #[test]
    fn an_irk_is_read_most_significant_first() {
        let target = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            match Options::parse(&args)?.target(Protocol::Ble)? {
                Target::Ble(rx) => Ok::<_, anyhow::Error>(rx.target),
                Target::Ieee802154(_) => panic!("not BLE"),
            }
        };
        let irk = "ec0234a3 57c8ad05 341010a6 0a397d9b";
        assert_eq!(
            target(&["--irk", irk]).unwrap(),
            Some(BleTarget::Irk([
                0xec, 0x02, 0x34, 0xa3, 0x57, 0xc8, 0xad, 0x05, 0x34, 0x10, 0x10, 0xa6, 0x0a, 0x39,
                0x7d, 0x9b
            ]))
        );
        assert!(target(&["--irk", &irk[1..]]).is_err());
        assert!(target(&["--irk", irk, "--target", "00:00:5E:00:53:01"]).is_err());
        assert_eq!(target(&["--irk", ""]).unwrap(), None);
    }

    #[test]
    fn an_ltk_needs_followed_connections() {
        let ltk = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            match Options::parse(&args)?.target(Protocol::Ble)? {
                Target::Ble(rx) => Ok::<_, anyhow::Error>(rx.ltk),
                Target::Ieee802154(_) => panic!("not BLE"),
            }
        };
        let key = "4c68384139f574d836bcf34e9dfb01bf";
        assert!(ltk(&["--ltk", key]).is_err());
        assert_eq!(
            ltk(&["--ltk", key, "--follow_connections"])
                .unwrap()
                .unwrap()[..2],
            [0x4c, 0x68]
        );
    }

    fn target(protocol: Protocol, args: &[&str]) -> Result<Target> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        Options::parse(&args)?.target(protocol)
    }

    #[test]
    fn filters_reach_the_capture() {
        let Target::Ble(rx) = target(
            Protocol::Ble,
            &[
                "--addresses",
                "aa:bb:cc:dd:ee:ff, 4c68384139f574d836bcf34e9dfb01bf",
                "--types",
                "adv_ind,CONNECT_IND",
                "--min_rssi",
                "-70",
                "--bad_crc",
                "--follow_connections",
            ],
        )
        .unwrap() else {
            panic!("not BLE");
        };
        assert_eq!(
            rx.addresses[..3],
            [
                Some(BleTarget::Address([0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa])),
                Some(BleTarget::Irk(
                    crate::parse_key("4c68384139f574d836bcf34e9dfb01bf").unwrap()
                )),
                None
            ]
        );
        assert_eq!(
            rx.adv_kinds,
            AdvKind::AdvInd.bit() | AdvKind::ConnectInd.bit()
        );
        assert_eq!(rx.min_rssi_dbm, -70);
        assert!(rx.bad_crc);

        // The dialog's defaults keep everything.
        let Target::Ble(rx) = target(
            Protocol::Ble,
            &["--min_rssi", "-128", "--addresses", "", "--types", ""],
        )
        .unwrap() else {
            panic!("not BLE");
        };
        let all = BleRx::advertising(37, BlePhy::Le1M);
        assert_eq!(
            (rx.addresses, rx.adv_kinds, rx.min_rssi_dbm, rx.bad_crc),
            (all.addresses, all.adv_kinds, all.min_rssi_dbm, all.bad_crc)
        );
    }

    #[test]
    fn following_needs_connect_requests_kept() {
        assert!(
            target(
                Protocol::Ble,
                &["--types", "ADV_IND", "--follow_connections"]
            )
            .is_err()
        );
        assert!(
            target(
                Protocol::Ble,
                &["--types", "AUX_CONNECT_REQ", "--follow_connections"]
            )
            .is_ok()
        );
    }

    #[test]
    fn ieee802154_takes_rssi_and_fcs_filters_only() {
        let Target::Ieee802154(rx) =
            target(Protocol::Ieee802154, &["--bad_crc", "--min_rssi", "-80"]).unwrap()
        else {
            panic!("not 802.15.4");
        };
        assert!(rx.bad_fcs);
        assert_eq!(rx.min_rssi_dbm, -80);
        assert!(target(Protocol::Ieee802154, &["--types", "ADV_IND"]).is_err());
    }

    #[test]
    fn antenna_reaches_the_capture() {
        for protocol in PROTOCOLS {
            let antenna = |args: &[&str]| target(protocol, args).map(|t| t.antenna());
            assert_eq!(antenna(&[]).unwrap(), None);
            assert_eq!(
                antenna(&["--antenna", "external"]).unwrap(),
                Some(Antenna::External)
            );
            assert!(antenna(&["--antenna", "ceramic"]).is_err());
        }
    }

    #[test]
    fn ble_channels_are_refused_for_802154() {
        let args = ["--channel", "37"].map(String::from);
        assert!(
            Options::parse(&args)
                .unwrap()
                .target(Protocol::Ieee802154)
                .is_err()
        );
    }

    #[test]
    fn unknown_options_are_refused() {
        let args = ["--capture", "--chanel", "38"].map(String::from);
        assert!(Options::parse(&args).is_err());
    }

    #[test]
    fn version_with_inline_value() {
        let args = ["--extcap-version=4.4", "--extcap-interfaces"].map(String::from);
        let options = Options::parse(&args).unwrap();
        assert!(options.has("--extcap-version"));
    }
}
