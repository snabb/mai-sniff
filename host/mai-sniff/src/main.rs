// SPDX-License-Identifier: MIT OR Apache-2.0

//! `mai-sniff`: flash and drive the sniffer dongle.

mod board;
mod bsl;
mod capture;
mod chip;
mod device;
mod extcap;
mod flash;
mod gbl;
mod gecko;
mod gpio;
mod image;
mod pcap;
mod scan;
mod wpan;

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result};
use board::{Board, Dongle, Gecko, Loader, Probe, Rom};
use clap::{Parser, Subcommand};
use device::Device;
use flash::{DEFAULT_BAUD, Session, check};
use gbl::Gbl;
use gecko::{Bootloader, Port};
use image::FlashImage;
use sniff_ble::{AdvKind, Identity, Phy};
use sniff_proto::Antenna;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Serial port of the dongle. Defaults to the only supported dongle
    /// under /dev/serial/by-id.
    #[arg(long, global = true)]
    port: Option<PathBuf>,

    /// The dongle on --port, when its /dev/serial/by-id name does not tell.
    #[arg(long, global = true, value_parser = parse_board)]
    board: Option<&'static Board>,

    /// Line rate for the ROM bootloader of TI boards (at most 1.6 Mbaud).
    #[arg(long, global = true, default_value_t = DEFAULT_BAUD)]
    bsl_baud: u32,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Ask the running mai-sniff firmware to identify itself.
    Info,
    /// Identify the chip through the ROM bootloader and show its boot
    /// configuration (on the SLZB-07Mg24, show the Gecko Bootloader's
    /// version), then restart the firmware. Changes nothing.
    Chip,
    /// Read the whole flash into an image file. TI boards only.
    ///
    /// Intel HEX if the name ends in .hex, else raw. Raw holds only the main
    /// bank, which on CC26x4 chips leaves out CCFG, so there it is refused.
    Backup {
        /// Output file.
        output: PathBuf,
    },
    /// Write an ELF, Intel HEX or raw image (from `backup`), then start it.
    ///
    /// TI boards: the whole flash is rewritten. Images whose CCFG would
    /// disable the board's bootloader backdoor are refused.
    ///
    /// SLZB-07Mg24: an ELF, Intel HEX or GBL file goes through the
    /// Gecko Bootloader, which stays. Data over the bootloader is refused.
    ///
    /// Boards with an onboard debug probe (XIAO MG24): this and the other
    /// bootloader commands print the probe-rs command to run instead.
    Flash {
        /// Image file.
        image: PathBuf,
    },
    /// Convert an ELF or Intel HEX image into a GBL file for the Gecko
    /// Bootloader of the SLZB-07Mg24 (--board, by default the only Gecko
    /// Bootloader board). Needs no dongle.
    Gbl {
        /// ELF or Intel HEX file.
        input: PathBuf,
        /// GBL file to write.
        output: PathBuf,
    },
    /// Read 32-bit words through the ROM bootloader (resets the chip into
    /// it first), then restart the firmware. TI boards only.
    Peek {
        /// Address, decimal or 0x-prefixed hex; a multiple of 4.
        #[arg(value_parser = parse_u32)]
        address: u32,
        /// Number of words.
        #[arg(default_value_t = 1)]
        words: u32,
    },
    /// Write a 32-bit word through the ROM bootloader, then restart the
    /// firmware. RAM and registers only. TI boards only.
    Poke {
        /// Address, a multiple of 4.
        #[arg(value_parser = parse_u32)]
        address: u32,
        /// Value.
        #[arg(value_parser = parse_u32)]
        value: u32,
        /// Leave the chip in the bootloader instead of restarting the firmware.
        #[arg(long)]
        stay: bool,
    },
    /// Restart the firmware.
    Reset,
    /// Capture packets.
    #[command(subcommand)]
    Capture(CaptureCommand),
    /// Measure the strongest signal on each IEEE 802.15.4 channel (11 to 26)
    /// with the radio's energy detect, to find busy channels. Wi-Fi shows up
    /// too.
    Scan(scan::ScanArgs),
}

#[derive(Subcommand)]
enum CaptureCommand {
    /// Bluetooth LE advertising, and with --follow-connections connections.
    Ble(capture::BleArgs),
    /// IEEE 802.15.4 (Zigbee, Thread, Matter) on one channel.
    #[command(name = "802154")]
    Ieee802154(capture::Ieee802154Args),
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if extcap::is_extcap(&args) {
        return extcap::main(&args);
    }
    let cli = Cli::parse();
    if let Command::Gbl { input, output } = &cli.command {
        return write_gbl(cli.board, input, output);
    }
    let dongle = match (cli.port, cli.board) {
        (None, None) => board::find_one()?,
        (None, Some(board)) => {
            let found: Vec<Dongle> = board::find()
                .into_iter()
                .filter(|d| std::ptr::eq(d.board, board))
                .collect();
            match <[Dongle; 1]>::try_from(found) {
                Ok([dongle]) => dongle,
                Err(_) => anyhow::bail!("give the {} dongle's --port", board.name),
            }
        }
        (Some(path), board) => {
            // The wrong board's DTR/RTS sequence can hold a dongle in reset.
            match (board::for_port(&path), board) {
                (Some(known), Some(given)) if !std::ptr::eq(known.board, given) => anyhow::bail!(
                    "{} is a {} dongle, not {}",
                    path.display(),
                    known.board.name,
                    given.name
                ),
                (Some(known), _) => known,
                (None, Some(board)) => Dongle { path, board },
                (None, None) => anyhow::bail!(
                    "{} is not a known dongle's /dev/serial/by-id name; give --board",
                    path.display()
                ),
            }
        }
    };
    let port = dongle.path.clone();
    if let Loader::Probe(probe) = &dongle.board.loader
        && let Some(command) = probe_command(&dongle, probe, &cli.command)
    {
        anyhow::bail!(
            "the {} is reached through its onboard debug probe; use probe-rs:\n  {command}",
            dongle.board.name
        );
    }

    match cli.command {
        Command::Capture(CaptureCommand::Ble(args)) => capture::ble(&dongle, &args)?,
        Command::Capture(CaptureCommand::Ieee802154(args)) => capture::ieee802154(&dongle, &args)?,
        Command::Scan(args) => scan::run(&dongle, &args)?,
        Command::Info => {
            let (device, hello) = Device::open(&dongle)
                .with_context(|| format!("talking to the firmware on {}", port.display()))?;
            println!(
                "mai-sniff firmware {} on {} ({}), protocol {}",
                hello.firmware_version, hello.board, hello.chip, hello.proto_version
            );
            let errors = device.link_errors();
            if errors.bad_crc + errors.bad_frames > 0 {
                println!("link errors: {errors:?}");
            }
        }
        Command::Chip => {
            if let Loader::Gecko(gecko) = &dongle.board.loader {
                let bootloader = open_gecko(&dongle, gecko)?;
                println!("bootloader: Gecko Bootloader v{}", bootloader.version());
                println!(
                    "application space: {:#010x}..{:#010x}",
                    gecko.app_space.start, gecko.app_space.end
                );
                bootloader.run()?;
                return Ok(());
            }
            let rom = rom(&dongle)?;
            let mut session = open(&dongle, rom, cli.bsl_baud)?;
            println!("chip: {}", session.chip());
            let ccfg = session.read_ccfg()?;
            println!("CCFG: {ccfg}");
            let problems = ccfg.problems(rom.backdoor);
            if problems.is_empty() {
                println!("USB reflashing: available");
            } else {
                println!("note: the flashed image's CCFG would be refused by `flash`:");
                for problem in problems {
                    println!("  - {problem}");
                }
            }
            session.run()?;
        }
        Command::Backup { output } => {
            let hex = output
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("hex"));
            let rom = rom(&dongle)?;
            if !hex && rom.family.separate_ccfg() {
                anyhow::bail!(
                    "a raw image would leave out this chip's CCFG; name the backup *.hex"
                );
            }
            let mut session = open(&dongle, rom, cli.bsl_baud)?;
            let image = session.read_image(&mut progress("reading"))?;
            eprintln!();
            let size = session.chip().flash_size;
            let data = if hex {
                image.to_hex().into_bytes()
            } else {
                image.bytes(0, size).to_vec()
            };
            std::fs::write(&output, &data)
                .with_context(|| format!("writing {}", output.display()))?;
            println!("{} bytes written to {}", data.len(), output.display());
            session.run()?;
        }
        Command::Flash { image } => {
            if let Loader::Gecko(gecko) = &dongle.board.loader {
                let gbl = load_gbl(gecko, &image)?;
                let mut bootloader = open_gecko(&dongle, gecko)?;
                bootloader
                    .upload(&gbl, &mut progress("writing block"))
                    .context(
                        "flashing failed; the dongle stays in its bootloader, run `flash` again",
                    )?;
                eprintln!();
                println!("flashed {}", image.display());
                bootloader.run()?;
                return Ok(());
            }
            let rom = rom(&dongle)?;
            let mut session = open(&dongle, rom, cli.bsl_baud)?;
            let chip = *session.chip();
            let checked = FlashImage::load(&image, chip.family, chip.flash_size)
                .with_context(|| format!("loading {}", image.display()))
                .and_then(|flash| Ok(check(&flash, rom).map(|()| flash)?));
            let flash = match checked {
                Ok(flash) => flash,
                Err(e) => {
                    // Nothing was erased; restart the old firmware.
                    session.run()?;
                    return Err(e);
                }
            };
            session
                .write(&flash, &mut progress("writing sector"))
                .context(
                    "flashing failed; the dongle stays in its bootloader, run `flash` again",
                )?;
            eprintln!();
            println!("flashed and verified {}", image.display());
            session.run()?;
        }
        Command::Peek { address, words } => {
            let mut session = open(&dongle, rom(&dongle)?, cli.bsl_baud)?;
            let bytes = session.read(address, words * 4, &mut |_, _| {})?;
            for (i, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
                let value = u32::from_le_bytes(*word);
                println!("{:#010x}: {value:#010x}", address + i as u32 * 4);
            }
            session.run()?;
        }
        Command::Poke {
            address,
            value,
            stay,
        } => {
            let mut session = open(&dongle, rom(&dongle)?, cli.bsl_baud)?;
            session.write_u32(address, value)?;
            let back = session.read(address, 4, &mut |_, _| {})?;
            let back = u32::from_le_bytes(back.try_into().expect("4 bytes"));
            println!("{address:#010x}: {back:#010x}");
            if !stay {
                session.run()?;
            }
        }
        Command::Reset => match &dongle.board.loader {
            Loader::Rom(rom) => {
                let mut serial = dongle
                    .open(cli.bsl_baud)
                    .with_context(|| format!("opening {}", port.display()))?;
                rom.reset(&mut *serial)?;
            }
            Loader::Gecko(gecko) => gecko.reset(&port)?,
            Loader::Probe(_) => unreachable!("refused above"),
        },
        Command::Gbl { .. } => unreachable!("handled before finding a dongle"),
    }
    Ok(())
}

/// The ROM bootloader of `dongle`'s TI chip.
fn rom(dongle: &Dongle) -> Result<&'static Rom> {
    match &dongle.board.loader {
        Loader::Rom(rom) => Ok(rom),
        Loader::Gecko(_) => anyhow::bail!(
            "the {} has a Gecko Bootloader, which can only write applications",
            dongle.board.name
        ),
        Loader::Probe(_) => unreachable!("refused before any bootloader command"),
    }
}

/// The probe-rs command line for `command` on a board flashed through a
/// debug probe, or `None` for the commands that only talk to the firmware.
fn probe_command(dongle: &Dongle, probe: &Probe, command: &Command) -> Option<String> {
    let selector = probe.selector(dongle.board.usb_serial(&dongle.path));
    let target = format!("--chip {} --probe {selector}", probe.chip);
    let hex = |path: &std::path::Path| {
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("hex"))
    };
    Some(match command {
        Command::Chip => format!("probe-rs info --probe {selector}"),
        Command::Backup { output } => format!(
            "probe-rs read {target} b8 {:#x} {} --format {} --output '{}'",
            probe.flash.start,
            probe.flash.len(),
            if hex(output) { "ihex" } else { "binary" },
            output.display()
        ),
        Command::Flash { image } => format!(
            "probe-rs download {target}{} '{}'",
            if hex(image) {
                " --binary-format hex"
            } else {
                ""
            },
            image.display()
        ),
        Command::Peek { address, words } => {
            format!("probe-rs read {target} b32 {address:#x} {words}")
        }
        Command::Poke { address, value, .. } => {
            format!("probe-rs write {target} b32 {address:#x} {value:#x}")
        }
        Command::Reset => format!("probe-rs reset {target}"),
        Command::Info | Command::Capture(_) | Command::Scan(_) | Command::Gbl { .. } => {
            return None;
        }
    })
}

fn open_gecko(dongle: &Dongle, gecko: &Gecko) -> Result<Bootloader<Port>> {
    Bootloader::open(dongle, gecko)
        .with_context(|| format!("starting the Gecko Bootloader on {}", dongle.path.display()))
}

/// `path` as a GBL file for `gecko`'s board.
fn load_gbl(gecko: &Gecko, path: &std::path::Path) -> Result<Gbl> {
    Gbl::load(
        path,
        gecko.app_space,
        gbl::version_word(env!("CARGO_PKG_VERSION")),
    )
    .with_context(|| format!("loading {}", path.display()))
}

/// `mai-sniff gbl`.
fn write_gbl(
    board: Option<&'static Board>,
    input: &std::path::Path,
    output: &std::path::Path,
) -> Result<()> {
    let mut gecko = board::BOARDS.iter().filter_map(|b| match &b.loader {
        Loader::Gecko(g) if board.is_none_or(|board| std::ptr::eq(board, b)) => Some(g),
        _ => None,
    });
    let (Some(gecko), None) = (gecko.next(), gecko.next()) else {
        anyhow::bail!("give the --board of a Silicon Labs dongle");
    };
    let gbl = load_gbl(gecko, input)?;
    std::fs::write(output, gbl.bytes()).with_context(|| format!("writing {}", output.display()))?;
    println!(
        "{} bytes written to {}",
        gbl.bytes().len(),
        output.display()
    );
    Ok(())
}

fn open(dongle: &Dongle, rom: &'static Rom, baud: u32) -> Result<Session> {
    Session::open(dongle, rom, baud).with_context(|| {
        format!(
            "starting the ROM bootloader on {}; is the backdoor enabled in the flashed CCFG?",
            dongle.path.display()
        )
    })
}

fn parse_board(name: &str) -> Result<&'static Board, String> {
    board::by_name(name).ok_or_else(|| {
        let names: Vec<&str> = board::BOARDS.iter().map(|b| b.name).collect();
        format!("unknown board; one of {}", names.join(", "))
    })
}

fn parse_u32(s: &str) -> Result<u32, std::num::ParseIntError> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(&hex.replace('_', ""), 16),
        None => s.parse(),
    }
}

/// A device address written `aa:bb:cc:dd:ee:ff`, least significant octet
/// last; returned least significant octet first, as transmitted.
fn parse_address(s: &str) -> Result<[u8; 6], String> {
    let octets: Vec<u8> = s
        .split(':')
        .map(|o| match o.len() {
            2 => u8::from_str_radix(o, 16).ok(),
            _ => None,
        })
        .collect::<Option<_>>()
        .ok_or_else(|| format!("{s} is not an address like aa:bb:cc:dd:ee:ff"))?;
    let mut bytes: [u8; 6] = octets
        .try_into()
        .map_err(|_| format!("{s} is not an address like aa:bb:cc:dd:ee:ff"))?;
    bytes.reverse();
    Ok(bytes)
}

/// A 128-bit key: 32 hex digits, most significant first; separators
/// allowed.
fn parse_key(s: &str) -> Result<[u8; 16], String> {
    let digits: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' '))
        .collect();
    let error = || format!("{s} is not a key of 32 hex digits");
    if digits.len() != 32 {
        return Err(error());
    }
    let mut irk = [0; 16];
    for (i, octet) in irk.iter_mut().enumerate() {
        *octet = u8::from_str_radix(digits.get(2 * i..2 * i + 2).ok_or_else(error)?, 16)
            .map_err(|_| error())?;
    }
    Ok(irk)
}

/// An address as [`parse_address`], or an IRK as [`parse_key`].
fn parse_identity(s: &str) -> Result<Identity, String> {
    parse_address(s)
        .map(Identity::Address)
        .or_else(|_| parse_key(s).map(Identity::Irk))
        .map_err(|_| {
            format!("{s} is neither an address like aa:bb:cc:dd:ee:ff nor a key of 32 hex digits")
        })
}

/// An antenna, `onboard` or `external`.
fn parse_antenna(s: &str) -> Result<Antenna, String> {
    match s {
        "onboard" => Ok(Antenna::Onboard),
        "external" => Ok(Antenna::External),
        _ => Err(format!("{s} is not onboard or external")),
    }
}

/// A PHY, `1m`, `2m` or `coded`.
fn parse_phy(s: &str) -> Result<Phy, String> {
    match s {
        "1m" => Ok(Phy::Le1M),
        "2m" => Ok(Phy::Le2M),
        "coded" => Ok(Phy::LeCoded),
        _ => Err(format!("{s} is not 1m, 2m or coded")),
    }
}

/// Refuse a choice of antenna on a board without a switch, whose firmware
/// would ignore it.
fn check_antenna(board: &Board, antenna: Option<Antenna>) -> Result<()> {
    if antenna.is_some() && !board.antenna_switch {
        anyhow::bail!(
            "the {} has no antenna switch; leave out --antenna",
            board.name
        );
    }
    Ok(())
}

/// An advertising channel PDU type name, as `ADV_IND`.
fn parse_adv_kind(s: &str) -> Result<AdvKind, String> {
    AdvKind::from_name(s).ok_or_else(|| {
        let names: Vec<_> = AdvKind::ALL.iter().map(|k| k.name()).collect();
        format!("{s} is not one of {}", names.join(", "))
    })
}

/// Progress on one stderr line, redrawn when the percentage changes.
fn progress(what: &'static str) -> impl FnMut(u32, u32) {
    let mut shown = None;
    move |done, total| {
        let percent = u64::from(done) * 100 / u64::from(total.max(1));
        if shown != Some(percent) {
            shown = Some(percent);
            eprint!("\r{what} {done}/{total} ({percent}%)");
            let _ = std::io::stderr().flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn antenna_needs_a_switch() {
        let external = Some(Antenna::External);
        assert!(check_antenna(&board::XIAO_MG24, external).is_ok());
        assert!(check_antenna(&board::SLZB_07MG24, external).is_err());
        assert!(check_antenna(&board::SLZB_07MG24, None).is_ok());
    }

    #[test]
    fn probe_boards_get_probe_rs_commands() {
        let board = &board::XIAO_MG24;
        let Loader::Probe(probe) = &board.loader else {
            panic!("not a probe board");
        };
        let dongle = Dongle {
            path: PathBuf::from(
                "/dev/serial/by-id/usb-Seeed_Studio_Seeed_Studio_XIAO_MG24__Sense__CMSIS-DAP_0123ABCD-if02",
            ),
            board,
        };
        let flash = Command::Flash {
            image: PathBuf::from("fw.hex"),
        };
        assert_eq!(
            probe_command(&dongle, probe, &flash).as_deref(),
            Some(
                "probe-rs download --chip EFR32MG24B220F1536IM48 --probe 2886:0062:0123ABCD \
                 --binary-format hex 'fw.hex'"
            )
        );
        let backup = Command::Backup {
            output: PathBuf::from("xiao.bin"),
        };
        assert_eq!(
            probe_command(&dongle, probe, &backup).as_deref(),
            Some(
                "probe-rs read --chip EFR32MG24B220F1536IM48 --probe 2886:0062:0123ABCD \
                 b8 0x8000000 1572864 --format binary --output 'xiao.bin'"
            )
        );
        assert_eq!(probe_command(&dongle, probe, &Command::Info), None);
    }

    // Test addresses are from the RFC 7042 documentation range 00:00:5E:00:53:xx.
    #[test]
    fn addresses_parse_least_significant_octet_first() {
        assert_eq!(
            parse_address("00:00:5E:00:53:a1"),
            Ok([0xa1, 0x53, 0x00, 0x5e, 0x00, 0x00])
        );
        for bad in [
            "00:00:5e:00:53",
            "00:00:5e:00:53:a1:00",
            "00:00:5e:00:53:a",
            "gg:00:5e:00:53:a1",
        ] {
            assert!(parse_address(bad).is_err(), "{bad}");
        }
    }
}
