// SPDX-License-Identifier: MIT OR Apache-2.0

//! `mai-ccsniff`: flash and drive the sniffer dongle.

mod capture;
mod extcap;
mod scan;
mod wpan;

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result};
use ccsniff_host::device::Device;
use ccsniff_host::dongle;
use ccsniff_host::flash::{DEFAULT_BAUD, Session, check};
use ccsniff_host::image::FlashImage;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Serial port of the dongle. Defaults to the only ZBDongle-P under
    /// /dev/serial/by-id.
    #[arg(long, global = true)]
    port: Option<PathBuf>,

    /// Line rate for the ROM bootloader (at most 1.6 Mbaud).
    #[arg(long, global = true, default_value_t = DEFAULT_BAUD)]
    bsl_baud: u32,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Ask the running mai-ccsniff firmware to identify itself.
    Info,
    /// Identify the chip through the ROM bootloader and show its boot
    /// configuration, then restart the firmware. Changes nothing.
    Chip,
    /// Read the whole flash bank into a raw image file.
    Backup {
        /// Output file.
        output: PathBuf,
    },
    /// Write an ELF, Intel HEX or raw image (from `backup`), then start it.
    ///
    /// The whole bank is rewritten. Images whose CCFG would disable the
    /// bootloader backdoor on DIO15 are refused.
    Flash {
        /// Image file.
        image: PathBuf,
    },
    /// Read 32-bit words through the ROM bootloader (resets the chip into
    /// it first), then restart the firmware.
    Peek {
        /// Address, decimal or 0x-prefixed hex; a multiple of 4.
        #[arg(value_parser = parse_u32)]
        address: u32,
        /// Number of words.
        #[arg(default_value_t = 1)]
        words: u32,
    },
    /// Write a 32-bit word through the ROM bootloader, then restart the
    /// firmware. RAM and registers only.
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
    let port = match cli.port {
        Some(port) => port,
        None => dongle::find_one()?,
    };

    match cli.command {
        Command::Capture(CaptureCommand::Ble(args)) => capture::ble(&port, &args)?,
        Command::Capture(CaptureCommand::Ieee802154(args)) => capture::ieee802154(&port, &args)?,
        Command::Scan(args) => scan::run(&port, &args)?,
        Command::Info => {
            let (device, hello) = Device::open(&port)
                .with_context(|| format!("talking to the firmware on {}", port.display()))?;
            println!(
                "mai-ccsniff firmware {} on {} ({}), protocol {}",
                hello.firmware_version, hello.board, hello.chip, hello.proto_version
            );
            let errors = device.link_errors();
            if errors.bad_crc + errors.bad_frames > 0 {
                println!("link errors: {errors:?}");
            }
        }
        Command::Chip => {
            let mut session = open(&port, cli.bsl_baud)?;
            println!("chip: {}", session.chip());
            let ccfg = session.read_ccfg()?;
            println!("CCFG: {ccfg}");
            let problems = ccfg.problems(dongle::BACKDOOR);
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
            let mut session = open(&port, cli.bsl_baud)?;
            let size = session.chip().flash_size;
            let data = session.read(0, size, &mut progress("reading"))?;
            eprintln!();
            std::fs::write(&output, &data)
                .with_context(|| format!("writing {}", output.display()))?;
            println!("{} bytes written to {}", data.len(), output.display());
            session.run()?;
        }
        Command::Flash { image } => {
            let mut session = open(&port, cli.bsl_baud)?;
            let checked = FlashImage::load(&image, session.chip().flash_size)
                .with_context(|| format!("loading {}", image.display()))
                .and_then(|flash| Ok(check(&flash).map(|()| flash)?));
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
            let mut session = open(&port, cli.bsl_baud)?;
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
            let mut session = open(&port, cli.bsl_baud)?;
            session.write_u32(address, value)?;
            let back = session.read(address, 4, &mut |_, _| {})?;
            let back = u32::from_le_bytes(back.try_into().expect("4 bytes"));
            println!("{address:#010x}: {back:#010x}");
            if !stay {
                session.run()?;
            }
        }
        Command::Reset => {
            let mut port = dongle::open(&port, cli.bsl_baud)
                .with_context(|| format!("opening {}", port.display()))?;
            dongle::reset(&mut *port)?;
        }
    }
    Ok(())
}

fn open(port: &std::path::Path, baud: u32) -> Result<Session> {
    Session::open(port, baud).with_context(|| {
        format!(
            "starting the ROM bootloader on {}; is the backdoor enabled in the flashed CCFG?",
            port.display()
        )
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
fn parse_identity(s: &str) -> Result<ccsniff_proto::BleTarget, String> {
    parse_address(s)
        .map(ccsniff_proto::BleTarget::Address)
        .or_else(|_| parse_key(s).map(ccsniff_proto::BleTarget::Irk))
        .map_err(|_| {
            format!("{s} is neither an address like aa:bb:cc:dd:ee:ff nor a key of 32 hex digits")
        })
}

/// An advertising channel PDU type name, as `ADV_IND`.
fn parse_adv_kind(s: &str) -> Result<ccsniff_ble::AdvKind, String> {
    ccsniff_ble::AdvKind::from_name(s).ok_or_else(|| {
        let names: Vec<_> = ccsniff_ble::AdvKind::ALL.iter().map(|k| k.name()).collect();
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
