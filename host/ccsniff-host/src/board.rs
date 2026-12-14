// SPDX-License-Identifier: MIT OR Apache-2.0

//! The supported dongles: their chip family, bootloader backdoor, and how
//! the USB bridge's modem lines reach RESET_N and the backdoor pin.

use std::fmt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use serialport::SerialPort;

use crate::chip::{Backdoor, Family};

/// A supported dongle.
#[derive(Debug)]
pub struct Board {
    /// Name, as the firmware reports it and `--board` takes it.
    pub name: &'static str,
    /// Substring of the dongle's `/dev/serial/by-id` name (the USB bridge's
    /// manufacturer and product strings), compared case-insensitively.
    by_id: &'static str,
    /// The radio chip's family.
    pub family: Family,
    /// The backdoor CCFG must enable for the board to stay reachable over
    /// USB.
    pub backdoor: Backdoor,
    wiring: Wiring,
}

/// How DTR and RTS reach RESET_N and the DIO15 backdoor. "Asserted" is the
/// serial port's view; the CP210x drives an asserted line low.
#[derive(Debug, Clone, Copy)]
enum Wiring {
    /// Through a gate (cc2538-bsl `--bootloader-sonoff-usb`):
    ///
    /// | DTR | RTS | RESET_N | DIO15 |
    /// |-----|-----|---------|-------|
    /// |  1  |  1  |    1    |   1   |
    /// |  0  |  0  |    1    |   1   |
    /// |  0  |  1  |    0    |   1   |
    /// |  1  |  0  |    1    |   0   |
    ///
    /// Equal lines leave the chip running. Changing one line alone either
    /// resets it or pulls the backdoor pin, so outside a deliberate reset,
    /// transitions pass only through the harmless `DTR 1, RTS 0` state.
    Gate,
    /// Directly: asserted RTS holds RESET_N low, asserted DTR pulls DIO15
    /// low. The chip runs with both lines released. As used by SMLIGHT's
    /// flasher (`smlight_cc_flasher`, `invoke_generic`).
    Direct,
}

/// SONOFF ZBDongle-P (CC2652P, CP2102N).
pub const ZBDONGLE_P: Board = Board {
    name: "zbdongle-p",
    by_id: "Sonoff_Zigbee_3.0_USB_Dongle_Plus",
    family: Family::Cc26x2,
    backdoor: Backdoor {
        pin: 15,
        active_high: false,
    },
    wiring: Wiring::Gate,
};

/// SMLIGHT SLZB-07p10 (CC2674P10, CP2102N).
pub const SLZB_07P10: Board = Board {
    name: "slzb-07p10",
    by_id: "SLZB-07p10",
    family: Family::Cc26x4,
    // As in all of SMLIGHT's published images' CCFG.
    backdoor: Backdoor {
        pin: 15,
        active_high: false,
    },
    wiring: Wiring::Direct,
};

/// Every supported board.
pub static BOARDS: [Board; 2] = [ZBDONGLE_P, SLZB_07P10];

/// The board called `name`.
pub fn by_name(name: &str) -> Option<&'static Board> {
    BOARDS.iter().find(|b| b.name == name)
}

impl Board {
    fn matches(&self, by_id_name: &str) -> bool {
        by_id_name
            .to_ascii_lowercase()
            .contains(&self.by_id.to_ascii_lowercase())
    }

    /// Open the dongle's port and leave its chip running. On a directly
    /// wired board this resets the chip: the kernel asserts both lines on
    /// open.
    pub fn open(&self, path: &Path, baud: u32) -> serialport::Result<Box<dyn SerialPort>> {
        let mut port = serialport::new(path.to_string_lossy(), baud)
            .timeout(Duration::from_millis(50))
            .open()?;
        self.set_running(&mut *port)?;
        Ok(port)
    }

    /// Put the lines in the running state.
    pub fn set_running(&self, port: &mut dyn SerialPort) -> serialport::Result<()> {
        match self.wiring {
            // DTR goes first, so leaving `0,0` passes through `DTR 1, RTS 0`
            // (backdoor pin low, which only matters at reset) rather than
            // `DTR 0, RTS 1` (reset).
            Wiring::Gate => {
                port.write_data_terminal_ready(true)?;
                port.write_request_to_send(true)
            }
            // Backdoor first: releasing reset with DIO15 still low would
            // start the bootloader.
            Wiring::Direct => {
                port.write_data_terminal_ready(false)?;
                port.write_request_to_send(false)
            }
        }
    }

    /// Reset into the ROM bootloader through the DIO15 backdoor.
    ///
    /// The firmware's CCFG must enable the backdoor; the bootloader also
    /// starts whenever CCFG marks the image invalid.
    pub fn enter_bootloader(&self, port: &mut dyn SerialPort) -> serialport::Result<()> {
        self.set_running(port)?;
        match self.wiring {
            Wiring::Gate => {
                pulse_gate_reset(port)?;
                // The gate cannot hold reset and the backdoor at once, so the
                // pin goes low just after release; the ROM samples it late
                // enough for that.
                port.write_request_to_send(false)?;
                sleep(Duration::from_millis(20));
                port.write_request_to_send(true)?;
                sleep(Duration::from_millis(100));
            }
            Wiring::Direct => {
                port.write_data_terminal_ready(true)?;
                port.write_request_to_send(true)?;
                sleep(Duration::from_millis(10));
                port.write_request_to_send(false)?;
                // Hold the backdoor until the ROM has sampled it.
                sleep(Duration::from_millis(200));
                port.write_data_terminal_ready(false)?;
            }
        }
        Ok(())
    }

    /// Reset into the flash image with the backdoor pin released.
    pub fn reset(&self, port: &mut dyn SerialPort) -> serialport::Result<()> {
        self.set_running(port)?;
        // The backdoor pin may have been pulled low recently; let it settle
        // high before the reset samples it.
        sleep(Duration::from_millis(20));
        match self.wiring {
            Wiring::Gate => pulse_gate_reset(port),
            Wiring::Direct => {
                port.write_request_to_send(true)?;
                sleep(Duration::from_millis(10));
                port.write_request_to_send(false)
            }
        }
    }

    /// A short name for the dongle at `path`, stable across replugging: the
    /// board name and the start of the USB serial number.
    pub fn short_name(&self, path: &Path) -> Option<String> {
        let name = path.file_name()?.to_str()?;
        let start = name
            .to_ascii_lowercase()
            .find(&self.by_id.to_ascii_lowercase())?;
        let serial = name[start + self.by_id.len()..].strip_prefix('_')?;
        let serial = serial.split('-').next()?;
        Some(format!(
            "{}-{}",
            self.name,
            serial.get(..8).unwrap_or(serial)
        ))
    }
}

/// An attached dongle: its port and its board.
#[derive(Debug, Clone)]
pub struct Dongle {
    /// Serial port.
    pub path: PathBuf,
    /// What is on the other end.
    pub board: &'static Board,
}

impl Dongle {
    /// Open the port, leaving the chip running; see [`Board::open`].
    pub fn open(&self, baud: u32) -> serialport::Result<Box<dyn SerialPort>> {
        self.board.open(&self.path, baud)
    }

    /// A short name stable across replugging, see [`Board::short_name`].
    pub fn short_name(&self) -> Option<String> {
        self.board.short_name(&self.path)
    }
}

/// `DTR 0, RTS 1` briefly, from the running state.
fn pulse_gate_reset(port: &mut dyn SerialPort) -> serialport::Result<()> {
    port.write_data_terminal_ready(false)?;
    sleep(Duration::from_millis(2));
    port.write_data_terminal_ready(true)
}

const BY_ID: &str = "/dev/serial/by-id";

/// Dongles found under `/dev/serial/by-id`.
pub fn find() -> Vec<Dongle> {
    let Ok(entries) = Path::new(BY_ID).read_dir() else {
        return Vec::new();
    };
    let mut found: Vec<Dongle> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?;
            let board = BOARDS.iter().find(|b| b.matches(name))?;
            Some(Dongle { path, board })
        })
        .collect();
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

/// The board of the dongle at `path`: matched by its by-id name, also when
/// `path` is another name of the same device such as `/dev/ttyUSB0`.
pub fn for_port(path: &Path) -> Option<&'static Board> {
    let device = path.canonicalize().ok()?;
    find()
        .into_iter()
        .find(|d| d.path.canonicalize().ok().as_ref() == Some(&device))
        .map(|d| d.board)
}

/// The single attached dongle, or why there is not exactly one.
pub fn find_one() -> Result<Dongle, FindError> {
    let mut found = find();
    match found.len() {
        0 => Err(FindError::None),
        1 => Ok(found.remove(0)),
        _ => Err(FindError::Several(
            found.into_iter().map(|d| d.path).collect(),
        )),
    }
}

/// [`find_one`] failures.
#[derive(Debug)]
pub enum FindError {
    /// No dongle attached.
    None,
    /// More than one; the caller must pick.
    Several(Vec<PathBuf>),
}

impl fmt::Display for FindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "no supported dongle found under {BY_ID}"),
            Self::Several(paths) => {
                write!(f, "several dongles found, pick one with --board or --port:")?;
                for path in paths {
                    write!(f, " {}", path.display())?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for FindError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_name_takes_the_serial_start() {
        let path = Path::new(
            "/dev/serial/by-id/usb-ITead_Sonoff_Zigbee_3.0_USB_Dongle_Plus_0123456789abcdef0123456789abcdef-if00-port0",
        );
        assert!(ZBDONGLE_P.matches(path.file_name().unwrap().to_str().unwrap()));
        assert_eq!(
            ZBDONGLE_P.short_name(path).as_deref(),
            Some("zbdongle-p-01234567")
        );
        assert_eq!(ZBDONGLE_P.short_name(Path::new("/dev/ttyUSB0")), None);
    }

    #[test]
    fn slzb_by_id_name() {
        let path = Path::new(
            "/dev/serial/by-id/usb-SMLIGHT_SMLIGHT_SLZB-07p10_89abcdef0123456789abcdef01234567-if00-port0",
        );
        assert!(SLZB_07P10.matches(path.file_name().unwrap().to_str().unwrap()));
        assert_eq!(
            SLZB_07P10.short_name(path).as_deref(),
            Some("slzb-07p10-89abcdef")
        );
        assert!(SLZB_07P10.matches("usb-SMLIGHT_SMLIGHT_SLZB-07P10_0-if00-port0"));
        assert!(!ZBDONGLE_P.matches("usb-SMLIGHT_SMLIGHT_SLZB-07p10_0-if00-port0"));
    }

    #[test]
    fn boards_are_found_by_name() {
        assert_eq!(by_name("slzb-07p10").unwrap().family, Family::Cc26x4);
        assert!(by_name("cc2652p").is_none());
    }
}
