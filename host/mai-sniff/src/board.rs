// SPDX-License-Identifier: MIT OR Apache-2.0

//! The supported dongles: their radio chip's bootloader, and how the USB
//! bridge reaches the chip's reset and bootloader-request pins.

use std::fmt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use serialport::SerialPort;

use crate::chip::{Backdoor, Family};
use crate::gbl::AppSpace;
use crate::gpio;

/// A supported dongle.
#[derive(Debug)]
pub struct Board {
    /// Name, as the firmware reports it and `--board` takes it.
    pub name: &'static str,
    /// Substring of the dongle's `/dev/serial/by-id` name (the USB bridge's
    /// manufacturer and product strings), compared case-insensitively.
    by_id: &'static str,
    /// How the chip is flashed.
    pub loader: Loader,
    /// Whether the board can switch between an onboard and an external
    /// antenna.
    pub antenna_switch: bool,
}

/// The bootloader that flashes a board's chip.
#[derive(Debug)]
pub enum Loader {
    /// TI's ROM bootloader, entered through the CCFG backdoor pin.
    Rom(Rom),
    /// Silicon Labs' Gecko Bootloader with UART XMODEM, in flash below the
    /// application.
    Gecko(Gecko),
    /// An onboard debug probe, driven by probe-rs rather than this tool.
    Probe(Probe),
}

/// A TI chip flashed through its ROM bootloader.
#[derive(Debug)]
pub struct Rom {
    /// The radio chip's family.
    pub family: Family,
    /// The backdoor CCFG must enable for the board to stay reachable over
    /// USB.
    pub backdoor: Backdoor,
    wiring: Wiring,
}

/// A Silicon Labs chip flashed through the Gecko Bootloader, whose reset
/// and bootloader-request pins hang on CP2102N GPIO lines, both active low.
#[derive(Debug)]
pub struct Gecko {
    /// The CP2102N GPIO line on RESETn.
    reset_line: u32,
    /// The CP2102N GPIO line on the pin the bootloader samples at reset.
    boot_line: u32,
    /// Where applications go.
    pub app_space: AppSpace,
}

/// A chip flashed over SWD through a debug probe on the same USB device as
/// its UART.
#[derive(Debug)]
pub struct Probe {
    /// probe-rs's name for the chip.
    pub chip: &'static str,
    /// The chip's whole flash, bootloader included.
    pub flash: std::ops::Range<u32>,
    /// The probe's USB vendor and product ID, `VID:PID` as probe-rs's
    /// `--probe` takes them.
    usb_id: &'static str,
}

impl Probe {
    /// probe-rs's `--probe` selector: the USB serial pins down this board
    /// when several probes are attached.
    pub fn selector(&self, serial: Option<&str>) -> String {
        match serial {
            Some(serial) => format!("{}:{serial}", self.usb_id),
            None => self.usb_id.to_owned(),
        }
    }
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
    loader: Loader::Rom(Rom {
        family: Family::Cc26x2,
        backdoor: Backdoor {
            pin: 15,
            active_high: false,
        },
        wiring: Wiring::Gate,
    }),
    antenna_switch: false,
};

/// SMLIGHT SLZB-07p10 (CC2674P10, CP2102N).
pub const SLZB_07P10: Board = Board {
    name: "slzb-07p10",
    by_id: "SLZB-07p10",
    loader: Loader::Rom(Rom {
        family: Family::Cc26x4,
        // As in all of SMLIGHT's published images' CCFG.
        backdoor: Backdoor {
            pin: 15,
            active_high: false,
        },
        wiring: Wiring::Direct,
    }),
    antenna_switch: false,
};

/// SMLIGHT SLZB-07Mg24 (EFR32MG24A020F1024, CP2102N): GPIO.4 on RESETn,
/// GPIO.5 on PA00, which SMLIGHT's Gecko Bootloader samples. That
/// bootloader takes the first 24 KB of the 1 MB flash.
pub const SLZB_07MG24: Board = Board {
    name: "slzb-07mg24",
    by_id: "SLZB-07Mg24",
    loader: Loader::Gecko(Gecko {
        reset_line: 4,
        boot_line: 5,
        app_space: AppSpace {
            start: 0x0800_6000,
            end: 0x0810_0000,
        },
    }),
    antenna_switch: false,
};

/// Seeed Studio XIAO MG24 and XIAO MG24 Sense (EFR32MG24B220F1536): a
/// SAMD11 provides both the UART and a CMSIS-DAP probe, and there is no
/// UART bootloader.
pub const XIAO_MG24: Board = Board {
    name: "xiao-mg24",
    by_id: "XIAO_MG24",
    loader: Loader::Probe(Probe {
        chip: "EFR32MG24B220F1536IM48",
        flash: 0x0800_0000..0x0818_0000,
        usb_id: "2886:0062",
    }),
    antenna_switch: true,
};

/// Every supported board.
pub static BOARDS: [Board; 4] = [ZBDONGLE_P, SLZB_07P10, SLZB_07MG24, XIAO_MG24];

/// The board called `name`.
pub fn by_name(name: &str) -> Option<&'static Board> {
    BOARDS.iter().find(|b| b.name == name)
}

/// The board of the dongle with this [`Board::short_name`].
pub fn by_short_name(name: &str) -> Option<&'static Board> {
    BOARDS.iter().find(|b| {
        name.strip_prefix(b.name)
            .is_some_and(|rest| rest.starts_with('-'))
    })
}

impl Board {
    fn matches(&self, by_id_name: &str) -> bool {
        by_id_name
            .to_ascii_lowercase()
            .contains(&self.by_id.to_ascii_lowercase())
    }

    /// Open the dongle's port and leave its chip running. On a directly
    /// wired TI board this resets the chip: the kernel asserts both lines
    /// on open.
    pub fn open(&self, path: &Path, baud: u32) -> serialport::Result<Box<dyn SerialPort>> {
        let mut port = serialport::new(path.to_string_lossy(), baud)
            .timeout(Duration::from_millis(50))
            .open()?;
        if let Loader::Rom(rom) = &self.loader {
            rom.set_running(&mut *port)?;
        }
        Ok(port)
    }

    /// A short name for the dongle at `path`, stable across replugging: the
    /// board name and the start of the USB serial number.
    pub fn short_name(&self, path: &Path) -> Option<String> {
        let serial = self.usb_serial(path)?;
        Some(format!(
            "{}-{}",
            self.name,
            serial.get(..8).unwrap_or(serial)
        ))
    }

    /// The USB serial number in the by-id name `path`. It is the last
    /// `_`-separated field before the interface suffix; product strings
    /// such as `XIAO_MG24__Sense__CMSIS-DAP` may follow `by_id`.
    pub fn usb_serial<'a>(&self, path: &'a Path) -> Option<&'a str> {
        let name = path.file_name()?.to_str()?;
        let start = name
            .to_ascii_lowercase()
            .find(&self.by_id.to_ascii_lowercase())?;
        let rest = &name[start + self.by_id.len()..];
        let (_, serial) = rest.rsplit_once('_')?;
        let serial = serial.split('-').next()?;
        (!serial.is_empty()).then_some(serial)
    }
}

impl Rom {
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
}

impl Gecko {
    /// Reset the chip into the bootloader through the CP2102N behind
    /// `port`, a tty.
    pub fn enter_bootloader(&self, port: &Path) -> Result<(), gpio::Error> {
        let ms = Duration::from_millis;
        // Reset with the request pin low, which the bootloader samples as it
        // starts.
        self.sequence(
            port,
            &[
                (true, true, ms(10)),
                (false, false, ms(10)),
                (true, false, ms(200)),
                (true, true, ms(10)),
            ],
        )
    }

    /// Reset the chip into its application through the CP2102N behind
    /// `port`, a tty.
    pub fn reset(&self, port: &Path) -> Result<(), gpio::Error> {
        let ms = Duration::from_millis;
        self.sequence(
            port,
            &[
                (true, true, ms(10)),
                (false, true, ms(10)),
                (true, true, ms(10)),
            ],
        )
    }

    /// Drive (RESETn, request) through `steps` of levels and durations,
    /// then let both lines go.
    fn sequence(&self, port: &Path, steps: &[(bool, bool, Duration)]) -> Result<(), gpio::Error> {
        let steps: Vec<_> = steps
            .iter()
            .map(|&(reset, boot, hold)| ([(self.reset_line, reset), (self.boot_line, boot)], hold))
            .collect();
        gpio::Cp210x::for_tty(port)?.sequence(&steps)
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

/// The dongle at `path`, under its by-id name, which holds its USB serial
/// number, also when `path` is another name such as `/dev/ttyUSB0`.
pub fn for_port(path: &Path) -> Option<Dongle> {
    let device = path.canonicalize().ok()?;
    find()
        .into_iter()
        .find(|d| d.path.canonicalize().ok().as_ref() == Some(&device))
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
        assert!(!SLZB_07P10.matches("usb-SMLIGHT_SMLIGHT_SLZB-07Mg24_0-if00-port0"));
    }

    #[test]
    fn slzb_mg24_by_id_name() {
        let path = Path::new(
            "/dev/serial/by-id/usb-SMLIGHT_SMLIGHT_SLZB-07Mg24_89abcdef0123456789abcdef01234567-if00-port0",
        );
        let name = path.file_name().unwrap().to_str().unwrap();
        let found: Vec<_> = BOARDS.iter().filter(|b| b.matches(name)).collect();
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].short_name(path).as_deref(),
            Some("slzb-07mg24-89abcdef")
        );
    }

    #[test]
    fn short_names_lead_back_to_the_board() {
        for board in &BOARDS {
            let name = format!("{}-0123ABCD", board.name);
            assert_eq!(by_short_name(&name).map(|b| b.name), Some(board.name));
        }
        assert!(by_short_name("xiao-mg24").is_none());
        assert!(by_short_name("other-0123ABCD").is_none());
    }

    #[test]
    fn xiao_mg24_by_id_name() {
        let path = Path::new(
            "/dev/serial/by-id/usb-Seeed_Studio_Seeed_Studio_XIAO_MG24__Sense__CMSIS-DAP_0123ABCD-if02",
        );
        let name = path.file_name().unwrap().to_str().unwrap();
        let found: Vec<_> = BOARDS.iter().filter(|b| b.matches(name)).collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "xiao-mg24");
        assert_eq!(XIAO_MG24.usb_serial(path), Some("0123ABCD"));
        assert_eq!(
            XIAO_MG24.short_name(path).as_deref(),
            Some("xiao-mg24-0123ABCD")
        );
        // Assumed: the plain board's product string drops "(Sense)".
        assert!(XIAO_MG24.matches("usb-Seeed_Studio_Seeed_Studio_XIAO_MG24_CMSIS-DAP_0-if02"));
        let Loader::Probe(probe) = &XIAO_MG24.loader else {
            panic!("not a probe board");
        };
        assert_eq!(probe.selector(Some("0123ABCD")), "2886:0062:0123ABCD");
        assert_eq!(probe.selector(None), "2886:0062");
        assert_eq!(XIAO_MG24.usb_serial(Path::new("/dev/ttyACM0")), None);
    }

    #[test]
    fn boards_are_found_by_name() {
        assert!(matches!(
            by_name("slzb-07p10").unwrap().loader,
            Loader::Rom(Rom {
                family: Family::Cc26x4,
                ..
            })
        ));
        assert!(matches!(
            by_name("slzb-07mg24").unwrap().loader,
            Loader::Gecko(_)
        ));
        assert!(by_name("cc2652p").is_none());
    }
}
