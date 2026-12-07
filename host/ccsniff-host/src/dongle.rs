// SPDX-License-Identifier: MIT OR Apache-2.0

//! SONOFF ZBDongle-P: reset and bootloader entry over the CP210x modem lines.
//!
//! DTR and RTS reach RESET_N and the DIO15 backdoor through a gate
//! (cc2538-bsl `--bootloader-sonoff-usb`), with 1 meaning the line is
//! asserted:
//!
//! | DTR | RTS | RESET_N | DIO15 |
//! |-----|-----|---------|-------|
//! |  1  |  1  |    1    |   1   |
//! |  0  |  0  |    1    |   1   |
//! |  0  |  1  |    0    |   1   |
//! |  1  |  0  |    1    |   0   |
//!
//! Equal lines leave the chip running. Changing one line alone either resets
//! it or pulls the backdoor pin, so outside a deliberate reset, transitions
//! here pass only through the harmless `DTR 1, RTS 0` state.

use std::fmt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use serialport::SerialPort;

use crate::cc26x2::Backdoor;

/// The backdoor CCFG must enable for this board to stay reachable over USB.
pub const BACKDOOR: Backdoor = Backdoor {
    pin: 15,
    active_high: false,
};

/// Substring of the dongle's `/dev/serial/by-id` name (CP2102N product string).
const BY_ID_NAME: &str = "Sonoff_Zigbee_3.0_USB_Dongle_Plus";

/// Open the dongle's port without disturbing the running firmware.
pub fn open(path: &Path, baud: u32) -> serialport::Result<Box<dyn SerialPort>> {
    let mut port = serialport::new(path.to_string_lossy(), baud)
        .timeout(Duration::from_millis(50))
        .open()?;
    set_running(&mut *port)?;
    Ok(port)
}

/// Assert both lines, the running state.
///
/// DTR goes first, so leaving `0,0` passes through `DTR 1, RTS 0` (backdoor
/// pin low, which only matters at reset) rather than `DTR 0, RTS 1` (reset).
pub fn set_running(port: &mut dyn SerialPort) -> serialport::Result<()> {
    port.write_data_terminal_ready(true)?;
    port.write_request_to_send(true)
}

/// Reset into the ROM bootloader through the DIO15 backdoor.
///
/// The firmware's CCFG must enable the backdoor; the bootloader also starts
/// whenever CCFG marks the image invalid.
pub fn enter_bootloader(port: &mut dyn SerialPort) -> serialport::Result<()> {
    set_running(port)?;
    pulse_reset(port)?;
    // The gate cannot hold reset and the backdoor at once, so the pin goes low
    // just after release; the ROM samples it late enough for that.
    port.write_request_to_send(false)?;
    sleep(Duration::from_millis(20));
    port.write_request_to_send(true)?;
    sleep(Duration::from_millis(100));
    Ok(())
}

/// Reset into the flash image with the backdoor pin high.
pub fn reset(port: &mut dyn SerialPort) -> serialport::Result<()> {
    set_running(port)?;
    // The backdoor pin may have been pulled low recently; let it settle high
    // before the reset samples it.
    sleep(Duration::from_millis(20));
    pulse_reset(port)
}

/// `DTR 0, RTS 1` briefly, from the running state.
fn pulse_reset(port: &mut dyn SerialPort) -> serialport::Result<()> {
    port.write_data_terminal_ready(false)?;
    sleep(Duration::from_millis(2));
    port.write_data_terminal_ready(true)
}

/// Dongles found under `/dev/serial/by-id`.
pub fn find() -> Vec<PathBuf> {
    let dir = Path::new("/dev/serial/by-id");
    let Ok(entries) = dir.read_dir() else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(BY_ID_NAME))
        })
        .collect();
    found.sort();
    found
}

/// A short name for the dongle at `path`, a [`find`] result, stable across
/// replugging: `zbdongle-p-` and the start of the USB serial number.
pub fn short_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let serial = name.split_once(BY_ID_NAME)?.1.strip_prefix('_')?;
    let serial = serial.split('-').next()?;
    Some(format!("zbdongle-p-{}", serial.get(..8).unwrap_or(serial)))
}

/// The single attached dongle, or why there is not exactly one.
pub fn find_one() -> Result<PathBuf, FindError> {
    let mut found = find();
    match found.len() {
        0 => Err(FindError::None),
        1 => Ok(found.remove(0)),
        _ => Err(FindError::Several(found)),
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
            Self::None => write!(f, "no ZBDongle-P found under /dev/serial/by-id"),
            Self::Several(paths) => {
                write!(f, "several dongles found, pick one with --port:")?;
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
        assert_eq!(short_name(path).as_deref(), Some("zbdongle-p-01234567"));
        assert_eq!(short_name(Path::new("/dev/ttyUSB0")), None);
    }
}
