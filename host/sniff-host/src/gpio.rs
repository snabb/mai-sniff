// SPDX-License-Identifier: MIT OR Apache-2.0

//! The GPIO lines of a CP210x USB bridge, through the gpiochip Linux's
//! `cp210x` driver registers for it.

use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

/// GPIO failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The tty has no CP210x gpiochip beside it.
    #[error("no CP210x gpiochip found for {0} (is it a CP2102N with GPIOs enabled?)")]
    NoChip(PathBuf),
    /// Finding the gpiochip failed.
    #[error("looking for the gpiochip of {0}: {1}")]
    Sysfs(PathBuf, std::io::Error),
    /// Driving the lines failed.
    #[cfg(target_os = "linux")]
    #[error("driving the CP210x GPIO lines on {0}: {1} (does the user have access to it?)")]
    Gpio(PathBuf, gpiocdev::Error),
    /// Not supported on this system.
    #[cfg(not(target_os = "linux"))]
    #[error("CP210x GPIO lines are driven through Linux gpiochips only")]
    Unsupported,
}

/// A CP210x's gpiochip.
pub struct Cp210x {
    chip: PathBuf,
}

impl Cp210x {
    /// The gpiochip of the CP210x behind `tty`, such as `/dev/ttyUSB0` or a
    /// `/dev/serial/by-id` link to it. Found through sysfs rather than by
    /// label, which every CP210x shares: the driver registers the gpiochip
    /// under the same USB interface as the tty.
    pub fn for_tty(tty: &Path) -> Result<Self, Error> {
        let sysfs = |e| Error::Sysfs(tty.to_owned(), e);
        let device = tty.canonicalize().map_err(sysfs)?;
        let name = device
            .file_name()
            .ok_or_else(|| Error::NoChip(tty.to_owned()))?;
        let port = Path::new("/sys/class/tty")
            .join(name)
            .join("device")
            .canonicalize()
            .map_err(sysfs)?;
        let interface = port.parent().ok_or_else(|| Error::NoChip(tty.to_owned()))?;
        for entry in interface.read_dir().map_err(sysfs)? {
            let entry = entry.map_err(sysfs)?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("gpiochip") {
                return Ok(Self {
                    chip: Path::new("/dev").join(name),
                });
            }
        }
        Err(Error::NoChip(tty.to_owned()))
    }

    /// Drive the lines through `steps`, each a level per line (`true` high)
    /// held for a while, then turn them back into inputs.
    ///
    /// Releasing a request leaves a cp210x line driven at its last level,
    /// and one left low on a reset pin holds the chip in reset; turning it
    /// into an input lets it go.
    #[cfg(target_os = "linux")]
    pub fn sequence(&self, steps: &[([(u32, bool); 2], Duration)]) -> Result<(), Error> {
        use gpiocdev::line::Value;
        use gpiocdev::request::{Config, Request};

        let gpio = |e| Error::Gpio(self.chip.clone(), e);
        let level = |high: bool| if high { Value::Active } else { Value::Inactive };
        let Some((first, _)) = steps.first() else {
            return Ok(());
        };
        let mut config = Config::default();
        config.on_chip(&self.chip);
        for &(line, high) in first {
            config.with_line(line).as_output(level(high));
        }
        let request = Request::from_config(config.clone())
            .with_consumer("mai-sniff")
            .request()
            .map_err(gpio)?;
        let driven = steps.iter().enumerate().try_for_each(|(i, (lines, hold))| {
            if i > 0 {
                for &(line, high) in lines {
                    request.set_value(line, level(high))?;
                }
            }
            sleep(*hold);
            Ok(())
        });
        for &(line, _) in first {
            config.with_line(line).as_input();
        }
        // Also after an error, which may have left the chip in reset.
        let released = request.reconfigure(&config);
        driven.and(released).map_err(gpio)
    }

    /// Not supported off Linux.
    #[cfg(not(target_os = "linux"))]
    pub fn sequence(&self, _steps: &[([(u32, bool); 2], Duration)]) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
}
