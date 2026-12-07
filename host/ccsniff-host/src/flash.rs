// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reading and writing the dongle's flash through the ROM bootloader.

use std::path::Path;

use serialport::SerialPort;

use crate::bsl::{self, Bsl, MAX_READ_WORDS};
use crate::cc26x2::{self, CCFG_SIZE, Ccfg, ChipInfo, SECTOR_SIZE};
use crate::dongle;
use crate::image::FlashImage;

/// Default bootloader line rate. The ROM's baud detection tops out at
/// 1.6 Mbaud (TRM 10.2.2.1.1); 500 kbaud also suits the older CP2102.
pub const DEFAULT_BAUD: u32 = 500_000;

/// Flashing failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Opening or driving the serial port failed.
    #[error("serial port: {0}")]
    Serial(#[from] serialport::Error),
    /// A bootloader exchange failed.
    #[error(transparent)]
    Bsl(#[from] bsl::Error),
    /// Chip identification failed.
    #[error(transparent)]
    Chip(#[from] cc26x2::Error),
    /// The image would lock the dongle out of USB flashing or not boot.
    #[error("refusing to flash this image:\n  - {}", .0.join("\n  - "))]
    Refused(Vec<String>),
    /// A sector read back with the wrong CRC.
    #[error("sector {address:#010x} verify failed: CRC {got:#010x}, expected {expected:#010x}")]
    Verify {
        /// Sector start.
        address: u32,
        /// CRC of the intended contents.
        expected: u32,
        /// CRC the device computed.
        got: u32,
    },
}

/// Refuse images whose CCFG would disable USB reflashing on the dongle or
/// keep the image from booting.
pub fn check(image: &FlashImage) -> Result<(), Error> {
    let ccfg = image.ccfg().ok_or_else(|| {
        Error::Refused(vec![
            "the image has no CCFG; the device would not boot it".into(),
        ])
    })?;
    let problems = ccfg.problems(dongle::BACKDOOR);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(Error::Refused(problems))
    }
}

/// A dongle held in its ROM bootloader.
pub struct Session {
    bsl: Bsl<Box<dyn SerialPort>>,
    chip: ChipInfo,
}

impl Session {
    /// Open `path`, reset the dongle into its bootloader and identify the chip.
    pub fn open(path: &Path, baud: u32) -> Result<Self, Error> {
        let mut port = dongle::open(path, baud)?;
        dongle::enter_bootloader(&mut *port)?;
        // Whatever the firmware sent before the reset.
        port.clear(serialport::ClearBuffer::Input)?;
        let mut bsl = Bsl::new(port);
        bsl.sync()?;
        let chip = ChipInfo::read(&mut bsl)?;
        Ok(Self { bsl, chip })
    }

    /// The identified chip.
    pub fn chip(&self) -> &ChipInfo {
        &self.chip
    }

    /// The CCFG currently in flash.
    pub fn read_ccfg(&mut self) -> Result<Ccfg, Error> {
        let words = (CCFG_SIZE / 4) as u8;
        let bytes = self.bsl.read_words(self.chip.ccfg_address(), words)?;
        let bytes: &[u8; CCFG_SIZE as usize] = bytes
            .as_slice()
            .try_into()
            .expect("read_words returns 4 bytes per word");
        Ok(Ccfg::parse(bytes))
    }

    /// Read `len` bytes at `address`. Both must be multiples of 4.
    pub fn read(
        &mut self,
        address: u32,
        len: u32,
        progress: &mut dyn FnMut(u32, u32),
    ) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(len as usize);
        while (out.len() as u32) < len {
            let left_words = (len - out.len() as u32) / 4;
            let words = left_words.min(u32::from(MAX_READ_WORDS)) as u8;
            out.extend(self.bsl.read_words(address + out.len() as u32, words)?);
            progress(out.len() as u32, len);
        }
        Ok(out)
    }

    /// Write a little-endian 32-bit word to RAM or a register.
    pub fn write_u32(&mut self, address: u32, value: u32) -> Result<(), Error> {
        Ok(self.bsl.write_bytes(address, &value.to_le_bytes())?)
    }

    /// Replace the whole flash bank with `image`, verifying every sector.
    ///
    /// Refuses what [`check`] refuses. The top sector is erased first and programmed
    /// last: erasing it resets CCFG to factory values, which mark the image
    /// invalid, so an interrupted write always leaves the device in the
    /// bootloader rather than running half an image.
    pub fn write(
        &mut self,
        image: &FlashImage,
        progress: &mut dyn FnMut(u32, u32),
    ) -> Result<(), Error> {
        assert_eq!(
            image.flash_size(),
            self.chip.flash_size,
            "image built for a different flash size"
        );
        check(image)?;

        let top = self.chip.top_sector();
        let sectors = self.chip.flash_size / SECTOR_SIZE;
        self.bsl.sector_erase(top)?;
        for (n, address) in (0..sectors - 1).map(|i| i * SECTOR_SIZE).enumerate() {
            self.bsl.sector_erase(address)?;
            self.program_sector(image, address)?;
            progress(n as u32 + 1, sectors);
        }
        self.program_sector(image, top)?;
        progress(sectors, sectors);
        Ok(())
    }

    fn program_sector(&mut self, image: &FlashImage, address: u32) -> Result<(), Error> {
        let sector = image.sector(address);
        // An erased sector reads 0xFF; send only up to the last other byte.
        if let Some(last) = sector.iter().rposition(|&b| b != 0xFF) {
            let len = (last + 1).next_multiple_of(4);
            self.bsl.program(address, &sector[..len])?;
        }
        let expected = bsl::crc32(sector);
        let got = self.bsl.crc32(address, SECTOR_SIZE)?;
        if got != expected {
            return Err(Error::Verify {
                address,
                expected,
                got,
            });
        }
        Ok(())
    }

    /// Leave the bootloader and start the flash image.
    pub fn run(self) -> Result<(), Error> {
        let mut port = self.bsl.into_inner();
        dongle::reset(&mut *port)?;
        Ok(())
    }
}
