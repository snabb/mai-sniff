// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reading and writing the dongle's flash through the ROM bootloader.

use serialport::SerialPort;

use crate::board::{Dongle, Rom};
use crate::bsl::{self, Bsl, MAX_READ_WORDS};
use crate::chip::{self, Ccfg, ChipInfo};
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
    Chip(#[from] chip::Error),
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

/// Refuse images whose CCFG would disable USB reflashing on `rom`'s board or
/// keep the image from booting.
pub fn check(image: &FlashImage, rom: &Rom) -> Result<(), Error> {
    let ccfg = image.ccfg().ok_or_else(|| {
        Error::Refused(vec![
            "the image has no CCFG; the device would not boot it".into(),
        ])
    })?;
    let problems = ccfg.problems(rom.backdoor);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(Error::Refused(problems))
    }
}

/// A dongle held in its ROM bootloader.
pub struct Session {
    bsl: Bsl<Box<dyn SerialPort>>,
    rom: &'static Rom,
    chip: ChipInfo,
}

impl Session {
    /// Reset the dongle, whose chip `rom` describes, into its bootloader
    /// and identify the chip.
    pub fn open(dongle: &Dongle, rom: &'static Rom, baud: u32) -> Result<Self, Error> {
        let mut port = dongle.open(baud)?;
        rom.enter_bootloader(&mut *port)?;
        // Whatever the firmware sent before the reset.
        port.clear(serialport::ClearBuffer::Input)?;
        let mut bsl = Bsl::new(port);
        bsl.sync()?;
        let chip = ChipInfo::read(&mut bsl, rom.family)?;
        Ok(Self { bsl, rom, chip })
    }

    /// The identified chip.
    pub fn chip(&self) -> &ChipInfo {
        &self.chip
    }

    /// The CCFG currently in flash.
    pub fn read_ccfg(&mut self) -> Result<Ccfg, Error> {
        let family = self.chip.family;
        let bytes = self.read(self.chip.ccfg_address(), family.ccfg_size(), &mut |_, _| {})?;
        Ok(Ccfg::parse(family, &bytes))
    }

    /// Read the whole flash, the separate CCFG sector included, into an
    /// image.
    pub fn read_image(&mut self, progress: &mut dyn FnMut(u32, u32)) -> Result<FlashImage, Error> {
        let mut image = FlashImage::erased(self.chip.family, self.chip.flash_size);
        let sector = self.chip.family.sector_size();
        let sectors: Vec<u32> = image.sectors().collect();
        let total = sectors.len() as u32 * sector;
        for (n, &address) in sectors.iter().enumerate() {
            let done = n as u32 * sector;
            let data = self.read(address, sector, &mut |d, _| progress(done + d, total))?;
            image
                .place(u64::from(address), &data)
                .expect("sectors lie within the image");
        }
        Ok(image)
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

    /// Replace the whole flash with `image`, verifying every sector.
    ///
    /// Refuses what [`check`] refuses. The CCFG sector is erased first and
    /// programmed last: erasing it resets CCFG to factory values, which keep
    /// the bootloader on and the image unbooted, so a write interrupted after
    /// that erase leaves the device in the bootloader rather than running
    /// half an image. Power lost during the CCFG sector erase itself, before
    /// the ROM rewrites the defaults, can leave CCFG blank and the bootloader
    /// off; no erase order avoids that window.
    ///
    /// # Panics
    ///
    /// If `image` is laid out for another chip.
    pub fn write(
        &mut self,
        image: &FlashImage,
        progress: &mut dyn FnMut(u32, u32),
    ) -> Result<(), Error> {
        assert!(
            image.family() == self.chip.family && image.flash_size() == self.chip.flash_size,
            "image laid out for another chip"
        );
        check(image, self.rom)?;

        let ccfg = self.chip.ccfg_sector();
        let sectors: Vec<u32> = image.sectors().filter(|&s| s != ccfg).collect();
        let total = sectors.len() as u32 + 1;
        self.bsl.sector_erase(ccfg)?;
        for (n, &address) in sectors.iter().enumerate() {
            self.bsl.sector_erase(address)?;
            self.program_sector(image, address)?;
            progress(n as u32 + 1, total);
        }
        self.program_sector(image, ccfg)?;
        progress(total, total);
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
        let got = self.bsl.crc32(address, self.chip.family.sector_size())?;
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
        self.rom.reset(&mut *port)?;
        Ok(())
    }
}
