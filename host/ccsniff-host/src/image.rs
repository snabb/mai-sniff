// SPDX-License-Identifier: MIT OR Apache-2.0

//! Flash images loaded from ELF, Intel HEX or raw binary files.

use std::path::Path;

use object::elf::PT_LOAD;
use object::read::elf::{ElfFile32, ProgramHeader};

use crate::cc26x2::{CCFG_SIZE, Ccfg, SECTOR_SIZE};

/// The contents a flash bank should hold, with unwritten bytes erased.
#[derive(Debug, Clone)]
pub struct FlashImage {
    bytes: Vec<u8>,
    /// Sectors any input byte landed in.
    used: Vec<bool>,
}

/// Image loading failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file could not be read.
    #[error("reading the image: {0}")]
    Io(#[from] std::io::Error),
    /// The file is not a usable ELF.
    #[error("parsing ELF: {0}")]
    Elf(String),
    /// The file is not valid Intel HEX.
    #[error("parsing Intel HEX: {0}")]
    Hex(String),
    /// Data falls outside the flash bank.
    #[error("{len} bytes at {address:#010x} fall outside {flash_size} bytes of flash")]
    OutOfRange {
        /// Start of the offending data.
        address: u64,
        /// Its length.
        len: usize,
        /// The flash bank size.
        flash_size: u32,
    },
}

impl FlashImage {
    /// An erased image of `flash_size` bytes.
    pub fn erased(flash_size: u32) -> Self {
        Self {
            bytes: vec![0xFF; flash_size as usize],
            used: vec![false; (flash_size / SECTOR_SIZE) as usize],
        }
    }

    /// Load a file, choosing the format from its content: ELF by its magic,
    /// Intel HEX by a leading `:`, anything else as a raw image at address 0.
    pub fn load(path: &Path, flash_size: u32) -> Result<Self, Error> {
        let data = std::fs::read(path)?;
        let mut image = Self::erased(flash_size);
        if data.starts_with(b"\x7fELF") {
            image.add_elf(&data)?;
        } else if data.first() == Some(&b':') {
            image.add_hex(&data)?;
        } else {
            image.place(0, &data)?;
        }
        Ok(image)
    }

    /// Copy `data` to `address`.
    pub fn place(&mut self, address: u64, data: &[u8]) -> Result<(), Error> {
        let flash_size = self.bytes.len() as u32;
        let out_of_range = || Error::OutOfRange {
            address,
            len: data.len(),
            flash_size,
        };
        let start = usize::try_from(address).map_err(|_| out_of_range())?;
        let end = start.checked_add(data.len()).ok_or_else(out_of_range)?;
        if end > self.bytes.len() {
            return Err(out_of_range());
        }
        self.bytes[start..end].copy_from_slice(data);
        let sector = SECTOR_SIZE as usize;
        for used in &mut self.used[start / sector..end.div_ceil(sector)] {
            *used = true;
        }
        Ok(())
    }

    /// Loadable segments with file contents, at their load (physical)
    /// addresses, so `.data` initialisers land in flash rather than RAM.
    fn add_elf(&mut self, data: &[u8]) -> Result<(), Error> {
        let elf =
            ElfFile32::<object::Endianness>::parse(data).map_err(|e| Error::Elf(e.to_string()))?;
        let endian = elf.endian();
        for header in elf.elf_program_headers() {
            if header.p_type(endian) != PT_LOAD || header.p_filesz(endian) == 0 {
                continue;
            }
            let bytes = header
                .data(endian, data)
                .map_err(|()| Error::Elf("segment data out of bounds".into()))?;
            self.place(u64::from(header.p_paddr(endian)), bytes)?;
        }
        Ok(())
    }

    fn add_hex(&mut self, data: &[u8]) -> Result<(), Error> {
        let text = std::str::from_utf8(data).map_err(|e| Error::Hex(e.to_string()))?;
        let mut base: u64 = 0;
        for record in ihex::Reader::new(text) {
            match record.map_err(|e| Error::Hex(e.to_string()))? {
                ihex::Record::Data { offset, value } => {
                    self.place(base + u64::from(offset), &value)?;
                }
                ihex::Record::ExtendedLinearAddress(upper) => base = u64::from(upper) << 16,
                ihex::Record::ExtendedSegmentAddress(segment) => base = u64::from(segment) << 4,
                ihex::Record::EndOfFile => break,
                ihex::Record::StartLinearAddress(_) | ihex::Record::StartSegmentAddress { .. } => {}
            }
        }
        Ok(())
    }

    /// The whole bank, erased bytes included.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Bank size in bytes.
    pub fn flash_size(&self) -> u32 {
        self.bytes.len() as u32
    }

    /// Start addresses of sectors the input wrote to, ascending.
    pub fn used_sectors(&self) -> impl Iterator<Item = u32> + '_ {
        self.used
            .iter()
            .enumerate()
            .filter(|&(_, &used)| used)
            .map(|(i, _)| i as u32 * SECTOR_SIZE)
    }

    /// One sector's contents.
    pub fn sector(&self, address: u32) -> &[u8] {
        let start = address as usize;
        &self.bytes[start..start + SECTOR_SIZE as usize]
    }

    /// The CCFG this image would write, if the image covers it.
    pub fn ccfg(&self) -> Option<Ccfg> {
        let top = self.flash_size() - SECTOR_SIZE;
        if !self.used_sectors().any(|s| s == top) {
            return None;
        }
        let start = (self.flash_size() - CCFG_SIZE) as usize;
        let bytes: &[u8; CCFG_SIZE as usize] = self.bytes[start..].try_into().ok()?;
        Some(Ccfg::parse(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLASH: u32 = 352 * 1024;

    #[test]
    fn place_marks_every_touched_sector() {
        let mut image = FlashImage::erased(FLASH);
        image.place(0x1FFE, &[1, 2, 3, 4]).unwrap();
        assert_eq!(image.used_sectors().collect::<Vec<_>>(), [0, 0x2000]);
        assert_eq!(&image.bytes()[0x1FFE..0x2002], [1, 2, 3, 4]);
    }

    #[test]
    fn data_past_the_end_is_refused() {
        let mut image = FlashImage::erased(FLASH);
        assert!(matches!(
            image.place(u64::from(FLASH) - 1, &[0, 0]),
            Err(Error::OutOfRange { .. })
        ));
    }

    #[test]
    fn an_image_without_the_top_sector_has_no_ccfg() {
        let mut image = FlashImage::erased(FLASH);
        image.place(0, &[0; 16]).unwrap();
        assert!(image.ccfg().is_none());
    }

    #[test]
    fn hex_records_honour_extended_linear_addresses() {
        let hex = ihex::create_object_file_representation(&[
            ihex::Record::ExtendedLinearAddress(0x0005),
            ihex::Record::Data {
                offset: 0x7FD8,
                value: vec![0xC5, 0x0F, 0xFE, 0xC5],
            },
            ihex::Record::EndOfFile,
        ])
        .unwrap();
        let mut image = FlashImage::erased(FLASH);
        image.add_hex(hex.as_bytes()).unwrap();
        assert_eq!(&image.bytes()[0x5_7FD8..0x5_7FDC], [0xC5, 0x0F, 0xFE, 0xC5]);
        assert_eq!(image.ccfg().unwrap().bl_config, 0xC5FE_0FC5);
    }
}
