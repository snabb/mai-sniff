// SPDX-License-Identifier: MIT OR Apache-2.0

//! Flash images loaded from ELF, Intel HEX or raw binary files.

use std::path::Path;

use object::elf::PT_LOAD;
use object::read::elf::{ElfFile32, ProgramHeader};

use crate::chip::{Ccfg, Family};

/// One contiguous stretch of flash.
#[derive(Debug, Clone)]
struct Region {
    base: u32,
    bytes: Vec<u8>,
    /// Sectors any input byte landed in.
    used: Vec<bool>,
}

/// What a chip's flash should hold, with unwritten bytes erased: the main
/// bank and, where CCFG has a sector of its own, that sector.
#[derive(Debug, Clone)]
pub struct FlashImage {
    family: Family,
    flash_size: u32,
    regions: Vec<Region>,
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
    /// Data falls outside the chip's flash, as for an image built for
    /// another chip family.
    #[error("{len} bytes at {address:#010x} fall outside the flash of a {family} chip")]
    OutOfRange {
        /// Start of the offending data.
        address: u64,
        /// Its length.
        len: usize,
        /// The chip's family.
        family: Family,
    },
}

impl FlashImage {
    /// An erased image for a `family` chip with `flash_size` bytes of main
    /// flash.
    pub fn erased(family: Family, flash_size: u32) -> Self {
        let sector = family.sector_size();
        let region = |base: u32, len: u32| Region {
            base,
            bytes: vec![0xFF; len as usize],
            used: vec![false; (len / sector) as usize],
        };
        let mut regions = vec![region(0, flash_size)];
        if family.separate_ccfg() {
            regions.push(region(family.ccfg_sector(flash_size), sector));
        }
        Self {
            family,
            flash_size,
            regions,
        }
    }

    /// Load a file, choosing the format from its content: ELF by its magic,
    /// Intel HEX by a leading `:`, anything else as a raw main bank image at
    /// address 0.
    pub fn load(path: &Path, family: Family, flash_size: u32) -> Result<Self, Error> {
        let data = std::fs::read(path)?;
        let mut image = Self::erased(family, flash_size);
        if !for_each_chunk(&data, &mut |address, bytes| image.place(address, bytes))? {
            image.place(0, &data)?;
        }
        Ok(image)
    }

    /// Copy `data` to `address`.
    pub fn place(&mut self, address: u64, data: &[u8]) -> Result<(), Error> {
        let out_of_range = || Error::OutOfRange {
            address,
            len: data.len(),
            family: self.family,
        };
        let sector = self.family.sector_size() as usize;
        let region = self
            .regions
            .iter_mut()
            .find(|r| {
                u64::from(r.base) <= address
                    && address + data.len() as u64 <= u64::from(r.base) + r.bytes.len() as u64
            })
            .ok_or_else(out_of_range)?;
        let start = (address - u64::from(region.base)) as usize;
        let end = start + data.len();
        region.bytes[start..end].copy_from_slice(data);
        for used in &mut region.used[start / sector..end.div_ceil(sector)] {
            *used = true;
        }
        Ok(())
    }

    /// The chip family the image is laid out for.
    pub fn family(&self) -> Family {
        self.family
    }

    /// Main bank size in bytes.
    pub fn flash_size(&self) -> u32 {
        self.flash_size
    }

    /// Start addresses of every sector: the main bank, then a separate CCFG
    /// sector if the family has one.
    pub fn sectors(&self) -> impl Iterator<Item = u32> + '_ {
        let sector = self.family.sector_size();
        self.regions
            .iter()
            .flat_map(move |r| (0..r.used.len() as u32).map(move |i| r.base + i * sector))
    }

    /// Start addresses of sectors the input wrote to, ascending.
    pub fn used_sectors(&self) -> impl Iterator<Item = u32> + '_ {
        let sector = self.family.sector_size();
        self.regions.iter().flat_map(move |r| {
            r.used
                .iter()
                .enumerate()
                .filter(|&(_, &used)| used)
                .map(move |(i, _)| r.base + i as u32 * sector)
        })
    }

    /// The contents of `len` bytes at `address`, which must lie within one
    /// region.
    ///
    /// # Panics
    ///
    /// If they do not.
    pub fn bytes(&self, address: u32, len: u32) -> &[u8] {
        let region = self
            .regions
            .iter()
            .find(|r| r.base <= address && address + len <= r.base + r.bytes.len() as u32)
            .expect("address within the image");
        let start = (address - region.base) as usize;
        &region.bytes[start..start + len as usize]
    }

    /// One sector's contents.
    pub fn sector(&self, address: u32) -> &[u8] {
        self.bytes(address, self.family.sector_size())
    }

    /// The CCFG this image would write, if the image covers its sector.
    pub fn ccfg(&self) -> Option<Ccfg> {
        let sector = self.family.ccfg_sector(self.flash_size);
        if !self.used_sectors().any(|s| s == sector) {
            return None;
        }
        let address = self.family.ccfg_address(self.flash_size);
        Some(Ccfg::parse(
            self.family,
            self.bytes(address, self.family.ccfg_size()),
        ))
    }

    /// The image as Intel HEX, erased stretches left out.
    pub fn to_hex(&self) -> String {
        let mut records = Vec::new();
        for region in &self.regions {
            let mut upper = None;
            for (i, chunk) in region.bytes.chunks(32).enumerate() {
                if chunk.iter().all(|&b| b == 0xFF) {
                    continue;
                }
                let address = region.base + (i * 32) as u32;
                if upper != Some(address >> 16) {
                    upper = Some(address >> 16);
                    records.push(ihex::Record::ExtendedLinearAddress((address >> 16) as u16));
                }
                records.push(ihex::Record::Data {
                    offset: address as u16,
                    value: chunk.to_vec(),
                });
            }
        }
        records.push(ihex::Record::EndOfFile);
        ihex::create_object_file_representation(&records).expect("valid records")
    }
}

/// Where [`for_each_chunk`] puts each stretch of data: its address and
/// bytes.
pub(crate) type Place<'a> = dyn FnMut(u64, &[u8]) -> Result<(), Error> + 'a;

/// Hand each stretch of data in `data` to `place` if it is an ELF (by its
/// magic) or Intel HEX (by a leading `:`) file. Returns `false`, placing
/// nothing, for any other content.
pub(crate) fn for_each_chunk(data: &[u8], place: &mut Place<'_>) -> Result<bool, Error> {
    if data.starts_with(b"\x7fELF") {
        add_elf(data, place)?;
    } else if data.first() == Some(&b':') {
        add_hex(data, place)?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// Loadable segments with file contents, at their load (physical)
/// addresses, so `.data` initialisers land in flash rather than RAM.
fn add_elf(data: &[u8], place: &mut Place<'_>) -> Result<(), Error> {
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
        place(u64::from(header.p_paddr(endian)), bytes)?;
    }
    Ok(())
}

fn add_hex(data: &[u8], place: &mut Place<'_>) -> Result<(), Error> {
    let text = std::str::from_utf8(data).map_err(|e| Error::Hex(e.to_string()))?;
    // ihex skips empty lines only; whitespace after the EOF record is
    // harmless.
    let text = text.trim_end();
    let mut base: u64 = 0;
    let mut ended = false;
    // A file cut short or two files concatenated would otherwise pass:
    // the missing bytes read as erased flash, and sector CRCs check the
    // image as built.
    let options = ihex::ReaderOptions {
        stop_after_first_error: true,
        stop_after_eof: false,
    };
    for record in ihex::Reader::new_with_options(text, options) {
        let record = record.map_err(|e| Error::Hex(e.to_string()))?;
        if ended {
            return Err(Error::Hex("records after the end-of-file record".into()));
        }
        match record {
            ihex::Record::Data { offset, value } => {
                place(base + u64::from(offset), &value)?;
            }
            ihex::Record::ExtendedLinearAddress(upper) => base = u64::from(upper) << 16,
            ihex::Record::ExtendedSegmentAddress(segment) => base = u64::from(segment) << 4,
            ihex::Record::EndOfFile => ended = true,
            ihex::Record::StartLinearAddress(_) | ihex::Record::StartSegmentAddress { .. } => {}
        }
    }
    if !ended {
        return Err(Error::Hex("no end-of-file record: truncated?".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    impl FlashImage {
        fn add_hex(&mut self, data: &[u8]) -> Result<(), Error> {
            super::add_hex(data, &mut |address, bytes| self.place(address, bytes))
        }
    }

    const FLASH: u32 = 352 * 1024;
    const MB: u32 = 1024 * 1024;

    #[test]
    fn place_marks_every_touched_sector() {
        let mut image = FlashImage::erased(Family::Cc26x2, FLASH);
        image.place(0x1FFE, &[1, 2, 3, 4]).unwrap();
        assert_eq!(image.used_sectors().collect::<Vec<_>>(), [0, 0x2000]);
        assert_eq!(image.bytes(0x1FFE, 4), [1, 2, 3, 4]);
    }

    #[test]
    fn data_past_the_end_is_refused() {
        let mut image = FlashImage::erased(Family::Cc26x2, FLASH);
        assert!(matches!(
            image.place(u64::from(FLASH) - 1, &[0, 0]),
            Err(Error::OutOfRange { .. })
        ));
    }

    #[test]
    fn an_image_without_the_top_sector_has_no_ccfg() {
        let mut image = FlashImage::erased(Family::Cc26x2, FLASH);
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
        let mut image = FlashImage::erased(Family::Cc26x2, FLASH);
        image.add_hex(hex.as_bytes()).unwrap();
        assert_eq!(image.bytes(0x5_7FD8, 4), [0xC5, 0x0F, 0xFE, 0xC5]);
        assert_eq!(image.ccfg().unwrap().bl_config, 0xC5FE_0FC5);
    }

    #[test]
    fn cc26x4_ccfg_lands_in_its_own_sector() {
        let mut image = FlashImage::erased(Family::Cc26x4, MB);
        image.place(0, &[0; 16]).unwrap();
        assert!(image.ccfg().is_none());
        image
            .place(0x5000_0028, &0xC5FE_0FC5u32.to_le_bytes())
            .unwrap();
        assert_eq!(image.ccfg().unwrap().bl_config, 0xC5FE_0FC5);
        assert_eq!(image.used_sectors().collect::<Vec<_>>(), [0, 0x5000_0000]);
        assert_eq!(image.sectors().count(), 512 + 1);
    }

    #[test]
    fn a_cc26x2_image_does_not_fit_a_cc26x4_chip() {
        // CC26x2 CCFG at the end of 352 KB lies in CC26x4 main flash, but a
        // CC26x4 CCFG at 0x5000_0000 has no place on a CC26x2.
        let mut image = FlashImage::erased(Family::Cc26x2, FLASH);
        assert!(matches!(
            image.place(0x5000_0000, &[0; 4]),
            Err(Error::OutOfRange { .. })
        ));
    }

    #[test]
    fn hex_round_trips_both_regions() {
        let mut image = FlashImage::erased(Family::Cc26x4, MB);
        image.place(0x1_0000, &[1, 2, 3]).unwrap();
        image.place(0x5000_0040, &[0; 4]).unwrap();
        let mut back = FlashImage::erased(Family::Cc26x4, MB);
        back.add_hex(image.to_hex().as_bytes()).unwrap();
        assert_eq!(back.bytes(0x1_0000, 4), [1, 2, 3, 0xFF]);
        assert_eq!(back.bytes(0x5000_0040, 4), [0; 4]);
    }

    #[test]
    fn hex_must_end_with_one_end_of_file_record() {
        let mut image = FlashImage::erased(Family::Cc26x4, MB);
        image.place(0x1_0000, &[1, 2, 3]).unwrap();
        let hex = image.to_hex();
        let data_lines = hex.lines().count() - 1;
        let truncated: String = hex
            .lines()
            .take(data_lines)
            .map(|l| l.to_owned() + "\n")
            .collect();
        let concatenated = format!("{hex}{hex}");
        for bad in [truncated, concatenated] {
            let mut back = FlashImage::erased(Family::Cc26x4, MB);
            assert!(matches!(back.add_hex(bad.as_bytes()), Err(Error::Hex(_))));
        }
        let padded = format!("{}\r\n \t\r\n\n", hex.replace('\n', "\r\n"));
        let mut back = FlashImage::erased(Family::Cc26x4, MB);
        back.add_hex(padded.as_bytes()).unwrap();
        assert_eq!(back.bytes(0x1_0000, 3), [1, 2, 3]);
    }
}
