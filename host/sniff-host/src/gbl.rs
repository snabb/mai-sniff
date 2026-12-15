// SPDX-License-Identifier: MIT OR Apache-2.0

//! Gecko Bootloader GBL v3 images, unsigned and unencrypted (UG489,
//! "GBL file format"; tag IDs as in the Simplicity SDK's
//! `btl_gbl_format.h`).

use std::path::Path;

use crate::gecko::BLOCK;
use crate::image;

/// Tag IDs.
const TAG_HEADER: u32 = 0x03A6_17EB;
const TAG_APPLICATION: u32 = 0xF40A_0AF4;
/// Program data, erased before it is written: what the official images use.
const TAG_ERASEPROG: u32 = 0xFD03_03FD;
const TAG_PROG: u32 = 0xFE01_01FE;
const TAG_METADATA: u32 = 0xF608_08F6;
const TAG_END: u32 = 0xFC04_04FC;

/// GBL format version 3.0.
const VERSION: u32 = 0x0300_0000;
/// `APPLICATION_TYPE_FLEX`: an application on RAIL alone.
const APPLICATION_TYPE_FLEX: u32 = 1 << 2;

/// Where a board's applications may go: above its bootloader, within its
/// flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppSpace {
    /// First application byte, just past the bootloader.
    pub start: u32,
    /// One past the last flash byte.
    pub end: u32,
}

/// GBL failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The input could not be read or parsed.
    #[error(transparent)]
    Image(#[from] image::Error),
    /// The input is neither ELF, Intel HEX nor GBL.
    #[error("not an ELF, Intel HEX or GBL file")]
    Format,
    /// The input holds no data.
    #[error("the image holds no data")]
    Empty,
    /// Data falls outside the application space, as over the bootloader.
    #[error(
        "{len} bytes at {address:#010x} fall outside the application space \
         {:#010x}..{:#010x}",
        space.start,
        space.end
    )]
    OutOfRange {
        /// Start of the offending data.
        address: u64,
        /// Its length.
        len: usize,
        /// The space allowed.
        space: AppSpace,
    },
    /// The bootloader drops writes to unaligned addresses, yet reports
    /// success.
    #[error("data at {0:#010x} does not start on a 32-bit word")]
    Unaligned(u32),
    /// A GBL file is malformed.
    #[error("bad GBL file: {0}")]
    Gbl(String),
}

/// A GBL file, ready to upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gbl(Vec<u8>);

impl Gbl {
    /// Load `path`: a GBL file as is, after checking its structure and CRC,
    /// or an ELF or Intel HEX file converted. Program data must lie in
    /// `space`.
    pub fn load(path: &Path, space: AppSpace, version: u32) -> Result<Self, Error> {
        let data = std::fs::read(path).map_err(image::Error::Io)?;
        Self::from_bytes(data, space, version)
    }

    /// As [`Gbl::load`], from the file's contents.
    pub fn from_bytes(data: Vec<u8>, space: AppSpace, version: u32) -> Result<Self, Error> {
        if data.starts_with(&TAG_HEADER.to_le_bytes()) {
            let gbl = Self(data);
            gbl.check(space)?;
            return Ok(gbl);
        }
        let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
        if !image::for_each_chunk(&data, &mut |address, bytes| {
            chunks.push((address, bytes.to_vec()));
            Ok(())
        })? {
            return Err(Error::Format);
        }
        Self::build(&chunks, space, version)
    }

    /// Build a GBL from `(address, data)` chunks: header, application
    /// info, one program tag for all chunks merged (gaps erased) and the
    /// end tag.
    pub fn build(chunks: &[(u64, Vec<u8>)], space: AppSpace, version: u32) -> Result<Self, Error> {
        let chunks: Vec<_> = chunks.iter().filter(|(_, d)| !d.is_empty()).collect();
        for (address, data) in &chunks {
            if *address < u64::from(space.start)
                || address + data.len() as u64 > u64::from(space.end)
            {
                return Err(Error::OutOfRange {
                    address: *address,
                    len: data.len(),
                    space,
                });
            }
        }
        let start = chunks.iter().map(|(a, _)| *a).min().ok_or(Error::Empty)?;
        let end = chunks
            .iter()
            .map(|(a, d)| a + d.len() as u64)
            .max()
            .expect("not empty");
        let mut program = vec![0xFF; (end - start) as usize];
        for (address, data) in &chunks {
            let at = (address - start) as usize;
            program[at..at + data.len()].copy_from_slice(data);
        }

        let mut out = Vec::with_capacity(program.len() + 64);
        let mut tag = |id: u32, body: &[u8]| {
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(body);
        };
        tag(
            TAG_HEADER,
            &[VERSION.to_le_bytes(), 0u32.to_le_bytes()].concat(),
        );
        // Type, version, capabilities, product ID.
        let mut app = Vec::with_capacity(28);
        app.extend_from_slice(&APPLICATION_TYPE_FLEX.to_le_bytes());
        app.extend_from_slice(&version.to_le_bytes());
        app.extend_from_slice(&0u32.to_le_bytes());
        app.extend_from_slice(&[0; 16]);
        tag(TAG_APPLICATION, &app);
        let mut prog = Vec::with_capacity(4 + program.len());
        prog.extend_from_slice(&(start as u32).to_le_bytes());
        prog.extend_from_slice(&program);
        tag(TAG_ERASEPROG, &prog);
        out.extend_from_slice(&TAG_END.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        let crc = crc32(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        // As Simplicity Commander does: whole words.
        out.resize(out.len().next_multiple_of(4), 0xFF);
        let gbl = Self(out);
        gbl.check(space)?;
        Ok(gbl)
    }

    /// The file's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The program data's `(address, length)` stretches.
    pub fn programs(&self) -> Result<Vec<(u32, usize)>, Error> {
        Ok(self
            .tags()?
            .into_iter()
            .filter(|t| matches!(t.id, TAG_PROG | TAG_ERASEPROG))
            .map(|t| {
                let address = u32::from_le_bytes(t.body[..4].try_into().expect("4 bytes"));
                (address, t.body.len() - 4)
            })
            .collect())
    }

    /// Check the tag structure, that the end tag's CRC matches and that all
    /// program data is word-aligned in `space`.
    fn check(&self, space: AppSpace) -> Result<(), Error> {
        for (address, len) in self.programs()? {
            if address < space.start || u64::from(address) + len as u64 > u64::from(space.end) {
                return Err(Error::OutOfRange {
                    address: address.into(),
                    len,
                    space,
                });
            }
            if !address.is_multiple_of(4) {
                return Err(Error::Unaligned(address));
            }
        }
        Ok(())
    }

    /// The tags up to and including the end tag, whose CRC is checked.
    fn tags(&self) -> Result<Vec<Tag<'_>>, Error> {
        let bad = |what: &str| Error::Gbl(what.into());
        let data = &self.0;
        let mut tags = Vec::new();
        let mut offset = 0;
        loop {
            let header = data
                .get(offset..offset + 8)
                .ok_or_else(|| bad("no end tag"))?;
            let id = u32::from_le_bytes(header[..4].try_into().expect("4 bytes"));
            let len = u32::from_le_bytes(header[4..].try_into().expect("4 bytes")) as usize;
            let body = data
                .get(offset + 8..offset + 8 + len)
                .ok_or_else(|| bad("a tag runs past the end of the file"))?;
            match (tags.is_empty(), id) {
                (true, TAG_HEADER) => {
                    let version = body.get(..4).ok_or_else(|| bad("short header tag"))?;
                    if u32::from_le_bytes(version.try_into().expect("4 bytes")) >> 24 != 3 {
                        return Err(bad("not GBL version 3"));
                    }
                }
                (true, _) => return Err(bad("no header tag")),
                (false, TAG_PROG | TAG_ERASEPROG) if body.len() < 4 => {
                    return Err(bad("short program tag"));
                }
                (false, TAG_END) => {
                    let crc = body.try_into().map_err(|_| bad("bad end tag length"))?;
                    if u32::from_le_bytes(crc) != crc32(&data[..offset + 8]) {
                        return Err(bad("CRC mismatch"));
                    }
                    // Padding is normal, but the bootloader cancels on a block
                    // after the end tag's, with the application already written.
                    if data.len().div_ceil(BLOCK) > (offset + 12).div_ceil(BLOCK) {
                        return Err(bad("data after the end tag"));
                    }
                    tags.push(Tag { id, body });
                    return Ok(tags);
                }
                (false, TAG_APPLICATION | TAG_PROG | TAG_ERASEPROG | TAG_METADATA) => {}
                (false, _) => {
                    return Err(bad(&format!(
                        "tag {id:#010x}: only unsigned, unencrypted application images are supported"
                    )));
                }
            }
            tags.push(Tag { id, body });
            offset += 8 + len;
        }
    }
}

struct Tag<'a> {
    id: u32,
    body: &'a [u8],
}

/// The GBL end tag's CRC: CRC-32/ISO-HDLC, as zlib's.
fn crc32(data: &[u8]) -> u32 {
    crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(data)
}

/// A crate version `major.minor.patch` as an application version word.
pub fn version_word(version: &str) -> u32 {
    let mut parts = version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let mut part = || parts.next().unwrap_or(0) & 0xFF;
    (part() << 16) | (part() << 8) | part()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPACE: AppSpace = AppSpace {
        start: 0x0800_6000,
        end: 0x0810_0000,
    };

    #[test]
    fn built_image_parses_with_merged_program_and_valid_crc() {
        let gbl = Gbl::build(
            &[(0x0800_6000, vec![1, 2, 3, 4]), (0x0800_6008, vec![5, 6])],
            SPACE,
            0x0001_0203,
        )
        .unwrap();
        assert_eq!(gbl.programs().unwrap(), [(0x0800_6000, 10)]);
        let bytes = gbl.bytes();
        assert_eq!(bytes.len() % 4, 0);
        // Header, application, program body with the gap erased.
        assert_eq!(
            &bytes[..16],
            &[0xEB, 0x17, 0xA6, 0x03, 8, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0]
        );
        assert_eq!(
            &bytes[16..28],
            &[0xF4, 0x0A, 0x0A, 0xF4, 28, 0, 0, 0, 4, 0, 0, 0]
        );
        assert_eq!(&bytes[28..32], &0x0001_0203u32.to_le_bytes());
        let prog = 16 + 8 + 28;
        assert_eq!(
            &bytes[prog..prog + 8],
            &[0xFD, 0x03, 0x03, 0xFD, 14, 0, 0, 0]
        );
        assert_eq!(
            &bytes[prog + 8..prog + 22],
            &[
                0x00, 0x60, 0x00, 0x08, 1, 2, 3, 4, 0xFF, 0xFF, 0xFF, 0xFF, 5, 6
            ]
        );
        // Round trip through the file path.
        let again = Gbl::from_bytes(bytes.to_vec(), SPACE, 0).unwrap();
        assert_eq!(again, gbl);
    }

    #[test]
    fn data_outside_the_application_space_is_refused() {
        for (address, len) in [(0x0800_0000u64, 4), (0x0800_5FFC, 8), (0x080F_FFFC, 8)] {
            let err = Gbl::build(&[(address, vec![0; len])], SPACE, 0).unwrap_err();
            assert!(
                matches!(err, Error::OutOfRange { .. }),
                "{address:#x}: {err}"
            );
        }
        assert!(matches!(
            Gbl::build(&[], SPACE, 0).unwrap_err(),
            Error::Empty
        ));
    }

    #[test]
    fn corrupt_gbl_is_refused() {
        let gbl = Gbl::build(&[(0x0800_6000, vec![0; 64])], SPACE, 0).unwrap();
        let mut bytes = gbl.bytes().to_vec();
        bytes[60] ^= 1;
        let err = Gbl::from_bytes(bytes, SPACE, 0).unwrap_err();
        assert!(err.to_string().contains("CRC"), "{err}");
        let truncated = gbl.bytes()[..40].to_vec();
        assert!(Gbl::from_bytes(truncated, SPACE, 0).is_err());
    }

    #[test]
    fn gbl_over_the_bootloader_is_refused() {
        let gbl = Gbl::build(&[(0x0800_6000, vec![0; 64])], SPACE, 0).unwrap();
        let narrower = AppSpace {
            start: 0x0800_8000,
            ..SPACE
        };
        assert!(matches!(
            Gbl::from_bytes(gbl.bytes().to_vec(), narrower, 0).unwrap_err(),
            Error::OutOfRange { .. }
        ));
    }

    #[test]
    fn unaligned_program_data_is_refused() {
        let err = Gbl::build(&[(0x0800_6002, vec![0; 4])], SPACE, 0).unwrap_err();
        assert!(matches!(err, Error::Unaligned(_)), "{err}");
        let gbl = Gbl::build(&[(0x0800_6000, vec![0; 64])], SPACE, 0).unwrap();
        let mut bytes = gbl.bytes().to_vec();
        bytes[60] = 2; // The program tag's address.
        let end = bytes.len() - 4;
        let crc = crc32(&bytes[..end]);
        bytes[end..].copy_from_slice(&crc.to_le_bytes());
        let err = Gbl::from_bytes(bytes, SPACE, 0).unwrap_err();
        assert!(matches!(err, Error::Unaligned(_)), "{err}");
    }

    #[test]
    fn no_upload_block_may_follow_the_end_tag() {
        // 76 bytes besides the program data.
        for (program, padding) in [(64, 116), (52, 0)] {
            let gbl = Gbl::build(&[(0x0800_6000, vec![0; program])], SPACE, 0).unwrap();
            let with = |n| [gbl.bytes(), &vec![0xFF; n]].concat();
            assert!(Gbl::from_bytes(with(padding), SPACE, 0).is_ok());
            assert!(Gbl::from_bytes(with(padding + 1), SPACE, 0).is_err());
        }
    }

    #[test]
    fn crc_matches_zlib() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn versions_pack_into_bytes() {
        assert_eq!(version_word("0.1.0"), 0x0000_0100);
        assert_eq!(version_word("1.2.3"), 0x0001_0203);
    }
}
