// SPDX-License-Identifier: MIT OR Apache-2.0

//! Enough of the IEEE 802.15.4 MAC header (IEEE 802.15.4-2020 §7.2) to
//! summarise a frame on one line. Wireshark does the full decode.

use std::fmt;

/// MAC frame type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Beacon,
    Data,
    Ack,
    Command,
    Multipurpose,
    Fragment,
    Extended,
    Reserved,
}

impl FrameType {
    fn from_bits(bits: u16) -> Self {
        match bits & 7 {
            0 => Self::Beacon,
            1 => Self::Data,
            2 => Self::Ack,
            3 => Self::Command,
            5 => Self::Multipurpose,
            6 => Self::Fragment,
            7 => Self::Extended,
            _ => Self::Reserved,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Beacon => "Beacon",
            Self::Data => "Data",
            Self::Ack => "Ack",
            Self::Command => "Command",
            Self::Multipurpose => "Multipurpose",
            Self::Fragment => "Fragment",
            Self::Extended => "Extended",
            Self::Reserved => "Reserved",
        }
    }
}

/// A short or extended address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address {
    Short(u16),
    Extended(u64),
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short(a) => write!(f, "0x{a:04x}"),
            Self::Extended(a) => {
                let b = a.to_be_bytes();
                write!(
                    f,
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
                )
            }
        }
    }
}

/// The decoded MAC header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub frame_type: FrameType,
    pub security: bool,
    pub ack_request: bool,
    pub version: u8,
    pub seq: Option<u8>,
    pub dst_pan: Option<u16>,
    pub dst: Option<Address>,
    pub src_pan: Option<u16>,
    pub src: Option<Address>,
}

impl Header {
    /// Parse the header at the start of `psdu`. Multipurpose, fragment and
    /// extended frames have a different layout and yield only their type.
    pub fn parse(psdu: &[u8]) -> Option<Self> {
        let fc = u16::from_le_bytes([*psdu.first()?, *psdu.get(1)?]);
        let frame_type = FrameType::from_bits(fc);
        let mut header = Self {
            frame_type,
            security: fc & (1 << 3) != 0,
            ack_request: fc & (1 << 5) != 0,
            version: ((fc >> 12) & 3) as u8,
            seq: None,
            dst_pan: None,
            dst: None,
            src_pan: None,
            src: None,
        };
        if matches!(
            frame_type,
            FrameType::Multipurpose | FrameType::Fragment | FrameType::Extended
        ) {
            return Some(header);
        }
        let pan_compression = fc & (1 << 6) != 0;
        let seq_suppressed = header.version == 2 && fc & (1 << 8) != 0;
        let dst_mode = (fc >> 10) & 3;
        let src_mode = (fc >> 14) & 3;
        let (dst_pan, src_pan) =
            pan_ids_present(header.version, dst_mode, src_mode, pan_compression);

        let mut r = Reader(&psdu[2..]);
        if !seq_suppressed {
            header.seq = Some(r.take::<1>()?[0]);
        }
        if dst_pan {
            header.dst_pan = Some(u16::from_le_bytes(r.take()?));
        }
        header.dst = r.address(dst_mode)?;
        if src_pan {
            header.src_pan = Some(u16::from_le_bytes(r.take()?));
        }
        header.src = r.address(src_mode)?;
        Some(header)
    }
}

/// Whether the destination and source PAN IDs are present. 2003/2006 frames
/// follow the PAN ID compression bit directly; 2015 and later frames use
/// Table 7-2 of IEEE 802.15.4-2020.
fn pan_ids_present(version: u8, dst_mode: u16, src_mode: u16, compression: bool) -> (bool, bool) {
    if version < 2 {
        return (dst_mode != 0, src_mode != 0 && !compression);
    }
    match (dst_mode != 0, src_mode != 0) {
        (false, false) => (compression, false),
        (true, false) => (!compression, false),
        (false, true) => (false, !compression),
        // Both extended: one PAN ID at most, and none when compressed.
        (true, true) if dst_mode == 3 && src_mode == 3 => (!compression, false),
        (true, true) => (true, !compression),
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    /// Mode 2 is a short address, 3 an extended one; 0 (and the reserved 1)
    /// mean none.
    fn address(&mut self, mode: u16) -> Option<Option<Address>> {
        Some(match mode {
            2 => Some(Address::Short(u16::from_le_bytes(self.take()?))),
            3 => Some(Address::Extended(u64::from_le_bytes(self.take()?))),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack() {
        let h = Header::parse(&[0x02, 0x00, 0x2a, 0xaa, 0xbb]).unwrap();
        assert_eq!(h.frame_type, FrameType::Ack);
        assert_eq!(h.seq, Some(0x2a));
        assert_eq!((h.dst, h.src), (None, None));
    }

    #[test]
    fn data_short_addresses_compressed_pan() {
        // FC 0x8861: data, ack request, PAN compression, short dst and src,
        // version 1 (2006).
        let psdu = [
            0x61, 0x88, 0x07, 0x34, 0x12, 0xff, 0xff, 0x01, 0x00, 0xde, 0xad,
        ];
        let h = Header::parse(&psdu).unwrap();
        assert_eq!(h.frame_type, FrameType::Data);
        assert!(h.ack_request);
        assert_eq!(h.seq, Some(7));
        assert_eq!(h.dst_pan, Some(0x1234));
        assert_eq!(h.dst, Some(Address::Short(0xffff)));
        assert_eq!(h.src_pan, None);
        assert_eq!(h.src, Some(Address::Short(0x0001)));
    }

    #[test]
    fn beacon_request_command() {
        // FC 0x0803: command, short dst, no src, version 0.
        let h = Header::parse(&[0x03, 0x08, 0x01, 0xff, 0xff, 0xff, 0xff, 0x07]).unwrap();
        assert_eq!(h.frame_type, FrameType::Command);
        assert_eq!(h.dst_pan, Some(0xffff));
        assert_eq!(h.dst, Some(Address::Short(0xffff)));
        assert_eq!(h.src, None);
    }

    #[test]
    fn version_2015_extended_pair_with_compression_has_no_pan() {
        // FC: data, PAN compression, ext dst, version 2, ext src.
        let fc: u16 = 1 | 1 << 6 | 3 << 10 | 2 << 12 | 3 << 14;
        let mut psdu = fc.to_le_bytes().to_vec();
        psdu.push(9);
        psdu.extend_from_slice(&0x0011_2233_4455_6677u64.to_le_bytes());
        psdu.extend_from_slice(&0x8899_aabb_ccdd_eeffu64.to_le_bytes());
        let h = Header::parse(&psdu).unwrap();
        assert_eq!((h.dst_pan, h.src_pan), (None, None));
        assert_eq!(h.dst, Some(Address::Extended(0x0011_2233_4455_6677)));
        assert_eq!(h.src.unwrap().to_string(), "88:99:aa:bb:cc:dd:ee:ff");
    }

    #[test]
    fn truncated_header_is_none() {
        assert!(Header::parse(&[0x61, 0x88, 0x07, 0x34]).is_none());
    }
}
