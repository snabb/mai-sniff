// SPDX-License-Identifier: MIT OR Apache-2.0

//! Delimiting messages on a serial line that can lose and corrupt bytes.
//!
//! A frame is [`MAGIC`], then a big-endian `u16` payload length, then the
//! payload, then a big-endian CRC-16 of the payload. The magic is there to
//! **resynchronise**, not to identify: after a burst of line noise the reader
//! has to find where the next message starts, and scanning for two bytes that
//! cannot occur in 7-bit text is the cheapest way to do it.
//!
//! The CRC is what stops a damaged frame being believed. Without it, a frame
//! that lost a byte in transit still has a plausible length -- it simply
//! swallows the start of the next frame -- and postcard decodes the result
//! quite happily: a packet with a corrupted payload, or a command that is
//! not the one sent.

/// Frame marker. Neither byte is valid 7-bit ASCII, so a frame cannot be
/// mistaken for log text sharing the same port.
pub const MAGIC: [u8; 2] = [0xa7, 0x5e];

/// Magic plus the length field.
pub const HEADER_LEN: usize = MAGIC.len() + 2;

/// The CRC after the payload.
pub const CRC_LEN: usize = 2;

/// Everything a frame adds to its payload.
pub const OVERHEAD: usize = HEADER_LEN + CRC_LEN;

/// CRC-16/CCITT-FALSE: polynomial 0x1021, initial value 0xffff.
///
/// Table-driven: the firmware frames every packet between hearing it and
/// reacting to it, and bitwise took over 100 µs a packet on a CC2652.
pub fn crc16(bytes: &[u8]) -> u16 {
    bytes.iter().fold(0xffff, |crc, &byte| {
        (crc << 8) ^ CRC16_TABLE[usize::from((crc >> 8) as u8 ^ byte)]
    })
}

const CRC16_TABLE: [u16; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Why a payload could not be framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The payload is longer than the length field can express.
    TooLong,
    /// The output buffer is smaller than `HEADER_LEN + payload.len()`.
    OutputTooSmall,
}

/// What a reader should do with the bytes it has so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framed {
    /// A whole message is present.
    Message {
        /// Where the payload starts within the input.
        offset: usize,
        /// The payload's length.
        len: usize,
        /// How many bytes to drop from the front once it has been taken.
        consumed: usize,
    },
    /// No whole message yet.
    NeedMore {
        /// Leading bytes that can never begin a frame and must be dropped.
        ///
        /// **A caller that ignores this never resynchronises.** After
        /// corruption the buffer holds junk that will never match, and a
        /// reader that only ever appends will grow it forever while
        /// returning `NeedMore` on every call.
        discard: usize,
    },
    /// A whole frame is present and its CRC is wrong. Drop `discard` bytes
    /// and call again at once: a good frame may already be waiting behind
    /// it, and returning `NeedMore` would leave it there until more bytes
    /// happened to arrive.
    Corrupt {
        /// Bytes to drop: up to and including the bad frame's magic, and no
        /// further, since a real frame may begin inside what it claimed.
        discard: usize,
    },
}

/// Wrap `payload`, returning the number of bytes written to `out`.
pub fn frame(payload: &[u8], out: &mut [u8]) -> Result<usize, FrameError> {
    let len = u16::try_from(payload.len()).map_err(|_| FrameError::TooLong)?;
    let end = HEADER_LEN + payload.len();
    let total = end + CRC_LEN;
    if out.len() < total {
        return Err(FrameError::OutputTooSmall);
    }
    out[..2].copy_from_slice(&MAGIC);
    out[2..4].copy_from_slice(&len.to_be_bytes());
    out[HEADER_LEN..end].copy_from_slice(payload);
    out[end..total].copy_from_slice(&crc16(payload).to_be_bytes());
    Ok(total)
}

/// Find the first whole message in `buf`.
pub fn unframe(buf: &[u8]) -> Framed {
    // Where does something that could be a frame start?
    let start = match find_magic(buf) {
        Some(at) => at,
        // No magic at all. A trailing lone MAGIC[0] must survive: the rest
        // of the frame may be in the next read.
        None => {
            let keep = usize::from(buf.last() == Some(&MAGIC[0]));
            return Framed::NeedMore {
                discard: buf.len() - keep,
            };
        }
    };

    if buf.len() - start < HEADER_LEN {
        return Framed::NeedMore { discard: start };
    }

    let len = usize::from(u16::from_be_bytes([buf[start + 2], buf[start + 3]]));
    if len > MAX_FRAME_PAYLOAD {
        // Noise that happened to look like the magic. Step past it rather
        // than waiting for a length that will never arrive -- but only past
        // the magic, since a real frame may begin inside what we skip.
        return Framed::NeedMore {
            discard: start + MAGIC.len(),
        };
    }

    let offset = start + HEADER_LEN;
    let end = offset + len;
    if buf.len() < end + CRC_LEN {
        return Framed::NeedMore { discard: start };
    }

    if crc16(&buf[offset..end]).to_be_bytes() != buf[end..end + CRC_LEN] {
        return Framed::Corrupt {
            discard: start + MAGIC.len(),
        };
    }

    Framed::Message {
        offset,
        len,
        consumed: end + CRC_LEN,
    }
}

/// The largest payload [`unframe`] will believe a length field.
///
/// A frame longer than this is noise: no message this protocol defines comes
/// close, and believing it would stall the reader until that many bytes
/// happened to arrive.
pub const MAX_FRAME_PAYLOAD: usize = crate::MAX_MESSAGE_LEN;

fn find_magic(buf: &[u8]) -> Option<usize> {
    buf.windows(MAGIC.len()).position(|w| w == MAGIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(payload: &[u8]) -> ([u8; 64], usize) {
        let mut out = [0u8; 64];
        let len = frame(payload, &mut out).unwrap();
        (out, len)
    }

    #[test]
    fn a_frame_round_trips() {
        let (buf, len) = framed(b"hello");
        match unframe(&buf[..len]) {
            Framed::Message {
                offset,
                len: payload,
                consumed,
            } => {
                assert_eq!(&buf[offset..offset + payload], b"hello");
                assert_eq!(consumed, len);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_empty_payload_is_a_whole_message() {
        let (buf, len) = framed(b"");
        assert_eq!(
            unframe(&buf[..len]),
            Framed::Message {
                offset: HEADER_LEN,
                len: 0,
                consumed: OVERHEAD
            }
        );
    }

    /// The point of the magic. Junk ahead of a frame must be reported as
    /// discardable, and the frame behind it must still be found.
    #[test]
    fn leading_junk_resynchronises() {
        let (frame_bytes, len) = framed(b"payload");
        let mut buf = heapless::Vec::<u8, 64>::new();
        buf.extend_from_slice(b"noise noise").unwrap();
        buf.extend_from_slice(&frame_bytes[..len]).unwrap();

        match unframe(&buf) {
            Framed::Message { offset, len, .. } => {
                assert_eq!(&buf[offset..offset + len], b"payload");
            }
            other => panic!("{other:?}"),
        }
    }

    /// A reader that appends without discarding must not be left with a
    /// buffer that can never match again.
    #[test]
    fn junk_with_no_magic_is_fully_discardable() {
        assert_eq!(
            unframe(b"nothing here at all"),
            Framed::NeedMore { discard: 19 }
        );
    }

    /// ...except a trailing first magic byte, whose partner may be in the
    /// next read. Dropping it would split every frame that lands on a read
    /// boundary.
    #[test]
    fn a_trailing_half_magic_is_kept() {
        assert_eq!(
            unframe(&[b'x', b'y', MAGIC[0]]),
            Framed::NeedMore { discard: 2 }
        );
    }

    #[test]
    fn a_partial_frame_waits_without_discarding_it() {
        let (buf, len) = framed(b"payload");
        for partial in 1..len {
            assert_eq!(
                unframe(&buf[..partial]),
                Framed::NeedMore { discard: 0 },
                "at {partial} of {len}"
            );
        }
    }

    /// A false magic carrying an impossible length must not stall the
    /// reader forever, and must step past only the magic -- a real frame
    /// can begin inside the bytes a longer skip would swallow.
    #[test]
    fn an_impossible_length_steps_past_the_magic_only() {
        let mut buf = heapless::Vec::<u8, 64>::new();
        buf.extend_from_slice(&MAGIC).unwrap();
        buf.extend_from_slice(&[0xff, 0xff]).unwrap();
        let (frame_bytes, len) = framed(b"real");
        buf.extend_from_slice(&frame_bytes[..len]).unwrap();

        let Framed::NeedMore { discard } = unframe(&buf) else {
            panic!("an impossible length must not be believed");
        };
        assert_eq!(discard, MAGIC.len());

        match unframe(&buf[discard..]) {
            Framed::Message { offset, len, .. } => {
                assert_eq!(&buf[discard + offset..discard + offset + len], b"real");
            }
            other => panic!("the real frame must survive the skip: {other:?}"),
        }
    }

    #[test]
    fn two_frames_are_taken_one_at_a_time() {
        let (first, first_len) = framed(b"one");
        let (second, second_len) = framed(b"two");
        let mut buf = heapless::Vec::<u8, 64>::new();
        buf.extend_from_slice(&first[..first_len]).unwrap();
        buf.extend_from_slice(&second[..second_len]).unwrap();

        let Framed::Message {
            offset,
            len,
            consumed,
        } = unframe(&buf)
        else {
            panic!("first message")
        };
        assert_eq!(&buf[offset..offset + len], b"one");

        let Framed::Message { offset, len, .. } = unframe(&buf[consumed..]) else {
            panic!("second message")
        };
        assert_eq!(&buf[consumed + offset..consumed + offset + len], b"two");
    }

    /// The standard check value, so that the CRC is the one it claims to be.
    #[test]
    fn crc_matches_the_ccitt_false_check_value() {
        assert_eq!(crc16(b"123456789"), 0x29b1);
    }

    /// Any single damaged byte in the payload or the CRC is caught.
    #[test]
    fn a_damaged_frame_is_reported_corrupt() {
        let (buf, len) = framed(b"payload");
        for at in HEADER_LEN..len {
            let mut damaged = buf;
            damaged[at] ^= 0x10;
            assert_eq!(
                unframe(&damaged[..len]),
                Framed::Corrupt {
                    discard: MAGIC.len()
                },
                "damage at {at}"
            );
        }
    }

    /// A frame loses a byte in transit, so its length reaches into the
    /// next frame. The CRC rejects it, and the
    /// next frame must still be found behind it without waiting for more.
    #[test]
    fn a_frame_missing_a_byte_does_not_hide_the_next() {
        let (first, first_len) = framed(b"first frame");
        let (second, second_len) = framed(b"second");
        let mut buf = heapless::Vec::<u8, 64>::new();
        // Drop one payload byte from the first frame.
        buf.extend_from_slice(&first[..HEADER_LEN + 3]).unwrap();
        buf.extend_from_slice(&first[HEADER_LEN + 4..first_len])
            .unwrap();
        buf.extend_from_slice(&second[..second_len]).unwrap();
        // Padding so the damaged frame's claimed length is satisfied.
        buf.extend_from_slice(&[0; 8]).unwrap();

        let mut at = 0;
        loop {
            match unframe(&buf[at..]) {
                Framed::Corrupt { discard } | Framed::NeedMore { discard } if discard > 0 => {
                    at += discard
                }
                Framed::Message { offset, len, .. } => {
                    assert_eq!(&buf[at + offset..at + offset + len], b"second");
                    break;
                }
                other => panic!("the second frame was not found: {other:?}"),
            }
        }
    }

    #[test]
    fn framing_rejects_an_output_buffer_that_is_too_small() {
        let mut out = [0u8; 4];
        assert_eq!(frame(b"payload", &mut out), Err(FrameError::OutputTooSmall));
    }
}
