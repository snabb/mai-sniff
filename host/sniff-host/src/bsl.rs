// SPDX-License-Identifier: MIT OR Apache-2.0

//! Client for the CC13xx/CC26xx ROM serial bootloader.
//!
//! Packet format and commands follow TRM SWCU185G chapter 10. Every packet is
//! `size, checksum, data…` where `size` counts itself and the checksum, and the
//! checksum is the 8-bit sum of the data bytes. The receiver answers each
//! packet with ACK (`0xCC`) or NAK (`0x33`), possibly preceded by zero bytes.

use std::fmt;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

const ACK: u8 = 0xCC;
const NAK: u8 = 0x33;
const SYNC: [u8; 2] = [0x55, 0x55];

const CMD_PING: u8 = 0x20;
const CMD_GET_STATUS: u8 = 0x23;
const CMD_SEND_DATA: u8 = 0x24;
const CMD_RESET: u8 = 0x25;
const CMD_SECTOR_ERASE: u8 = 0x26;
const CMD_CRC32: u8 = 0x27;
const CMD_GET_CHIP_ID: u8 = 0x28;
const CMD_MEMORY_READ: u8 = 0x2A;
const CMD_MEMORY_WRITE: u8 = 0x2B;
const CMD_DOWNLOAD_CRC: u8 = 0x2F;

/// Most data bytes one `COMMAND_SEND_DATA` packet carries.
pub const MAX_SEND_DATA: usize = 252;

/// Most 32-bit accesses one `COMMAND_MEMORY_READ` returns.
pub const MAX_READ_WORDS: u8 = 63;

/// Largest `MEMORY_WRITE` with 8-bit accesses.
pub const MAX_WRITE_BYTES: usize = 247;

/// Ordinary commands answer within a few milliseconds.
const REPLY_TIMEOUT: Duration = Duration::from_secs(1);

/// Erases, and the last `SEND_DATA` of a `DOWNLOAD_CRC`, ACK only after the
/// flash operation and CRC check have finished; a failed CRC check also
/// erases what was programmed before answering.
const FLASH_TIMEOUT: Duration = Duration::from_secs(5);

/// Bootloader failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The serial port failed.
    #[error("serial I/O: {0}")]
    Io(#[from] io::Error),
    /// Nothing arrived in time.
    #[error("no reply from the bootloader")]
    Timeout,
    /// The bootloader rejected a packet.
    #[error("the bootloader rejected the packet (NAK)")]
    Nak,
    /// A byte arrived where ACK or NAK was expected.
    #[error("unexpected byte {0:#04x} where ACK or NAK was expected")]
    UnexpectedByte(u8),
    /// A reply packet failed its checksum.
    #[error("reply packet checksum mismatch")]
    BadChecksum,
    /// A reply packet had the wrong length.
    #[error("reply packet has {got} data bytes, expected {expected}")]
    BadLength {
        /// Data bytes received.
        got: usize,
        /// Data bytes the command returns.
        expected: usize,
    },
    /// `COMMAND_GET_STATUS` reported a failure.
    #[error("bootloader status: {0}")]
    Status(Status),
}

/// Result of a bootloader operation.
pub type Result<T> = std::result::Result<T, Error>;

/// Values returned by `COMMAND_GET_STATUS` (TRM table 10-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `COMMAND_RET_SUCCESS`.
    Success,
    /// `COMMAND_RET_UNKNOWN_CMD`.
    UnknownCommand,
    /// `COMMAND_RET_INVALID_CMD`: wrong packet size.
    InvalidCommand,
    /// `COMMAND_RET_INVALID_ADR`.
    InvalidAddress,
    /// `COMMAND_RET_FLASH_FAIL`: erase, program or CRC check failed.
    FlashFail,
    /// A value the TRM does not define.
    Other(u8),
}

impl From<u8> for Status {
    fn from(value: u8) -> Self {
        match value {
            0x40 => Self::Success,
            0x41 => Self::UnknownCommand,
            0x42 => Self::InvalidCommand,
            0x43 => Self::InvalidAddress,
            0x44 => Self::FlashFail,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success => f.write_str("success"),
            Self::UnknownCommand => f.write_str("unknown command"),
            Self::InvalidCommand => f.write_str("invalid command (bad packet size)"),
            Self::InvalidAddress => f.write_str("invalid address"),
            Self::FlashFail => f.write_str("flash operation failed"),
            Self::Other(value) => write!(f, "undefined status {value:#04x}"),
        }
    }
}

/// A connection to the ROM bootloader.
///
/// The port's own read timeout only bounds each `read` call; deadlines here
/// are enforced across retries, so a short port timeout is fine.
pub struct Bsl<P> {
    port: P,
}

impl<P: Read + Write> Bsl<P> {
    /// Wrap a port whose device is already in the bootloader.
    pub fn new(port: P) -> Self {
        Self { port }
    }

    /// Give the port back.
    pub fn into_inner(self) -> P {
        self.port
    }

    /// Let the bootloader measure the baud rate. Must be the first exchange
    /// after the bootloader starts; it is not accepted again until reset.
    pub fn sync(&mut self) -> Result<()> {
        self.port.write_all(&SYNC)?;
        self.port.flush()?;
        self.wait_ack(REPLY_TIMEOUT)
    }

    /// Check that the bootloader answers.
    pub fn ping(&mut self) -> Result<()> {
        self.command(&[CMD_PING], REPLY_TIMEOUT)?;
        self.check_status()
    }

    /// The 32-bit user code from `AON_PMCTL:JTAGUSERCODE`.
    pub fn chip_id(&mut self) -> Result<u32> {
        self.command(&[CMD_GET_CHIP_ID], REPLY_TIMEOUT)?;
        let id = self.receive(4)?;
        self.check_status()?;
        Ok(u32::from_be_bytes([id[0], id[1], id[2], id[3]]))
    }

    /// Read `words` 32-bit words starting at `address`, in memory byte order.
    ///
    /// # Panics
    /// If `words` is 0 or above [`MAX_READ_WORDS`].
    pub fn read_words(&mut self, address: u32, words: u8) -> Result<Vec<u8>> {
        assert!(
            (1..=MAX_READ_WORDS).contains(&words),
            "MEMORY_READ takes 1..=63 words"
        );
        let mut packet = [0u8; 7];
        packet[0] = CMD_MEMORY_READ;
        packet[1..5].copy_from_slice(&address.to_be_bytes());
        packet[5] = 1; // 32-bit accesses
        packet[6] = words;
        self.command(&packet, REPLY_TIMEOUT)?;
        let data = self.receive(usize::from(words) * 4)?;
        self.check_status()?;
        Ok(data)
    }

    /// Write bytes to RAM or registers with 8-bit accesses.
    ///
    /// Not for flash, the bootloader's own lower 4 KB of SRAM, or the
    /// registers of the UART it is using (TRM 10.2.3.11).
    pub fn write_bytes(&mut self, address: u32, data: &[u8]) -> Result<()> {
        assert!(
            (1..=MAX_WRITE_BYTES).contains(&data.len()),
            "MEMORY_WRITE takes 1..=247 bytes"
        );
        let mut packet = Vec::with_capacity(6 + data.len());
        packet.push(CMD_MEMORY_WRITE);
        packet.extend_from_slice(&address.to_be_bytes());
        packet.push(0); // 8-bit accesses
        packet.extend_from_slice(data);
        self.command(&packet, REPLY_TIMEOUT)?;
        self.check_status()
    }

    /// Read one little-endian 32-bit word.
    pub fn read_u32(&mut self, address: u32) -> Result<u32> {
        let bytes = self.read_words(address, 1)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// CRC-32 over `len` bytes at `address`, computed by the device.
    ///
    /// The bootloader returns `0xFFFF_FFFF` for `len <= 8` (TRM 10.2.3.8).
    pub fn crc32(&mut self, address: u32, len: u32) -> Result<u32> {
        let mut packet = [0u8; 13];
        packet[0] = CMD_CRC32;
        packet[1..5].copy_from_slice(&address.to_be_bytes());
        packet[5..9].copy_from_slice(&len.to_be_bytes());
        // Bytes 9..13: read repeat count 0, one read per location.
        self.command(&packet, FLASH_TIMEOUT)?;
        let crc = self.receive(4)?;
        self.check_status()?;
        Ok(u32::from_be_bytes([crc[0], crc[1], crc[2], crc[3]]))
    }

    /// Erase the flash sector starting at `address` (8 KB on CC26x2, 2 KB on
    /// CC26x4).
    ///
    /// Erasing the sector holding CCFG (the top main sector on CC26x2, the
    /// one at `0x5000_0000` on CC26x4) also rewrites CCFG to its factory
    /// values, which mark the flash image invalid: the device then boots into
    /// the bootloader until a new CCFG is written.
    pub fn sector_erase(&mut self, address: u32) -> Result<()> {
        let mut packet = [0u8; 5];
        packet[0] = CMD_SECTOR_ERASE;
        packet[1..5].copy_from_slice(&address.to_be_bytes());
        self.command(&packet, FLASH_TIMEOUT)?;
        self.check_status()
    }

    /// Program `data` at `address`, checked by the device against its CRC-32.
    ///
    /// On a CRC mismatch the device erases the area it just programmed and
    /// reports [`Status::FlashFail`].
    pub fn program(&mut self, address: u32, data: &[u8]) -> Result<()> {
        let len = u32::try_from(data.len()).expect("flash images are far below 4 GiB");
        let mut packet = [0u8; 13];
        packet[0] = CMD_DOWNLOAD_CRC;
        packet[1..5].copy_from_slice(&address.to_be_bytes());
        packet[5..9].copy_from_slice(&len.to_be_bytes());
        packet[9..13].copy_from_slice(&crc32(data).to_be_bytes());
        self.command(&packet, REPLY_TIMEOUT)?;
        self.check_status()?;

        let mut packet = [0u8; 1 + MAX_SEND_DATA];
        packet[0] = CMD_SEND_DATA;
        for chunk in data.chunks(MAX_SEND_DATA) {
            packet[1..=chunk.len()].copy_from_slice(chunk);
            self.command(&packet[..=chunk.len()], FLASH_TIMEOUT)?;
            self.check_status()?;
        }
        Ok(())
    }

    /// Reset the device. It boots the flash image if CCFG marks it valid and
    /// the backdoor pin is not asserted.
    pub fn reset(&mut self) -> Result<()> {
        self.command(&[CMD_RESET], REPLY_TIMEOUT)
    }

    /// Send one packet and wait for its ACK.
    fn command(&mut self, data: &[u8], timeout: Duration) -> Result<()> {
        let size = u8::try_from(data.len() + 2).expect("bootloader packets are at most 255 bytes");
        let mut packet = Vec::with_capacity(data.len() + 2);
        packet.push(size);
        packet.push(checksum(data));
        packet.extend_from_slice(data);
        self.port.write_all(&packet)?;
        self.port.flush()?;
        self.wait_ack(timeout)
    }

    fn check_status(&mut self) -> Result<()> {
        self.command(&[CMD_GET_STATUS], REPLY_TIMEOUT)?;
        match Status::from(self.receive(1)?[0]) {
            Status::Success => Ok(()),
            status => Err(Error::Status(status)),
        }
    }

    /// Receive one reply packet of `expected` data bytes and acknowledge it.
    fn receive(&mut self, expected: usize) -> Result<Vec<u8>> {
        let deadline = Instant::now() + REPLY_TIMEOUT;
        let size = loop {
            let byte = self.read_byte(deadline)?;
            if byte != 0 {
                break usize::from(byte);
            }
        };
        let sum = self.read_byte(deadline)?;
        let mut data = vec![0u8; size.saturating_sub(2)];
        for byte in &mut data {
            *byte = self.read_byte(deadline)?;
        }
        if checksum(&data) != sum {
            self.port.write_all(&[NAK])?;
            return Err(Error::BadChecksum);
        }
        self.port.write_all(&[ACK])?;
        self.port.flush()?;
        if data.len() != expected {
            return Err(Error::BadLength {
                got: data.len(),
                expected,
            });
        }
        Ok(data)
    }

    fn wait_ack(&mut self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.read_byte(deadline)? {
                0 => continue,
                ACK => return Ok(()),
                NAK => return Err(Error::Nak),
                other => return Err(Error::UnexpectedByte(other)),
            }
        }
    }

    fn read_byte(&mut self, deadline: Instant) -> Result<u8> {
        let mut byte = [0u8];
        loop {
            match self.port.read(&mut byte) {
                Ok(1) => return Ok(byte[0]),
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
        }
    }
}

fn checksum(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |sum, &b| sum.wrapping_add(b))
}

/// The CRC the bootloader computes: CRC-32/ISO-HDLC, as zlib's `crc32`.
pub fn crc32(data: &[u8]) -> u32 {
    crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Replays scripted device bytes and records what the host wrote.
    #[derive(Default)]
    struct Script {
        device: VecDeque<u8>,
        host: Vec<u8>,
    }

    impl Script {
        fn with(device: &[u8]) -> Self {
            Self {
                device: device.iter().copied().collect(),
                host: Vec::new(),
            }
        }
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.device.pop_front() {
                Some(byte) => {
                    buf[0] = byte;
                    Ok(1)
                }
                None => Err(io::ErrorKind::TimedOut.into()),
            }
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.host.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A reply packet as the device frames it.
    fn reply(data: &[u8]) -> Vec<u8> {
        let mut out = vec![data.len() as u8 + 2, checksum(data)];
        out.extend_from_slice(data);
        out
    }

    fn status_ok() -> Vec<u8> {
        let mut out = vec![0x00, ACK];
        out.extend(reply(&[0x40]));
        out
    }

    /// TRM figure 10-2: four data bytes, size 6, checksum 0x84.
    #[test]
    fn checksum_matches_the_trm_example() {
        assert_eq!(checksum(&[0x48, 0x6f, 0x6c, 0x61]), 0x84);
    }

    #[test]
    fn sync_sends_two_0x55_and_accepts_zero_then_ack() {
        let mut bsl = Bsl::new(Script::with(&[0x00, ACK]));
        bsl.sync().unwrap();
        assert_eq!(bsl.into_inner().host, SYNC);
    }

    #[test]
    fn ping_frames_the_command_and_checks_status() {
        let mut device = vec![ACK];
        device.extend(status_ok());
        let mut bsl = Bsl::new(Script::with(&device));
        bsl.ping().unwrap();
        let host = bsl.into_inner().host;
        // PING, then GET_STATUS, then the ACK for the status packet.
        assert_eq!(host, [3, 0x20, 0x20, 3, 0x23, 0x23, ACK]);
    }

    #[test]
    fn a_nak_is_reported() {
        let mut bsl = Bsl::new(Script::with(&[NAK]));
        assert!(matches!(bsl.ping(), Err(Error::Nak)));
    }

    #[test]
    fn a_failure_status_is_reported() {
        let mut device = vec![ACK, 0x00, ACK];
        device.extend(reply(&[0x43]));
        let mut bsl = Bsl::new(Script::with(&device));
        assert!(matches!(
            bsl.ping(),
            Err(Error::Status(Status::InvalidAddress))
        ));
    }

    #[test]
    fn chip_id_is_big_endian() {
        let mut device = vec![ACK];
        device.extend(reply(&[0x30, 0x82, 0x40, 0x2f]));
        device.extend(status_ok());
        let mut bsl = Bsl::new(Script::with(&device));
        assert_eq!(bsl.chip_id().unwrap(), 0x3082_402f);
    }

    #[test]
    fn memory_read_returns_memory_order_and_read_u32_is_little_endian() {
        let mut device = vec![ACK];
        device.extend(reply(&[0x2f, 0x10, 0xb4, 0x3b]));
        device.extend(status_ok());
        let mut bsl = Bsl::new(Script::with(&device));
        assert_eq!(bsl.read_u32(0x5000_1318).unwrap(), 0x3bb4_102f);
        let host = bsl.into_inner().host;
        assert_eq!(
            &host[..9],
            [9, checksum(&host[2..9]), 0x2a, 0x50, 0x00, 0x13, 0x18, 1, 1]
        );
    }

    #[test]
    fn a_corrupt_reply_is_nakked() {
        let mut device = vec![ACK];
        let mut bad = reply(&[1, 2, 3, 4]);
        bad[1] ^= 0xff;
        device.extend(bad);
        let mut bsl = Bsl::new(Script::with(&device));
        assert!(matches!(bsl.chip_id(), Err(Error::BadChecksum)));
        assert_eq!(*bsl.into_inner().host.last().unwrap(), NAK);
    }

    #[test]
    fn program_sends_download_crc_then_chunks() {
        let data: Vec<u8> = (0..=255u8).cycle().take(300).collect();
        // DOWNLOAD_CRC + status, then two SEND_DATA + status each.
        let mut device = Vec::new();
        for _ in 0..3 {
            device.push(ACK);
            device.extend(status_ok());
        }
        let mut bsl = Bsl::new(Script::with(&device));
        bsl.program(0x2000, &data).unwrap();
        let host = bsl.into_inner().host;
        assert_eq!(host[0], 15);
        assert_eq!(host[2], CMD_DOWNLOAD_CRC);
        assert_eq!(&host[3..7], &0x2000u32.to_be_bytes());
        assert_eq!(&host[7..11], &300u32.to_be_bytes());
        assert_eq!(&host[11..15], &crc32(&data).to_be_bytes());
        // First SEND_DATA follows the status exchange (2 + 1 + ACK bytes).
        let first = 15 + 3 + 1;
        assert_eq!(host[first], (MAX_SEND_DATA + 3) as u8);
        assert_eq!(host[first + 2], CMD_SEND_DATA);
        assert_eq!(&host[first + 3..first + 3 + MAX_SEND_DATA], &data[..252]);
    }

    #[test]
    fn crc32_is_the_zlib_crc() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
