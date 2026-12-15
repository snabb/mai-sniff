// SPDX-License-Identifier: MIT OR Apache-2.0

//! Silicon Labs' Gecko Bootloader over UART: its text menu and XMODEM-CRC
//! upload of GBL files (UG489; behaviour as in the Simplicity SDK's
//! `btl_comm_xmodem_common.c`).

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use crate::board::{Dongle, Gecko};
use crate::gbl::Gbl;
use crate::gpio;

/// The bootloader's fixed line rate.
pub const BAUD: u32 = 115_200;

const SOH: u8 = 0x01;
const EOT: u8 = 0x04;
const ACK: u8 = 0x06;
const NAK: u8 = 0x15;
const CAN: u8 = 0x18;
/// The receiver asks for XMODEM-CRC with this, once a second.
const CRC_REQUEST: u8 = b'C';
/// XMODEM data bytes per block.
pub(crate) const BLOCK: usize = 128;
/// Its packet timeout ticks once a second for a minute.
const START_TIMEOUT: Duration = Duration::from_secs(5);
/// A block is acknowledged once written to flash.
const BLOCK_TIMEOUT: Duration = Duration::from_secs(5);
const RETRIES: usize = 10;

const PROMPT: &[u8] = b"BL > ";
const BANNER: &[u8] = b"Gecko Bootloader v";
const UPLOAD_STARTED: &[u8] = b"begin upload\r\n";
const UPLOAD_DONE: &[u8] = b"Serial upload complete";

/// Bootloader failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The serial port failed.
    #[error("serial port: {0}")]
    Serial(#[from] serialport::Error),
    /// Reading or writing failed.
    #[error("serial I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The reset lines could not be driven.
    #[error(transparent)]
    Gpio(#[from] gpio::Error),
    /// The bootloader did not answer as expected.
    #[error("no answer from the Gecko Bootloader: {0}")]
    Timeout(&'static str),
    /// The bootloader cancelled the upload, with its error text.
    #[error("the bootloader refused the upload: {0}")]
    Refused(String),
    /// A block was not acknowledged after retries.
    #[error("block {0} was not acknowledged")]
    Block(usize),
}

/// The CRC XMODEM-CRC appends to each block.
fn crc16(data: &[u8]) -> u16 {
    crc::Crc::<u16>::new(&crc::CRC_16_XMODEM).checksum(data)
}

/// One XMODEM block: `number` (from 1, wrapping) and 128 data bytes, padded
/// with 0xFF.
fn block(number: usize, data: &[u8]) -> Vec<u8> {
    let n = number as u8;
    let mut out = Vec::with_capacity(3 + BLOCK + 2);
    out.extend_from_slice(&[SOH, n, !n]);
    out.extend_from_slice(data);
    out.resize(3 + BLOCK, 0xFF);
    let crc = crc16(&out[3..]);
    out.extend_from_slice(&crc.to_be_bytes());
    out
}

/// A port held by the bootloader's menu.
pub struct Bootloader<P> {
    port: P,
    version: String,
}

/// A serial port as [`Bootloader::open`] opens it.
pub type Port = Box<dyn serialport::SerialPort>;

impl Bootloader<Port> {
    /// Reset `dongle` into its Gecko Bootloader and wait for the menu.
    pub fn open(dongle: &Dongle, gecko: &Gecko) -> Result<Self, Error> {
        gecko.enter_bootloader(&dongle.path)?;
        // The bootloader sends nothing while its CTS (our RTS) is
        // deasserted; opening asserts RTS, and flow control keeps it so.
        let port = serialport::new(dongle.path.to_string_lossy(), BAUD)
            .flow_control(serialport::FlowControl::Hardware)
            .timeout(Duration::from_millis(50))
            .open()?;
        port.clear(serialport::ClearBuffer::All)?;
        Self::new(port)
    }
}

impl<P: Read + Write> Bootloader<P> {
    /// Take over `port`, already in the bootloader, and ask for its menu.
    pub fn new(port: P) -> Result<Self, Error> {
        let mut bootloader = Self {
            port,
            version: String::new(),
        };
        // Anything but a menu digit prints the menu.
        bootloader.port.write_all(b"\r")?;
        // The menu printed at reset may come first, its start garbled when the
        // port was last used at another rate: wait for one with the banner.
        let complete =
            |text: &[u8]| find(text, BANNER).is_some_and(|at| find(&text[at..], PROMPT).is_some());
        let menu = bootloader.read_text(complete, Duration::from_secs(2), "menu")?;
        bootloader.version = find(&menu, BANNER)
            .map(|at| {
                menu[at + BANNER.len()..]
                    .iter()
                    .take_while(|b| !b.is_ascii_whitespace())
                    .map(|&b| char::from(b))
                    .collect()
            })
            .unwrap_or_default();
        Ok(bootloader)
    }

    /// The bootloader's version, as its menu shows it.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Upload `gbl`; the bootloader writes it as it parses it.
    pub fn upload(&mut self, gbl: &Gbl, progress: &mut dyn FnMut(u32, u32)) -> Result<(), Error> {
        self.port.write_all(b"1")?;
        let text = self.read_until(UPLOAD_STARTED, Duration::from_secs(2), "upload start")?;
        // The first request may have come in the same read.
        let after = find(&text, UPLOAD_STARTED).expect("read until it") + UPLOAD_STARTED.len();
        if !text[after..].contains(&CRC_REQUEST) {
            self.wait_for(&[CRC_REQUEST], START_TIMEOUT)?;
        }
        let blocks = gbl.bytes().chunks(BLOCK);
        let total = blocks.len() as u32;
        for (i, data) in blocks.enumerate() {
            let packet = block(i + 1, data);
            let mut acked = false;
            for _ in 0..RETRIES {
                self.port.write_all(&packet)?;
                match self.wait_for(&[ACK, NAK, CAN], BLOCK_TIMEOUT) {
                    Ok(ACK) => {
                        acked = true;
                        break;
                    }
                    Ok(CAN) => return Err(self.refusal()),
                    Ok(_) | Err(Error::Timeout(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            if !acked {
                self.port.write_all(&[CAN, CAN])?;
                return Err(Error::Block(i + 1));
            }
            progress(i as u32 + 1, total);
        }
        self.port.write_all(&[EOT])?;
        // The text tells the outcome, with or without the ACK or CAN.
        let text = self.read_until(PROMPT, BLOCK_TIMEOUT, "upload result")?;
        if find(&text, UPLOAD_DONE).is_some() {
            Ok(())
        } else {
            Err(Error::Refused(tidy(&text)))
        }
    }

    /// Start the application. The bootloader comes back to its menu if
    /// there is none to start.
    pub fn run(mut self) -> Result<(), Error> {
        self.port.write_all(b"2")?;
        self.port.flush()?;
        Ok(())
    }

    /// The text the bootloader prints after cancelling.
    fn refusal(&mut self) -> Error {
        match self.read_until(PROMPT, Duration::from_secs(2), "error text") {
            Ok(text) => Error::Refused(tidy(&text)),
            Err(e) => e,
        }
    }

    /// Read until one of `bytes` arrives, discarding what comes before.
    fn wait_for(&mut self, bytes: &[u8], timeout: Duration) -> Result<u8, Error> {
        let deadline = Instant::now() + timeout;
        let mut byte = [0];
        while Instant::now() < deadline {
            match self.port.read(&mut byte) {
                Ok(1) if bytes.contains(&byte[0]) => return Ok(byte[0]),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::Timeout("XMODEM handshake"))
    }

    /// Read until `end` has arrived, returning everything read.
    fn read_until(
        &mut self,
        end: &[u8],
        timeout: Duration,
        what: &'static str,
    ) -> Result<Vec<u8>, Error> {
        self.read_text(|text| find(text, end).is_some(), timeout, what)
    }

    /// Read until what has arrived is `complete`, returning it.
    fn read_text(
        &mut self,
        complete: impl Fn(&[u8]) -> bool,
        timeout: Duration,
        what: &'static str,
    ) -> Result<Vec<u8>, Error> {
        let deadline = Instant::now() + timeout;
        let mut text = Vec::new();
        let mut buf = [0; 256];
        while Instant::now() < deadline {
            match self.port.read(&mut buf) {
                Ok(n) => {
                    text.extend_from_slice(&buf[..n]);
                    if complete(&text) {
                        return Ok(text);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::Timeout(what))
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The bootloader's messages on one line, without the menu.
fn tidy(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let text = text
        .split(std::str::from_utf8(BANNER).expect("ASCII"))
        .next()
        .unwrap_or("");
    // Control characters besides line ends: the ACK or CAN before the text.
    text.split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gbl::AppSpace;
    use std::collections::VecDeque;

    const MENU: &[u8] =
        b"\r\nGecko Bootloader v2.04.02\r\n1. upload gbl\r\n2. run\r\n3. ebl info\r\nBL > ";

    /// A scripted bootloader: answers each write from the replies queued for
    /// it, and records the XMODEM blocks it gets.
    struct Fake {
        input: VecDeque<u8>,
        blocks: Vec<Vec<u8>>,
        /// Blocks to NAK once before acknowledging.
        nak_once: Vec<u8>,
        cancel_at: Option<u8>,
        pending: Vec<u8>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                input: VecDeque::new(),
                blocks: Vec::new(),
                nak_once: Vec::new(),
                cancel_at: None,
                pending: Vec::new(),
            }
        }
    }

    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.input.is_empty() {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            // In pieces, as a serial port delivers.
            let n = buf.len().min(self.input.len()).min(16);
            for b in &mut buf[..n] {
                *b = self.input.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    impl Write for Fake {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            match data {
                b"\r" => self.input.extend(MENU),
                b"1" => {
                    self.input.extend(b"\r\nbegin upload\r\n");
                    self.input.push_back(CRC_REQUEST);
                }
                b"2" => {}
                [EOT] => {
                    self.input.push_back(ACK);
                    self.input.extend(b"\r\nSerial upload complete\r\n");
                    self.input.extend(MENU);
                }
                _ => {
                    self.pending.extend_from_slice(data);
                    if self.pending.len() == 3 + BLOCK + 2 {
                        let packet = std::mem::take(&mut self.pending);
                        assert_eq!(packet[0], SOH);
                        assert_eq!(packet[1], !packet[2]);
                        let crc = u16::from_be_bytes([packet[131], packet[132]]);
                        assert_eq!(crc, crc16(&packet[3..131]));
                        let n = packet[1];
                        if self.cancel_at == Some(n) {
                            self.input.push_back(CAN);
                            self.input
                                .extend(b"\r\nSerial upload aborted\r\n\r\nfile error 0x43\r\n");
                            self.input.extend(MENU);
                        } else if let Some(i) = self.nak_once.iter().position(|&b| b == n) {
                            self.nak_once.remove(i);
                            self.input.push_back(NAK);
                        } else {
                            self.blocks.push(packet[3..131].to_vec());
                            self.input.push_back(ACK);
                        }
                    }
                }
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn gbl(len: usize) -> Gbl {
        let space = AppSpace {
            start: 0x0800_6000,
            end: 0x0810_0000,
        };
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        Gbl::build(&[(0x0800_6000, data)], space, 0).unwrap()
    }

    #[test]
    fn menu_gives_the_version() {
        let bootloader = Bootloader::new(Fake::new()).unwrap();
        assert_eq!(bootloader.version(), "2.04.02");
    }

    #[test]
    fn a_garbled_first_menu_is_skipped() {
        let mut fake = Fake::new();
        fake.input
            .extend(b"\0\x80\0\tj\n1. upload gbl\r\n2. run\r\n3. ebl info\r\nBL > \0");
        let bootloader = Bootloader::new(fake).unwrap();
        assert_eq!(bootloader.version(), "2.04.02");
    }

    #[test]
    fn upload_sends_every_block_and_retries_a_nak() {
        let image = gbl(1000);
        let mut fake = Fake::new();
        fake.nak_once = vec![2];
        let mut bootloader = Bootloader::new(fake).unwrap();
        let mut last = (0, 0);
        bootloader
            .upload(&image, &mut |done, total| last = (done, total))
            .unwrap();
        let blocks = &bootloader.port.blocks;
        let sent: Vec<u8> = blocks.concat();
        assert_eq!(blocks.len(), image.bytes().len().div_ceil(BLOCK));
        assert_eq!(&sent[..image.bytes().len()], image.bytes());
        assert!(sent[image.bytes().len()..].iter().all(|&b| b == 0xFF));
        assert_eq!(last, (blocks.len() as u32, blocks.len() as u32));
    }

    #[test]
    fn cancel_reports_the_bootloader_error() {
        let mut fake = Fake::new();
        fake.cancel_at = Some(2);
        let mut bootloader = Bootloader::new(fake).unwrap();
        let err = bootloader.upload(&gbl(1000), &mut |_, _| {}).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the bootloader refused the upload: Serial upload aborted file error 0x43"
        );
    }

    #[test]
    fn block_numbers_wrap() {
        let b = block(256, &[1, 2]);
        assert_eq!(&b[..3], &[SOH, 0, 0xFF]);
        assert_eq!(b.len(), 133);
    }
}
