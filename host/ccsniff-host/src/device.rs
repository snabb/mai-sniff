// SPDX-License-Identifier: MIT OR Apache-2.0

//! Talking to the running mai-ccsniff firmware.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use ccsniff_proto::framing::{self, Framed};
use ccsniff_proto::{
    BleRx, DeviceMessage, EnergyScan, HostMessage, Ieee802154Rx, MAX_MESSAGE_LEN, PROTO_VERSION,
};
use serialport::SerialPort;

use crate::board::Dongle;

/// Firmware line rate, matching `BAUD` in the board crate.
pub const BAUD: u32 = 921_600;

/// Firmware identity, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Protocol version the firmware speaks.
    pub proto_version: u16,
    /// Firmware crate version.
    pub firmware_version: String,
    /// Board name.
    pub board: String,
    /// Chip name.
    pub chip: String,
}

/// Device link failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Opening or driving the serial port failed.
    #[error("serial port: {0}")]
    Serial(#[from] serialport::Error),
    /// Reading or writing failed.
    #[error("serial I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The firmware did not answer.
    #[error("no answer from the firmware; is mai-ccsniff firmware flashed?")]
    NoAnswer,
    /// The firmware speaks another protocol version.
    #[error("the firmware speaks protocol version {got}, this tool speaks {PROTO_VERSION}")]
    Version {
        /// The firmware's version.
        got: u16,
    },
}

/// Bytes lost or damaged on the link since the first Hello.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkErrors {
    /// Bytes skipped looking for a frame start.
    pub skipped_bytes: u64,
    /// Frames with a bad CRC.
    pub bad_crc: u64,
    /// Frames with a good CRC whose payload did not decode.
    pub bad_frames: u64,
}

/// A connected device running the firmware.
pub struct Device {
    port: Box<dyn SerialPort>,
    pending: Vec<u8>,
    errors: LinkErrors,
}

impl Device {
    /// Open the dongle's port and check the firmware's protocol version.
    /// The ZBDongle-P keeps running; a directly wired board restarts.
    pub fn open(dongle: &Dongle) -> Result<(Self, Hello), Error> {
        let port = dongle.open(BAUD)?;
        // Whatever arrived while nobody was reading is stale.
        port.clear(serialport::ClearBuffer::Input)?;
        let mut device = Self {
            port,
            pending: Vec::new(),
            errors: LinkErrors::default(),
        };
        let hello = device.hello()?;
        // Opening restarts a directly wired board; its boot text is not damage.
        device.errors = LinkErrors::default();
        Ok((device, hello))
    }

    /// Ask the firmware to identify itself.
    pub fn hello(&mut self) -> Result<Hello, Error> {
        self.send(&HostMessage::GetHello)?;
        let deadline = Instant::now() + Duration::from_millis(500);
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            // A running capture keeps sending packets ahead of the answer.
            let hello = self.recv(remaining, |message| match message {
                DeviceMessage::Hello(hello) => Some(Hello {
                    proto_version: hello.proto_version,
                    firmware_version: hello.firmware_version.into(),
                    board: hello.board.into(),
                    chip: hello.chip.into(),
                }),
                _ => None,
            })?;
            match hello {
                Some(Some(hello)) if hello.proto_version != PROTO_VERSION => {
                    return Err(Error::Version {
                        got: hello.proto_version,
                    });
                }
                Some(Some(hello)) => return Ok(hello),
                Some(None) => {}
                None => break,
            }
        }
        Err(Error::NoAnswer)
    }

    /// Start a BLE capture, replacing any running one.
    pub fn start_ble(&mut self, rx: &BleRx) -> Result<(), Error> {
        self.send(&HostMessage::StartBle(*rx))
    }

    /// Start an IEEE 802.15.4 capture, replacing any running one.
    pub fn start_ieee802154(&mut self, rx: &Ieee802154Rx) -> Result<(), Error> {
        self.send(&HostMessage::StartIeee802154(*rx))
    }

    /// Strongest signal on an 802.15.4 channel over `scan.duration_us`, in
    /// dBm. Stops any capture. `None` if the device refused the scan.
    pub fn energy_scan(&mut self, scan: &EnergyScan) -> Result<Option<i8>, Error> {
        self.send(&HostMessage::EnergyScan(*scan))?;
        let deadline = Instant::now()
            + Duration::from_micros(u64::from(scan.duration_us))
            + Duration::from_secs(1);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            // Packets and counters from a capture still in flight are skipped.
            match self.recv(remaining, |message| match message {
                DeviceMessage::Energy(e) if e.channel == scan.channel => Some(e.max_rssi_dbm),
                _ => None,
            })? {
                Some(Some(result)) => return Ok(result),
                Some(None) => {}
                None => return Err(Error::NoAnswer),
            }
        }
    }

    /// Stop capturing.
    pub fn stop(&mut self) -> Result<(), Error> {
        self.send(&HostMessage::Stop)
    }

    /// Wait up to `timeout` for the next message and pass it to `f`.
    ///
    /// Returns `None` on timeout. Frames that fail to decode are counted in
    /// [`LinkErrors::bad_frames`] and skipped.
    pub fn recv<R>(
        &mut self,
        timeout: Duration,
        f: impl FnOnce(DeviceMessage<'_>) -> R,
    ) -> Result<Option<R>, Error> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let Some(payload) = self.next_payload(remaining)? else {
                return Ok(None);
            };
            match ccsniff_proto::decode::<DeviceMessage>(&payload) {
                Ok(message) => return Ok(Some(f(message))),
                Err(_) => self.errors.bad_frames += 1,
            }
        }
    }

    /// Link error counts so far.
    pub fn link_errors(&self) -> LinkErrors {
        self.errors
    }

    /// The next frame's payload, or `None` once `timeout` passes.
    fn next_payload(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        let deadline = Instant::now() + timeout;
        let mut chunk = [0u8; 1024];
        loop {
            if let Some(payload) = self.take() {
                return Ok(Some(payload));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            match self.port.read(&mut chunk) {
                Ok(n) => self.pending.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// One frame out of the buffer, looping past damaged ones: a good frame
    /// may be buffered behind a bad one.
    fn take(&mut self) -> Option<Vec<u8>> {
        loop {
            match framing::unframe(&self.pending) {
                Framed::Message {
                    offset,
                    len,
                    consumed,
                } => {
                    let payload = self.pending[offset..offset + len].to_vec();
                    self.errors.skipped_bytes += (offset - framing::HEADER_LEN) as u64;
                    self.pending.drain(..consumed);
                    return Some(payload);
                }
                Framed::Corrupt { discard } => {
                    self.errors.bad_crc += 1;
                    self.errors.skipped_bytes += discard as u64;
                    self.pending.drain(..discard);
                }
                Framed::NeedMore { discard } => {
                    // Without this the reader never resynchronises after noise.
                    self.errors.skipped_bytes += discard as u64;
                    self.pending.drain(..discard);
                    // A false magic with an impossible length may hide a
                    // whole frame behind it.
                    if discard == 0 {
                        return None;
                    }
                }
            }
        }
    }

    fn send(&mut self, message: &HostMessage) -> Result<(), Error> {
        let mut payload = [0u8; MAX_MESSAGE_LEN];
        let payload = ccsniff_proto::encode(message, &mut payload).expect("host messages fit");
        let mut frame = [0u8; MAX_MESSAGE_LEN + framing::OVERHEAD];
        let len = framing::frame(payload, &mut frame).expect("host messages fit");
        self.port.write_all(&frame[..len])?;
        self.port.flush()?;
        Ok(())
    }
}
