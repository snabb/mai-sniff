// SPDX-License-Identifier: MIT OR Apache-2.0

//! Runtime glue for Silicon Labs EFR32 chips: platform start-up, the host
//! UART, AES on RADIOAES, the chip's name from DEVINFO, and fault and panic
//! handlers that report over the UART.

#![no_std]

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use cortex_m_rt::{ExceptionFrame, exception};

use silabs_sys as sys;

/// A GPIO pin: port (0 = A) and pin number.
#[derive(Clone, Copy)]
pub struct Pin {
    /// Port, 0 for port A.
    pub port: u8,
    /// Pin within the port.
    pub pin: u8,
}

/// EUSART0 wiring to the USB bridge.
#[derive(Clone, Copy)]
pub struct UartPins {
    /// EFR32 output.
    pub tx: Pin,
    /// EFR32 input.
    pub rx: Pin,
    /// EFR32 RTS output, driven asserted, if wired.
    pub rts: Option<Pin>,
}

/// NVIC priority of the UART interrupts: below RAIL's, which the SDK keeps
/// at the top levels.
const UART_PRIORITY: u32 = 6;

static UART_UP: AtomicBool = AtomicBool::new(false);
static mut UART: Option<(UartPins, u32)> = None;

fn uart_init(pins: UartPins, baud: u32) {
    let rts = pins.rts.unwrap_or(Pin { port: 0xff, pin: 0 });
    // SAFETY: plain register set-up; callers own the UART at this point.
    unsafe {
        sys::silabs_uart_init(
            pins.tx.port,
            pins.tx.pin,
            pins.rx.port,
            pins.rx.pin,
            rts.port,
            rts.pin,
            baud,
        )
    };
    UART_UP.store(true, Ordering::Release);
}

/// Polled output, for boot and fault messages. Does nothing before [`init`].
fn debug_write(bytes: &[u8]) {
    if UART_UP.load(Ordering::Acquire) {
        // SAFETY: polled register writes; see `retake` for the fault path.
        unsafe { sys::silabs_uart_write_polled(bytes.as_ptr(), bytes.len()) }
    }
}

/// Stop the interrupt-driven UART and take it back for polled output.
fn retake() {
    // SAFETY: fault or panic context with interrupts masked; reconfiguring
    // the UART from scratch drops whatever the ring held.
    if let Some((pins, baud)) = unsafe { UART } {
        uart_init(pins, baud);
    }
}

struct DebugOut;

impl Write for DebugOut {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        debug_write(s.as_bytes());
        Ok(())
    }
}

#[exception]
unsafe fn HardFault(frame: &ExceptionFrame) -> ! {
    retake();
    let _ = write!(
        DebugOut,
        "\r\nHardFault: pc {:#010x} lr {:#010x}\r\n",
        frame.pc(),
        frame.lr()
    );
    loop {
        cortex_m::asm::wfi();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    cortex_m::interrupt::disable();
    retake();
    let _ = write!(DebugOut, "\r\npanic: {info}\r\n");
    // The board's reset path (bootloader lines or debug probe) recovers it.
    loop {
        cortex_m::asm::wfi();
    }
}

/// Start the platform (clocks, power manager, sleeptimer, RAIL hooks,
/// RADIOAES) and the host UART on `pins` at `baud`, and return the UART as
/// the link.
///
/// # Panics
///
/// If called twice, or if RADIOAES or the Secure Engine, which seeds its
/// mask, fails to start.
pub fn init(pins: UartPins, baud: u32) -> Uart {
    static TAKEN: AtomicBool = AtomicBool::new(false);
    assert!(!TAKEN.swap(true, Ordering::AcqRel), "init called twice");
    // SAFETY: once, first thing; nothing else touches the hardware yet.
    unsafe {
        sys::silabs_init();
        UART = Some((pins, baud));
    }
    uart_init(pins, baud);
    debug_write(b"\r\nboot\r\n");
    // SAFETY: once, after the platform start-up.
    let status = unsafe { sys::silabs_crypto_init() };
    assert_eq!(status, SL_STATUS_OK, "crypto init: status {status:#x}");
    // SAFETY: the UART is configured; from here on only `Uart` uses it.
    unsafe {
        sys::silabs_uart_start(UART_PRIORITY);
        cortex_m::interrupt::enable();
    }
    Uart(())
}

/// Drive `pin` push-pull at `high`, for board wiring set once at start-up
/// such as an RF switch. Call after [`init`].
pub fn set_output(pin: Pin, high: bool) {
    // SAFETY: GPIO configuration only; the platform is started.
    unsafe { sys::silabs_gpio_output(pin.port, pin.pin, high) }
}

/// EUSART0 to the USB bridge, as the host link.
pub struct Uart(());

impl sniff_radio::Link for Uart {
    fn write(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            // SAFETY: the pointer is valid for `len` bytes; `Uart` is the
            // only main-loop user of the ring.
            let n = unsafe { sys::silabs_uart_write(bytes.as_ptr(), bytes.len()) };
            bytes = &bytes[n.min(bytes.len())..];
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        // SAFETY: as for `write`.
        unsafe { sys::silabs_uart_read(buf.as_mut_ptr(), buf.len()) }
    }
}

/// The ordering part number, such as `EFR32MG24A020F1024IM48`, decoded from
/// DEVINFO.
///
/// # Panics
///
/// If called twice.
pub fn chip_name() -> &'static str {
    const DEVINFO: usize = 0x0FE0_8000;
    // SAFETY: DEVINFO is read-only factory data, always mapped.
    let read =
        |offset: usize| unsafe { core::ptr::read_volatile((DEVINFO + offset) as *const u32) };
    let part = read(0x04);
    let flash_kb = read(0x0C) & 0xFFFF;
    let pkg = read(0x10);

    let family = match (part >> 24) & 0x3F {
        0 => "FG",
        1 => "MG",
        2 => "BG",
        _ => "??",
    };
    let family_num = (part >> 16) & 0x3F;
    // One letter and three digits: (letter - 'A') * 1000 + digits.
    let device = part & 0xFFFF;
    let letter = char::from(b'A'.saturating_add((device / 1000) as u8));
    // Ordering-code letters (datasheet, ordering information).
    let temp = match pkg & 0xFF {
        0 => 'G',
        1 => 'I',
        _ => '?',
    };
    let pkg_type = char::from(((pkg >> 8) & 0xFF) as u8);
    let pins = (pkg >> 16) & 0xFF;

    let name = cortex_m::singleton!(: Name = Name::new()).expect("chip_name called twice");
    let _ = write!(
        name,
        "EFR32{family}{family_num}{letter}{:03}F{flash_kb}{temp}{pkg_type}{pins}",
        device % 1000
    );
    name.as_str()
}

struct Name {
    buf: [u8; 32],
    len: usize,
}

impl Name {
    const fn new() -> Self {
        Self {
            buf: [0; 32],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        // Only `write_str` fills `buf`, with whole `str`s.
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("EFR32")
    }
}

impl Write for Name {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.buf
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// `SL_STATUS_OK`.
const SL_STATUS_OK: i32 = 0;

/// AES-128 and BLE AES-CCM on RADIOAES, the radio subsystem's AES engine,
/// which [`init`] starts. Software AES took 2 ms per 251-byte PDU at
/// 78 MHz, and the Secure Engine ~300 us per call whatever the length;
/// RADIOAES takes 40 us. Main loop only.
#[derive(Default)]
pub struct RadioAes(());

impl sniff_ble::Aes128 for RadioAes {
    fn encrypt(&mut self, key: &[u8; 16], block: &mut [u8; 16]) {
        // SAFETY: valid buffers; the main loop is RADIOAES's only user.
        let status = unsafe { sys::silabs_aes128_encrypt(key, block) };
        assert_eq!(status, SL_STATUS_OK, "AES: status {status:#x}");
    }
}

impl sniff_ble::Ccm for RadioAes {
    fn decrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: u8,
        ciphertext: &[u8],
        mic: &[u8; 4],
        plaintext: &mut [u8],
    ) -> bool {
        assert_eq!(ciphertext.len(), plaintext.len());
        // SAFETY: valid buffers of `len` bytes; the main loop is RADIOAES's
        // only user. Any status but OK (a MIC mismatch, or a length RADIOAES
        // refuses, such as 0) means the PDU is not authenticated.
        let status = unsafe {
            sys::silabs_ccm_decrypt(
                key,
                nonce,
                aad,
                ciphertext.as_ptr(),
                ciphertext.len(),
                mic,
                plaintext.as_mut_ptr(),
            )
        };
        status == SL_STATUS_OK
    }
}
