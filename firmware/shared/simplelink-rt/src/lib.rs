// SPDX-License-Identifier: MIT OR Apache-2.0

//! Runtime glue for SimpleLink chips: driver start-up, the host UART, AES,
//! polled debug output on UART0, and the fault and panic handlers that use
//! it.

#![no_std]

use core::ffi::c_void;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use cortex_m_rt::{ExceptionFrame, exception};

use simplelink_sys as sys;

/// UART0 pins for [`debug_init`].
#[derive(Clone, Copy)]
pub struct DebugUart {
    /// RX DIO.
    pub rx: u8,
    /// TX DIO.
    pub tx: u8,
    /// Line rate.
    pub baud: u32,
}

static DEBUG_UART: AtomicBool = AtomicBool::new(false);
static mut DEBUG_PINS: Option<DebugUart> = None;

/// Bring up polled UART0 output for boot progress, and remember the pins so
/// fault handlers can retake the UART from the driver.
///
/// # Safety
///
/// Call once at boot, before interrupts are enabled, with DIOs that exist on
/// the chip and a nonzero baud rate: driverlib checks neither.
pub unsafe fn debug_init(uart: DebugUart) {
    // SAFETY: per the contract.
    unsafe {
        DEBUG_PINS = Some(uart);
        sys::simplelink_early_uart_init(uart.rx.into(), uart.tx.into(), uart.baud);
    }
    DEBUG_UART.store(true, Ordering::Release);
}

/// Polled debug output. Only valid before the UART2 driver opens UART0, or
/// in a fault handler after [`retake`].
pub fn debug_write(bytes: &[u8]) {
    if DEBUG_UART.load(Ordering::Acquire) {
        // SAFETY: plain polled register writes.
        unsafe { sys::simplelink_early_uart_write(bytes.as_ptr(), bytes.len()) }
    }
}

/// UART2 owns UART0 from now on; stop polled output until [`retake`].
pub fn debug_release() {
    DEBUG_UART.store(false, Ordering::Release);
}

fn retake() {
    // SAFETY: fault context with interrupts masked; the driver no longer runs.
    if let Some(uart) = unsafe { DEBUG_PINS } {
        unsafe { sys::simplelink_early_uart_init(uart.rx.into(), uart.tx.into(), uart.baud) };
        DEBUG_UART.store(true, Ordering::Release);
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
    // The ROM bootloader stays reachable through the reset/backdoor lines.
    loop {
        cortex_m::asm::wfi();
    }
}

unsafe extern "C" {
    /// SysConfig-generated: `Power_init`, `GPIO_init`.
    fn Board_init();
}

/// Start the drivers, with polled boot output on `uart` meanwhile.
///
/// # Safety
///
/// Call once, first thing from the entry point; `uart` as for
/// [`debug_init`].
pub unsafe fn init(uart: DebugUart) {
    // SAFETY: per the contract; interrupts are not enabled yet.
    unsafe { debug_init(uart) };
    // Last early-UART line: Board_init's GPIO_init takes the TX pin back.
    debug_write(b"\r\nboot\r\n");
    // SAFETY: once, before anything else uses the drivers.
    unsafe {
        Board_init();
        sys::NoRTOS_start();
    }
    debug_release();
}

/// The UART2 driver instance to the USB bridge, as the host link.
pub struct Uart(sys::UART2_Handle);

impl Uart {
    /// Open SysConfig's UART2 instance `index` at `baud`. Call after [`init`].
    ///
    /// # Panics
    ///
    /// If the driver refuses.
    pub fn open(index: u8, baud: u32) -> Self {
        let mut params = sys::UART2_Params::default();
        // SAFETY: plain C calls; `params` outlives `UART2_open`, which copies it.
        let handle = unsafe {
            sys::UART2_Params_init(&mut params);
            params.baudRate = baud;
            // The main loop polls, so reads must not block.
            params.readMode = sys::UART2_Mode_NONBLOCKING;
            params.writeMode = sys::UART2_Mode_NONBLOCKING;
            params.readReturnMode = sys::UART2_ReadReturnMode_PARTIAL;
            sys::UART2_open(index, &mut params)
        };
        assert!(!handle.is_null(), "UART2_open failed");
        Self(handle)
    }
}

impl sniff_radio::Link for Uart {
    fn write(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let mut n = 0;
            // SAFETY: non-blocking mode copies into the driver's ring buffer
            // before returning.
            unsafe {
                sys::UART2_write(self.0, bytes.as_ptr().cast::<c_void>(), bytes.len(), &mut n);
            }
            bytes = &bytes[n.min(bytes.len())..];
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        let mut n = 0;
        // SAFETY: non-blocking mode copies out of the driver's ring buffer
        // before returning.
        let status = unsafe {
            sys::UART2_read(self.0, buf.as_mut_ptr().cast::<c_void>(), buf.len(), &mut n)
        };
        // An error (framing, overrun, nothing to read) still reports the
        // bytes read before it.
        let _ = status;
        n
    }
}

/// AES on the crypto engine. Only one context may use it.
#[derive(Default)]
pub struct CryptoEngine;

impl sniff_ble::Aes128 for CryptoEngine {
    fn encrypt(&mut self, key: &[u8; 16], block: &mut [u8; 16]) {
        // SAFETY: the pointers are valid for 16 bytes; one caller context.
        let status = unsafe { sys::simplelink_aes128_encrypt(key.as_ptr(), block.as_mut_ptr()) };
        assert_eq!(status, 0, "AES engine error");
    }
}

impl sniff_ble::Ccm for CryptoEngine {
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
        // SAFETY: the pointers are valid for their lengths; one caller
        // context.
        let status = unsafe {
            sys::simplelink_aes128_ccm_decrypt(
                key.as_ptr(),
                nonce.as_ptr(),
                aad,
                ciphertext.as_ptr(),
                ciphertext.len(),
                mic.as_ptr(),
                plaintext.as_mut_ptr(),
            )
        };
        assert!(status >= 0, "AES engine error");
        status == 1
    }
}
