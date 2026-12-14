// SPDX-License-Identifier: MIT OR Apache-2.0

//! Chip-neutral runtime glue: polled debug output on UART0, and the fault
//! and panic handlers that use it.

#![no_std]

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
