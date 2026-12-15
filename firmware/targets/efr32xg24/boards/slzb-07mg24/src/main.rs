// SPDX-License-Identifier: MIT OR Apache-2.0

//! mai-sniff firmware for the SMLIGHT SLZB-07Mg24.

#![no_std]
#![no_main]

// Linked for its `__INTERRUPTS`, `__pre_init` and the SDK and RAIL objects.
use silabs_sys as _;

use silabs_rt::{Pin, RadioAes, UartPins};
use sniff_app::Board;

// Port numbers: 0 = A, 1 = B.
const UART: UartPins = UartPins {
    tx: Pin { port: 0, pin: 6 },
    rx: Pin { port: 0, pin: 5 },
    rts: Some(Pin { port: 1, pin: 0 }),
};

#[cortex_m_rt::entry]
fn main() -> ! {
    let link = silabs_rt::init(UART, sniff_app::BAUD);
    let radio = silabs_rf::Radio::new();
    let board = Board {
        name: "slzb-07mg24",
        chip: silabs_rt::chip_name(),
        firmware_version: env!("CARGO_PKG_VERSION"),
        select_antenna: None,
    };
    sniff_app::run(&board, link, radio, RadioAes::default())
}
