// SPDX-License-Identifier: MIT OR Apache-2.0

//! mai-sniff firmware for the Seeed Studio XIAO MG24 and XIAO MG24 Sense.

#![no_std]
#![no_main]

// Linked for its `__INTERRUPTS`, `__pre_init` and the SDK and RAIL objects.
use silabs_sys as _;

use silabs_rt::{Pin, RadioAes, UartPins};
use sniff_app::{Antenna, Board};

// Port numbers: 0 = A, 1 = B. The SAMD11 USB bridge has no flow control.
const UART: UartPins = UartPins {
    tx: Pin { port: 0, pin: 8 },
    rx: Pin { port: 0, pin: 9 },
    rts: None,
};

/// Powers the RF switch, which has no antenna path while unpowered.
const RF_SWITCH_POWER: Pin = Pin { port: 1, pin: 5 };
/// RF switch select: low for the ceramic antenna, high for the U.FL socket.
const RF_SWITCH_SELECT: Pin = Pin { port: 1, pin: 4 };

fn select_antenna(antenna: Antenna) {
    silabs_rt::set_output(RF_SWITCH_SELECT, antenna == Antenna::External);
}

#[cortex_m_rt::entry]
fn main() -> ! {
    let link = silabs_rt::init(UART, sniff_app::BAUD);
    silabs_rt::set_output(RF_SWITCH_POWER, true);
    let radio = silabs_rf::Radio::new();
    let board = Board {
        name: "xiao-mg24",
        chip: silabs_rt::chip_name(),
        firmware_version: env!("CARGO_PKG_VERSION"),
        select_antenna: Some(select_antenna),
    };
    sniff_app::run(&board, link, radio, RadioAes::default())
}
