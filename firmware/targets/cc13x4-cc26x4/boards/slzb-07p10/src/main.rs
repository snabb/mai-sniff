// SPDX-License-Identifier: MIT OR Apache-2.0

//! mai-sniff firmware for the SMLIGHT SLZB-07p10.

#![no_std]
#![no_main]

use simplelink_rf as rf;
use simplelink_rt::{CryptoEngine, DebugUart, Uart};
use simplelink_sys as sys;
use sniff_app::Board;

unsafe extern "C" {
    // SysConfig-generated (ti_drivers_config.c, ti_radio_config.c).
    static CONFIG_UART2_0_CONST: u8;
    static mut RF_prop_bt5le1m_0: sys::RF_Mode;
    static mut RF_cmdBle5RadioSetup_bt5le1m_0: sys::rfc_CMD_BLE5_RADIO_SETUP_PA_t;
    static mut RF_prop_ieee154_1: sys::RF_Mode;
    static mut RF_cmdRadioSetup_ieee154_1: sys::rfc_CMD_RADIO_SETUP_PA_t;
}

#[cortex_m_rt::entry]
fn main() -> ! {
    // SAFETY: once, first thing; the pins are the board's UART0 pins.
    unsafe {
        simplelink_rt::init(DebugUart {
            rx: 12,
            tx: 13,
            baud: sniff_app::BAUD,
        })
    };
    // SAFETY: a constant SysConfig defines.
    let link = Uart::open(unsafe { CONFIG_UART2_0_CONST }, sniff_app::BAUD);
    // SAFETY: SysConfig's radio statics, once, after `init`.
    let radio = unsafe {
        rf::Radio::new(
            rf::Setup {
                mode: &raw mut RF_prop_bt5le1m_0,
                setup: (&raw mut RF_cmdBle5RadioSetup_bt5le1m_0).cast(),
            },
            rf::Setup {
                mode: &raw mut RF_prop_ieee154_1,
                setup: (&raw mut RF_cmdRadioSetup_ieee154_1).cast(),
            },
        )
    };
    let board = Board {
        name: "slzb-07p10",
        chip: "CC2674P10",
        firmware_version: env!("CARGO_PKG_VERSION"),
        select_antenna: None,
    };
    sniff_app::run(&board, link, radio, CryptoEngine)
}
