// SPDX-License-Identifier: MIT OR Apache-2.0

//! mai-ccsniff firmware for the SMLIGHT SLZB-07p10.

#![no_std]
#![no_main]

use ccsniff_app::Board;
use simplelink_rf as rf;
use simplelink_rt::DebugUart;
use simplelink_sys as sys;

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
    let board = Board {
        name: "slzb-07p10",
        chip: cc2674p10::CHIP,
        firmware_version: env!("CARGO_PKG_VERSION"),
        // SAFETY: a constant SysConfig defines.
        uart: unsafe { CONFIG_UART2_0_CONST },
        uart_pins: DebugUart {
            rx: 12,
            tx: 13,
            baud: ccsniff_app::BAUD,
        },
        ble: rf::Setup {
            mode: &raw mut RF_prop_bt5le1m_0,
            setup: (&raw mut RF_cmdBle5RadioSetup_bt5le1m_0).cast(),
        },
        ieee802154: rf::Setup {
            mode: &raw mut RF_prop_ieee154_1,
            setup: (&raw mut RF_cmdRadioSetup_ieee154_1).cast(),
        },
    };
    // SAFETY: once, at the entry point, with SysConfig's radio statics.
    unsafe { ccsniff_app::run(&board) }
}
