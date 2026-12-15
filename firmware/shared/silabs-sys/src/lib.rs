// SPDX-License-Identifier: MIT OR Apache-2.0

//! Raw RAIL bindings and the prebuilt RAIL library, for the EFR32xG24
//! family. The `silabs_*` functions below are C glue over the SDK's platform
//! code, which each board's build script compiles for its part and
//! configuration with silabs-build; a board that links this crate without it
//! fails to link.
//!
//! Linking this crate provides cortex-m-rt's `__INTERRUPTS` (the SDK's
//! handler names, so the SDK's and RAIL's handlers are installed by linking
//! them) and `__pre_init`, which runs the SDK's `SystemInit` (TrustZone
//! peripheral access, VTOR) before RAM initialisation as the SDK's startup
//! code does.

#![no_std]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]
#![allow(clippy::all)]

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

mod vectors {
    include!(concat!(env!("OUT_DIR"), "/vectors.rs"));
}

unsafe extern "C" {
    /// The SDK platform start-up, in `sl_main_init`'s order: clocks (HFXO),
    /// DCDC, sleeptimer, power manager, RAIL PA and power-manager hooks.
    /// Call once, first thing, with interrupts as reset leaves them.
    pub fn silabs_init();

    /// Drive `pin` of `port` (0 = A) push-pull at `high`. Call after
    /// [`silabs_init`].
    pub fn silabs_gpio_output(port: u8, pin: u8, high: bool);

    /// Configure EUSART0 8N1 at `baud` on the given ports and pins for polled
    /// output. `rts_port` 0xff for none; otherwise RTS is driven asserted.
    /// Call after [`silabs_init`]; may be called again to retake the UART.
    pub fn silabs_uart_init(
        tx_port: u8,
        tx_pin: u8,
        rx_port: u8,
        rx_pin: u8,
        rts_port: u8,
        rts_pin: u8,
        baud: u32,
    );
    /// Polled write; returns once the bytes have left the shift register.
    /// Not concurrently with [`silabs_uart_write`]'s interrupt.
    pub fn silabs_uart_write_polled(data: *const u8, len: usize);
    /// Switch EUSART0 to interrupt-driven rings at NVIC `priority`.
    pub fn silabs_uart_start(priority: u32);
    /// Queue what fits of `data`; returns the number of bytes taken. Main
    /// loop only.
    pub fn silabs_uart_write(data: *const u8, len: usize) -> usize;
    /// Take up to `len` received bytes; returns how many. Main loop only.
    pub fn silabs_uart_read(data: *mut u8, len: usize) -> usize;

    /// Start the Secure Engine manager and RADIOAES and seed RADIOAES's
    /// mask from the SE's TRNG; returns an `sl_status_t`. Call once, before
    /// the other `silabs_*` crypto functions.
    pub fn silabs_crypto_init() -> i32;
    /// AES-128-encrypt `block` in place with `key` on RADIOAES; returns an
    /// `sl_status_t`.
    pub fn silabs_aes128_encrypt(key: *const [u8; 16], block: *mut [u8; 16]) -> i32;
    /// BLE AES-CCM decryption (13-byte nonce, 1-byte AAD, 4-byte MIC) of
    /// `len` bytes on RADIOAES into `plaintext`, which may equal
    /// `ciphertext`; returns an `sl_status_t`, `SL_STATUS_INVALID_SIGNATURE`
    /// on a MIC mismatch.
    pub fn silabs_ccm_decrypt(
        key: *const [u8; 16],
        nonce: *const [u8; 13],
        aad: u8,
        ciphertext: *const u8,
        len: usize,
        mic: *const [u8; 4],
        plaintext: *mut u8,
    ) -> i32;
}

core::arch::global_asm!(
    ".section .text.__pre_init,\"ax\",%progbits",
    ".global __pre_init",
    ".type __pre_init,%function",
    ".thumb_func",
    "__pre_init:",
    "b SystemInit",
);
