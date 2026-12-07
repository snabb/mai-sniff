// SPDX-License-Identifier: MIT OR Apache-2.0

//! Raw bindings to the TI SimpleLink F2 SDK drivers, built from source.
//!
//! Linking this crate provides cortex-m-rt's `__pre_init`, which runs TI's
//! `SetupTrimDevice()` before RAM initialisation as TI's startup code does.
//! Interrupt handlers belong to the SDK's `HwiP`, which moves the vector table
//! into a 256-byte-aligned `.ramVecs` section the linker script must place in
//! RAM.

#![no_std]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]
#![allow(clippy::all)]

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

unsafe extern "C" {
    /// Power up UART0 on the given DIOs for polled output. Takes over UART0:
    /// call it only before `UART2_open` or after the UART2 driver is dead
    /// (fault handlers).
    pub fn simplelink_early_uart_init(rx_dio: u32, tx_dio: u32, baud: u32);
    /// Polled write; returns once the bytes have left the shift register.
    pub fn simplelink_early_uart_write(data: *const u8, len: usize);
    /// Encrypt `block` in place with AES-128 on the crypto engine, polled.
    /// Returns 0, or negative on a hardware error. Not reentrant: call it
    /// from one context only, after `Power_init`.
    pub fn simplelink_aes128_encrypt(key: *const u8, block: *mut u8) -> core::ffi::c_int;
    /// AES-CCM decryption with a 13-octet nonce, one octet of AAD and a
    /// 4-octet MIC, polled; `len` at most 256. Writes `plaintext` and
    /// returns 1 if the MIC is valid, 0 if not, negative on a hardware
    /// error. As `simplelink_aes128_encrypt` otherwise.
    pub fn simplelink_aes128_ccm_decrypt(
        key: *const u8,
        nonce: *const u8,
        aad: u8,
        ciphertext: *const u8,
        len: usize,
        mic: *const u8,
        plaintext: *mut u8,
    ) -> core::ffi::c_int;
}

core::arch::global_asm!(
    ".section .text.__pre_init,\"ax\",%progbits",
    ".global __pre_init",
    ".type __pre_init,%function",
    ".thumb_func",
    "__pre_init:",
    // As TI's startup: interrupts stay masked until NoRTOS_start().
    "cpsid i",
    "b simplelink_pre_init",
);
