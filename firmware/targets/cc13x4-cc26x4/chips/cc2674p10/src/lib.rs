// SPDX-License-Identifier: MIT OR Apache-2.0

//! CC2674P10: the memory map (`memory.x`, found through this crate's build
//! script) and the chip name.

#![no_std]

/// Name reported to the host.
pub const CHIP: &str = "CC2674P10";
