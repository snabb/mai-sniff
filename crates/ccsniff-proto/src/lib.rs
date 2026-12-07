// SPDX-License-Identifier: MIT OR Apache-2.0

//! Messages between the mai-ccsniff firmware and the host.
//!
//! One crate compiled into both sides, so the encoder and the decoder cannot
//! drift. Everything here is `no_std` and allocation-free.

#![no_std]
#![deny(missing_docs)]

pub mod framing;
mod messages;

pub use messages::*;

/// The largest message payload either side sends.
///
/// Sized for a BLE PDU (2-byte header, up to 255 payload bytes) plus capture
/// metadata, with room to spare.
pub const MAX_MESSAGE_LEN: usize = 512;
