// SPDX-License-Identifier: MIT OR Apache-2.0

//! The physical layer's PHYs and timing (Vol 6 Part B §2.1, §2.2).

use serde::{Deserialize, Serialize};

/// A PHY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded; a receiver detects S=2 or S=8 per packet.
    LeCoded,
}

impl Phy {
    /// From an LL_PHY_UPDATE_IND field: the lowest set bit, `None` for 0.
    pub(crate) fn from_bits(bits: u8) -> Option<Self> {
        match bits.trailing_zeros() {
            0 => Some(Self::Le1M),
            1 => Some(Self::Le2M),
            2 => Some(Self::LeCoded),
            _ => None,
        }
    }

    /// Preamble and access address: how long after a packet starts the
    /// receiver syncs.
    pub fn sync_ns(self) -> u64 {
        match self {
            Self::Le1M => 40_000,
            Self::Le2M => 24_000,
            Self::LeCoded => 336_000,
        }
    }

    /// The longest a packet with a `pdu_len`-byte PDU lasts on the air: on LE
    /// Coded, with S=8.
    pub fn max_air_time_ns(self, pdu_len: usize) -> u64 {
        match self {
            Self::Le1M => RxPhy::Le1M,
            Self::Le2M => RxPhy::Le2M,
            Self::LeCoded => RxPhy::LeCodedS8,
        }
        .air_time_ns(pdu_len)
    }
}

/// The PHY and coding a packet arrived with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RxPhy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded, S=8 (coding indicator 0).
    LeCodedS8,
    /// LE Coded, S=2 (coding indicator 1).
    LeCodedS2,
}

impl RxPhy {
    /// The PHY.
    pub fn phy(self) -> Phy {
        match self {
            Self::Le1M => Phy::Le1M,
            Self::Le2M => Phy::Le2M,
            Self::LeCodedS8 | Self::LeCodedS2 => Phy::LeCoded,
        }
    }

    /// How long a packet with a `pdu_len`-byte PDU lasts on the air.
    pub fn air_time_ns(self, pdu_len: usize) -> u64 {
        let len = pdu_len as u64;
        // Preamble, access address, CI and TERM1 at S=8, then PDU, CRC and
        // TERM2 at `s`.
        let coded = |s| (80 + 256 + 16 + 24 + ((len + 3) * 8 + 3) * s) * 1000;
        match self {
            Self::Le1M => (1 + 4 + 3 + len) * 8_000,
            Self::Le2M => (2 + 4 + 3 + len) * 4_000,
            Self::LeCodedS8 => coded(8),
            Self::LeCodedS2 => coded(2),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn air_times() {
        // CONNECT_IND on LE 1M: 1 + 4 + 36 + 3 octets.
        assert_eq!(RxPhy::Le1M.air_time_ns(36), 352_000);
        assert_eq!(RxPhy::Le2M.air_time_ns(36), 180_000);
        // An empty PDU: 376 µs, then 5 octets and TERM2 at 64 or 16 µs a bit.
        let empty = |us_per_octet: u64| 376_000 + 43 * us_per_octet * 1000 / 8;
        assert_eq!(RxPhy::LeCodedS8.air_time_ns(2), empty(64));
        assert_eq!(RxPhy::LeCodedS2.air_time_ns(2), empty(16));
        assert_eq!(Phy::LeCoded.max_air_time_ns(2), empty(64));
    }
}
