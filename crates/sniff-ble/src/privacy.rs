// SPDX-License-Identifier: MIT OR Apache-2.0

//! Resolvable private addresses (Core 6.3 Vol 6 Part B §1.3.2.2).

use crate::{Address, Crypto};
use serde::{Deserialize, Serialize};

/// The random address hash function ah (Vol 3 Part H §2.2.2).
pub fn ah(crypto: &mut impl Crypto, irk: &[u8; 16], prand: [u8; 3]) -> [u8; 3] {
    let mut block = [0; 16];
    block[13..].copy_from_slice(&prand);
    crypto.encrypt(irk, &mut block);
    [block[13], block[14], block[15]]
}

/// Whether `address` is a resolvable private address made with `irk` (most
/// significant octet first).
pub fn resolves(crypto: &mut impl Crypto, irk: &[u8; 16], address: &Address) -> bool {
    let b = address.bytes;
    is_resolvable(address) && ah(crypto, irk, [b[5], b[4], b[3]]) == [b[2], b[1], b[0]]
}

/// The two most significant bits of prand are 0b01.
fn is_resolvable(address: &Address) -> bool {
    address.random && address.bytes[5] >> 6 == 0b01
}

/// One device, known by its address or by the IRK its resolvable private
/// addresses are made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Identity {
    /// Least significant octet first; random or public alike.
    Address([u8; 6]),
    /// Most significant octet first.
    Irk([u8; 16]),
}

/// Recognises an [`Identity`]'s addresses.
pub struct IdentityMatch {
    identity: Identity,
    /// Recent private addresses and whether they resolved: each advertiser
    /// keeps one for minutes, and an AES operation per packet adds up.
    seen: [Option<([u8; 6], bool)>; 8],
    next: usize,
}

impl IdentityMatch {
    /// Recognise `identity`.
    pub fn new(identity: Identity) -> Self {
        Self {
            identity,
            seen: [None; 8],
            next: 0,
        }
    }

    /// Whether `address` is the identity's.
    pub fn matches(&mut self, crypto: &mut impl Crypto, address: &Address) -> bool {
        let irk = match self.identity {
            Identity::Address(bytes) => return address.bytes == bytes,
            Identity::Irk(irk) => irk,
        };
        if !is_resolvable(address) {
            return false;
        }
        if let Some((_, resolved)) = self
            .seen
            .iter()
            .flatten()
            .find(|(a, _)| *a == address.bytes)
        {
            return *resolved;
        }
        let resolved = resolves(crypto, &irk, address);
        self.seen[self.next] = Some((address.bytes, resolved));
        self.next = (self.next + 1) % self.seen.len();
        resolved
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SoftCrypto;

    // Vol 3 Part H Appendix D.7.
    const IRK: [u8; 16] = [
        0xec, 0x02, 0x34, 0xa3, 0x57, 0xc8, 0xad, 0x05, 0x34, 0x10, 0x10, 0xa6, 0x0a, 0x39, 0x7d,
        0x9b,
    ];

    #[test]
    fn ah_matches_the_sample_data() {
        assert_eq!(
            ah(&mut SoftCrypto::default(), &IRK, [0x70, 0x81, 0x94]),
            [0x0d, 0xfb, 0xaa]
        );
    }

    #[test]
    fn an_irk_resolves_its_own_addresses_once() {
        // 70:81:94:0d:fb:aa, as transmitted.
        let rpa = Address {
            bytes: [0xaa, 0xfb, 0x0d, 0x94, 0x81, 0x70],
            random: true,
        };
        let other = Address {
            bytes: [0xab, 0xfb, 0x0d, 0x94, 0x81, 0x70],
            random: true,
        };
        let mut aes = SoftCrypto::default();
        let mut m = IdentityMatch::new(Identity::Irk(IRK));
        for _ in 0..3 {
            assert!(m.matches(&mut aes, &rpa));
            assert!(!m.matches(&mut aes, &other));
        }
        assert_eq!(aes.aes_calls, 2);
        // Public, or not a resolvable private address: no AES needed.
        assert!(!m.matches(
            &mut aes,
            &Address {
                random: false,
                ..rpa
            }
        ));
        let static_random = Address {
            bytes: [0xaa, 0xfb, 0x0d, 0x94, 0x81, 0xf0],
            random: true,
        };
        assert!(!m.matches(&mut aes, &static_random));
        assert_eq!(aes.aes_calls, 2);
    }
}
