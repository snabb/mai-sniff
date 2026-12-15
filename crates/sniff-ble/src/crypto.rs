// SPDX-License-Identifier: MIT OR Apache-2.0

//! The cryptography this crate leaves to the chip.

/// AES-128 as the Link Layer uses it. Keys are most significant octet first.
pub trait Crypto {
    /// The security function e (Vol 3 Part H §2.2.1): encrypt `block`, most
    /// significant octet first, in place.
    fn encrypt(&mut self, key: &[u8; 16], block: &mut [u8; 16]);

    /// AES-CCM decryption (Vol 6 Part E §2) of `ciphertext` into
    /// `plaintext`, of the same length, returning whether `mic` is valid.
    /// `plaintext` is unspecified unless it is.
    fn decrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: u8,
        ciphertext: &[u8],
        mic: &[u8; 4],
        plaintext: &mut [u8],
    ) -> bool;
}

/// Software cryptography that counts its calls.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct SoftCrypto {
    pub(crate) aes_calls: usize,
    pub(crate) ccm_calls: usize,
}

#[cfg(test)]
impl Crypto for SoftCrypto {
    fn encrypt(&mut self, key: &[u8; 16], block: &mut [u8; 16]) {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        self.aes_calls += 1;
        aes::Aes128::new(key.into()).encrypt_block(block.into());
    }

    fn decrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: u8,
        ciphertext: &[u8],
        mic: &[u8; 4],
        plaintext: &mut [u8],
    ) -> bool {
        use ccm::{KeyInit, aead::AeadInOut};
        type Ccm = ccm::Ccm<aes::Aes128, ccm::consts::U4, ccm::consts::U13>;
        self.ccm_calls += 1;
        plaintext.copy_from_slice(ciphertext);
        Ccm::new(key.into())
            .decrypt_inout_detached(nonce.into(), &[aad], plaintext.into(), mic.into())
            .is_ok()
    }
}
