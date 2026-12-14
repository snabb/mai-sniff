// SPDX-License-Identifier: MIT OR Apache-2.0

//! Link Layer encryption of data channel PDUs (Core 6.3 Vol 6 Part B
//! §5.1.3, Part E §2).

use crate::{Aes128, DataPdu, Direction};

/// AES-CCM as the Link Layer uses it (Vol 6 Part E §2): a 13-octet nonce,
/// one octet of additional authenticated data and a 4-octet MIC.
pub trait Ccm {
    /// Decrypt `ciphertext` into `plaintext`, of the same length, with `key`
    /// (most significant octet first), returning whether `mic` is valid.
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

/// The cryptography decryption needs.
pub trait Crypto: Aes128 + Ccm {}

impl<T: Aes128 + Ccm> Crypto for T {}

/// What a data channel PDU's payload was on air.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Crypt {
    /// In the clear, or not known to be encrypted.
    Plain,
    /// Encrypted and left so: no key, or no packet counter gave a valid MIC.
    Encrypted,
    /// Encrypted, and now decrypted with a valid MIC.
    Decrypted,
}

const LL_ENC_REQ: (u8, usize) = (0x03, 23);
const LL_ENC_RSP: (u8, usize) = (0x04, 13);
const LL_START_ENC_REQ: (u8, usize) = (0x05, 1);
const LL_START_ENC_RSP: (u8, usize) = (0x06, 1);
const LL_PAUSE_ENC_REQ: (u8, usize) = (0x0a, 1);
const LL_PAUSE_ENC_RSP: (u8, usize) = (0x0b, 1);
const LL_REJECT_IND: (u8, usize) = (0x0d, 2);
const MIC_LEN: usize = 4;
/// Packet counters tried past the last one known, for PDUs missed.
const COUNTER_SEARCH: u64 = 5;

/// The session key e(LTK, SKD), SKD = SKD_P || SKD_C (Vol 6 Part B
/// §5.1.3.1). The diversifiers are as transmitted, least significant octet
/// first; `ltk` and the result most significant first.
pub fn session_key(
    aes: &mut impl Aes128,
    ltk: &[u8; 16],
    skd_c: &[u8; 8],
    skd_p: &[u8; 8],
) -> [u8; 16] {
    let mut block = [0; 16];
    for i in 0..8 {
        block[i] = skd_p[7 - i];
        block[8 + i] = skd_c[7 - i];
    }
    aes.encrypt(ltk, &mut block);
    block
}

/// The CCM nonce (Vol 6 Part E §2.1); `iv` least significant octet first.
fn nonce(counter: u64, from_central: bool, iv: &[u8; 8]) -> [u8; 13] {
    let mut n = [0; 13];
    n[..5].copy_from_slice(&counter.to_le_bytes()[..5]);
    n[4] = n[4] & 0x7f | u8::from(from_central) << 7;
    n[5..].copy_from_slice(iv);
    n
}

/// Tracks whether a connection's data PDUs are encrypted, from
/// LL_START_ENC_REQ on every non-empty one is (Vol 6 Part B §5.1.3.1), and
/// given the LTK decrypts them. Feed it each packet with a good CRC, in
/// order.
///
/// Without the LTK, a connection is taken to stay encrypted after a pause:
/// the next LL_ENC_REQ is plain, but cannot be told from ciphertext.
#[derive(Debug, Clone, Default)]
pub struct Encryption {
    state: State,
    ltk: Option<[u8; 16]>,
    /// SKD_C and IV_C from the last LL_ENC_REQ.
    request: Option<([u8; 8], [u8; 4])>,
    /// SKD_P and IV_P from the LL_ENC_RSP after it.
    response: Option<([u8; 8], [u8; 4])>,
    /// Derived from the above on the first PDU to decrypt.
    session: Option<Session>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Off,
    /// LL_ENC_REQ heard: only the PDUs of the procedure, at their plain
    /// lengths, are plain. Encrypted ones carry a 4-octet MIC.
    Starting,
    On,
    /// LL_PAUSE_ENC_REQ decrypted: what follows may be either.
    Pausing,
}

#[derive(Debug, Clone)]
struct Session {
    key: [u8; 16],
    /// IV_C || IV_P, least significant octet first.
    iv: [u8; 8],
    /// The central's, then the peripheral's.
    senders: [Sender; 2],
}

#[derive(Debug, Clone, Copy, Default)]
struct Sender {
    /// packetCounter of its last PDU decrypted.
    counter: Option<u64>,
    /// SN of its last PDU, empty or not.
    sn: Option<bool>,
}

impl Encryption {
    /// Decrypting with `ltk` (most significant octet first).
    pub fn with_ltk(ltk: [u8; 16]) -> Self {
        Self {
            ltk: Some(ltk),
            ..Self::default()
        }
    }

    /// Account for `d`, returning whether its payload is plain. Decrypts
    /// nothing.
    pub fn on_pdu(&mut self, d: &DataPdu<'_>) -> bool {
        d.payload.is_empty() || self.plain(d)
    }

    /// Account for the PDU `pdu` (header and payload; more octets are
    /// ignored) from `sender`, decrypting it in place when its keys are
    /// known: the plaintext replaces the ciphertext and the Length octet no
    /// longer counts the MIC. An unknown sender is found by trying both.
    pub fn on_packet(
        &mut self,
        crypto: &mut impl Crypto,
        sender: Direction,
        pdu: &mut [u8],
    ) -> (Crypt, Direction) {
        let Some(d) = DataPdu::parse(pdu) else {
            return (Crypt::Plain, sender);
        };
        let sn = d.sn;
        if d.payload.is_empty() {
            self.note_sn(sender, sn);
            return (Crypt::Plain, sender);
        }
        if matches!(self.state, State::On | State::Pausing) {
            if let Some(from) = self.decrypt(crypto, sender, pdu) {
                return (Crypt::Decrypted, from);
            }
            if self.state == State::On {
                self.note_sn(sender, sn);
                return (Crypt::Encrypted, sender);
            }
        }
        // `d` again: `pdu` was borrowed mutably meanwhile.
        if DataPdu::parse(pdu).is_some_and(|d| self.plain(&d)) {
            self.note_sn(sender, sn);
            return (Crypt::Plain, sender);
        }
        // LL_START_ENC_RSP, the LL_START_ENC_REQ having been missed.
        if let Some(from) = self.decrypt(crypto, sender, pdu) {
            return (Crypt::Decrypted, from);
        }
        self.note_sn(sender, sn);
        (Crypt::Encrypted, sender)
    }

    /// Whether encryption has started, or is starting.
    pub fn active(&self) -> bool {
        self.state != State::Off
    }

    /// Account for the plain-looking `d`, returning whether it is plain.
    fn plain(&mut self, d: &DataPdu<'_>) -> bool {
        let control = (d.llid == 3).then(|| (d.payload[0], d.payload.len()));
        match (self.state, control) {
            (State::Off | State::Starting | State::Pausing, Some(LL_ENC_REQ)) => {
                self.request = Some((
                    d.payload[11..19].try_into().unwrap(),
                    d.payload[19..23].try_into().unwrap(),
                ));
                self.response = None;
                self.state = State::Starting;
                true
            }
            (State::Off, _) => true,
            (State::Starting, Some(LL_ENC_RSP)) => {
                self.response = Some((
                    d.payload[1..9].try_into().unwrap(),
                    d.payload[9..13].try_into().unwrap(),
                ));
                self.session = None;
                true
            }
            (State::Starting, Some(LL_START_ENC_REQ)) => {
                self.state = State::On;
                true
            }
            // LL_REJECT_IND, or LL_REJECT_EXT_IND for LL_ENC_REQ.
            (State::Starting, Some(LL_REJECT_IND)) => {
                self.state = State::Off;
                true
            }
            (State::Starting, Some((0x11, 3))) if d.payload[1] == LL_ENC_REQ.0 => {
                self.state = State::Off;
                true
            }
            // The central's, unencrypted.
            (State::Pausing, Some(LL_PAUSE_ENC_RSP)) => true,
            // Before LL_START_ENC_REQ, only the central's LL_START_ENC_RSP
            // after it is encrypted, so that was missed. Other PDUs were
            // queued before the procedure started.
            (State::Starting, Some((_, 5))) => {
                self.state = State::On;
                false
            }
            (State::Starting, _) => true,
            // Too short to hold a MIC.
            _ => d.payload.len() <= MIC_LEN,
        }
    }

    fn note_sn(&mut self, sender: Direction, sn: bool) {
        if let (Some(session), Some(i)) = (&mut self.session, index(sender)) {
            session.senders[i].sn = Some(sn);
        }
    }

    /// The session, derived once its parts are known.
    fn session(&mut self, aes: &mut impl Aes128) -> Option<&mut Session> {
        if self.session.is_none() {
            let ltk = self.ltk?;
            let (skd_c, iv_c) = self.request?;
            let (skd_p, iv_p) = self.response?;
            let mut iv = [0; 8];
            iv[..4].copy_from_slice(&iv_c);
            iv[4..].copy_from_slice(&iv_p);
            self.session = Some(Session {
                key: session_key(aes, &ltk, &skd_c, &skd_p),
                iv,
                senders: Default::default(),
            });
        }
        self.session.as_mut()
    }

    /// Decrypt `pdu` in place if some packet counter of `sender` (or of
    /// either, unknown) gives a valid MIC, returning the sender.
    fn decrypt(
        &mut self,
        crypto: &mut impl Crypto,
        sender: Direction,
        pdu: &mut [u8],
    ) -> Option<Direction> {
        let header = if pdu[0] & 0x20 != 0 { 3 } else { 2 };
        let len = usize::from(pdu[1]);
        if len <= MIC_LEN || pdu.len() < header + len {
            return None;
        }
        let aad = pdu[0] & !0x1c;
        let sn = pdu[0] & 0x08 != 0;
        let (ciphertext, mic) = pdu[header..header + len].split_at(len - MIC_LEN);
        let mic: [u8; MIC_LEN] = mic.try_into().unwrap();
        let mut plaintext = [0; 255];
        let plaintext = &mut plaintext[..ciphertext.len()];
        let senders: &[Direction] = match sender {
            Direction::Unknown => &[
                Direction::CentralToPeripheral,
                Direction::PeripheralToCentral,
            ],
            ref known => core::slice::from_ref(known),
        };
        let session = self.session(crypto)?;
        let (from, counter) = senders.iter().find_map(|&from| {
            let s = session.senders[index(from)?];
            // Same SN as its last PDU: a retransmission of that.
            let expected = match (s.counter, s.sn) {
                (Some(n), Some(last_sn)) if last_sn == sn => n,
                (Some(n), _) => n + 1,
                (None, _) => 0,
            };
            let base = s.counter.unwrap_or(0);
            core::iter::once(expected)
                .chain((base..base + COUNTER_SEARCH).filter(|&n| n != expected))
                .find(|&n| {
                    let nonce = nonce(n, from == Direction::CentralToPeripheral, &session.iv);
                    crypto.decrypt(&session.key, &nonce, aad, ciphertext, &mic, plaintext)
                })
                .map(|n| (from, n))
        })?;
        session.senders[index(from)?] = Sender {
            counter: Some(counter),
            sn: Some(sn),
        };
        pdu[header..header + plaintext.len()].copy_from_slice(plaintext);
        pdu[1] = plaintext.len() as u8;
        let control = (pdu[0] & 3 == 3).then(|| (pdu[header], plaintext.len()));
        match control {
            Some(LL_START_ENC_RSP) => self.state = State::On,
            Some(LL_PAUSE_ENC_REQ | LL_PAUSE_ENC_RSP) => self.state = State::Pausing,
            _ => {}
        }
        Some(from)
    }
}

fn index(sender: Direction) -> Option<usize> {
    match sender {
        Direction::CentralToPeripheral => Some(0),
        Direction::PeripheralToCentral => Some(1),
        Direction::Unknown => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use ccm::aead::AeadInOut;
    use std::vec::Vec;

    #[derive(Default)]
    struct SoftCrypto {
        ccm_calls: usize,
    }

    impl Aes128 for SoftCrypto {
        fn encrypt(&mut self, key: &[u8; 16], block: &mut [u8; 16]) {
            aes::Aes128::new(key.into()).encrypt_block(block.into());
        }
    }

    impl Ccm for SoftCrypto {
        fn decrypt(
            &mut self,
            key: &[u8; 16],
            nonce: &[u8; 13],
            aad: u8,
            ciphertext: &[u8],
            mic: &[u8; 4],
            plaintext: &mut [u8],
        ) -> bool {
            self.ccm_calls += 1;
            type Ccm = ccm::Ccm<aes::Aes128, ccm::consts::U4, ccm::consts::U13>;
            plaintext.copy_from_slice(ciphertext);
            Ccm::new(key.into())
                .decrypt_inout_detached(nonce.into(), &[aad], plaintext.into(), mic.into())
                .is_ok()
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|o| u8::from_str_radix(o, 16).unwrap())
            .collect()
    }

    // Vol 6 Part C §1.
    const LTK: [u8; 16] = [
        0x4c, 0x68, 0x38, 0x41, 0x39, 0xf5, 0x74, 0xd8, 0x36, 0xbc, 0xf3, 0x4e, 0x9d, 0xfb, 0x01,
        0xbf,
    ];
    const ENC_REQ: &str =
        "03 17 03 90 78 56 34 12 ef cd ab 74 24 13 02 f1 e0 df ce bd ac 24 ab dc ba";
    const ENC_RSP: &str = "0b 0d 04 79 68 57 46 35 24 13 02 be ba af de";
    const START_ENC_REQ: &str = "07 01 05";
    const START_ENC_RSP1: &str = "0f 05 9f cd a7 f4 48";
    const START_ENC_RSP2: &str = "07 05 a3 4c 13 a4 15";
    const DATA1: &str = "0e 1f 7a 70 d6 64 15 22 6d f2 6b 17 83 9a 06 04 05 59 6b d6 56 4f 79 6b 5b \
                         9c e6 ff 32 f7 5a 6d 33";
    const DATA1_CLEAR: &str = "0e 1b 17 00 63 64 65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 31 32 33 \
                               34 35 36 37 38 39 30";
    const DATA2: &str = "06 1f f3 88 81 e7 bd 94 c9 c3 69 b9 a6 68 46 dd 47 86 aa 8c 39 ce 54 0d 0d \
                         ae 3a dc df 89 b9 60 88";
    const DATA2_CLEAR: &str = "06 1b 17 00 37 36 35 34 33 32 31 30 41 42 43 44 45 46 47 48 49 4a \
                               4b 4c 4d 4e 4f 50 51";
    const C: Direction = Direction::CentralToPeripheral;
    const P: Direction = Direction::PeripheralToCentral;

    /// Feed `pdu` from `sender`, returning the result and the PDU after.
    fn feed(
        e: &mut Encryption,
        crypto: &mut SoftCrypto,
        sender: Direction,
        pdu: &str,
    ) -> (Crypt, Direction, Vec<u8>) {
        let mut pdu = hex(pdu);
        let (crypt, from) = e.on_packet(crypto, sender, &mut pdu);
        let len = 2 + usize::from(pdu[1]);
        pdu.truncate(len);
        (crypt, from, pdu)
    }

    fn started(crypto: &mut SoftCrypto) -> Encryption {
        let mut e = Encryption::with_ltk(LTK);
        for (sender, pdu) in [(C, ENC_REQ), (P, ENC_RSP), (P, START_ENC_REQ)] {
            assert_eq!(feed(&mut e, crypto, sender, pdu).0, Crypt::Plain);
        }
        e
    }

    #[test]
    fn the_session_key_matches_the_sample_data() {
        let skd_c = [0x13, 0x02, 0xf1, 0xe0, 0xdf, 0xce, 0xbd, 0xac];
        let skd_p = [0x79, 0x68, 0x57, 0x46, 0x35, 0x24, 0x13, 0x02];
        assert_eq!(
            session_key(&mut SoftCrypto::default(), &LTK, &skd_c, &skd_p).to_vec(),
            hex("99 ad 1b 52 26 a3 7e 3e 05 8e 3b 8e 27 c2 c6 66")
        );
    }

    #[test]
    fn the_sample_connection_decrypts() {
        let mut crypto = SoftCrypto::default();
        let mut e = started(&mut crypto);
        let expect = [
            (C, START_ENC_RSP1, "0f 01 06"),
            (P, START_ENC_RSP2, "07 01 06"),
            (C, DATA1, DATA1_CLEAR),
            (P, DATA2, DATA2_CLEAR),
        ];
        for (sender, pdu, clear) in expect {
            assert_eq!(
                feed(&mut e, &mut crypto, sender, pdu),
                (Crypt::Decrypted, sender, hex(clear))
            );
        }
        // An empty PDU stays plain.
        assert_eq!(feed(&mut e, &mut crypto, C, "01 00").0, Crypt::Plain);
    }

    #[test]
    fn a_retransmission_reuses_its_counter() {
        let mut crypto = SoftCrypto::default();
        let mut e = started(&mut crypto);
        feed(&mut e, &mut crypto, P, START_ENC_RSP2);
        let calls = crypto.ccm_calls;
        // The sample's SN does not toggle; it is not authenticated.
        let data2 = DATA2.replacen("06", "0e", 1);
        let clear = DATA2_CLEAR.replacen("06", "0e", 1);
        for _ in 0..2 {
            assert_eq!(feed(&mut e, &mut crypto, P, &data2).2, hex(&clear));
        }
        // One try each: counter 1, then 1 again for the same SN.
        assert_eq!(crypto.ccm_calls - calls, 2);
    }

    #[test]
    fn missed_pdus_and_unknown_senders_are_found() {
        let mut crypto = SoftCrypto::default();
        let mut e = started(&mut crypto);
        // START_ENC_RSP1 and both of the peripheral's were missed.
        assert_eq!(
            feed(&mut e, &mut crypto, C, DATA1),
            (Crypt::Decrypted, C, hex(DATA1_CLEAR))
        );
        assert_eq!(
            feed(&mut e, &mut crypto, Direction::Unknown, DATA2),
            (Crypt::Decrypted, P, hex(DATA2_CLEAR))
        );
    }

    #[test]
    fn without_the_ltk_encrypted_pdus_stay_so() {
        let mut crypto = SoftCrypto::default();
        let mut e = Encryption::default();
        for (sender, pdu) in [(C, ENC_REQ), (P, ENC_RSP), (P, START_ENC_REQ)] {
            feed(&mut e, &mut crypto, sender, pdu);
        }
        assert_eq!(
            feed(&mut e, &mut crypto, C, DATA1),
            (Crypt::Encrypted, C, hex(DATA1))
        );
        assert_eq!(crypto.ccm_calls, 0);
    }

    /// An LL Control PDU with `payload`.
    fn control(payload: &[u8]) -> Vec<u8> {
        let mut pdu = std::vec![0x03, payload.len() as u8];
        pdu.extend_from_slice(payload);
        pdu
    }

    fn read(e: &mut Encryption, pdu: &[u8]) -> bool {
        e.on_pdu(&DataPdu::parse(pdu).unwrap())
    }

    #[test]
    fn a_rejected_encryption_leaves_the_connection_plain() {
        let mut e = Encryption::default();
        assert!(read(&mut e, &hex(ENC_REQ)));
        assert!(e.active());
        // An SMP Security Request queued before the procedure.
        assert!(read(&mut e, &hex("06 06 02 00 06 00 0b 0d")));
        assert!(read(&mut e, &[0x01, 0]));
        assert!(read(&mut e, &control(&[0x11, 0x03, 0x06])));
        assert!(!e.active());
        assert!(read(&mut e, &control(&[0x02, 0x13])));
    }

    #[test]
    fn a_missed_start_enc_req_is_noticed() {
        let mut e = Encryption::default();
        for pdu in [ENC_REQ, ENC_RSP] {
            assert!(read(&mut e, &hex(pdu)));
        }
        // Too short to be encrypted: LL_TERMINATE_IND.
        assert!(read(&mut e, &control(&[0x02, 0x13])));
        assert!(!read(&mut e, &hex(START_ENC_RSP1)));
        assert!(!read(&mut e, &hex(DATA2)));
    }
}
