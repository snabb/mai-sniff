// SPDX-License-Identifier: MIT OR Apache-2.0

//! Choosing which advertising channel packets to keep.

use crate::{AdvPdu, AdvPduType, Aes128, AuxPduType, AuxTypes, Identity, IdentityMatch, Phy};

/// An advertising channel PDU type, primary and secondary channel ones told
/// apart. `AUX_SYNC_IND` counts as `AUX_ADV_IND`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum AdvKind {
    AdvInd,
    AdvDirectInd,
    AdvNonconnInd,
    ScanReq,
    ScanRsp,
    ConnectInd,
    AdvScanInd,
    AdvExtInd,
    AuxAdvInd,
    AuxChainInd,
    AuxScanRsp,
    AuxScanReq,
    AuxConnectReq,
    AuxConnectRsp,
}

impl AdvKind {
    /// Every kind, in [`AdvKind::bit`] order.
    pub const ALL: [Self; 14] = [
        Self::AdvInd,
        Self::AdvDirectInd,
        Self::AdvNonconnInd,
        Self::ScanReq,
        Self::ScanRsp,
        Self::ConnectInd,
        Self::AdvScanInd,
        Self::AdvExtInd,
        Self::AuxAdvInd,
        Self::AuxChainInd,
        Self::AuxScanRsp,
        Self::AuxScanReq,
        Self::AuxConnectReq,
        Self::AuxConnectRsp,
    ];

    /// The kind of `adv`, received on `channel`; `aux` as [`AuxTypes`] tells
    /// it for a secondary channel PDU of the `ADV_EXT_IND` type.
    pub fn of(adv: &AdvPdu<'_>, channel: u8, aux: Option<AuxPduType>) -> Option<Self> {
        let secondary = channel <= 36;
        Some(match adv.pdu_type {
            AdvPduType::AdvInd => Self::AdvInd,
            AdvPduType::AdvDirectInd => Self::AdvDirectInd,
            AdvPduType::AdvNonconnInd => Self::AdvNonconnInd,
            AdvPduType::ScanReq if secondary => Self::AuxScanReq,
            AdvPduType::ScanReq => Self::ScanReq,
            AdvPduType::ScanRsp => Self::ScanRsp,
            AdvPduType::ConnectInd if secondary => Self::AuxConnectReq,
            AdvPduType::ConnectInd => Self::ConnectInd,
            AdvPduType::AdvScanInd => Self::AdvScanInd,
            AdvPduType::AdvExtInd if secondary => match aux {
                Some(AuxPduType::AuxChainInd) => Self::AuxChainInd,
                Some(AuxPduType::AuxScanRsp) => Self::AuxScanRsp,
                _ => Self::AuxAdvInd,
            },
            AdvPduType::AdvExtInd => Self::AdvExtInd,
            AdvPduType::AuxConnectRsp => Self::AuxConnectRsp,
            AdvPduType::Reserved(_) => return None,
        })
    }

    /// This kind's bit in a set of kinds.
    pub const fn bit(self) -> u16 {
        1 << self as u16
    }

    /// The specification's name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdvInd => "ADV_IND",
            Self::AdvDirectInd => "ADV_DIRECT_IND",
            Self::AdvNonconnInd => "ADV_NONCONN_IND",
            Self::ScanReq => "SCAN_REQ",
            Self::ScanRsp => "SCAN_RSP",
            Self::ConnectInd => "CONNECT_IND",
            Self::AdvScanInd => "ADV_SCAN_IND",
            Self::AdvExtInd => "ADV_EXT_IND",
            Self::AuxAdvInd => "AUX_ADV_IND",
            Self::AuxChainInd => "AUX_CHAIN_IND",
            Self::AuxScanRsp => "AUX_SCAN_RSP",
            Self::AuxScanReq => "AUX_SCAN_REQ",
            Self::AuxConnectReq => "AUX_CONNECT_REQ",
            Self::AuxConnectRsp => "AUX_CONNECT_RSP",
        }
    }

    /// The kind named `name`, in any case.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|k| k.name().eq_ignore_ascii_case(name))
    }
}

/// The most identities an [`AdvFilter`] matches.
pub const MAX_IDENTITIES: usize = 8;

/// A received advertising channel packet, as [`AdvFilter::decide`] needs it.
#[derive(Debug, Clone, Copy)]
pub struct AdvPacket<'a> {
    /// PDU without the CRC.
    pub pdu: &'a [u8],
    /// Whether the CRC matched.
    pub crc_ok: bool,
    /// Link Layer channel index.
    pub channel: u8,
    /// PHY it arrived on.
    pub phy: Phy,
    /// LE Coded with S=8.
    pub coded_s8: bool,
    /// Start of the packet.
    pub t_ns: u64,
    /// Signal strength.
    pub rssi_dbm: i8,
}

/// What [`AdvFilter::decide`] made of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// Keep the packet.
    pub keep: bool,
    /// Its AuxPtr may lead to a kept packet.
    pub follow_aux: bool,
}

/// Keeps advertising channel packets by signal strength, PDU kind and the
/// addresses they carry.
pub struct AdvFilter {
    min_rssi_dbm: i8,
    kinds: u16,
    identities: [Option<IdentityMatch>; MAX_IDENTITIES],
    /// ADIs of the identities' recent extended advertising. ADV_EXT_IND and
    /// AUX_CHAIN_IND usually carry no address, only the ADI of their set.
    adis: [Option<u16>; 8],
    next_adi: usize,
    aux: AuxTypes,
}

impl AdvFilter {
    /// Every [`AdvKind`].
    pub const ALL_KINDS: u16 = (1 << AdvKind::ALL.len()) - 1;

    /// Keep packets at least `min_rssi_dbm` strong, of a kind in `kinds` (by
    /// [`AdvKind::bit`]), carrying one of `identities` in any address field
    /// (all packets if there are none). Identities past
    /// [`MAX_IDENTITIES`] are ignored.
    pub fn new(
        min_rssi_dbm: i8,
        kinds: u16,
        identities: impl IntoIterator<Item = Identity>,
    ) -> Self {
        let mut matches = [const { None }; MAX_IDENTITIES];
        for (slot, identity) in matches.iter_mut().zip(identities) {
            *slot = Some(IdentityMatch::new(identity));
        }
        Self {
            min_rssi_dbm,
            kinds,
            identities: matches,
            adis: [None; 8],
            next_adi: 0,
            aux: AuxTypes::default(),
        }
    }

    /// Whether `packet` passes. Feed every advertising channel packet in
    /// order: secondary channel PDU kinds and ADIs are learnt from those
    /// before. An extended advertising PDU without an address is kept by
    /// an ADI learnt from one with, so the first ADV_EXT_IND after a data
    /// change (new DID) is left out.
    pub fn decide(&mut self, aes: &mut impl Aes128, packet: &AdvPacket<'_>) -> Decision {
        let Some(adv) = AdvPdu::parse(packet.pdu) else {
            let unfiltered = self.identities[0].is_none() && self.kinds == Self::ALL_KINDS;
            return Decision {
                keep: unfiltered && packet.rssi_dbm >= self.min_rssi_dbm,
                follow_aux: false,
            };
        };
        let aux = if packet.crc_ok {
            self.aux.on_packet(
                &adv,
                packet.channel,
                packet.phy,
                packet.coded_s8,
                packet.t_ns,
            )
        } else {
            None
        };
        let (identified, addressed) = self.identify(aes, &adv, packet.crc_ok);
        let kind = AdvKind::of(&adv, packet.channel, aux);
        Decision {
            keep: identified
                && packet.rssi_dbm >= self.min_rssi_dbm
                && kind.is_some_and(|k| self.kinds & k.bit() != 0),
            follow_aux: identified || !addressed,
        }
    }

    /// Whether `adv` is one of the identities', and whether it carries an
    /// address at all.
    fn identify(&mut self, aes: &mut impl Aes128, adv: &AdvPdu<'_>, learn: bool) -> (bool, bool) {
        let addresses = [adv.adv_address(), adv.peer_address()];
        let addressed = addresses.iter().any(Option::is_some);
        if self.identities[0].is_none() {
            return (true, addressed);
        }
        let adi = adv.extended().and_then(|e| e.header.adi);
        let mut identified = false;
        for address in addresses.iter().flatten() {
            for m in self.identities.iter_mut().flatten() {
                identified |= m.matches(aes, address);
            }
        }
        if identified {
            if let Some(adi) = adi.filter(|&adi| learn && !self.adis.contains(&Some(adi))) {
                self.adis[self.next_adi] = Some(adi);
                self.next_adi = (self.next_adi + 1) % self.adis.len();
            }
        } else if !addressed {
            identified = adi.is_some_and(|adi| self.adis.contains(&Some(adi)));
        }
        (identified, addressed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Matching addresses only: no IRK, so no AES.
    struct NoAes;

    impl Aes128 for NoAes {
        fn encrypt(&mut self, _: &[u8; 16], _: &mut [u8; 16]) {
            unreachable!("no IRK given");
        }
    }

    const A: [u8; 6] = [1, 2, 3, 4, 5, 6];
    const B: [u8; 6] = [9, 8, 7, 6, 5, 4];

    fn packet(pdu: &[u8], channel: u8, rssi_dbm: i8) -> AdvPacket<'_> {
        AdvPacket {
            pdu,
            crc_ok: true,
            channel,
            phy: Phy::Le1M,
            coded_s8: false,
            t_ns: 0,
            rssi_dbm,
        }
    }

    fn legacy(pdu_type: u8, addresses: &[[u8; 6]]) -> Vec<u8> {
        let mut pdu = std::vec![pdu_type, 0];
        for a in addresses {
            pdu.extend_from_slice(a);
        }
        pdu[1] = (pdu.len() - 2) as u8;
        pdu
    }

    /// An ADV_EXT_IND family PDU with AdvA if given and an ADI.
    fn extended(adv_a: Option<[u8; 6]>, adi: u16) -> Vec<u8> {
        let mut flags = 0x08;
        let mut fields = Vec::new();
        if let Some(a) = adv_a {
            flags |= 0x01;
            fields.extend_from_slice(&a);
        }
        fields.extend_from_slice(&adi.to_le_bytes());
        let mut pdu = std::vec![0x07, 0, (1 + fields.len()) as u8, flags];
        pdu.extend_from_slice(&fields);
        pdu[1] = (pdu.len() - 2) as u8;
        pdu
    }

    fn keeps(filter: &mut AdvFilter, packet: &AdvPacket<'_>) -> bool {
        filter.decide(&mut NoAes, packet).keep
    }

    #[test]
    fn an_empty_filter_keeps_everything() {
        let mut f = AdvFilter::new(i8::MIN, AdvFilter::ALL_KINDS, []);
        assert!(keeps(&mut f, &packet(&legacy(0x00, &[A]), 37, -100)));
        assert!(keeps(&mut f, &packet(&[0x00], 37, -100)));
    }

    #[test]
    fn weak_packets_are_left_out() {
        let mut f = AdvFilter::new(-70, AdvFilter::ALL_KINDS, []);
        assert!(keeps(&mut f, &packet(&legacy(0x00, &[A]), 37, -70)));
        assert!(!keeps(&mut f, &packet(&legacy(0x00, &[A]), 37, -71)));
    }

    #[test]
    fn kinds_tell_primary_and_secondary_apart() {
        let mut f = AdvFilter::new(i8::MIN, AdvKind::ConnectInd.bit(), []);
        let mut request = legacy(0x05, &[B, A, [0; 6], [0; 6], [0; 6]]);
        request.extend_from_slice(&[0; 4]);
        request[1] += 4;
        assert!(keeps(&mut f, &packet(&request, 37, 0)));
        assert!(!keeps(&mut f, &packet(&request, 5, 0)), "AUX_CONNECT_REQ");
        assert!(!keeps(&mut f, &packet(&legacy(0x00, &[A]), 37, 0)));
    }

    #[test]
    fn any_address_field_matches() {
        let mut f = AdvFilter::new(i8::MIN, AdvFilter::ALL_KINDS, [Identity::Address(A)]);
        assert!(keeps(&mut f, &packet(&legacy(0x00, &[A]), 37, 0)));
        assert!(!keeps(&mut f, &packet(&legacy(0x00, &[B]), 37, 0)));
        // SCAN_REQ: ScanA, then AdvA.
        assert!(keeps(&mut f, &packet(&legacy(0x03, &[A, B]), 37, 0)));
        assert!(keeps(&mut f, &packet(&legacy(0x03, &[B, A]), 37, 0)));
    }

    #[test]
    fn addressless_extended_pdus_go_by_the_identity_s_adi() {
        let mut f = AdvFilter::new(i8::MIN, AdvFilter::ALL_KINDS, [Identity::Address(A)]);
        let mine = 0x1234;
        // Before the AUX_ADV_IND with AdvA, its ADI is unknown.
        let ext_ind = f.decide(&mut NoAes, &packet(&extended(None, mine), 37, 0));
        assert_eq!(
            ext_ind,
            Decision {
                keep: false,
                follow_aux: true
            }
        );
        assert!(keeps(&mut f, &packet(&extended(Some(A), mine), 5, 0)));
        assert!(keeps(&mut f, &packet(&extended(None, mine), 37, 0)));
        assert!(!keeps(&mut f, &packet(&extended(None, 0x1235), 37, 0)));
        // Another advertiser's: not even its AuxPtr is worth following.
        let other = f.decide(&mut NoAes, &packet(&extended(Some(B), mine), 37, 0));
        assert_eq!(
            other,
            Decision {
                keep: false,
                follow_aux: false
            }
        );
    }

    #[test]
    fn bad_crc_packets_teach_no_adi() {
        let mut f = AdvFilter::new(i8::MIN, AdvFilter::ALL_KINDS, [Identity::Address(A)]);
        let pdu = extended(Some(A), 0x1234);
        let bad = AdvPacket {
            crc_ok: false,
            ..packet(&pdu, 5, 0)
        };
        assert!(keeps(&mut f, &bad));
        assert!(!keeps(&mut f, &packet(&extended(None, 0x1234), 37, 0)));
    }

    #[test]
    fn kinds_round_trip_through_names_and_bits() {
        for (i, kind) in AdvKind::ALL.into_iter().enumerate() {
            assert_eq!(kind.bit(), 1 << i);
            assert_eq!(AdvKind::from_name(&kind.name().to_lowercase()), Some(kind));
        }
    }
}
