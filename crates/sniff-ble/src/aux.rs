// SPDX-License-Identifier: MIT OR Apache-2.0

//! Telling apart the secondary channel PDUs that share the ADV_EXT_IND PDU
//! type (§2.3.1): the header does not say which one a PDU is.

use crate::{AdvPdu, AdvPduType, Phy, air_time_ns};

/// A secondary advertising channel PDU of the ADV_EXT_IND PDU type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuxPduType {
    /// AUX_ADV_IND.
    AuxAdvInd,
    /// AUX_CHAIN_IND.
    AuxChainInd,
    /// AUX_SCAN_RSP.
    AuxScanRsp,
}

/// An AuxPtr from a secondary channel PDU, which leads to an AUX_CHAIN_IND.
#[derive(Debug, Clone, Copy)]
struct Chain {
    channel: u8,
    adi: Option<u16>,
    start_ns: u64,
    end_ns: u64,
}

/// Classifies secondary channel PDUs by what came before them: an
/// AUX_SCAN_RSP answers an AUX_SCAN_REQ, and an AUX_CHAIN_IND is where a
/// secondary channel PDU's AuxPtr leads. Anything else is an AUX_ADV_IND.
/// AUX_SYNC_IND is not recognised.
///
/// Feed it every advertising packet with a good CRC, in order.
#[derive(Debug, Clone, Default)]
pub struct AuxTypes {
    /// Channel, AdvA and end of the last AUX_SCAN_REQ.
    scan_req: Option<(u8, [u8; 6], u64)>,
    /// Several advertisers' chains may interleave.
    chains: [Option<Chain>; 4],
}

/// The reply starts T_IFS after the request; and some, for timestamps.
const REPLY_WITHIN_NS: u64 = 150_000 + 100_000;

impl AuxTypes {
    /// Account for `adv`, received on `channel` from `t_ns` on, returning
    /// its type if it is a secondary channel PDU of the ADV_EXT_IND type.
    /// `coded_s8` matters for LE Coded only.
    pub fn on_packet(
        &mut self,
        adv: &AdvPdu<'_>,
        channel: u8,
        phy: Phy,
        coded_s8: bool,
        t_ns: u64,
    ) -> Option<AuxPduType> {
        if channel > 36 {
            return None;
        }
        let end_ns = t_ns + air_time_ns(phy, coded_s8, 2 + adv.payload.len());
        if adv.pdu_type == AdvPduType::ScanReq {
            self.scan_req = adv.adv_address().map(|a| (channel, a.bytes, end_ns));
            return None;
        }
        let ext = adv.extended()?;
        if adv.pdu_type != AdvPduType::AdvExtInd {
            return None;
        }
        let adv_a = ext.header.adv_a.map(|a| a.bytes);
        let scan_req = self.scan_req.take();
        let kind = if let Some((c, a, req_end)) = scan_req
            && c == channel
            && Some(a) == adv_a
            && t_ns.saturating_sub(req_end) < REPLY_WITHIN_NS
        {
            AuxPduType::AuxScanRsp
        } else if adv_a.is_none()
            && let Some(slot) = self.chains.iter_mut().find(|c| {
                c.is_some_and(|c| {
                    c.channel == channel
                        && c.adi == ext.header.adi
                        && (c.start_ns..=c.end_ns).contains(&t_ns)
                })
            })
        {
            *slot = None;
            AuxPduType::AuxChainInd
        } else {
            AuxPduType::AuxAdvInd
        };
        if let Some(aux) = ext.header.aux_ptr
            && let Some(window) = aux.window()
        {
            let chain = Chain {
                channel: aux.channel,
                adi: ext.header.adi,
                start_ns: t_ns + u64::from(window.start_us) * 1000,
                end_ns: t_ns + u64::from(window.end_us) * 1000,
            };
            // Replace the one that ends first, likely over.
            let slot = self
                .chains
                .iter_mut()
                .min_by_key(|c| c.map_or(0, |c| c.end_ns))
                .expect("non-empty");
            *slot = Some(chain);
        }
        Some(kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const ADV_A: [u8; 6] = [1, 2, 3, 4, 5, 6];

    /// An ADV_EXT_IND-type PDU with AdvA if `adv_a`, ADI 0x1001 and an
    /// AuxPtr to `aux` (channel, 300 µs units of offset) if given.
    fn ext(adv_a: bool, aux: Option<(u8, u16)>) -> Vec<u8> {
        let mut flags = 0x08; // ADI
        let mut fields = Vec::new();
        if adv_a {
            flags |= 0x01;
            fields.extend_from_slice(&ADV_A);
        }
        fields.extend_from_slice(&0x1001u16.to_le_bytes());
        if let Some((channel, offset)) = aux {
            flags |= 0x10;
            fields.push(channel | 0x80);
            fields.push(offset as u8);
            fields.push((offset >> 8) as u8 & 0x1f);
        }
        let mut payload = std::vec![(fields.len() + 1) as u8, flags];
        payload.extend_from_slice(&fields);
        let mut pdu = std::vec![0x07, payload.len() as u8];
        pdu.extend_from_slice(&payload);
        pdu
    }

    fn scan_req() -> Vec<u8> {
        let mut pdu = std::vec![0x03, 12];
        pdu.extend_from_slice(&[9; 6]);
        pdu.extend_from_slice(&ADV_A);
        pdu
    }

    fn feed(types: &mut AuxTypes, pdu: &[u8], channel: u8, t_ns: u64) -> Option<AuxPduType> {
        types.on_packet(
            &AdvPdu::parse(pdu).unwrap(),
            channel,
            Phy::Le1M,
            false,
            t_ns,
        )
    }

    #[test]
    fn a_reply_to_a_scan_request_is_a_scan_response() {
        let mut types = AuxTypes::default();
        assert_eq!(
            feed(&mut types, &ext(true, None), 5, 0),
            Some(AuxPduType::AuxAdvInd)
        );
        let req = scan_req();
        assert_eq!(feed(&mut types, &req, 5, 400_000), None);
        // The request is 14 octets: 160 µs.
        let rsp_at = 400_000 + 160_000 + 150_000;
        assert_eq!(
            feed(&mut types, &ext(true, None), 5, rsp_at),
            Some(AuxPduType::AuxScanRsp)
        );
        // Not on another channel.
        feed(&mut types, &req, 5, 1_000_000);
        assert_eq!(
            feed(&mut types, &ext(true, None), 6, 1_310_000),
            Some(AuxPduType::AuxAdvInd)
        );
    }

    #[test]
    fn where_a_secondary_aux_ptr_leads_is_a_chain() {
        let mut types = AuxTypes::default();
        // Primary channel: leads to an AUX_ADV_IND, not a chain.
        assert_eq!(feed(&mut types, &ext(false, Some((9, 10))), 37, 0), None);
        // 10 × 300 µs on.
        let first = ext(true, Some((20, 2)));
        assert_eq!(
            feed(&mut types, &first, 9, 3_000_000),
            Some(AuxPduType::AuxAdvInd)
        );
        // 2 × 300 µs on.
        let chain = ext(false, None);
        assert_eq!(
            feed(&mut types, &chain, 20, 3_600_000),
            Some(AuxPduType::AuxChainInd)
        );
        // Nothing points there any more.
        assert_eq!(
            feed(&mut types, &chain, 20, 3_610_000),
            Some(AuxPduType::AuxAdvInd)
        );
    }
}
