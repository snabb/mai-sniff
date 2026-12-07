// SPDX-License-Identifier: MIT OR Apache-2.0

//! Advertising physical channel PDUs (Vol 6 Part B §2.3) and advertising
//! data (Vol 3 Part C §11).

use core::fmt;

/// Advertising physical channel PDU type, the header's low 4 bits.
///
/// Values shared between primary and secondary channel PDUs are named after
/// the primary channel one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvPduType {
    /// `ADV_IND`: connectable, scannable, undirected.
    AdvInd,
    /// `ADV_DIRECT_IND`: connectable, directed.
    AdvDirectInd,
    /// `ADV_NONCONN_IND`: non-connectable, non-scannable.
    AdvNonconnInd,
    /// `SCAN_REQ`, or `AUX_SCAN_REQ` on a secondary channel.
    ScanReq,
    /// `SCAN_RSP`.
    ScanRsp,
    /// `CONNECT_IND`, or `AUX_CONNECT_REQ` on a secondary channel.
    ConnectInd,
    /// `ADV_SCAN_IND`: scannable, undirected.
    AdvScanInd,
    /// `ADV_EXT_IND`, or `AUX_ADV_IND`, `AUX_SCAN_RSP`, `AUX_SYNC_IND`,
    /// `AUX_CHAIN_IND` on a secondary channel.
    AdvExtInd,
    /// `AUX_CONNECT_RSP`.
    AuxConnectRsp,
    /// A reserved value.
    Reserved(u8),
}

impl AdvPduType {
    /// Decode the header's PDU type field.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x0f {
            0 => Self::AdvInd,
            1 => Self::AdvDirectInd,
            2 => Self::AdvNonconnInd,
            3 => Self::ScanReq,
            4 => Self::ScanRsp,
            5 => Self::ConnectInd,
            6 => Self::AdvScanInd,
            7 => Self::AdvExtInd,
            8 => Self::AuxConnectRsp,
            other => Self::Reserved(other),
        }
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
            Self::AuxConnectRsp => "AUX_CONNECT_RSP",
            Self::Reserved(_) => "reserved",
        }
    }
}

/// A device address with its public/random flag.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address {
    /// As transmitted: least significant octet first.
    pub bytes: [u8; 6],
    /// TxAdd/RxAdd: a random rather than public address.
    pub random: bool,
}

impl Address {
    fn read(bytes: &[u8], random: bool) -> Option<Self> {
        Some(Self {
            bytes: bytes.get(..6)?.try_into().ok()?,
            random,
        })
    }
}

impl fmt::Display for Address {
    /// Most significant octet first, as addresses are usually written.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.bytes;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[5], b[4], b[3], b[2], b[1], b[0]
        )
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{self} ({})",
            if self.random { "random" } else { "public" }
        )
    }
}

/// An advertising physical channel PDU (§2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvPdu<'a> {
    /// PDU type.
    pub pdu_type: AdvPduType,
    /// ChSel: the sender supports channel selection algorithm #2.
    pub ch_sel: bool,
    /// TxAdd: the first address in the payload is random.
    pub tx_add: bool,
    /// RxAdd: the second address in the payload is random.
    pub rx_add: bool,
    /// Payload, as long as the header's length field says (or what was
    /// captured, if shorter).
    pub payload: &'a [u8],
}

impl<'a> AdvPdu<'a> {
    /// Parse a PDU: 2-byte header, then payload. Bytes past the header's
    /// length (such as a trailing CRC) are ignored.
    pub fn parse(pdu: &'a [u8]) -> Option<Self> {
        let [h0, len, rest @ ..] = pdu else {
            return None;
        };
        Some(Self {
            pdu_type: AdvPduType::from_bits(*h0),
            ch_sel: h0 & 0x20 != 0,
            tx_add: h0 & 0x40 != 0,
            rx_add: h0 & 0x80 != 0,
            payload: &rest[..usize::from(*len).min(rest.len())],
        })
    }

    /// The advertiser's address, wherever this PDU type carries it.
    pub fn adv_address(&self) -> Option<Address> {
        match self.pdu_type {
            AdvPduType::AdvInd
            | AdvPduType::AdvDirectInd
            | AdvPduType::AdvNonconnInd
            | AdvPduType::ScanRsp
            | AdvPduType::AdvScanInd => Address::read(self.payload, self.tx_add),
            // ScanA or InitA first, then AdvA.
            AdvPduType::ScanReq | AdvPduType::ConnectInd => {
                Address::read(self.payload.get(6..)?, self.rx_add)
            }
            AdvPduType::AdvExtInd | AdvPduType::AuxConnectRsp => self.extended()?.header.adv_a,
            AdvPduType::Reserved(_) => None,
        }
    }

    /// The scanner's or initiator's address (`ScanA`, `InitA`), or the target
    /// of a directed advertisement (`TargetA`).
    pub fn peer_address(&self) -> Option<Address> {
        match self.pdu_type {
            AdvPduType::ScanReq | AdvPduType::ConnectInd => {
                Address::read(self.payload, self.tx_add)
            }
            AdvPduType::AdvDirectInd => Address::read(self.payload.get(6..)?, self.rx_add),
            AdvPduType::AdvExtInd | AdvPduType::AuxConnectRsp => self.extended()?.header.target_a,
            _ => None,
        }
    }

    /// Advertising data.
    pub fn adv_data(&self) -> Option<AdStructures<'a>> {
        let data = match self.pdu_type {
            AdvPduType::AdvInd
            | AdvPduType::AdvNonconnInd
            | AdvPduType::ScanRsp
            | AdvPduType::AdvScanInd => self.payload.get(6..)?,
            AdvPduType::AdvExtInd => self.extended()?.adv_data,
            _ => return None,
        };
        Some(AdStructures { data })
    }

    /// The common extended advertising payload of an `ADV_EXT_IND` family
    /// PDU or an `AUX_CONNECT_RSP`.
    pub fn extended(&self) -> Option<ExtendedPayload<'a>> {
        if !matches!(
            self.pdu_type,
            AdvPduType::AdvExtInd | AdvPduType::AuxConnectRsp
        ) {
            return None;
        }
        ExtendedPayload::parse(self.payload, self.tx_add, self.rx_add)
    }
}

/// Common extended advertising payload (§2.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedPayload<'a> {
    /// AdvMode: bit 0 connectable, bit 1 scannable.
    pub adv_mode: u8,
    /// Extended header fields.
    pub header: ExtendedHeader,
    /// Advertising data after the extended header.
    pub adv_data: &'a [u8],
}

/// Extended header fields this crate decodes (§2.3.4.1). TxAdd and RxAdd of
/// the enclosing PDU say whether the addresses are random.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtendedHeader {
    /// AdvA.
    pub adv_a: Option<Address>,
    /// TargetA.
    pub target_a: Option<Address>,
    /// ADI: advertising set ID (high 4 bits) and data ID (low 12 bits).
    pub adi: Option<u16>,
    /// AuxPtr.
    pub aux_ptr: Option<AuxPtr>,
    /// TxPower in dBm.
    pub tx_power: Option<i8>,
}

impl<'a> ExtendedPayload<'a> {
    /// Parse `payload`; `tx_add` and `rx_add` come from the enclosing PDU.
    pub fn parse(payload: &'a [u8], tx_add: bool, rx_add: bool) -> Option<Self> {
        let (&first, rest) = payload.split_first()?;
        let header_len = usize::from(first & 0x3f);
        let header_bytes = rest.get(..header_len)?;
        let adv_data = &rest[header_len..];
        let mut header = ExtendedHeader::default();
        if let Some((&flags, mut fields)) = header_bytes.split_first() {
            let mut take = |n: usize| -> Option<&'a [u8]> {
                let (field, tail) = fields.split_at_checked(n)?;
                fields = tail;
                Some(field)
            };
            if flags & 0x01 != 0 {
                header.adv_a = Address::read(take(6)?, tx_add);
            }
            if flags & 0x02 != 0 {
                header.target_a = Address::read(take(6)?, rx_add);
            }
            if flags & 0x04 != 0 {
                take(1)?; // CTEInfo
            }
            if flags & 0x08 != 0 {
                let adi = take(2)?;
                header.adi = Some(u16::from_le_bytes([adi[0], adi[1]]));
            }
            if flags & 0x10 != 0 {
                header.aux_ptr = AuxPtr::parse(take(3)?);
            }
            if flags & 0x20 != 0 {
                take(18)?; // SyncInfo
            }
            if flags & 0x40 != 0 {
                header.tx_power = Some(take(1)?[0] as i8);
            }
        }
        Some(Self {
            adv_mode: first >> 6,
            header,
            adv_data,
        })
    }
}

/// Where the next PDU of an extended advertisement is (§2.3.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuxPtr {
    /// Link Layer channel index of the auxiliary packet.
    pub channel: u8,
    /// Clock accuracy: `true` for 0–50 ppm, `false` for 51–500 ppm.
    pub ca_50ppm: bool,
    /// Start of the auxiliary packet after the start of this one, in µs.
    pub offset_us: u32,
    /// Unit of [`AuxPtr::offset_us`], 30 or 300 µs; the packet may start up
    /// to one unit late.
    pub offset_unit_us: u32,
    /// PHY of the auxiliary packet.
    pub phy: AuxPhy,
}

/// The PHY in an [`AuxPtr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuxPhy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded.
    LeCoded,
    /// A reserved value.
    Reserved(u8),
}

impl AuxPtr {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let [b0, b1, b2] = *bytes else {
            return None;
        };
        let rest = u16::from_le_bytes([b1, b2]);
        let unit_us = if b0 & 0x80 != 0 { 300 } else { 30 };
        Some(Self {
            channel: b0 & 0x3f,
            ca_50ppm: b0 & 0x40 != 0,
            offset_us: u32::from(rest & 0x1fff) * unit_us,
            offset_unit_us: unit_us,
            phy: match rest >> 13 {
                0 => AuxPhy::Le1M,
                1 => AuxPhy::Le2M,
                2 => AuxPhy::LeCoded,
                other => AuxPhy::Reserved(other as u8),
            },
        })
    }
}

/// When to listen for the packet an [`AuxPtr`] points to, in µs after the
/// start of the packet that carried it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuxWindow {
    /// The receiver must be listening from here on.
    pub start_us: u32,
    /// The receiver may give up here if it has not synced.
    pub end_us: u32,
}

/// Assumed accuracy of the sniffer's own clock.
const OWN_CLOCK_PPM: u32 = 50;
/// For timestamp rounding on both sides.
const GUARD_US: u32 = 30;
/// A receiver notices sync some time after the access address ends, and a
/// window ending before then loses the packet: on a CC2652P, ending 50 µs
/// after nominal sync lost every AUX_ADV_IND of an advertiser 10 µs late,
/// 80 µs caught all.
const SYNC_SLACK_US: u32 = 100;
/// Some advertisers start early, against the specification: an Intel
/// laptop controller sent 40% of its auxiliary packets 304 µs before a
/// 17.49 ms offset.
const EARLY_US: u32 = 500;

impl AuxPtr {
    /// The listening window for the auxiliary packet (§2.3.4.5): it starts
    /// between the offset and one offset unit later, give or take both
    /// clocks' drift over the offset, or a little early. `None` for a
    /// reserved PHY.
    pub fn window(&self) -> Option<AuxWindow> {
        // Preamble and access address: the receiver must still be
        // searching when they end.
        let sync_us = match self.phy {
            AuxPhy::Le1M => 8 + 32,
            AuxPhy::Le2M => 8 + 16,
            AuxPhy::LeCoded => 80 + 256,
            AuxPhy::Reserved(_) => return None,
        };
        let ppm = if self.ca_50ppm { 50 } else { 500 } + OWN_CLOCK_PPM;
        let drift = (u64::from(self.offset_us) * u64::from(ppm)).div_ceil(1_000_000) as u32;
        Some(AuxWindow {
            start_us: self.offset_us.saturating_sub(drift + EARLY_US),
            end_us: self.offset_us
                + self.offset_unit_us
                + drift
                + GUARD_US
                + sync_us
                + SYNC_SLACK_US,
        })
    }
}

/// Iterator over advertising data structures (Vol 3 Part C §11):
/// `(AD type, data)` pairs. Stops at a zero length or a structure that
/// runs past the end.
#[derive(Debug, Clone)]
pub struct AdStructures<'a> {
    data: &'a [u8],
}

impl<'a> AdStructures<'a> {
    /// Iterate over `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// The local name, complete (0x09) preferred over shortened (0x08).
    pub fn local_name(&self) -> Option<&'a [u8]> {
        let mut short = None;
        for (ad_type, data) in self.clone() {
            match ad_type {
                ad_type::COMPLETE_LOCAL_NAME => return Some(data),
                ad_type::SHORTENED_LOCAL_NAME => short = Some(data),
                _ => {}
            }
        }
        short
    }

    /// The company identifier of the first manufacturer specific data.
    pub fn company_id(&self) -> Option<u16> {
        self.clone()
            .find(|&(t, d)| t == ad_type::MANUFACTURER_SPECIFIC_DATA && d.len() >= 2)
            .map(|(_, d)| u16::from_le_bytes([d[0], d[1]]))
    }
}

impl<'a> Iterator for AdStructures<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (&len, rest) = self.data.split_first()?;
        let len = usize::from(len);
        if len == 0 || len > rest.len() {
            self.data = &[];
            return None;
        }
        let (structure, tail) = rest.split_at(len);
        self.data = tail;
        Some((structure[0], &structure[1..]))
    }
}

/// AD type values (Bluetooth Assigned Numbers §2.3).
pub mod ad_type {
    /// Flags.
    pub const FLAGS: u8 = 0x01;
    /// Shortened Local Name.
    pub const SHORTENED_LOCAL_NAME: u8 = 0x08;
    /// Complete Local Name.
    pub const COMPLETE_LOCAL_NAME: u8 = 0x09;
    /// Manufacturer Specific Data.
    pub const MANUFACTURER_SPECIFIC_DATA: u8 = 0xff;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADV_IND from a random address with flags and a complete local name.
    const ADV_IND: [u8; 2 + 6 + 3 + 6] = [
        0x40, 15, // ADV_IND, TxAdd = random, length 15
        0x11, 0x22, 0x33, 0x44, 0x55, 0xc6, // AdvA, LSB first
        0x02, 0x01, 0x06, // Flags
        0x05, 0x09, b'm', b'a', b'i', b'!', // Complete Local Name
    ];

    #[test]
    fn adv_ind_fields() {
        let pdu = AdvPdu::parse(&ADV_IND).unwrap();
        assert_eq!(pdu.pdu_type, AdvPduType::AdvInd);
        assert!(pdu.tx_add);
        let adv_a = pdu.adv_address().unwrap();
        assert_eq!(std::format!("{adv_a}"), "c6:55:44:33:22:11");
        assert!(adv_a.random);
        let ad = pdu.adv_data().unwrap();
        assert_eq!(ad.local_name(), Some(&b"mai!"[..]));
        assert_eq!(
            ad.collect::<std::vec::Vec<_>>(),
            [(0x01, &[0x06][..]), (0x09, &b"mai!"[..])]
        );
    }

    #[test]
    fn trailing_crc_is_not_payload() {
        let mut with_crc = ADV_IND.to_vec();
        with_crc.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        let pdu = AdvPdu::parse(&with_crc).unwrap();
        assert_eq!(pdu.payload.len(), 15);
    }

    #[test]
    fn scan_req_addresses() {
        let pdu = [
            0xc3, 12, // SCAN_REQ, TxAdd and RxAdd random
            1, 2, 3, 4, 5, 6, // ScanA
            7, 8, 9, 10, 11, 12, // AdvA
        ];
        let pdu = AdvPdu::parse(&pdu).unwrap();
        assert_eq!(pdu.pdu_type, AdvPduType::ScanReq);
        assert_eq!(pdu.adv_address().unwrap().bytes, [7, 8, 9, 10, 11, 12]);
        assert_eq!(pdu.peer_address().unwrap().bytes, [1, 2, 3, 4, 5, 6]);
        assert!(pdu.adv_data().is_none());
    }

    #[test]
    fn adv_ext_ind_with_adi_and_aux_ptr() {
        let pdu = [
            0x07, 7,    // ADV_EXT_IND, length 7
            6,    // extended header length 6, AdvMode 0
            0x18, // flags: ADI, AuxPtr
            0x34, 0x12, // ADI
            0x05, 0x0a, 0x20, // AuxPtr: ch 5, CA 0, 30 µs units, offset 10, PHY 2M
        ];
        let pdu = AdvPdu::parse(&pdu).unwrap();
        let ext = pdu.extended().unwrap();
        assert_eq!(ext.adv_mode, 0);
        assert_eq!(ext.header.adi, Some(0x1234));
        let aux = ext.header.aux_ptr.unwrap();
        assert_eq!(aux.channel, 5);
        assert!(ext.header.adv_a.is_none());
        assert_eq!(aux.offset_us, 300);
        assert_eq!(aux.offset_unit_us, 30);
        assert_eq!(aux.phy, AuxPhy::Le2M);
        assert!(ext.adv_data.is_empty());
    }

    #[test]
    fn aux_connect_rsp_carries_adva_and_targeta() {
        // Extended header length 13, AdvA and TargetA present; AdvA public,
        // TargetA random.
        let pdu = [
            0x88, 14, 13, 0x03, 0x1f, 0xcc, 0xab, 0x3f, 0x7c, 0x3c, 0xf2, 0x06, 0xfa, 0xd9, 0x6f,
            0x10,
        ];
        let adv = AdvPdu::parse(&pdu).unwrap();
        assert_eq!(adv.pdu_type, AdvPduType::AuxConnectRsp);
        let a = adv.adv_address().unwrap();
        assert_eq!(a.bytes, [0x1f, 0xcc, 0xab, 0x3f, 0x7c, 0x3c]);
        assert!(!a.random);
        let t = adv.peer_address().unwrap();
        assert_eq!(t.bytes, [0xf2, 0x06, 0xfa, 0xd9, 0x6f, 0x10]);
        assert!(t.random);
    }

    #[test]
    fn aux_window_covers_the_unit_and_drift() {
        // 300 µs units, offset 100 units, CA 51–500 ppm, LE 1M.
        let aux = AuxPtr::parse(&[0x85, 100, 0x00]).unwrap();
        assert_eq!((aux.offset_us, aux.offset_unit_us), (30_000, 300));
        // Drift 30 ms × 550 ppm = 16.5 µs, rounded up.
        let w = aux.window().unwrap();
        assert_eq!(w.start_us, 30_000 - 17 - 500);
        assert_eq!(w.end_us, 30_000 + 300 + 17 + 30 + 40 + 100);
    }

    #[test]
    fn aux_window_waits_longer_for_coded_sync() {
        // 30 µs units, offset 20 units, CA 0–50 ppm, LE Coded.
        let aux = AuxPtr::parse(&[0x45, 20, 0x40]).unwrap();
        assert_eq!(aux.phy, AuxPhy::LeCoded);
        let w = aux.window().unwrap();
        assert_eq!(w.start_us, 600 - 1 - 500);
        assert_eq!(w.end_us, 600 + 30 + 1 + 30 + 336 + 100);
    }

    #[test]
    fn reserved_aux_phy_has_no_window() {
        let aux = AuxPtr::parse(&[0x05, 20, 0x60]).unwrap();
        assert!(aux.window().is_none());
    }

    #[test]
    fn truncated_ad_structure_stops_iteration() {
        let mut ad = AdStructures::new(&[0x02, 0x01, 0x06, 0x09, 0x09, b'x']);
        assert_eq!(ad.next(), Some((0x01, &[0x06][..])));
        assert_eq!(ad.next(), None);
    }

    #[test]
    fn short_pdus_do_not_panic() {
        for len in 0..ADV_IND.len() {
            if let Some(pdu) = AdvPdu::parse(&ADV_IND[..len]) {
                let _ = pdu.adv_address();
                let _ = pdu.adv_data().map(|ad| ad.count());
                let _ = pdu.extended();
            }
        }
    }
}
