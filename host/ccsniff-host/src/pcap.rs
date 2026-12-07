// SPDX-License-Identifier: MIT OR Apache-2.0

//! pcapng output and the link-layer headers Wireshark expects.
//!
//! pcapng rather than pcap for nanosecond timestamps and a per-interface
//! description of the radio settings. Every block is flushed as written,
//! since this feeds live captures.

use std::io::{self, Write};

use ccsniff_ble::AuxPduType;
use ccsniff_proto::{BleCrypt, BleDirection, BlePacket, BleRx, BleRxPhy, Ieee802154Packet};

/// Link-layer type numbers (tcpdump registry).
pub mod linktype {
    /// `LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR`.
    pub const BLUETOOTH_LE_LL_WITH_PHDR: u16 = 256;
    /// `LINKTYPE_IEEE802_15_4_TAP`.
    pub const IEEE802_15_4_TAP: u16 = 283;
}

/// Largest BLE record: pseudo-header, access address, coding indicator,
/// 2-byte header, 255-byte payload, CRC.
pub const BLE_SNAPLEN: u32 = 10 + 4 + 1 + 2 + 255 + 3;
/// Largest 802.15.4 record: the TAP header [`wpan_tap`] writes and a
/// 127-byte PSDU.
pub const IEEE802154_SNAPLEN: u32 = TAP_HEADER_LEN as u32 + 127;

/// Streams pcapng blocks to a writer.
pub struct Writer<W: Write> {
    out: W,
    interfaces: u32,
}

impl<W: Write> Writer<W> {
    /// Start a capture by writing the section header.
    pub fn new(mut out: W) -> io::Result<Self> {
        let mut block = Vec::new();
        block.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes()); // Section Header Block
        block.extend_from_slice(&28u32.to_le_bytes());
        block.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes()); // byte-order magic
        block.extend_from_slice(&1u16.to_le_bytes()); // major
        block.extend_from_slice(&0u16.to_le_bytes()); // minor
        block.extend_from_slice(&(-1i64).to_le_bytes()); // section length unknown
        block.extend_from_slice(&28u32.to_le_bytes());
        out.write_all(&block)?;
        out.flush()?;
        Ok(Self { out, interfaces: 0 })
    }

    /// Declare an interface with nanosecond timestamps, returning the id to
    /// pass to [`Writer::packet`].
    pub fn interface(
        &mut self,
        linktype: u16,
        name: &str,
        description: &str,
        snaplen: u32,
    ) -> io::Result<u32> {
        let mut options = Vec::new();
        push_option(&mut options, 2, name.as_bytes()); // if_name
        push_option(&mut options, 3, description.as_bytes()); // if_description
        push_option(&mut options, 9, &[9]); // if_tsresol: 10^-9 s
        options.extend_from_slice(&0u32.to_le_bytes()); // opt_endofopt

        let total = 20 + options.len();
        let mut block = Vec::with_capacity(total);
        block.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // Interface Description Block
        block.extend_from_slice(&(total as u32).to_le_bytes());
        block.extend_from_slice(&linktype.to_le_bytes());
        block.extend_from_slice(&0u16.to_le_bytes()); // reserved
        block.extend_from_slice(&snaplen.to_le_bytes());
        block.extend_from_slice(&options);
        block.extend_from_slice(&(total as u32).to_le_bytes());
        self.out.write_all(&block)?;
        self.out.flush()?;

        let id = self.interfaces;
        self.interfaces += 1;
        Ok(id)
    }

    /// Append a packet heard on `interface`, timestamped in nanoseconds since
    /// the Unix epoch.
    pub fn packet(&mut self, interface: u32, timestamp_ns: u64, data: &[u8]) -> io::Result<()> {
        debug_assert!(interface < self.interfaces);
        let padded = data.len().next_multiple_of(4);
        let total = 32 + padded;

        let mut block = Vec::with_capacity(total);
        block.extend_from_slice(&0x0000_0006u32.to_le_bytes()); // Enhanced Packet Block
        block.extend_from_slice(&(total as u32).to_le_bytes());
        block.extend_from_slice(&interface.to_le_bytes());
        block.extend_from_slice(&((timestamp_ns >> 32) as u32).to_le_bytes());
        block.extend_from_slice(&(timestamp_ns as u32).to_le_bytes());
        block.extend_from_slice(&(data.len() as u32).to_le_bytes()); // captured
        block.extend_from_slice(&(data.len() as u32).to_le_bytes()); // original
        block.extend_from_slice(data);
        block.resize(28 + padded, 0);
        block.extend_from_slice(&(total as u32).to_le_bytes());
        self.out.write_all(&block)?;
        self.out.flush()
    }
}

/// One option: code, length, value padded to 4 bytes.
fn push_option(out: &mut Vec<u8>, code: u16, value: &[u8]) {
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// `LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR` flag bits.
mod flags {
    pub const DEWHITENED: u16 = 0x0001;
    pub const SIGNAL_VALID: u16 = 0x0002;
    pub const DECRYPTED: u16 = 0x0008;
    pub const REF_AA_VALID: u16 = 0x0010;
    pub const CRC_CHECKED: u16 = 0x0400;
    pub const CRC_VALID: u16 = 0x0800;
    pub const PDU_TYPE_SHIFT: u16 = 7;
    pub const PDU_AUX_ADV: u16 = 1;
    pub const AUX_TYPE_SHIFT: u16 = 12;
    pub const PDU_DATA_C_TO_P: u16 = 2;
    pub const PDU_DATA_P_TO_C: u16 = 3;
    pub const MIC_CHECKED: u16 = 0x1000;
    pub const MIC_VALID: u16 = 0x2000;
    pub const PHY_SHIFT: u16 = 14;
}

/// `packet` as a `LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR` record: 10-byte RF
/// pseudo-header, access address, coding indicator on LE Coded, PDU and CRC.
/// `aux` is its type if it is a secondary channel PDU of the ADV_EXT_IND
/// type; Wireshark cannot tell them apart otherwise.
pub fn btle_rf(packet: &BlePacket<'_>, aux: Option<AuxPduType>) -> Vec<u8> {
    let (phy, coding_indicator) = match packet.phy {
        BleRxPhy::Le1M => (0, None),
        BleRxPhy::Le2M => (1, None),
        BleRxPhy::LeCodedS8 => (2, Some(0)),
        BleRxPhy::LeCodedS2 => (2, Some(1)),
    };
    let mut bits = flags::DEWHITENED
        | flags::SIGNAL_VALID
        | flags::REF_AA_VALID
        | flags::CRC_CHECKED
        | phy << flags::PHY_SHIFT;
    if packet.crc_ok {
        bits |= flags::CRC_VALID;
    }
    let secondary_advertising =
        packet.access_address == BleRx::ADVERTISING_ACCESS_ADDRESS && packet.channel <= 36;
    if secondary_advertising {
        bits |= flags::PDU_AUX_ADV << flags::PDU_TYPE_SHIFT;
        bits |= match aux {
            None | Some(AuxPduType::AuxAdvInd) => 0,
            Some(AuxPduType::AuxChainInd) => 1,
            Some(AuxPduType::AuxScanRsp) => 3,
        } << flags::AUX_TYPE_SHIFT;
    }
    if packet.crypt == BleCrypt::Decrypted {
        bits |= flags::DECRYPTED | flags::MIC_CHECKED | flags::MIC_VALID;
    }
    bits |= match packet.direction {
        BleDirection::Unknown => 0,
        BleDirection::CentralToPeripheral => flags::PDU_DATA_C_TO_P,
        BleDirection::PeripheralToCentral => flags::PDU_DATA_P_TO_C,
    } << flags::PDU_TYPE_SHIFT;

    let mut out = Vec::with_capacity(BLE_SNAPLEN as usize);
    out.push(ccsniff_ble::rf_channel(packet.channel));
    out.push(packet.rssi_dbm as u8);
    out.push(0); // noise power, flagged invalid
    out.push(0); // access address offenses, flagged invalid
    out.extend_from_slice(&packet.access_address.to_le_bytes());
    out.extend_from_slice(&bits.to_le_bytes());
    out.extend_from_slice(&packet.access_address.to_le_bytes());
    out.extend(coding_indicator);
    out.extend_from_slice(packet.pdu_and_crc);
    out
}

/// IEEE 802.15.4 TAP TLV types and values.
mod tap {
    pub const FCS_TYPE: u16 = 0;
    pub const RSS: u16 = 1;
    pub const CHANNEL_ASSIGNMENT: u16 = 3;
    pub const FCS_CRC16: u8 = 1;
}

/// Fixed part plus three TLVs of 4-byte values (FCS type padded).
const TAP_HEADER_LEN: usize = 4 + 3 * 8;

/// `packet` as a `LINKTYPE_IEEE802_15_4_TAP` record: TAP header, then the
/// PSDU with its FCS. Wireshark checks the FCS itself from the declared type,
/// so a bad one is flagged without a TLV of its own.
pub fn wpan_tap(packet: &Ieee802154Packet<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(TAP_HEADER_LEN + packet.psdu.len());
    out.push(0); // version
    out.push(0); // reserved
    out.extend_from_slice(&(TAP_HEADER_LEN as u16).to_le_bytes());
    push_tlv(&mut out, tap::FCS_TYPE, &[tap::FCS_CRC16]);
    push_tlv(
        &mut out,
        tap::RSS,
        &f32::from(packet.rssi_dbm).to_le_bytes(),
    );
    let channel = u16::from(packet.channel).to_le_bytes();
    push_tlv(
        &mut out,
        tap::CHANNEL_ASSIGNMENT,
        &[channel[0], channel[1], 0],
    ); // page 0
    debug_assert_eq!(out.len(), TAP_HEADER_LEN);
    out.extend_from_slice(packet.psdu);
    out
}

/// One TLV. The length field is the unpadded length; padding is implied.
fn push_tlv(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tap_header_walks_to_the_psdu() {
        let packet = Ieee802154Packet {
            timestamp_ns: 0,
            channel: 15,
            rssi_dbm: -60,
            fcs_ok: true,
            correlation: 50,
            psdu: &[0x02, 0x00, 0x2a, 0x11, 0x22],
        };
        let out = wpan_tap(&packet);
        let header_len = usize::from(u16::from_le_bytes([out[2], out[3]]));
        let mut tlvs = Vec::new();
        let mut at = 4;
        while at < header_len {
            let kind = u16::from_le_bytes([out[at], out[at + 1]]);
            let len = usize::from(u16::from_le_bytes([out[at + 2], out[at + 3]]));
            tlvs.push((kind, out[at + 4..at + 4 + len].to_vec()));
            at += 4 + len.next_multiple_of(4);
        }
        assert_eq!(at, header_len);
        assert_eq!(tlvs[0], (tap::FCS_TYPE, vec![1]));
        assert_eq!(tlvs[1], (tap::RSS, (-60f32).to_le_bytes().to_vec()));
        assert_eq!(tlvs[2], (tap::CHANNEL_ASSIGNMENT, vec![15, 0, 0]));
        assert_eq!(&out[header_len..], packet.psdu);
    }

    fn packet(phy: BleRxPhy, crc_ok: bool) -> BlePacket<'static> {
        BlePacket {
            timestamp_ns: 0,
            channel: 38,
            phy,
            rssi_dbm: -70,
            crc_ok,
            access_address: 0x8e89_bed6,
            direction: BleDirection::Unknown,
            crypt: BleCrypt::Plain,
            pdu_and_crc: &[0x42, 0x00, 1, 2, 3],
        }
    }

    #[test]
    fn uncoded_record_layout() {
        let out = btle_rf(&packet(BleRxPhy::Le2M, true), None);
        assert_eq!(out[0], 12, "channel 38 is RF channel 12");
        assert_eq!(out[1] as i8, -70);
        assert_eq!(&out[4..8], &[0xd6, 0xbe, 0x89, 0x8e]);
        let bits = u16::from_le_bytes([out[8], out[9]]);
        assert_eq!(bits >> 14, 1, "LE 2M");
        assert_eq!(bits & 0x0380, 0, "unspecified direction");
        assert_ne!(bits & flags::CRC_VALID, 0);
        assert_eq!(&out[10..14], &[0xd6, 0xbe, 0x89, 0x8e]);
        assert_eq!(&out[14..], &[0x42, 0x00, 1, 2, 3]);
    }

    #[test]
    fn direction_sets_the_pdu_type() {
        let mut p = packet(BleRxPhy::Le1M, true);
        p.direction = BleDirection::PeripheralToCentral;
        let out = btle_rf(&p, None);
        let bits = u16::from_le_bytes([out[8], out[9]]);
        assert_eq!((bits >> 7) & 7, 3, "Data, Slave to Master");
    }

    #[test]
    fn secondary_advertising_carries_the_aux_type() {
        let mut p = packet(BleRxPhy::Le1M, true);
        p.channel = 5;
        let out = btle_rf(&p, Some(AuxPduType::AuxScanRsp));
        let bits = u16::from_le_bytes([out[8], out[9]]);
        assert_eq!((bits >> 7) & 7, 1, "Auxiliary Advertising");
        assert_eq!((bits >> 12) & 3, 3, "AUX_SCAN_RSP");
    }

    #[test]
    fn decrypted_data_is_flagged() {
        let mut p = packet(BleRxPhy::Le1M, true);
        (p.channel, p.access_address) = (5, 0x5065_4c24);
        p.direction = BleDirection::CentralToPeripheral;
        p.crypt = BleCrypt::Decrypted;
        let out = btle_rf(&p, None);
        let bits = u16::from_le_bytes([out[8], out[9]]);
        assert_eq!((bits >> 7) & 7, 2, "data, central to peripheral");
        assert_eq!(bits & 0x3008, 0x3008, "decrypted, MIC checked and valid");
    }

    #[test]
    fn coded_record_has_coding_indicator() {
        let out = btle_rf(&packet(BleRxPhy::LeCodedS2, false), None);
        let bits = u16::from_le_bytes([out[8], out[9]]);
        assert_eq!(bits >> 14, 2, "LE Coded");
        assert_eq!(bits & flags::CRC_VALID, 0);
        assert_eq!(out[14], 1, "CI for S=2");
        assert_eq!(&out[15..], &[0x42, 0x00, 1, 2, 3]);
    }

    #[test]
    fn blocks_are_padded_and_framed() {
        let mut buf = Vec::new();
        let mut writer = Writer::new(&mut buf).unwrap();
        let id = writer
            .interface(
                linktype::BLUETOOTH_LE_LL_WITH_PHDR,
                "x",
                "test",
                BLE_SNAPLEN,
            )
            .unwrap();
        writer
            .packet(id, 1_700_000_000_123_456_789, &[1, 2, 3])
            .unwrap();
        // Every block's leading and trailing lengths match and blocks tile
        // the buffer exactly.
        let mut at = 0;
        while at < buf.len() {
            let len = u32::from_le_bytes(buf[at + 4..at + 8].try_into().unwrap()) as usize;
            assert_eq!(len % 4, 0);
            let trailer = u32::from_le_bytes(buf[at + len - 4..at + len].try_into().unwrap());
            assert_eq!(trailer as usize, len);
            at += len;
        }
        assert_eq!(at, buf.len());
    }
}
