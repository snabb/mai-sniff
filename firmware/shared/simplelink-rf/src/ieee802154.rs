// SPDX-License-Identifier: MIT OR Apache-2.0

//! IEEE 802.15.4: `CMD_IEEE_RX` (TRM §25.5.4.1) with frame filtering and
//! auto-acknowledgement off, so every frame is kept and nothing is sent.

use core::ptr::{addr_of, read_volatile};

use simplelink_sys as sys;

const FCS_LEN: usize = 2;
/// Appended after the FCS: RSSI, correlation/CRC byte, 4-byte timestamp.
const TRAILER_LEN: usize = 1 + 1 + 4;

/// What to receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ieee802154Config {
    /// Channel, 11 to 26.
    pub channel: u8,
}

/// A received frame.
#[derive(Debug)]
pub struct Ieee802154Packet<'a> {
    /// Frame start, in nanoseconds on [`crate::Radio::now_ns`]'s clock.
    pub timestamp_ns: u64,
    /// Channel.
    pub channel: u8,
    /// Signal strength in dBm.
    pub rssi_dbm: i8,
    /// Whether the FCS matched.
    pub fcs_ok: bool,
    /// Correlation value of the received symbols, 0 to 63.
    pub correlation: u8,
    /// PSDU: MAC header, payload and the 2-byte FCS.
    pub psdu: &'a [u8],
}

pub(crate) struct Commands {
    pub(crate) cmd: sys::rfc_CMD_IEEE_RX_t,
    output: sys::rfc_ieeeRxOutput_t,
    pub(crate) ed: sys::rfc_CMD_IEEE_ED_SCAN_t,
}

/// Fill in an energy-detect scan (§25.5.4.2) of `channel` lasting `ticks`
/// radio timer ticks.
///
/// # Safety
///
/// No command may be running; `c` lives in the radio's static state.
pub(crate) unsafe fn prepare_ed(c: &mut Commands, channel: u8, ticks: u32) {
    // SAFETY: all-zero is valid for this C struct.
    c.ed = unsafe { core::mem::zeroed() };
    let cmd = &mut c.ed;
    cmd.commandNo = sys::CMD_IEEE_ED_SCAN as u16;
    cmd.status = sys::IDLE as u16;
    cmd.startTrigger.set_triggerType(sys::TRIG_NOW as u8);
    cmd.condition.set_rule(sys::COND_NEVER as u8);
    cmd.channel = channel;
    cmd.endTrigger.set_triggerType(sys::TRIG_REL_START as u8);
    cmd.endTime = ticks;
}

/// Fill in the command for `config`.
///
/// # Safety
///
/// No command may be running; `c` lives in the radio's static state.
pub(crate) unsafe fn prepare(
    c: &mut Commands,
    queue: *mut sys::dataQueue_t,
    config: &Ieee802154Config,
) {
    // SAFETY: all-zero is valid for these C structs; it leaves frame
    // filtering, auto-ACK and source matching off.
    unsafe {
        c.output = core::mem::zeroed();
        c.cmd = core::mem::zeroed();
    }
    let cmd = &mut c.cmd;
    cmd.commandNo = sys::CMD_IEEE_RX as u16;
    cmd.status = sys::IDLE as u16;
    cmd.startTrigger.set_triggerType(sys::TRIG_NOW as u8);
    cmd.condition.set_rule(sys::COND_NEVER as u8);
    cmd.channel = config.channel;
    cmd.rxConfig.set_bIncludeCrc(1);
    cmd.rxConfig.set_bAppendRssi(1);
    cmd.rxConfig.set_bAppendCorrCrc(1);
    cmd.rxConfig.set_bAppendTimestamp(1);
    cmd.pRxQ = queue;
    cmd.pOutput = &mut c.output;
    cmd.endTrigger.set_triggerType(sys::TRIG_NEVER as u8);
}

/// `[crc_ok, crc_bad, dropped]`, 8-bit. With frame filtering off, every
/// good frame counts as data (§25.5.4.1.2, Table 25-83).
///
/// # Safety
///
/// `c` must point to the radio's static state.
pub(crate) unsafe fn counters(c: *const Commands) -> [u16; 3] {
    // SAFETY: per the contract; the radio CPU writes these concurrently.
    unsafe {
        let out = addr_of!((*c).output);
        [
            u16::from(read_volatile(addr_of!((*out).nRxData))),
            u16::from(read_volatile(addr_of!((*out).nRxNok))),
            u16::from(read_volatile(addr_of!((*out).nRxBufFull))),
        ]
    }
}

/// Split an element: PSDU including FCS, RSSI, correlation/CRC byte
/// (Table 25-79) and timestamp. Returns the packet with a zero timestamp and
/// the raw radio timer value.
pub(crate) fn parse(element: &[u8]) -> Option<(Ieee802154Packet<'_>, u32)> {
    let psdu_len = element
        .len()
        .checked_sub(TRAILER_LEN)
        .filter(|&n| n >= FCS_LEN)?;
    let (psdu, t) = element.split_at(psdu_len);
    let packet = Ieee802154Packet {
        timestamp_ns: 0,
        // The status byte carries no channel; the caller knows it.
        channel: 0,
        rssi_dbm: t[0] as i8,
        fcs_ok: t[1] & 0x80 == 0,
        correlation: t[1] & 0x3f,
        psdu,
    };
    Some((packet, u32::from_le_bytes([t[2], t[3], t[4], t[5]])))
}
