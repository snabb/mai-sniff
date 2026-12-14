// SPDX-License-Identifier: MIT OR Apache-2.0

//! BLE: `CMD_BLE5_GENERIC_RX` (TRM §25.8.12).

use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};

use simplelink_sys as sys;

const CRC_LEN: usize = 3;
/// Appended after the CRC: RSSI, 2-byte BLE5 status, 4-byte timestamp.
const TRAILER_LEN: usize = 1 + 2 + 4;
/// 2-byte header, up to 255 payload bytes, CRC and trailer.
pub(crate) const ELEMENT_MAX: usize = 2 + 255 + CRC_LEN + TRAILER_LEN;

/// Radio setup override that raises the generic receiver's length limit
/// from 37 (legacy advertising) to 255: firmware parameter byte 165 = 0xFF
/// (TRM SWCU185G Table 25-19; SWCU194 omits it, but the CC26x4 radio
/// honours it too). SmartRF Studio emits it as "Support for BLE 4.2 Data
/// Length Extension".
pub(crate) const LENGTH_OVERRIDE: u32 = 0x00ff_8a53;

/// PHY to listen on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlePhy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded; S=2 and S=8 are told apart per packet.
    LeCoded,
}

/// PHY a packet arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleRxPhy {
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded, S=8.
    LeCodedS8,
    /// LE Coded, S=2.
    LeCodedS2,
}

/// What to receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleConfig {
    /// Link Layer channel index, 0 to 39.
    pub channel: u8,
    /// PHY.
    pub phy: BlePhy,
    /// Access address.
    pub access_address: u32,
    /// CRC initial value, 24 bits.
    pub crc_init: u32,
    /// Listen on the primary advertising channels in turn, starting from
    /// `channel`, each until [`crate::Radio::advance_ring`]. The radio moves
    /// on by itself, much sooner than a new command could be posted.
    pub ring: bool,
}

/// A one-off reception, such as for the packet an AuxPtr points to or a
/// connection event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleWindow {
    /// Link Layer channel index, 0 to 39.
    pub channel: u8,
    /// PHY.
    pub phy: BlePhy,
    /// Access address.
    pub access_address: u32,
    /// CRC initial value, 24 bits.
    pub crc_init: u32,
    /// Listen from here, on [`crate::Radio::now_ns`]'s clock.
    pub start_ns: u64,
    /// Give up here unless a packet has synced.
    pub end_ns: u64,
}

/// A received BLE packet.
#[derive(Debug)]
pub struct BlePacket<'a> {
    /// Packet start, in nanoseconds on [`crate::Radio::now_ns`]'s clock.
    pub timestamp_ns: u64,
    /// Link Layer channel index.
    pub channel: u8,
    /// PHY.
    pub phy: BleRxPhy,
    /// Signal strength in dBm.
    pub rssi_dbm: i8,
    /// Whether the CRC matched.
    pub crc_ok: bool,
    /// PDU header, payload and the 3 CRC bytes.
    pub pdu_and_crc: &'a [u8],
}

/// The channels of the ring, in order.
pub(crate) const RING: [u8; 3] = [37, 38, 39];
/// The `CMD_TRIGGER` number that ends a ring receiver.
const RING_TRIGGER: u8 = 0;

/// Window receivers that can be queued in the RF driver at once.
pub(crate) const WINDOWS: usize = 3;

/// A window receiver.
pub(crate) struct Window {
    pub(crate) cmd: sys::rfc_CMD_BLE5_GENERIC_RX_t,
    params: sys::rfc_bleGenericRxPar_t,
}

/// The continuous receiver and the window receivers. They share the output
/// so that the counters run on across all of them.
pub(crate) struct Commands {
    pub(crate) cmd: sys::rfc_CMD_BLE5_GENERIC_RX_t,
    params: sys::rfc_bleGenericRxPar_t,
    pub(crate) windows: [Window; WINDOWS],
    /// Receivers on [`RING`], chained in a circle.
    pub(crate) ring: [Window; RING.len()],
    output: sys::rfc_bleGenericRxOutput_t,
}

/// Fill in the continuous receiver for `config`.
///
/// # Safety
///
/// No command may be running; `c` lives in the radio's static state.
pub(crate) unsafe fn prepare(c: &mut Commands, queue: *mut sys::dataQueue_t, config: &BleConfig) {
    // SAFETY: all-zero is valid for this C struct.
    c.output = unsafe { core::mem::zeroed() };
    fill(&mut c.cmd, &mut c.params, &mut c.output, queue, config);
}

/// Fill in window receiver `slot` for `window`, from radio timer tick
/// `start` until `end`.
///
/// # Safety
///
/// Window `slot` must not be queued in the RF driver; `c` lives in the
/// radio's static state.
pub(crate) unsafe fn prepare_window(
    c: &mut Commands,
    slot: usize,
    queue: *mut sys::dataQueue_t,
    window: &BleWindow,
    start: u32,
    end: u32,
) {
    let config = BleConfig {
        channel: window.channel,
        phy: window.phy,
        access_address: window.access_address,
        crc_init: window.crc_init,
        ring: false,
    };
    let w = &mut c.windows[slot];
    fill(&mut w.cmd, &mut w.params, &mut c.output, queue, &config);
    // A start already past begins at once rather than failing the command.
    w.cmd.startTrigger.set_triggerType(sys::TRIG_ABSTIME as u8);
    w.cmd.startTrigger.set_pastTrig(1);
    w.cmd.startTime = start;
    w.params.endTrigger.set_triggerType(sys::TRIG_ABSTIME as u8);
    w.params.endTrigger.set_pastTrig(1);
    w.params.endTime = end;
}

/// Fill in the ring for `config`: each receiver runs until `CMD_TRIGGER`
/// and then the next one starts.
///
/// # Safety
///
/// As for [`prepare`].
pub(crate) unsafe fn prepare_ring(
    c: &mut Commands,
    queue: *mut sys::dataQueue_t,
    config: &BleConfig,
) {
    for (i, channel) in RING.into_iter().enumerate() {
        let next = addr_of_mut!(c.ring[(i + 1) % RING.len()].cmd);
        let w = &mut c.ring[i];
        fill(
            &mut w.cmd,
            &mut w.params,
            &mut c.output,
            queue,
            &BleConfig { channel, ..*config },
        );
        w.cmd.pNextOp = next.cast();
        // An ending by trigger is FALSE (§25.8.12), so not COND_STOP_ON_FALSE.
        w.cmd.condition.set_rule(sys::COND_ALWAYS as u8);
        w.params.endTrigger.set_bEnaCmd(1);
        w.params.endTrigger.set_triggerNo(RING_TRIGGER);
    }
}

/// Make the ring end: each receiver at `end` at the latest, without running
/// the next. A stop between two receivers is lost, and `CMD_STOP` would run
/// the next anyway (FALSE, like a trigger).
///
/// # Safety
///
/// `c` must point to the radio's static state.
pub(crate) unsafe fn break_ring(c: *mut Commands, end: u32) {
    for i in 0..RING.len() {
        // SAFETY: per the contract. The radio CPU reads these when a
        // receiver starts or ends, so each is written whole, time first.
        unsafe {
            let w = addr_of_mut!((*c).ring[i]);
            let mut trigger = read_volatile(addr_of!((*w).params.endTrigger));
            trigger.set_triggerType(sys::TRIG_ABSTIME as u8);
            trigger.set_pastTrig(1);
            write_volatile(addr_of_mut!((*w).params.endTime), end);
            write_volatile(addr_of_mut!((*w).params.endTrigger), trigger);
            let mut condition = read_volatile(addr_of!((*w).cmd.condition));
            condition.set_rule(sys::COND_NEVER as u8);
            write_volatile(addr_of_mut!((*w).cmd.condition), condition);
        }
    }
}

/// The channel of the ring receiver running, if one is.
///
/// # Safety
///
/// `c` must point to the radio's static state.
pub(crate) unsafe fn ring_channel(c: *const Commands) -> Option<u8> {
    RING.into_iter().enumerate().find_map(|(i, channel)| {
        // SAFETY: per the contract; the radio CPU writes the status.
        let status = unsafe { read_volatile(addr_of!((*c).ring[i].cmd.status)) };
        (u32::from(status) == sys::ACTIVE).then_some(channel)
    })
}

/// `CMD_TRIGGER` for the ring, as a direct command (`CMDR_DIR_CMD_1BYTE`).
pub(crate) const RING_ADVANCE: u32 = sys::CMD_TRIGGER << 16 | (RING_TRIGGER as u32) << 8 | 1;

/// Point the continuous receiver at `channel`.
///
/// # Safety
///
/// As for [`prepare`].
pub(crate) unsafe fn set_channel(c: &mut Commands, channel: u8) {
    c.cmd.channel = channel;
}

/// A continuous receiver for `config`.
fn fill(
    cmd: &mut sys::rfc_CMD_BLE5_GENERIC_RX_t,
    params: &mut sys::rfc_bleGenericRxPar_t,
    output: *mut sys::rfc_bleGenericRxOutput_t,
    queue: *mut sys::dataQueue_t,
    config: &BleConfig,
) {
    // SAFETY: all-zero is valid for these C structs.
    unsafe {
        *params = core::mem::zeroed();
        *cmd = core::mem::zeroed();
    }
    params.pRxQ = queue;
    params.rxConfig.set_bIncludeLenByte(1);
    params.rxConfig.set_bIncludeCrc(1);
    params.rxConfig.set_bAppendRssi(1);
    params.rxConfig.set_bAppendStatus(1);
    params.rxConfig.set_bAppendTimestamp(1);
    params.bRepeat = 1;
    params.accessAddress = config.access_address;
    let [a, b, d, _] = config.crc_init.to_le_bytes();
    [params.crcInit0, params.crcInit1, params.crcInit2] = [a, b, d];
    params.endTrigger.set_triggerType(sys::TRIG_NEVER as u8);

    cmd.commandNo = sys::CMD_BLE5_GENERIC_RX as u16;
    cmd.status = sys::IDLE as u16;
    cmd.startTrigger.set_triggerType(sys::TRIG_NOW as u8);
    cmd.condition.set_rule(sys::COND_NEVER as u8);
    cmd.channel = config.channel;
    // whitening.bOverride = 0: the channel's standard whitening.
    cmd.phyMode.set_mainMode(match config.phy {
        BlePhy::Le1M => 0,
        BlePhy::Le2M => 1,
        BlePhy::LeCoded => 2,
    });
    cmd.pParams = params;
    cmd.pOutput = output;
}

/// `[crc_ok, crc_bad, dropped]`, 16-bit.
///
/// # Safety
///
/// `c` must point to the radio's static state.
pub(crate) unsafe fn counters(c: *const Commands) -> [u16; 3] {
    // SAFETY: per the contract; the radio CPU writes these concurrently.
    unsafe {
        let out = addr_of!((*c).output);
        [
            read_volatile(addr_of!((*out).nRxOk)),
            read_volatile(addr_of!((*out).nRxNok)),
            read_volatile(addr_of!((*out).nRxBufFull)),
        ]
    }
}

/// Split an element: header, payload, CRC, RSSI, BLE5 status and timestamp,
/// multibyte fields unaligned little-endian. Returns the packet with a zero
/// timestamp and the raw radio timer value.
pub(crate) fn parse(element: &[u8]) -> Option<(BlePacket<'_>, u32)> {
    let body_len = element
        .len()
        .checked_sub(TRAILER_LEN)
        .filter(|&n| n >= 2 + CRC_LEN)?;
    let (pdu_and_crc, t) = element.split_at(body_len);
    let status = u16::from_le_bytes([t[1], t[2]]);
    let packet = BlePacket {
        timestamp_ns: 0,
        channel: (status & 0x3f) as u8,
        phy: match (status >> 8) & 3 {
            0 => BleRxPhy::Le1M,
            1 => BleRxPhy::Le2M,
            2 => BleRxPhy::LeCodedS8,
            _ => BleRxPhy::LeCodedS2,
        },
        rssi_dbm: t[0] as i8,
        crc_ok: status & (1 << 7) == 0,
        pdu_and_crc,
    };
    Some((packet, u32::from_le_bytes([t[3], t[4], t[5], t[6]])))
}
