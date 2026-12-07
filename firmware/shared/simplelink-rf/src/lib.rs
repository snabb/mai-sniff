// SPDX-License-Identifier: MIT OR Apache-2.0

//! Packet reception through TI's RF driver, for BLE and IEEE 802.15.4.
//!
//! One receive command at a time fills a ring of data entries that the
//! caller drains by polling; nothing here runs in interrupt context. Each
//! protocol is its own RF driver client, and the driver sets the radio up
//! again when a command arrives for the other one. Closing the last client
//! instead tears the driver down, and reopening it more than once left the
//! radio deaf. Entry layouts per TRM SWCU185G §25.5.3.1 (802.15.4) and §25.7.1
//! (BLE).

#![no_std]

mod ble;
mod ieee802154;

use core::mem::size_of;
use core::ptr::{self, addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, Ordering, compiler_fence};

use simplelink_sys as sys;

pub use ble::{BleConfig, BlePacket, BlePhy, BleRxPhy, BleWindow};
pub use ieee802154::{Ieee802154Config, Ieee802154Packet};

/// Ring length. A burst arrives faster than one packet's UART time, so this
/// absorbs bursts rather than sustained overload.
const ENTRIES: usize = 32;
/// Largest stored element: a BLE PDU with 255 payload bytes plus extras.
const ELEMENT_MAX: usize = ble::ELEMENT_MAX;
/// `config.lenSz = 2`: a 16-bit length precedes each element, since
/// [`ELEMENT_MAX`] exceeds what one byte can describe.
const LEN_PREFIX: usize = 2;

/// Radio timer rate.
const RAT_HZ: u64 = 4_000_000;
const NS_PER_RAT_TICK: u64 = 1_000_000_000 / RAT_HZ;

/// Started this early, a receive command is listening by its window's
/// start: the radio programs the synthesizer and PHY first.
const RX_START_LEAD_NS: u64 = 250_000;

/// `RF_CMDHANDLE_FLUSH_ALL`, a macro bindgen does not carry over.
const RF_CMDHANDLE_FLUSH_ALL: sys::RF_CmdHandle = -1;

/// The low 32 bits of the radio timer at `ns` on [`Radio::now_ns`]'s clock.
fn rat(ns: u64) -> u32 {
    (ns / NS_PER_RAT_TICK) as u32
}

/// A data entry of type general (`rfc_dataEntryGeneral_t` with its payload).
#[repr(C, align(4))]
struct Entry {
    next: *mut Entry,
    status: u8,
    /// `type:2, lenSz:2, irqIntv:4`, LSB first.
    config: u8,
    /// Bytes available in `data`.
    length: u16,
    data: [u8; LEN_PREFIX + ELEMENT_MAX],
}

/// Everything the radio CPU reads or writes; it must not move.
struct State {
    /// RF driver clients, indexed by [`Protocol`].
    objects: [sys::RF_Object; 2],
    ble: ble::Commands,
    ieee802154: ieee802154::Commands,
    queue: sys::dataQueue_t,
    entries: [Entry; ENTRIES],
}

// SAFETY: all fields are integers, raw pointers or `Option<fn>`, for which
// all-zero is valid.
static mut STATE: State = unsafe { core::mem::zeroed() };
static TAKEN: AtomicBool = AtomicBool::new(false);

/// Radio operation status bits common to all protocols: `0x04xx` done,
/// `0x08xx` error (TRM Table 25-12 and the per-protocol tables).
const STATUS_FINISHED: u16 = 0x0c00;

/// An RF driver mode and its radio setup command, from SysConfig.
#[derive(Clone, Copy)]
pub struct Setup {
    /// `RF_Mode` of the PHY.
    pub mode: *mut sys::RF_Mode,
    /// Its radio setup command.
    pub setup: *mut sys::RF_RadioSetup,
}

/// What to receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Config {
    /// Bluetooth LE.
    Ble(BleConfig),
    /// IEEE 802.15.4 (2.4 GHz O-QPSK).
    Ieee802154(Ieee802154Config),
}

impl Config {
    fn protocol(&self) -> Protocol {
        match self {
            Config::Ble(_) => Protocol::Ble,
            Config::Ieee802154(_) => Protocol::Ieee802154,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum Protocol {
    Ble,
    Ieee802154,
}

/// A received packet, borrowed from its queue entry.
#[derive(Debug)]
pub enum Packet<'a> {
    /// Bluetooth LE.
    Ble(BlePacket<'a>),
    /// IEEE 802.15.4.
    Ieee802154(Ieee802154Packet<'a>),
}

/// Receive counters since [`Radio::start`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Packets with a good CRC.
    pub crc_ok: u32,
    /// Packets with a bad CRC.
    pub crc_bad: u32,
    /// Packets lost to a full queue.
    pub dropped: u32,
}

/// The radio's 32-bit, 4 MHz timer extended to 64 bits.
///
/// Correct as long as [`RatClock::now`] runs at least once per half wrap
/// (about 9 minutes).
#[derive(Default)]
struct RatClock {
    /// The last time returned, `None` before the first reading.
    ticks: Option<u64>,
}

impl RatClock {
    fn now(&mut self) -> u64 {
        // SAFETY: plain C call, valid whether or not the radio is powered.
        let t = unsafe { sys::RF_getCurrentTime() };
        let ticks = match self.ticks {
            None => u64::from(t),
            // While the driver has the radio powered down (before a start
            // further off than its power-up margin), the time comes from the
            // RTC and can lag the radio timer slightly: hold on a step back,
            // also across a wrap, rather than taking it for a wrap.
            Some(last) => last + (t.wrapping_sub(last as u32) as i32).max(0) as u64,
        };
        self.ticks = Some(ticks);
        ticks
    }

    /// Extend `t`, a time within about 9 minutes of now, to nanoseconds.
    fn extend_ns(&mut self, t: u32) -> u64 {
        let now = self.now();
        // Signed: `t` may be just past a held `now`.
        let back = i64::from((now as u32).wrapping_sub(t) as i32);
        now.wrapping_sub(back as u64) * NS_PER_RAT_TICK
    }
}

/// Wrapping radio counters (16-bit for BLE, 8-bit for 802.15.4) folded into
/// 32-bit totals.
#[derive(Default)]
struct Totals {
    last: [u16; 3],
    counters: Counters,
}

impl Totals {
    fn update(&mut self, now: [u16; 3], width_mask: u16) {
        let mut delta = [0u32; 3];
        for (i, d) in delta.iter_mut().enumerate() {
            *d = u32::from(now[i].wrapping_sub(self.last[i]) & width_mask);
        }
        self.counters.crc_ok += delta[0];
        self.counters.crc_bad += delta[1];
        self.counters.dropped += delta[2];
        self.last = now;
    }
}

/// The radio.
pub struct Radio {
    state: *mut State,
    ble: Setup,
    ieee802154: Setup,
    clients: [Option<sys::RF_Handle>; 2],
    /// The client and the command posted last.
    running: Option<(sys::RF_Handle, sys::RF_CmdHandle)>,
    /// BLE windows posted and not yet seen to end; the continuous receiver
    /// is not running meanwhile.
    windows: Windows,
    /// The continuous receiver is to be posted again once the entry it
    /// would fill next is free.
    paused: bool,
    config: Option<Config>,
    next: usize,
    clock: RatClock,
    totals: Totals,
}

impl Radio {
    /// Take the radio. The RF driver is opened on the first [`Radio::start`].
    ///
    /// # Safety
    ///
    /// The pointers in `ble` and `ieee802154` must stay valid and unmoved for the
    /// rest of the program (SysConfig's statics are), and `ble` must be a
    /// `CMD_BLE5_RADIO_SETUP`. Call after `Board_init`.
    ///
    /// # Panics
    ///
    /// On a second call, or if the common overrides of `ble` lack
    /// `0x00FF8A53`, without which packets over 37 bytes are lost.
    pub unsafe fn new(ble: Setup, ieee802154: Setup) -> Self {
        assert!(!TAKEN.swap(true, Ordering::Relaxed), "Radio::new twice");
        // SAFETY: per the contract; the PA variant extends this layout.
        let overrides =
            unsafe { (*ble.setup.cast::<sys::rfc_CMD_BLE5_RADIO_SETUP_t>()).pRegOverrideCommon };
        assert!(
            // SAFETY: per the contract, a list ending in END_OVERRIDE.
            unsafe { has_override(overrides, ble::LENGTH_OVERRIDE) },
            "BLE radio setup lacks the length override"
        );
        Self {
            state: addr_of_mut!(STATE),
            ble,
            ieee802154,
            clients: [None; 2],
            running: None,
            windows: Windows::default(),
            paused: false,
            config: None,
            next: 0,
            clock: RatClock::default(),
            totals: Totals::default(),
        }
    }

    /// Now, in nanoseconds since an arbitrary point. Call at least every few
    /// minutes so that timestamps extend correctly.
    pub fn now_ns(&mut self) -> u64 {
        self.clock.now() * NS_PER_RAT_TICK
    }

    /// Start receiving with `config`, replacing any running reception.
    ///
    /// # Panics
    ///
    /// If the driver refuses to open or to take the command.
    pub fn start(&mut self, config: &Config) {
        self.stop();
        let handle = self.client(config.protocol());
        let st = self.state;
        // SAFETY: no command is running, so the radio CPU touches none of
        // this until `RF_postCmd`.
        unsafe {
            let entries = addr_of_mut!((*st).entries).cast::<Entry>();
            for i in 0..ENTRIES {
                let entry = entries.add(i);
                (*entry).next = entries.add((i + 1) % ENTRIES);
                (*entry).status = sys::DATA_ENTRY_PENDING as u8;
                (*entry).config = sys::DATA_ENTRY_TYPE_GEN as u8 | (LEN_PREFIX as u8) << 2;
                (*entry).length = (size_of::<Entry>() - 8) as u16;
            }
            // A null last entry makes the ring circular.
            (*st).queue = sys::dataQueue_t {
                pCurrEntry: entries.cast(),
                pLastEntry: ptr::null_mut(),
            };
            let queue = addr_of_mut!((*st).queue);
            match config {
                Config::Ble(c) => ble::prepare(&mut *addr_of_mut!((*st).ble), queue, c),
                Config::Ieee802154(c) => {
                    ieee802154::prepare(&mut *addr_of_mut!((*st).ieee802154), queue, c)
                }
            }
        }
        self.next = 0;
        self.totals = Totals::default();
        self.config = Some(*config);
        self.post_continuous(handle);
    }

    /// Stop receiving. Queued packets are discarded.
    pub fn stop(&mut self) {
        self.cancel(0);
    }

    /// Queue `window` after any windows already queued. BLE's continuous
    /// reception pauses meanwhile and resumes once the last one ends.
    /// Packets keep arriving in order through [`Radio::next_packet`].
    /// Returns `false`, changing nothing, unless BLE is being received,
    /// fewer than [`Radio::MAX_WINDOWS`] windows are queued and `window` has
    /// not ended.
    pub fn listen_ble(&mut self, window: &BleWindow) -> bool {
        let (Some(Config::Ble(_)), Some((handle, _))) = (self.config, self.running) else {
            return false;
        };
        if self.pending_windows() == Self::MAX_WINDOWS || self.now_ns() >= window.end_ns {
            return false;
        }
        if self.windows.len == 0 && !self.paused {
            // Gracefully: an aborted packet would leave its entry half written.
            self.cancel(sys::RF_ABORT_GRACEFULLY);
        }
        let slot = self.windows.push();
        let st = self.state;
        // SAFETY: the slot is not queued, so the radio CPU touches none of
        // it until `RF_postCmd`.
        unsafe {
            ble::prepare_window(
                &mut *addr_of_mut!((*st).ble),
                slot,
                addr_of_mut!((*st).queue),
                window,
                rat(window.start_ns.saturating_sub(RX_START_LEAD_NS)),
                rat(window.end_ns),
            );
            self.post(handle, addr_of_mut!((*st).ble.windows[slot].cmd).cast());
        }
        true
    }

    /// Move BLE's continuous reception to `channel`, keeping the packets
    /// already received. Returns `false`, changing nothing, unless BLE is
    /// being received and no window is queued.
    pub fn set_ble_channel(&mut self, channel: u8) -> bool {
        let (Some(Config::Ble(config)), Some((handle, _))) = (self.config, self.running) else {
            return false;
        };
        if config.ring || self.pending_windows() > 0 {
            return false;
        }
        // Paused on a full queue, nothing runs; `resume` posts it later.
        let paused = self.paused;
        if !paused {
            // Gracefully: an aborted packet would leave its entry half written.
            self.cancel(sys::RF_ABORT_GRACEFULLY);
        }
        self.config = Some(Config::Ble(BleConfig { channel, ..config }));
        // SAFETY: nothing is running, so the radio CPU does not read it.
        unsafe { ble::set_channel(&mut *addr_of_mut!((*self.state).ble), channel) };
        if !paused {
            self.post_continuous(handle);
        }
        true
    }

    /// End the ring receiver running, so that the next one starts. Returns
    /// `false` unless [`BleConfig::ring`] reception runs and the radio took
    /// the trigger; one sent while the radio moves between receivers is
    /// lost, so check [`Radio::ring_channel`] afterwards.
    pub fn advance_ring(&mut self) -> bool {
        let Some((handle, _)) = self.running else {
            return false;
        };
        if !self.ring_running() {
            return false;
        }
        // SAFETY: plain driver call on the current client.
        unsafe { sys::RF_runDirectCmd(handle, ble::RING_ADVANCE) == sys::RF_StatCmdDoneSuccess }
    }

    /// The channel the ring listens on; `None` unless [`BleConfig::ring`]
    /// reception runs, or while the radio moves between receivers.
    pub fn ring_channel(&mut self) -> Option<u8> {
        if !self.ring_running() {
            return None;
        }
        // SAFETY: `STATE` is the radio's static state.
        unsafe { ble::ring_channel(addr_of!((*self.state).ble)) }
    }

    /// Whether the ring, rather than windows, has the radio.
    fn ring_running(&mut self) -> bool {
        matches!(self.config, Some(Config::Ble(BleConfig { ring: true, .. })))
            && self.running.is_some()
            && !self.paused
            && self.pending_windows() == 0
    }

    /// Windows [`Radio::listen_ble`] may queue at once.
    pub const MAX_WINDOWS: usize = ble::WINDOWS;

    /// Windows queued and not yet ended.
    pub fn pending_windows(&mut self) -> usize {
        while self.windows.len > 0 {
            // SAFETY: the radio CPU writes the status.
            let status = unsafe {
                ptr::read_volatile(addr_of!(
                    (*self.state).ble.windows[self.windows.first].cmd.status
                ))
            };
            if status & STATUS_FINISHED == 0 {
                break;
            }
            self.windows.pop();
            if self.windows.len == 0 {
                self.paused = true;
            }
        }
        self.windows.len
    }

    /// End all commands with `RF_flushCmd` `mode` and wait for them.
    fn cancel(&mut self, mode: u32) {
        if self.ring_running() {
            let end = rat(self.now_ns());
            // SAFETY: `STATE` is the radio's static state.
            unsafe { ble::break_ring(addr_of_mut!((*self.state).ble), end) };
        }
        if let Some((handle, ch)) = self.running.take() {
            // SAFETY: `ch` came from `RF_postCmd` on `handle`; flushing
            // also ends the commands queued before it.
            unsafe {
                sys::RF_flushCmd(handle, RF_CMDHANDLE_FLUSH_ALL, mode as u8);
                sys::RF_pendCmd(handle, ch, 0);
            }
            // The driver flags the commands aborted, stopped or cancelled as
            // it asks the radio CPU to stop, so `RF_pendCmd` can return while
            // the running one still writes to the queue and its status. The
            // bound only guards against a radio CPU that never answers; the
            // longest packet, Coded S8, takes 17 ms.
            let deadline = self.now_ns() + 25_000_000;
            while self.radio_busy() && self.now_ns() < deadline {}
        }
        self.windows = Windows::default();
        self.paused = false;
    }

    /// Whether the radio CPU has taken one of the commands and not ended it.
    fn radio_busy(&self) -> bool {
        let st = self.state;
        // SAFETY: `STATE` is the radio's static state; the radio CPU writes
        // the statuses.
        let busy = |s: *const u16| {
            // SAFETY: `s` points into `STATE`.
            matches!(
                u32::from(unsafe { ptr::read_volatile(s) }),
                sys::PENDING | sys::ACTIVE
            )
        };
        // SAFETY: `STATE` is the radio's static state; no references are made
        // to what the radio CPU writes.
        unsafe {
            let ble = addr_of!((*st).ble);
            busy(addr_of!((*ble).cmd.status))
                || (0..ble::WINDOWS).any(|i| busy(addr_of!((*ble).windows[i].cmd.status)))
                || (0..ble::RING.len()).any(|i| busy(addr_of!((*ble).ring[i].cmd.status)))
                || busy(addr_of!((*st).ieee802154.cmd.status))
        }
    }

    /// Measure the strongest signal on 802.15.4 `channel` (11 to 26) over
    /// `duration_us`, blocking meanwhile. Stops any reception first. `None`
    /// if the radio refused the command.
    pub fn energy_scan(&mut self, channel: u8, duration_us: u32) -> Option<i8> {
        self.stop();
        self.config = None;
        let handle = self.client(Protocol::Ieee802154);
        let st = self.state;
        // SAFETY: nothing is running; `RF_runCmd` returns once the radio CPU
        // is done with the command.
        unsafe {
            ieee802154::prepare_ed(
                &mut *addr_of_mut!((*st).ieee802154),
                channel,
                duration_us.saturating_mul((RAT_HZ / 1_000_000) as u32),
            );
            let cmd = addr_of_mut!((*st).ieee802154.ed);
            sys::RF_runCmd(handle, cmd.cast(), sys::RF_PriorityNormal, None, 0);
            (ptr::read_volatile(addr_of!((*cmd).status)) == sys::IEEE_DONE_OK as u16)
                .then(|| ptr::read_volatile(addr_of!((*cmd).maxRssi)))
        }
    }

    /// Whether a reception is running.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// The configuration of the last [`Radio::start`].
    pub fn config(&self) -> Option<&Config> {
        self.config.as_ref()
    }

    /// Hand the oldest received packet to `f` and free its entry.
    pub fn next_packet<R>(&mut self, f: impl FnOnce(&Packet<'_>) -> R) -> Option<R> {
        self.running?;
        let config = self.config?;
        let mut f = Some(f);
        loop {
            let entry = self.entry(self.next);
            // SAFETY: status is written by the radio CPU.
            let status = unsafe { ptr::read_volatile(addr_of!((*entry).status)) };
            if status != sys::DATA_ENTRY_FINISHED as u8 {
                self.resume();
                return None;
            }
            // The radio CPU leaves a finished entry alone until it is pending
            // again; order the data reads after the status read.
            compiler_fence(Ordering::Acquire);
            // SAFETY: as above.
            let data = unsafe { &*addr_of!((*entry).data) };
            let element = element(data);
            let packet = match config {
                Config::Ble(_) => element.and_then(ble::parse).map(|(p, ts)| {
                    Packet::Ble(BlePacket {
                        timestamp_ns: self.clock.extend_ns(ts),
                        ..p
                    })
                }),
                Config::Ieee802154(c) => element.and_then(ieee802154::parse).map(|(p, ts)| {
                    Packet::Ieee802154(Ieee802154Packet {
                        timestamp_ns: self.clock.extend_ns(ts),
                        channel: c.channel,
                        ..p
                    })
                }),
            };
            let result = packet.map(|p| f.take().expect("called once")(&p));
            compiler_fence(Ordering::Release);
            // SAFETY: hands the entry back to the radio CPU.
            unsafe {
                ptr::write_volatile(addr_of_mut!((*entry).status), sys::DATA_ENTRY_PENDING as u8)
            };
            self.next = (self.next + 1) % ENTRIES;
            self.resume();
            // A malformed entry is skipped rather than ending the drain.
            if result.is_some() {
                return result;
            }
        }
    }

    /// Counters since [`Radio::start`]. Call often: the radio's own
    /// counters are 8 or 16 bits wide and wrap.
    pub fn counters(&mut self) -> Counters {
        if self.running.is_some() {
            // SAFETY: reads of fields the radio CPU updates.
            match self.config {
                Some(Config::Ble(_)) => {
                    let now = unsafe { ble::counters(addr_of!((*self.state).ble)) };
                    self.totals.update(now, u16::MAX);
                }
                Some(Config::Ieee802154(_)) => {
                    let now = unsafe { ieee802154::counters(addr_of!((*self.state).ieee802154)) };
                    self.totals.update(now, u16::from(u8::MAX));
                }
                None => {}
            }
        }
        self.totals.counters
    }

    /// The driver client for `protocol`, opened on first use and kept open.
    fn client(&mut self, protocol: Protocol) -> sys::RF_Handle {
        let i = protocol as usize;
        if let Some(handle) = self.clients[i] {
            return handle;
        }
        let setup = match protocol {
            Protocol::Ble => self.ble,
            Protocol::Ieee802154 => self.ieee802154,
        };
        // SAFETY: `TAKEN` makes this the only user of `STATE`; the driver
        // keeps `setup` (valid per `new`) and copies nothing out of `params`.
        let handle = unsafe {
            let mut params: sys::RF_Params = core::mem::zeroed();
            sys::RF_Params_init(&mut params);
            // The driver powers the radio down before a command whose
            // start is further off than power cycle plus this margin, and
            // its timer is re-synced from the RTC on the way up. Keep it on
            // across AuxPtr offsets and connection intervals instead.
            params.nPowerUpDurationMargin = u16::MAX;
            sys::RF_open(
                addr_of_mut!((*self.state).objects)
                    .cast::<sys::RF_Object>()
                    .add(i),
                setup.mode,
                setup.setup,
                &mut params,
            )
        };
        assert!(!handle.is_null(), "RF_open failed");
        self.clients[i] = Some(handle);
        handle
    }

    /// The continuous receiver for the current configuration.
    fn continuous(&self) -> Option<*mut sys::RF_Op> {
        // SAFETY: the commands and everything they point to live in `STATE`.
        Some(match self.config? {
            Config::Ble(c) if c.ring => {
                let i = ble::RING.iter().position(|&r| r == c.channel).unwrap_or(0);
                unsafe { addr_of_mut!((*self.state).ble.ring[i].cmd).cast() }
            }
            Config::Ble(_) => unsafe { addr_of_mut!((*self.state).ble.cmd).cast() },
            Config::Ieee802154(_) => unsafe { addr_of_mut!((*self.state).ieee802154.cmd).cast() },
        })
    }

    fn post_continuous(&mut self, handle: sys::RF_Handle) {
        self.paused = false;
        if let Some(Config::Ble(c)) = self.config
            && c.ring
        {
            let st = self.state;
            // SAFETY: nothing runs, so the radio CPU reads none of it; this
            // also undoes `break_ring`.
            unsafe {
                ble::prepare_ring(&mut *addr_of_mut!((*st).ble), addr_of_mut!((*st).queue), &c)
            };
        }
        if let Some(cmd) = self.continuous() {
            // SAFETY: as in `continuous`; nothing runs it.
            unsafe { self.post(handle, cmd) };
        }
    }

    /// # Safety
    ///
    /// `cmd` lives in `STATE` and is not queued.
    unsafe fn post(&mut self, handle: sys::RF_Handle, cmd: *mut sys::RF_Op) {
        // SAFETY: per the contract. Completion is read from the status, so
        // no callback is needed, but a repost still holds the last run's
        // final status until the radio CPU starts it.
        let ch = unsafe {
            ptr::write_volatile(
                addr_of_mut!((*cmd.cast::<sys::rfc_radioOp_t>()).status),
                sys::IDLE as u16,
            );
            sys::RF_postCmd(handle, cmd, sys::RF_PriorityNormal, None, 0)
        };
        assert!(ch >= 0, "RF_postCmd failed: {ch}");
        self.running = Some((handle, ch));
    }

    fn entry(&self, i: usize) -> *mut Entry {
        // SAFETY: callers pass an index below ENTRIES.
        unsafe { addr_of_mut!((*self.state).entries).cast::<Entry>().add(i) }
    }

    /// Go back to continuous reception after the last window ends, or after
    /// BLE's generic receiver ended on a full queue (§25.8.12,
    /// `BLE_ERROR_RXBUF`), once the entry it stopped at is free again. The
    /// 802.15.4 receiver drops the frame instead and keeps running.
    fn resume(&mut self) {
        let Some((handle, _)) = self.running else {
            return;
        };
        if self.pending_windows() > 0 {
            return;
        }
        if !self.paused {
            // The ring's receivers run on through a full queue: an ending
            // on it is FALSE too, so the next receiver starts.
            if matches!(self.config, Some(Config::Ble(BleConfig { ring: true, .. }))) {
                return;
            }
            let Some(cmd) = self.continuous() else { return };
            // SAFETY: `status` is the first field after `commandNo` in every
            // radio operation; the radio CPU writes it.
            let status =
                unsafe { ptr::read_volatile(addr_of!((*cmd.cast::<sys::rfc_radioOp_t>()).status)) };
            if status & STATUS_FINISHED == 0 {
                return;
            }
            if !(matches!(self.config, Some(Config::Ble(_)))
                && u32::from(status) == sys::BLE_ERROR_RXBUF)
            {
                // Anything else is a configuration error; leave it stopped.
                self.running = None;
                return;
            }
            self.paused = true;
        }
        let entry = self.entry(self.next);
        // SAFETY: status is written by the radio CPU.
        if unsafe { ptr::read_volatile(addr_of!((*entry).status)) } == sys::DATA_ENTRY_PENDING as u8
        {
            self.post_continuous(handle);
        }
    }
}

/// Window slots in use, oldest first, in ring order.
#[derive(Default)]
struct Windows {
    first: usize,
    len: usize,
}

impl Windows {
    fn push(&mut self) -> usize {
        let slot = (self.first + self.len) % ble::WINDOWS;
        self.len += 1;
        slot
    }

    fn pop(&mut self) {
        self.first = (self.first + 1) % ble::WINDOWS;
        self.len -= 1;
    }
}

/// Whether the override list at `list` holds `entry`.
///
/// # Safety
///
/// `list` must be null or point to a list ending in `END_OVERRIDE`.
unsafe fn has_override(list: *const u32, entry: u32) -> bool {
    if list.is_null() {
        return false;
    }
    // Entries are not all self-describing (array overrides carry raw
    // words), so look for the end marker only, as the RF driver does.
    let mut p = list;
    loop {
        // SAFETY: per the contract, `p` is within the list.
        let word = unsafe { ptr::read(p) };
        if word == entry {
            return true;
        }
        if word == sys::END_OVERRIDE {
            return false;
        }
        p = p.wrapping_add(1);
    }
}

/// The element an entry holds, after its 16-bit length prefix.
fn element(data: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes([*data.first()?, *data.get(1)?]));
    data.get(LEN_PREFIX..LEN_PREFIX + len)
}
