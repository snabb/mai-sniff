// SPDX-License-Identifier: MIT OR Apache-2.0

//! The radio on Silicon Labs EFR32 through RAIL 3.
//!
//! RAIL's event callback copies each packet into [`PACKETS`] and chains BLE
//! windows, so neither waits on the main loop. The main loop's RAIL calls run
//! in critical sections, so the callback never sees them half done.

#![no_std]

use core::cell::RefCell;
use core::mem::MaybeUninit;
use core::ptr::null;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use critical_section::Mutex;
use silabs_sys as sys;
use sniff_ble::rf_channel;
use sniff_radio::{
    BleConfig, BlePacket, BlePhy, BleRxPhy, BleWindow, Config, Counters, Ieee802154Packet, Packet,
};

/// Packets the callback can hold for the main loop. A burst arrives faster
/// than one packet's UART time, so this absorbs bursts rather than sustained
/// overload.
const SLOTS: usize = 32;
/// A BLE PDU with 255 payload bytes and its CRC; an 802.15.4 PHR and PSDU
/// fit too.
const PACKET_MAX: usize = 2 + 255 + 3;
/// RAIL's receive FIFO, in words. It holds a packet only until the callback
/// copies it out.
const RX_FIFO_WORDS: usize = 512;
const RX_QUEUE_ENTRIES: usize = 16;

/// A window's receiver is turned on this early, for RAIL's turn-on time.
const RX_START_LEAD_US: u32 = 150;
/// The longest a packet being received keeps the radio from stopping: a
/// Coded S8 PDU with 255 bytes takes 17 ms.
const STOP_WAIT_US: u32 = 20_000;
/// A window starting sooner than this is started at once: RAIL could miss
/// a start that close.
const MIN_SCHEDULE_US: i32 = 50;

const MAX_WINDOWS: usize = 4;

/// The primary advertising channels [`BleConfig::ring`] goes round.
const RING: [u8; 3] = [37, 38, 39];

const SL_STATUS_OK: sys::sl_rail_status_t = 0;
const SL_RAIL_IDLE: sys::sl_rail_idle_mode_t = sys::SL_RAIL_IDLE as _;
/// `SL_RAIL_EFR32_HANDLE`, a cast bindgen does not carry over.
const SL_RAIL_EFR32_HANDLE: sys::sl_rail_handle_t = 0xFFFF_FFFF_usize as _;
/// `SL_RAIL_RX_PACKET_HANDLE_NEWEST`.
const RX_PACKET_HANDLE_NEWEST: sys::sl_rail_rx_packet_handle_t = 3_usize as _;
/// `SL_RAIL_RSSI_INVALID`, in quarter dBm.
const RSSI_INVALID: i16 = sys::SL_RAIL_RSSI_INVALID_DBM as i16 * 4;

const fn event(shift: sys::sl_rail_events_t_enum) -> sys::sl_rail_events_t {
    1 << shift
}
const EVENT_RX_PACKET_RECEIVED: u64 = event(sys::SL_RAIL_EVENT_RX_PACKET_RECEIVED_SHIFT);
const EVENT_RX_FIFO_OVERFLOW: u64 = event(sys::SL_RAIL_EVENT_RX_FIFO_OVERFLOW_SHIFT);
const EVENT_RX_SCHEDULED_RX_END: u64 = event(sys::SL_RAIL_EVENT_RX_SCHEDULED_RX_END_SHIFT);
const EVENT_RX_SCHEDULED_RX_MISSED: u64 = event(sys::SL_RAIL_EVENT_RX_SCHEDULED_RX_MISSED_SHIFT);
const EVENT_CAL_NEEDED: u64 = event(sys::SL_RAIL_EVENT_CAL_NEEDED_SHIFT);
const EVENTS: u64 = EVENT_RX_PACKET_RECEIVED
    | EVENT_RX_FIFO_OVERFLOW
    | EVENT_RX_SCHEDULED_RX_END
    | EVENT_RX_SCHEDULED_RX_MISSED
    | EVENT_CAL_NEEDED;

/// Bad CRCs are kept and the CRC stored, as on the TI radios: the
/// application decides what to keep.
const RX_OPTIONS: sys::sl_rail_rx_options_t = 1 << sys::SL_RAIL_RX_OPTION_STORE_CRC_SHIFT
    | 1 << sys::SL_RAIL_RX_OPTION_IGNORE_CRC_ERRORS_SHIFT;

/// Stays in receive after every packet, good or bad.
const RX_TRANSITIONS: sys::sl_rail_state_transitions_t = sys::sl_rail_state_transitions_t {
    success: sys::SL_RAIL_RF_STATE_RX,
    error: sys::SL_RAIL_RF_STATE_RX,
};

/// `SL_RAIL_UTIL_PROTOCOL_BLE_TIMING_*` defaults.
const BLE_TIMING: sys::sl_rail_state_timing_t = sys::sl_rail_state_timing_t {
    idle_to_rx: 100,
    tx_to_rx: 150,
    idle_to_tx: 100,
    rx_to_tx: 150,
    rxsearch_timeout: 0,
    tx_to_rxsearch_timeout: 0,
    tx_to_tx: 0,
};

/// `SL_RAIL_UTIL_PROTOCOL_IEEE802154_2P4GHZ_TIMING_*` defaults.
const IEEE802154_TIMING: sys::sl_rail_state_timing_t = sys::sl_rail_state_timing_t {
    idle_to_rx: 100,
    tx_to_rx: 182,
    idle_to_tx: 100,
    rx_to_tx: 192,
    rxsearch_timeout: 0,
    tx_to_rxsearch_timeout: 0,
    tx_to_tx: 0,
};

/// RAIL keeps pointers to the configuration and the buffers.
static mut RAIL_CONFIG: sys::sl_rail_config_t = unsafe { core::mem::zeroed() };
static mut RX_FIFO: [sys::sl_rail_fifo_buffer_align_t; RX_FIFO_WORDS] = [0; RX_FIFO_WORDS];
static mut RX_QUEUE: [sys::sl_rail_packet_queue_entry_t; RX_QUEUE_ENTRIES] = [0; RX_QUEUE_ENTRIES];

/// Received packets, a ring written only by the callback at [`HEAD`] and
/// read only by the main loop at [`TAIL`]. Zeroed, so that a slot's data is
/// initialised past the packet's end too.
static mut PACKETS: [MaybeUninit<Slot>; SLOTS] = [const { MaybeUninit::zeroed() }; SLOTS];
/// Slots filled; counts up and wraps.
static HEAD: AtomicUsize = AtomicUsize::new(0);
/// Slots freed; counts up and wraps.
static TAIL: AtomicUsize = AtomicUsize::new(0);

static SHARED: Mutex<RefCell<Shared>> = Mutex::new(RefCell::new(Shared::new()));

/// What a packet was received as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rx {
    Ble(BlePhy),
    Ieee802154,
}

/// A received packet.
struct Slot {
    rx: Rx,
    channel: u8,
    /// Preamble start on RAIL's microsecond clock.
    time_us: u32,
    rssi_dbm: i8,
    lqi: u8,
    sub_phy_id: u8,
    crc_ok: bool,
    len: u16,
    data: [u8; PACKET_MAX],
}

/// A [`BleWindow`] on RAIL's microsecond clock.
#[derive(Debug, Clone, Copy)]
struct Window {
    channel: u8,
    phy: BlePhy,
    access_address: u32,
    crc_init: u32,
    start_us: u32,
    end_us: u32,
}

/// Windows queued, oldest first.
struct Windows {
    buf: [Window; MAX_WINDOWS],
    first: usize,
    len: usize,
}

impl Windows {
    const fn new() -> Self {
        const W: Window = Window {
            channel: 0,
            phy: BlePhy::Le1M,
            access_address: 0,
            crc_init: 0,
            start_us: 0,
            end_us: 0,
        };
        Self {
            buf: [W; MAX_WINDOWS],
            first: 0,
            len: 0,
        }
    }

    fn front(&self) -> Option<Window> {
        (self.len > 0).then(|| self.buf[self.first])
    }

    fn push(&mut self, w: Window) {
        self.buf[(self.first + self.len) % MAX_WINDOWS] = w;
        self.len += 1;
    }

    fn pop(&mut self) {
        self.first = (self.first + 1) % MAX_WINDOWS;
        self.len -= 1;
    }
}

/// The protocol and PHY RAIL has loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    None,
    Ble(BlePhy),
    Ieee802154,
}

/// State the callback and the main loop share.
struct Shared {
    /// Continuous reception, which runs while no window is queued; `None`
    /// when stopped.
    running: Option<Config>,
    protocol: Protocol,
    /// What packets arriving now are labelled with; `None` drops them.
    label: Option<(Rx, u8)>,
    /// Queued windows; the first one is with RAIL whenever there are any.
    windows: Windows,
    counters: Counters,
    cal_needed: bool,
}

fn ok(status: sys::sl_rail_status_t) -> bool {
    status == SL_STATUS_OK
}

impl Shared {
    const fn new() -> Self {
        Self {
            running: None,
            protocol: Protocol::None,
            label: None,
            windows: Windows::new(),
            counters: Counters {
                crc_ok: 0,
                crc_bad: 0,
                dropped: 0,
            },
            cal_needed: false,
        }
    }

    /// Stop the radio and drop the windows.
    ///
    /// # Safety
    ///
    /// `h` is the RAIL handle.
    unsafe fn halt(&mut self, h: sys::sl_rail_handle_t) {
        // SAFETY: per the contract.
        unsafe { idle(h) };
        self.label = None;
        self.windows = Windows::new();
    }

    /// Load BLE on `phy` with the given link parameters. The radio must be
    /// idle.
    ///
    /// # Safety
    ///
    /// `h` is the RAIL handle.
    unsafe fn load_ble(
        &mut self,
        h: sys::sl_rail_handle_t,
        phy: BlePhy,
        access_address: u32,
        crc_init: u32,
        channel: u8,
    ) -> bool {
        // SAFETY: plain RAIL calls with the handle, on an idle radio.
        unsafe {
            if self.protocol != Protocol::Ble(phy) {
                let was = self.protocol;
                self.protocol = Protocol::None;
                if was == Protocol::Ieee802154 {
                    sys::sl_rail_ieee802154_deinit(h);
                }
                if !matches!(was, Protocol::Ble(_)) && !ok(sys::sl_rail_ble_init(h)) {
                    return false;
                }
                let status = match phy {
                    BlePhy::Le1M => sys::sl_rail_ble_config_phy_1_mbps(h),
                    BlePhy::Le2M => sys::sl_rail_ble_config_phy_2_mbps(h),
                    // Either coding receives both; each packet says which.
                    BlePhy::LeCoded => sys::sl_rail_ble_config_phy_coded(
                        h,
                        sys::SL_RAIL_BLE_CODING_125_KBPS as sys::sl_rail_ble_coding_t,
                    ),
                };
                // A PHY's configuration resets the timings.
                if !(ok(status) && configure(h, BLE_TIMING)) {
                    sys::sl_rail_ble_deinit(h);
                    return false;
                }
                self.protocol = Protocol::Ble(phy);
            }
            let params = sys::sl_rail_ble_state_t {
                crc_init,
                access_address,
                logical_channel: channel.into(),
                disable_whitening: false,
                white_init: 0,
            };
            if !ok(sys::sl_rail_ble_config_channel_radio_params(h, &params)) {
                return false;
            }
        }
        self.label = Some((Rx::Ble(phy), channel));
        true
    }

    /// Load 802.15.4 on `channel`. The radio must be idle.
    ///
    /// # Safety
    ///
    /// `h` is the RAIL handle.
    unsafe fn load_ieee802154(&mut self, h: sys::sl_rail_handle_t, channel: u8) -> bool {
        if self.protocol != Protocol::Ieee802154 {
            let was = self.protocol;
            self.protocol = Protocol::None;
            let config = sys::sl_rail_ieee802154_config_t {
                p_addresses: null(),
                // Auto-ack stays off, but its transitions must be valid states.
                ack_config: sys::sl_rail_auto_ack_config_t {
                    rx_transitions: RX_TRANSITIONS,
                    tx_transitions: RX_TRANSITIONS,
                    ..Default::default()
                },
                timings: IEEE802154_TIMING,
                frames_mask: (sys::SL_RAIL_IEEE802154_ACCEPT_STANDARD_FRAMES
                    | sys::SL_RAIL_IEEE802154_ACCEPT_ACK_FRAMES
                    | sys::SL_RAIL_IEEE802154_ACCEPT_MULTIPURPOSE_FRAMES)
                    as u8,
                promiscuous_mode: true,
                ..Default::default()
            };
            // SAFETY: plain RAIL calls with the handle, on an idle radio.
            unsafe {
                if matches!(was, Protocol::Ble(_)) {
                    sys::sl_rail_ble_deinit(h);
                }
                if !(ok(sys::sl_rail_ieee802154_init(h, &config))
                    && ok(sys::sl_rail_ieee802154_config_2p4_ghz_radio(h))
                    && configure(h, IEEE802154_TIMING))
                {
                    sys::sl_rail_ieee802154_deinit(h);
                    return false;
                }
            }
            self.protocol = Protocol::Ieee802154;
        }
        self.label = Some((Rx::Ieee802154, channel));
        true
    }

    /// Start continuous reception per [`Shared::running`]; on failure, stop.
    ///
    /// # Safety
    ///
    /// `h` is the RAIL handle; the radio is idle.
    unsafe fn start_continuous(&mut self, h: sys::sl_rail_handle_t) {
        // SAFETY: per the contract.
        let started = unsafe {
            match self.running {
                Some(Config::Ble(c)) => {
                    self.load_ble(h, c.phy, c.access_address, c.crc_init, c.channel)
                        && ok(sys::sl_rail_start_rx(
                            h,
                            rf_channel(c.channel).into(),
                            null(),
                        ))
                }
                Some(Config::Ieee802154(c)) => {
                    self.load_ieee802154(h, c.channel)
                        && ok(sys::sl_rail_start_rx(h, c.channel.into(), null()))
                }
                None => return,
            }
        };
        if !started {
            self.running = None;
            self.label = None;
        }
    }

    /// Hand the first window to RAIL, dropping those that have ended or
    /// that RAIL refuses. `false` if none is left.
    ///
    /// # Safety
    ///
    /// `h` is the RAIL handle; the radio is idle.
    unsafe fn start_window(&mut self, h: sys::sl_rail_handle_t) -> bool {
        while let Some(w) = self.windows.front() {
            // SAFETY: per the contract.
            unsafe {
                let now = sys::sl_rail_get_time(h);
                if w.end_us.wrapping_sub(now) as i32 > 0
                    && self.load_ble(h, w.phy, w.access_address, w.crc_init, w.channel)
                {
                    let start = w.start_us.wrapping_sub(RX_START_LEAD_US);
                    let config = sys::sl_rail_scheduled_rx_config_t {
                        start,
                        start_mode: if start.wrapping_sub(now) as i32 > MIN_SCHEDULE_US {
                            sys::SL_RAIL_TIME_ABSOLUTE
                        } else {
                            sys::SL_RAIL_TIME_DISABLED
                        } as sys::sl_rail_time_mode_t,
                        end: w.end_us,
                        end_mode: sys::SL_RAIL_TIME_ABSOLUTE as sys::sl_rail_time_mode_t,
                        // Receive on to the window's end, and finish a
                        // packet that has synced by then.
                        rx_transition_end_schedule: 0,
                        hard_window_end: 0,
                    };
                    if ok(sys::sl_rail_start_scheduled_rx(
                        h,
                        rf_channel(w.channel).into(),
                        &config,
                        null(),
                    )) {
                        return true;
                    }
                }
            }
            self.windows.pop();
        }
        false
    }

    /// The first window ended: start the next, or continuous reception.
    ///
    /// # Safety
    ///
    /// `h` is the RAIL handle.
    unsafe fn window_ended(&mut self, h: sys::sl_rail_handle_t) {
        // `sl_rail_idle` posts no end, so a window the main loop stopped
        // ends nothing here.
        if self.windows.len == 0 {
            return;
        }
        self.windows.pop();
        // SAFETY: per the contract.
        unsafe {
            idle(h);
            self.label = None;
            if !self.start_window(h) {
                self.start_continuous(h);
            }
        }
    }

    /// Copy the packet the callback is for into [`PACKETS`].
    ///
    /// # Safety
    ///
    /// `h` is the RAIL handle; call from the callback only.
    unsafe fn receive(&mut self, h: sys::sl_rail_handle_t) {
        let Some((rx, channel)) = self.label else {
            return;
        };
        let mut info = sys::sl_rail_rx_packet_info_t::default();
        // SAFETY: per the contract; RAIL frees the packet after the callback.
        unsafe {
            let packet = sys::sl_rail_get_rx_packet_info(h, RX_PACKET_HANDLE_NEWEST, &mut info);
            if packet.is_null() {
                return;
            }
            let crc_ok = match info.packet_status {
                sys::SL_RAIL_RX_PACKET_READY_SUCCESS => true,
                sys::SL_RAIL_RX_PACKET_READY_CRC_ERROR => false,
                _ => return,
            };
            let c = &mut self.counters;
            if crc_ok {
                c.crc_ok = c.crc_ok.wrapping_add(1);
            } else {
                c.crc_bad = c.crc_bad.wrapping_add(1);
            }
            let head = HEAD.load(Ordering::Relaxed);
            let full = head.wrapping_sub(TAIL.load(Ordering::Acquire)) >= SLOTS;
            let mut details = sys::sl_rail_rx_packet_details_t::default();
            if full
                || usize::from(info.packet_bytes) > PACKET_MAX
                || !ok(sys::sl_rail_get_rx_packet_details(h, packet, &mut details))
            {
                c.dropped = c.dropped.wrapping_add(1);
                return;
            }
            details.time_received.total_packet_bytes = info.packet_bytes;
            sys::sl_rail_get_rx_time_preamble_start(h, &mut details);
            // Field by field, so the data is copied only once.
            let slot = (*(&raw mut PACKETS))[head % SLOTS].as_mut_ptr();
            sys::sl_rail_copy_rx_packet(h, (&raw mut (*slot).data).cast(), &info);
            (&raw mut (*slot).rx).write(rx);
            (&raw mut (*slot).channel).write(channel);
            (&raw mut (*slot).time_us).write(details.time_received.packet_time);
            (&raw mut (*slot).rssi_dbm).write(details.rssi_dbm);
            (&raw mut (*slot).lqi).write(details.lqi);
            (&raw mut (*slot).sub_phy_id).write(details.sub_phy_id);
            (&raw mut (*slot).crc_ok).write(crc_ok);
            (&raw mut (*slot).len).write(info.packet_bytes);
            HEAD.store(head.wrapping_add(1), Ordering::Release);
        }
    }
}

/// Settings each protocol's and PHY's initialisation resets.
///
/// # Safety
///
/// `h` is the RAIL handle.
unsafe fn configure(h: sys::sl_rail_handle_t, mut timing: sys::sl_rail_state_timing_t) -> bool {
    // SAFETY: per the contract.
    unsafe {
        ok(sys::sl_rail_set_state_timing(h, &mut timing))
            && ok(sys::sl_rail_set_rx_transitions(h, &RX_TRANSITIONS))
            && ok(sys::sl_rail_config_rx_options(h, RX_OPTIONS, RX_OPTIONS))
    }
}

/// Stop the radio at once, dropping a packet being received.
///
/// # Safety
///
/// `h` is the RAIL handle.
unsafe fn idle(h: sys::sl_rail_handle_t) {
    // SAFETY: per the contract.
    unsafe { sys::sl_rail_idle(h, sys::SL_RAIL_IDLE_ABORT as sys::sl_rail_idle_mode_t, true) };
}

unsafe extern "C" fn on_event(h: sys::sl_rail_handle_t, events: sys::sl_rail_events_t) {
    critical_section::with(|cs| {
        let mut s = SHARED.borrow_ref_mut(cs);
        // SAFETY: RAIL passes its handle; this is the callback.
        unsafe {
            // Before the window end, which a packet completing at the end
            // shares a call with.
            if events & EVENT_RX_PACKET_RECEIVED != 0 {
                s.receive(h);
            }
            if events & (EVENT_RX_SCHEDULED_RX_END | EVENT_RX_SCHEDULED_RX_MISSED) != 0 {
                s.window_ended(h);
            }
        }
        if events & EVENT_RX_FIFO_OVERFLOW != 0 {
            s.counters.dropped = s.counters.dropped.wrapping_add(1);
        }
        if events & EVENT_CAL_NEEDED != 0 {
            s.cal_needed = true;
        }
    });
}

/// RAIL's 32-bit microsecond clock extended to 64 bits.
///
/// Correct as long as [`Clock::now_us`] runs at least once per half wrap
/// (about 35 minutes).
struct Clock {
    last_us: u64,
}

impl Clock {
    fn now_us(&mut self, h: sys::sl_rail_handle_t) -> u64 {
        // SAFETY: plain read with the handle.
        let t = unsafe { sys::sl_rail_get_time(h) };
        self.last_us += u64::from(t.wrapping_sub(self.last_us as u32));
        self.last_us
    }

    /// Extend `t`, within about 35 minutes of the last reading.
    fn extend_us(&self, t: u32) -> u64 {
        self.last_us
            .wrapping_add_signed(i64::from(t.wrapping_sub(self.last_us as u32) as i32))
    }
}

/// The radio.
pub struct Radio {
    handle: sys::sl_rail_handle_t,
    clock: Clock,
    config: Option<Config>,
}

impl Radio {
    /// Take the radio and initialise RAIL. Call after the platform start-up,
    /// with interrupts enabled.
    ///
    /// # Panics
    ///
    /// On a second call, or if RAIL refuses to initialise.
    pub fn new() -> Self {
        static TAKEN: AtomicBool = AtomicBool::new(false);
        assert!(!TAKEN.swap(true, Ordering::Relaxed), "radio already taken");
        let mut handle = SL_RAIL_EFR32_HANDLE;
        // SAFETY: the statics are touched only here before RAIL has them,
        // and RAIL keeps pointers to them for the rest of the program.
        unsafe {
            let config = &raw mut RAIL_CONFIG;
            (*config).events_callback = Some(on_event);
            (*config).rx_packet_queue_entries = RX_QUEUE_ENTRIES as u16;
            (*config).p_rx_packet_queue = (&raw mut RX_QUEUE).cast();
            (*config).rx_fifo_bytes = (RX_FIFO_WORDS * 4) as u16;
            (*config).p_rx_fifo_buffer = (&raw mut RX_FIFO).cast();
            let status = sys::sl_rail_init(&mut handle, config, None);
            assert!(ok(status), "sl_rail_init: {status:#x}");
            let status =
                sys::sl_rail_config_cal(handle, sys::SL_RAIL_CAL_TEMP | sys::SL_RAIL_CAL_ONETIME);
            assert!(ok(status), "sl_rail_config_cal: {status:#x}");
            let status = sys::sl_rail_config_events(handle, u64::MAX, EVENTS);
            assert!(ok(status), "sl_rail_config_events: {status:#x}");
        }
        Self {
            handle,
            clock: Clock { last_us: 0 },
            config: None,
        }
    }

    /// Run `f` on the shared state, with RAIL's callback held off.
    fn with<R>(&self, f: impl FnOnce(&mut Shared, sys::sl_rail_handle_t) -> R) -> R {
        critical_section::with(|cs| f(&mut SHARED.borrow_ref_mut(cs), self.handle))
    }

    /// Stop the radio, letting a packet being received finish first: the
    /// application moves on once a reply would have synced, counting on that
    /// reply arriving whole. RAIL's interrupt finishes the packet, so the
    /// wait is outside the critical section.
    fn stop_gracefully(&mut self) {
        let h = self.handle;
        // SAFETY: plain RAIL calls with the handle.
        unsafe {
            self.with(|_, h| sys::sl_rail_idle(h, SL_RAIL_IDLE, false));
            let start = sys::sl_rail_get_time(h);
            while sys::sl_rail_get_radio_state(h) != sys::SL_RAIL_RF_STATE_IDLE as u8
                && sys::sl_rail_get_time(h).wrapping_sub(start) < STOP_WAIT_US
            {}
        }
    }

    /// Move BLE's continuous reception to what `f` makes of its
    /// configuration. `false`, changing nothing, unless BLE is received, no
    /// window is queued and `f` returns a configuration.
    fn move_ble(&mut self, f: impl FnOnce(BleConfig) -> Option<BleConfig>) -> bool {
        // Only the main loop changes these, so they still hold after the
        // stop.
        let next = self.with(|s, _| match s.running {
            Some(Config::Ble(c)) if s.windows.len == 0 => f(c),
            _ => None,
        });
        let Some(next) = next else {
            return false;
        };
        self.stop_gracefully();
        let config = Config::Ble(next);
        self.config = Some(config);
        self.with(|s, h| {
            s.running = Some(config);
            s.label = None;
            // SAFETY: RAIL calls with the handle; the radio is idle.
            unsafe { s.start_continuous(h) };
        });
        true
    }

    /// Calibrate when RAIL asked to and no window is queued.
    fn service(&mut self) {
        self.with(|s, h| {
            if !s.cal_needed || s.windows.len > 0 {
                return;
            }
            s.cal_needed = false;
            // SAFETY: RAIL calls with the handle, the radio idle meanwhile.
            unsafe {
                s.halt(h);
                sys::sl_rail_calibrate(h, core::ptr::null_mut(), sys::SL_RAIL_CAL_ALL_PENDING);
                s.start_continuous(h);
            }
        });
    }
}

fn clear_packets() {
    TAIL.store(HEAD.load(Ordering::Acquire), Ordering::Release);
}

impl Default for Radio {
    fn default() -> Self {
        Self::new()
    }
}

impl sniff_radio::Radio for Radio {
    const MAX_WINDOWS: usize = MAX_WINDOWS;

    fn now_ns(&mut self) -> u64 {
        self.clock.now_us(self.handle) * 1000
    }

    fn start(&mut self, config: &Config) {
        let config = match *config {
            Config::Ble(c) if c.ring && !RING.contains(&c.channel) => Config::Ble(BleConfig {
                channel: RING[0],
                ..c
            }),
            c => c,
        };
        // RAIL still reports a packet that completed before the radio was
        // stopped. Stopping in a critical section of its own lets that
        // happen before there is a new label to put on it.
        self.stop();
        self.config = Some(config);
        self.with(|s, h| {
            s.running = Some(config);
            s.counters = Counters::default();
            // SAFETY: RAIL calls with the handle; the radio is idle.
            unsafe { s.start_continuous(h) };
        });
    }

    fn stop(&mut self) {
        self.with(|s, h| {
            // SAFETY: RAIL calls with the handle.
            unsafe { s.halt(h) };
            s.running = None;
            clear_packets();
        });
    }

    fn listen_ble(&mut self, window: &BleWindow) -> bool {
        if self.now_ns() >= window.end_ns {
            return false;
        }
        let first =
            self.with(|s, _| matches!(s.running, Some(Config::Ble(_))) && s.windows.len == 0);
        if first {
            self.stop_gracefully();
        }
        self.with(|s, h| {
            if !matches!(s.running, Some(Config::Ble(_))) || s.windows.len == MAX_WINDOWS {
                if first {
                    // SAFETY: RAIL calls with the handle; the radio is idle.
                    unsafe { s.start_continuous(h) };
                }
                return false;
            }
            s.windows.push(Window {
                channel: window.channel,
                phy: window.phy,
                access_address: window.access_address,
                crc_init: window.crc_init,
                start_us: (window.start_ns / 1000) as u32,
                end_us: (window.end_ns / 1000) as u32,
            });
            if s.windows.len == 1 {
                // SAFETY: RAIL calls with the handle; the radio is idle
                // after `idle`.
                unsafe {
                    idle(h);
                    s.label = None;
                    if !s.start_window(h) {
                        s.start_continuous(h);
                    }
                }
            }
            true
        })
    }

    fn set_ble_channel(&mut self, channel: u8) -> bool {
        self.move_ble(|c| (!c.ring).then_some(BleConfig { channel, ..c }))
    }

    fn advance_ring(&mut self) -> bool {
        self.move_ble(|c| {
            let i = RING.iter().position(|&r| r == c.channel).unwrap_or(0);
            c.ring.then_some(BleConfig {
                channel: RING[(i + 1) % RING.len()],
                ..c
            })
        })
    }

    fn ring_channel(&mut self) -> Option<u8> {
        self.with(|s, _| match s.running {
            Some(Config::Ble(c)) if c.ring && s.windows.len == 0 => Some(c.channel),
            _ => None,
        })
    }

    fn pending_windows(&mut self) -> usize {
        self.with(|s, _| s.windows.len)
    }

    fn energy_scan(&mut self, channel: u8, duration_us: u32) -> Option<i8> {
        self.config = None;
        let h = self.handle;
        let started = self.with(|s, h| {
            // SAFETY: RAIL calls with the handle.
            unsafe {
                s.halt(h);
                s.running = None;
                clear_packets();
                let started = s.load_ieee802154(h, channel)
                    && ok(sys::sl_rail_start_rx(h, channel.into(), null()));
                // Frames heard meanwhile are not wanted.
                s.label = None;
                started
            }
        });
        let mut max = None;
        if started {
            let end = self.clock.now_us(h) + u64::from(duration_us);
            while self.clock.now_us(h) < end {
                // SAFETY: plain read with the handle; changes nothing.
                let rssi = unsafe { sys::sl_rail_get_rssi(h, 0) };
                if rssi != RSSI_INVALID {
                    max = max.max(Some(rssi));
                }
            }
        }
        // SAFETY: RAIL calls with the handle.
        self.with(|s, h| unsafe { s.halt(h) });
        max.map(|q| q.div_euclid(4).clamp(i8::MIN.into(), i8::MAX.into()) as i8)
    }

    fn is_running(&self) -> bool {
        self.with(|s, _| s.running.is_some())
    }

    fn config(&self) -> Option<&Config> {
        self.config.as_ref()
    }

    fn next_packet<R>(&mut self, f: impl FnOnce(&Packet<'_>) -> R) -> Option<R> {
        let mut f = Some(f);
        loop {
            let tail = TAIL.load(Ordering::Relaxed);
            if HEAD.load(Ordering::Acquire) == tail {
                self.service();
                return None;
            }
            // SAFETY: the callback filled this slot before moving `HEAD`
            // past it, and does not write it again until `TAIL` passes it.
            let slot = unsafe { (*(&raw const PACKETS))[tail % SLOTS].assume_init_ref() };
            let data = &slot.data[..usize::from(slot.len)];
            let timestamp_ns = self.clock.extend_us(slot.time_us) * 1000;
            let packet = match slot.rx {
                Rx::Ble(phy) => (data.len() >= 2 + 3).then(|| {
                    Packet::Ble(BlePacket {
                        timestamp_ns,
                        channel: slot.channel,
                        phy: match phy {
                            BlePhy::Le1M => BleRxPhy::Le1M,
                            BlePhy::Le2M => BleRxPhy::Le2M,
                            BlePhy::LeCoded if slot.sub_phy_id == 0 => BleRxPhy::LeCodedS2,
                            BlePhy::LeCoded => BleRxPhy::LeCodedS8,
                        },
                        rssi_dbm: slot.rssi_dbm,
                        crc_ok: slot.crc_ok,
                        pdu_and_crc: data,
                    })
                }),
                // RAIL keeps the PHR in front of the PSDU.
                Rx::Ieee802154 => data.get(1..).filter(|p| p.len() >= 2).map(|psdu| {
                    Packet::Ieee802154(Ieee802154Packet {
                        timestamp_ns,
                        channel: slot.channel,
                        rssi_dbm: slot.rssi_dbm,
                        fcs_ok: slot.crc_ok,
                        correlation: slot.lqi / 4,
                        psdu,
                    })
                }),
            };
            let result = packet.map(|p| f.take().expect("called once")(&p));
            TAIL.store(tail.wrapping_add(1), Ordering::Release);
            // A malformed packet is skipped rather than ending the drain.
            if result.is_some() {
                return result;
            }
        }
    }

    fn counters(&mut self) -> Counters {
        self.with(|s, _| s.counters)
    }
}
