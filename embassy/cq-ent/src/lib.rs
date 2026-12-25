//! Chaos Quartz on-board entropy, shared by the ESP32 and ESP32-S3 CSI firmware.
//!
//! Same pattern as the ChaosWatcher P4:
//!   raw samples per source -> SP 800-90B health tests per source (RCT + APT)
//!   -> SHA3-512 over a block of healthy samples -> CHVS record (the P4's frame)
//! and, when Tessa asks, raw samples of one source as CHRW records for the
//! SP 800-90B assessment (never pooled).
//!
//! Frames (identical to tessa-harvest/chvs.nim):
//!   SYNC A5 5A C3 3C | magic | u32 plen | u16 meta_len | meta JSON | payload | u64 ns | CRC32
//!   plen = 2 + meta_len + payload.len(); CRC32 (zlib, big-endian) over magic..ns.
#![no_std]

use sha3::{Digest, Sha3_512};

pub const SYNC: [u8; 4] = [0xA5, 0x5A, 0xC3, 0x3C];

/// The raw sources. Each is its own 8-bit symbol stream with its own health tests.
/// v6 (2026-12-24): source parity with the ChaosWatcher P4 (camera and mic left out: these
/// boards have neither). Every source is stir only at zero credit until it is assessed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Src {
    /// hardware RNG register, one byte per read (RF on: Wi-Fi is always listening)
    Rng = 0,
    /// TIMG RTC calibration: XTAL cycles counted over 64 cycles of the RC slow oscillator, low
    /// 8 bits. The hardware counts; the task only starts it and collects the result later
    Jitter = 1,
    /// CSI: low 2 bits of the I value of 4 usable subcarriers, packed into a byte
    CsiBits = 2,
    /// CSI: low byte of the packet arrival delta in microseconds
    CsiTime = 3,
    /// idle ADC1 pin, low 8 bits of a 12-bit reading
    Adc = 4,
    /// Wi-Fi RSSI, noise floor and RSSI change of the two watched transmitters (rx_ctrl)
    RfWifi = 5,
    /// CPU cycle counter between real asynchronous events (CSI and BLE packet callbacks)
    Timing = 6,
    /// passive BLE adverts: RSSI, RSSI change, arrival gap, payload xor (addresses never leave)
    RfBt = 7,
    /// on-die temperature sensor (S3 only), low byte, one sample per changed reading
    Thermal = 8,
    /// capacitive touch pad left floating (original ESP32 only), low byte of the count
    Touch = 9,
}

pub const N_SRC: usize = 10;
pub const SRC_NAMES: [&str; N_SRC] =
    ["rng", "jitter", "csi-bits", "csi-time", "adc", "rf-wifi", "timing", "rf-bt", "thermal", "touch"];
pub const ALL_SRC: [Src; N_SRC] = [
    Src::Rng, Src::Jitter, Src::CsiBits, Src::CsiTime, Src::Adc,
    Src::RfWifi, Src::Timing, Src::RfBt, Src::Thermal, Src::Touch,
];

impl Src {
    pub fn from_name(s: &str) -> Option<Src> {
        SRC_NAMES.iter().position(|n| *n == s).map(|i| ALL_SRC[i])
    }
    pub fn from_u8(i: u8) -> Option<Src> {
        ALL_SRC.get(i as usize).copied()
    }
    /// sources that arrive from radio callbacks through the lossy queue (not polled by the task)
    pub fn queued(self) -> bool {
        matches!(self, Src::CsiBits | Src::CsiTime | Src::RfWifi | Src::Timing | Src::RfBt)
    }
}

/// Provisional min-entropy per 8-bit sample, used ONLY to set health-test cutoffs until each
/// source is assessed on each board. Deliberately low, so a healthy source doesn't false-alarm.
/// They are never a credit claim.
pub const PROVISIONAL_H: [f64; N_SRC] = [6.0, 1.0, 1.0, 1.0, 1.0, 0.5, 2.0, 1.0, 0.5, 0.5];

// ── small per-source helpers (pure, host-tested) ────────────────────────────────

/// xor-fold a 32-bit value to a byte
pub fn fold32(x: u32) -> u8 {
    (x ^ (x >> 8) ^ (x >> 16) ^ (x >> 24)) as u8
}

/// rf-wifi sample: RSSI, noise floor and the RSSI change since this transmitter's last packet
pub fn rf_wifi_byte(rssi: i8, noise: i8, delta: i8) -> u8 {
    (rssi as u8) ^ (noise as u8).rotate_left(4) ^ (delta as u8).wrapping_mul(29)
}

/// rf-wifi (v7): pass a packet's reading on only when the RSSI or the noise floor changed since
/// this transmitter's last packet. Near a transmitter the RSSI sits on one value for seconds
/// (measured 2026-12-25: the S3 heard the P4 at -36 dBm 90% of the time, runs up to 106 readings
/// at 10 a second), so every-packet samples repeat and the RCT fires on a healthy link.
pub fn rf_wifi_changed(rssi: i8, last_rssi: i8, noise: i8, last_noise: i8) -> bool {
    rssi != last_rssi || noise != last_noise
}

/// ADC noise probe (v7): before the ADC feeds anything, look at its first PROBE_N readings. An
/// idle pin sitting at a rail or in the converter's dead zone reads the same few codes, which
/// only trips the health tests (v6 on the S3: 3 RCT failures, then off). If the low byte takes
/// fewer than PROBE_MIN_DISTINCT values, the pin has no usable noise and the ADC stays out.
pub const PROBE_N: u16 = 256;
pub const PROBE_MIN_DISTINCT: u16 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Probe {
    Running,
    Usable,
    NoNoise,
}

pub struct NoiseProbe {
    pub n: u16,
    pub min: u16,
    pub max: u16,
    seen: [u32; 8],
    pub state: Probe,
}

impl NoiseProbe {
    pub const fn new() -> Self {
        NoiseProbe { n: 0, min: u16::MAX, max: 0, seen: [0; 8], state: Probe::Running }
    }
    pub fn distinct(&self) -> u16 {
        self.seen.iter().map(|w| w.count_ones() as u16).sum()
    }
    pub fn feed(&mut self, v: u16) -> Probe {
        if self.state != Probe::Running {
            return self.state;
        }
        self.n += 1;
        self.min = self.min.min(v);
        self.max = self.max.max(v);
        let b = (v & 0xff) as usize;
        self.seen[b >> 5] |= 1 << (b & 31);
        if self.n >= PROBE_N {
            self.state = if self.distinct() >= PROBE_MIN_DISTINCT { Probe::Usable } else { Probe::NoNoise };
        }
        self.state
    }
}

impl Default for NoiseProbe {
    fn default() -> Self {
        Self::new()
    }
}

/// A slowly changing reading (thermal): pass it on only when it changes, like the P4 does,
/// so a stuck sensor sends nothing instead of identical bytes.
pub struct OnChange {
    last: Option<u32>,
}

impl OnChange {
    pub const fn new() -> Self {
        OnChange { last: None }
    }
    pub fn take(&mut self, v: u32) -> Option<u8> {
        if self.last == Some(v) {
            return None;
        }
        self.last = Some(v);
        Some(v as u8)
    }
}

impl Default for OnChange {
    fn default() -> Self {
        Self::new()
    }
}

// ── SP 800-90B 4.4 health tests ─────────────────────────────────────────────────

pub const APT_WINDOW: u32 = 512; // non-binary samples
const ALPHA_LOG2: f64 = -20.0; // false-positive rate 2^-20

/// RCT cutoff C = 1 + ceil(-log2(alpha) / H)   (SP 800-90B 4.4.1)
pub fn rct_cutoff(h: f64) -> u32 {
    1 + libm::ceil(-ALPHA_LOG2 / h) as u32
}

/// APT cutoff: 1 + the smallest k with P(Binomial(W, 2^-H) <= k) >= 1 - alpha   (4.4.2)
pub fn apt_cutoff(h: f64) -> u32 {
    let w = APT_WINDOW as f64;
    let p = libm::pow(2.0, -h);
    let tail = libm::pow(2.0, ALPHA_LOG2);
    // pmf by recurrence in log space; cdf from the top tail to keep precision
    let lq = libm::log(1.0 - p);
    let lp = libm::log(p);
    let mut lpmf = [0f64; APT_WINDOW as usize + 1];
    lpmf[0] = w * lq;
    for k in 1..=APT_WINDOW as usize {
        let kf = k as f64;
        lpmf[k] = lpmf[k - 1] + libm::log((w - kf + 1.0) / kf) + lp - lq;
    }
    let mut upper = 0.0; // P(X > k)
    let mut k = APT_WINDOW as usize;
    while k > 0 {
        let next = upper + libm::exp(lpmf[k]);
        if next > tail {
            break; // P(X > k-1) would exceed alpha, so k is the critical value
        }
        upper = next;
        k -= 1;
    }
    1 + k as u32
}

#[derive(Clone, Copy)]
pub struct Health {
    rct_c: u32,
    apt_c: u32,
    last: u8,
    run: u32,
    apt_ref: u8,
    apt_n: u32,
    apt_hits: u32,
    started: bool,
    pub rct_fails: u32,
    pub apt_fails: u32,
    pub samples: u32,
    /// set by a failure, cleared once the next full APT window passes cleanly
    pub failed: bool,
}

impl Health {
    pub fn new(h: f64) -> Self {
        Health {
            rct_c: rct_cutoff(h),
            apt_c: apt_cutoff(h),
            last: 0,
            run: 0,
            apt_ref: 0,
            apt_n: 0,
            apt_hits: 0,
            started: false,
            rct_fails: 0,
            apt_fails: 0,
            samples: 0,
            failed: false,
        }
    }

    pub fn cutoffs(&self) -> (u32, u32) {
        (self.rct_c, self.apt_c)
    }

    /// Feed one sample; returns true if the source is currently healthy.
    pub fn feed(&mut self, x: u8) -> bool {
        self.samples = self.samples.wrapping_add(1);
        // RCT
        if self.started && x == self.last {
            self.run += 1;
            if self.run >= self.rct_c {
                self.rct_fails += 1;
                self.failed = true;
                self.run = 1;
            }
        } else {
            self.last = x;
            self.run = 1;
        }
        self.started = true;
        // APT
        if self.apt_n == 0 {
            self.apt_ref = x;
            self.apt_hits = 1;
            self.apt_n = 1;
        } else {
            if x == self.apt_ref {
                self.apt_hits += 1;
            }
            self.apt_n += 1;
            if self.apt_hits >= self.apt_c && !self.failed {
                self.apt_fails += 1;
                self.failed = true;
            }
            if self.apt_n == APT_WINDOW {
                if self.apt_hits < self.apt_c && self.run < self.rct_c {
                    self.failed = false; // a clean window: healthy again
                }
                self.apt_n = 0;
            }
        }
        !self.failed
    }
}

// ── conditioning ────────────────────────────────────────────────────────────────

/// Raw bytes hashed into one 64-byte output block.
pub const BLOCK_RAW: usize = 2048;

pub struct Conditioner {
    h: Sha3_512,
    pub fed: usize,
    pub per_src: [u32; N_SRC],
    pub health: [Health; N_SRC],
    pub blocks: u32,
    pub dropped: [u32; N_SRC],
    /// a source with MAX_FAILS health failures is off for the rest of this boot: an intermittently
    /// failing source must not keep slipping samples into the hash between failures
    pub off: [bool; N_SRC],
}

pub const MAX_FAILS: u32 = 3;

impl Default for Conditioner {
    fn default() -> Self {
        Self::new()
    }
}

impl Conditioner {
    pub fn new() -> Self {
        let mut health = [Health::new(1.0); N_SRC];
        for (i, hl) in health.iter_mut().enumerate() {
            *hl = Health::new(PROVISIONAL_H[i]);
        }
        Conditioner { h: Sha3_512::new(), fed: 0, per_src: [0; N_SRC], health, blocks: 0, dropped: [0; N_SRC], off: [false; N_SRC] }
    }

    /// Health-test one sample; only healthy samples go into the hash. Every source's samples
    /// are domain-separated by a prefix byte so streams can't alias each other.
    pub fn feed(&mut self, src: Src, x: u8) {
        let i = src as usize;
        if self.off[i] {
            self.dropped[i] += 1;
            return;
        }
        let ok = self.health[i].feed(x);
        if self.health[i].rct_fails + self.health[i].apt_fails >= MAX_FAILS {
            self.off[i] = true;
        }
        if ok && !self.off[i] {
            self.h.update([src as u8, x]);
            self.fed += 1;
            self.per_src[i] += 1;
        } else {
            self.dropped[i] += 1;
        }
    }

    pub fn ready(&self) -> bool {
        self.fed >= BLOCK_RAW
    }

    /// Finish a block: the 64-byte SHA3-512 output, and per-source counts for the meta.
    pub fn take(&mut self) -> ([u8; 64], [u32; N_SRC]) {
        let h = core::mem::replace(&mut self.h, Sha3_512::new());
        let mut out = [0u8; 64];
        out.copy_from_slice(&h.finalize());
        let counts = self.per_src;
        self.per_src = [0; N_SRC];
        self.fed = 0;
        self.blocks = self.blocks.wrapping_add(1);
        (out, counts)
    }
}

// ── frames ──────────────────────────────────────────────────────────────────────

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC_TAB: [u32; 256] = crc_table();

pub fn crc32z(p: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in p {
        c = CRC_TAB[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// Build SYNC | magic | plen | meta_len | meta | payload | ns | CRC into `out`; returns its length,
/// or 0 if `out` is too small.
pub fn record(out: &mut [u8], magic: &[u8; 4], meta: &[u8], payload: &[u8], ns: u64) -> usize {
    let plen = 2 + meta.len() + payload.len();
    let total = 4 + 4 + 4 + plen + 8 + 4;
    if out.len() < total || meta.len() > u16::MAX as usize {
        return 0;
    }
    out[..4].copy_from_slice(&SYNC);
    out[4..8].copy_from_slice(magic);
    out[8..12].copy_from_slice(&(plen as u32).to_be_bytes());
    out[12..14].copy_from_slice(&(meta.len() as u16).to_be_bytes());
    let mut i = 14;
    out[i..i + meta.len()].copy_from_slice(meta);
    i += meta.len();
    out[i..i + payload.len()].copy_from_slice(payload);
    i += payload.len();
    out[i..i + 8].copy_from_slice(&ns.to_be_bytes());
    i += 8;
    let c = crc32z(&out[4..i]);
    out[i..i + 4].copy_from_slice(&c.to_be_bytes());
    i + 4
}

/// Tiny no-alloc writer for the meta JSON.
pub struct Buf<'a> {
    pub b: &'a mut [u8],
    pub n: usize,
}

impl core::fmt::Write for Buf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let s = s.as_bytes();
        if self.n + s.len() > self.b.len() {
            return Err(core::fmt::Error);
        }
        self.b[self.n..self.n + s.len()].copy_from_slice(s);
        self.n += s.len();
        Ok(())
    }
}

/// Add `,"stk":free,"stk_size":size` (main-stack high-water mark, bytes) to a finished meta of
/// length `ml`. Returns the new length, or `ml` unchanged if it does not fit or `ml` is not a
/// finished meta: never a cut-off meta.
pub fn meta_add_stack(out: &mut [u8], ml: usize, free: u32, size: u32) -> usize {
    use core::fmt::Write;
    if ml == 0 || ml > out.len() || out[ml - 1] != b'}' {
        return ml;
    }
    let mut tail = [0u8; 40];
    let mut w = Buf { b: &mut tail, n: 0 };
    if write!(w, ",\"stk\":{},\"stk_size\":{}}}", free, size).is_err() {
        return ml;
    }
    let n = w.n;
    if ml - 1 + n > out.len() {
        return ml;
    }
    out[ml - 1..ml - 1 + n].copy_from_slice(&tail[..n]);
    ml - 1 + n
}

/// Append `,<frag>` inside a finished meta object (frag is a JSON member like "x":{...}).
pub fn meta_add_raw(out: &mut [u8], ml: usize, frag: &[u8]) -> usize {
    if ml == 0 || ml > out.len() || out[ml - 1] != b'}' || frag.is_empty() {
        return ml;
    }
    let n = 1 + frag.len() + 1;
    if ml - 1 + n > out.len() {
        return ml;
    }
    out[ml - 1] = b',';
    out[ml..ml + frag.len()].copy_from_slice(frag);
    out[ml + frag.len()] = b'}';
    ml + frag.len() + 1
}

/// CHVS meta: {"board":..,"block":n,"alg":"sha3-512","n":{src:count..},"fail":{src:[rct,apt]..}}
pub fn chvs_meta(out: &mut [u8], board: &str, c: &Conditioner, counts: &[u32; N_SRC]) -> usize {
    chvs_meta_g(out, board, c, counts, None)
}

/// CHVS meta plus the radio guard's state: ...,"g":{"lv":0,"ble":100,"an":1,"base":400,"test":392}
pub fn chvs_meta_g(out: &mut [u8], board: &str, c: &Conditioner, counts: &[u32; N_SRC], g: Option<&Guard>) -> usize {
    use core::fmt::Write;
    let mut w = Buf { b: out, n: 0 };
    let _ = write!(w, "{{\"board\":\"{}\",\"block\":{},\"alg\":\"sha3-512\",\"n\":{{", board, c.blocks);
    for i in 0..N_SRC {
        let _ = write!(w, "{}\"{}\":{}", if i > 0 { "," } else { "" }, SRC_NAMES[i], counts[i]);
    }
    let _ = write!(w, "}},\"fail\":{{");
    for i in 0..N_SRC {
        let h = &c.health[i];
        let _ = write!(w, "{}\"{}\":[{},{}]", if i > 0 { "," } else { "" }, SRC_NAMES[i], h.rct_fails, h.apt_fails);
    }
    let _ = write!(w, "}},\"off\":[");
    let mut first = true;
    for i in 0..N_SRC {
        if c.off[i] {
            let _ = write!(w, "{}\"{}\"", if first { "" } else { "," }, SRC_NAMES[i]);
            first = false;
        }
    }
    let _ = write!(w, "]");
    if let Some(g) = g {
        let e = g.extras();
        let _ = write!(w, ",\"g\":{{\"lv\":{},\"ble\":{},\"an\":{},\"base\":{},\"test\":{}}}",
            g.level, e.ble_ms, e.analog as u8, g.last_base, g.last_test);
    }
    if w.write_str("}").is_err() {
        return 0; // never send a cut-off meta
    }
    w.n
}

// ── radio guard: movement first ─────────────────────────────────────────────────

/// What the guard allows right now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Extras {
    /// BLE passive-scan burst length per period, 0 = no BLE
    pub ble_ms: u16,
    /// ADC / touch / thermal sampling
    pub analog: bool,
}

const LEVELS: [Extras; 5] = [
    Extras { ble_ms: 100, analog: true },
    Extras { ble_ms: 50, analog: true },
    Extras { ble_ms: 25, analog: true },
    Extras { ble_ms: 0, analog: true },
    Extras { ble_ms: 0, analog: false },
];
pub const OFF: Extras = Extras { ble_ms: 0, analog: false };

/// The extras of one guard level (0 = most, 4 = none), for the host's XTRA test command.
pub fn level_extras(l: u8) -> Extras {
    LEVELS[l.min(4) as usize]
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Base,
    Test,
    Steady,
}

/// Movement first: Bluetooth and the analog sources may not cost either link more than 10% of
/// its packets. The guard counts the P4 link's packets (it sends a steady 20 a second, so it is
/// the fair yardstick; the router's rate swings with its traffic) for WIN_MS with every extra
/// off, then WIN_MS with the extras at the current level. A loss over 10% steps the level down
/// (shorter BLE bursts, then no BLE, then no analog sampling) and tests again; 6 passes in a row
/// step it back up one. It rechecks every RECHECK_MS.
pub struct Guard {
    pub level: u8,
    phase: Phase,
    t0: u64,
    c0: u32,
    base: u32,
    passes: u8,
    bad_base: u8,
    pub last_base: u32,
    pub last_test: u32,
    pub fails: u32,
}

pub const WIN_MS: u64 = 20_000;
pub const RECHECK_MS: u64 = 600_000;
/// fewer P4 packets than this in a window (under 5 a second) can't measure a 10% loss
pub const MIN_BASE: u32 = 100;

impl Guard {
    pub const fn new() -> Self {
        Guard { level: 0, phase: Phase::Base, t0: 0, c0: 0, base: 0, passes: 0, bad_base: 0, last_base: 0, last_test: 0, fails: 0 }
    }

    /// Start (or restart, on ENT ON) with a baseline window.
    pub fn start(&mut self, now_ms: u64, p4_count: u32) {
        self.phase = Phase::Base;
        self.t0 = now_ms;
        self.c0 = p4_count;
    }

    pub fn extras(&self) -> Extras {
        LEVELS[self.level.min(4) as usize]
    }

    /// Advance with the time and the P4 link's running packet count; returns what is allowed now.
    pub fn step(&mut self, now_ms: u64, p4_count: u32) -> Extras {
        let el = now_ms.saturating_sub(self.t0);
        match self.phase {
            Phase::Base if el >= WIN_MS => {
                let base = p4_count.wrapping_sub(self.c0);
                self.t0 = now_ms;
                self.c0 = p4_count;
                if base < MIN_BASE {
                    // too quiet to measure: try a few times, then carry on at the current level
                    self.bad_base += 1;
                    if self.bad_base >= 3 {
                        self.bad_base = 0;
                        self.phase = Phase::Steady;
                    }
                } else {
                    self.bad_base = 0;
                    self.base = base;
                    self.last_base = base;
                    self.phase = Phase::Test;
                }
            }
            Phase::Test if el >= WIN_MS => {
                let test = p4_count.wrapping_sub(self.c0);
                self.last_test = test;
                self.t0 = now_ms;
                self.c0 = p4_count;
                if (test as u64) * 10 >= (self.base as u64) * 9 {
                    self.passes += 1;
                    if self.passes >= 6 && self.level > 0 {
                        self.level -= 1;
                        self.passes = 0;
                    }
                    self.phase = Phase::Steady;
                } else {
                    self.fails += 1;
                    self.passes = 0;
                    self.level = (self.level + 1).min(4);
                    self.phase = Phase::Base; // test the new level right away
                }
            }
            Phase::Steady if el >= RECHECK_MS => {
                self.t0 = now_ms;
                self.c0 = p4_count;
                self.phase = Phase::Base;
            }
            _ => {}
        }
        if self.phase == Phase::Base { OFF } else { self.extras() }
    }
}

impl Default for Guard {
    fn default() -> Self {
        Self::new()
    }
}

// ── BLE: raw HCI, passive scan only ─────────────────────────────────────────────
// No host stack: the few H4 packets are built here, and LE Advertising Reports are parsed for
// RSSI and timing only. A device address is turned into a salted 16-bit tag on the board (to
// tell one advertiser's RSSI change from another's) and never stored, sent or logged.

pub const HCI_RESET: [u8; 4] = [0x01, 0x03, 0x0C, 0x00];

/// LE Set Scan Parameters: passive, interval and window in 0.625 ms units, public own address,
/// accept all adverts.
pub fn hci_scan_params(interval: u16, window: u16) -> [u8; 11] {
    let i = interval.to_le_bytes();
    let w = window.to_le_bytes();
    [0x01, 0x0B, 0x20, 0x07, 0x00, i[0], i[1], w[0], w[1], 0x00, 0x00]
}

/// LE Set Scan Enable (duplicates not filtered: every packet's RSSI counts)
pub fn hci_scan_enable(on: bool) -> [u8; 6] {
    [0x01, 0x0C, 0x20, 0x02, on as u8, 0x00]
}

/// One advert as the entropy side sees it: no address, only a salted tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Adv {
    pub tag: u16,
    pub rssi: i8,
    pub pay_xor: u8,
}

/// FNV-1a over the per-boot salt and the address, folded to 16 bits, never 0.
pub fn adv_tag(salt: u32, addr: &[u8]) -> u16 {
    let mut h: u32 = 0x811C_9DC5;
    for b in salt.to_le_bytes().iter().chain(addr.iter()) {
        h ^= *b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    let t = (h ^ (h >> 16)) as u16;
    if t == 0 { 1 } else { t }
}

/// Reassembles H4 packets from HCI reads (a read may hold several packets or part of one) and
/// yields LE Advertising Reports. Command Complete events are counted, everything else skipped.
pub struct H4 {
    buf: [u8; 300],
    n: usize,
    pub cmd_complete: u32,
    pub bad: u32,
}

impl H4 {
    pub const fn new() -> Self {
        H4 { buf: [0; 300], n: 0, cmd_complete: 0, bad: 0 }
    }

    /// Feed bytes; calls `f` for each advertising report found.
    pub fn push(&mut self, mut data: &[u8], salt: u32, f: &mut impl FnMut(Adv)) {
        while !data.is_empty() {
            let room = self.buf.len() - self.n;
            let k = room.min(data.len());
            self.buf[self.n..self.n + k].copy_from_slice(&data[..k]);
            self.n += k;
            data = &data[k..];
            self.drain(salt, f);
            if self.n == self.buf.len() {
                self.bad += 1; // can't make sense of it: start over
                self.n = 0;
            }
        }
    }

    fn drain(&mut self, salt: u32, f: &mut impl FnMut(Adv)) {
        loop {
            if self.n == 0 {
                return;
            }
            let need = match self.buf[0] {
                0x04 if self.n >= 3 => 3 + self.buf[2] as usize, // event: type code len
                0x04 => return,
                0x02 if self.n >= 5 => 5 + u16::from_le_bytes([self.buf[3], self.buf[4]]) as usize, // ACL
                0x02 => return,
                _ => 0, // not a packet start
            };
            if need == 0 || need > self.buf.len() {
                // junk, or a length that can never fit: drop one byte and look for the next
                // packet start, so a good packet later in the same read is not thrown away
                self.bad += 1;
                self.buf.copy_within(1..self.n, 0);
                self.n -= 1;
                continue;
            }
            if self.n < need {
                return;
            }
            if self.buf[0] == 0x04 {
                Self::event(&self.buf[1..need], salt, &mut self.cmd_complete, f);
            }
            self.buf.copy_within(need..self.n, 0);
            self.n -= need;
        }
    }

    fn event(ev: &[u8], salt: u32, cc: &mut u32, f: &mut impl FnMut(Adv)) {
        let (code, p) = (ev[0], &ev[2..]);
        if code == 0x0E {
            *cc += 1;
            return;
        }
        // LE Meta, subevent 0x02 Advertising Report; one report per event (what the ESP32
        // controllers send). Layout: sub | num | evt_type | addr_type | addr[6] | len | data | rssi
        if code != 0x3E || p.len() < 2 || p[0] != 0x02 || p[1] != 1 {
            return;
        }
        let r = &p[2..];
        if r.len() < 9 {
            return;
        }
        let dl = r[8] as usize;
        if r.len() < 9 + dl + 1 {
            return;
        }
        let data = &r[9..9 + dl];
        let rssi = r[9 + dl] as i8;
        if rssi == 127 {
            return; // "not available"
        }
        f(Adv { tag: adv_tag(salt, &r[2..8]), rssi, pay_xor: data.iter().fold(0, |a, b| a ^ b) });
    }
}

impl Default for H4 {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-advertiser RSSI memory (by tag only), for the RSSI change. 16 slots, oldest replaced.
pub struct Peers {
    tag: [u16; 16],
    rssi: [i8; 16],
    seen: [u32; 16],
}

impl Peers {
    pub const fn new() -> Self {
        Peers { tag: [0; 16], rssi: [0; 16], seen: [0; 16] }
    }
    /// RSSI change since this advertiser was last heard (0 if new or gone more than 15 s)
    pub fn delta(&mut self, a: &Adv, now_s: u32) -> i8 {
        let mut slot = None;
        let mut oldest = 0;
        for i in 0..16 {
            if self.tag[i] == a.tag {
                slot = Some(i);
                break;
            }
            if self.seen[i] < self.seen[oldest] {
                oldest = i;
            }
        }
        let (i, d) = match slot {
            Some(i) if now_s.wrapping_sub(self.seen[i]) <= 15 => (i, a.rssi.wrapping_sub(self.rssi[i])),
            Some(i) => (i, 0),
            None => (oldest, 0),
        };
        self.tag[i] = a.tag;
        self.rssi[i] = a.rssi;
        self.seen[i] = now_s;
        d
    }
}

impl Default for Peers {
    fn default() -> Self {
        Self::new()
    }
}

/// rf-bt sample, as the P4 builds it: RSSI, RSSI change, arrival gap, payload xor
pub fn rf_bt_byte(a: &Adv, delta: i8, dt_us: u32) -> u8 {
    (a.rssi as u8) ^ ((delta as u8) << 3) ^ (dt_us as u8) ^ a.pay_xor
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    #[test]
    fn sha3_512_kat() {
        // FIPS 202 / NIST example: SHA3-512("abc")
        let d = Sha3_512::digest(b"abc");
        assert_eq!(
            d[..8],
            [0xb7, 0x51, 0x85, 0x0b, 0x1a, 0x57, 0x16, 0x8a],
            "SHA3-512(abc) prefix"
        );
        assert_eq!(d[56..], [101, 146, 248, 39, 78, 236, 83, 240][..]); // cross-checked with Python hashlib
    }

    #[test]
    fn cutoffs_match_sp800_90b() {
        // H = 1: RCT 21; H = 8: RCT 4 (1 + ceil(20/8) = 4)
        assert_eq!(rct_cutoff(1.0), 21);
        assert_eq!(rct_cutoff(8.0), 4);
        // W = 512, alpha 2^-20; cross-checked with an exact binomial in Python
        let a1 = apt_cutoff(1.0);
        let a2 = apt_cutoff(2.0);
        let a4 = apt_cutoff(4.0);
        assert_eq!((a1, a2, a4), (311, 177, 62));
    }

    #[test]
    fn health_catches_stuck_and_recovers() {
        let mut h = Health::new(2.0);
        let mut x: u32 = 12345;
        for _ in 0..5000 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            assert!(h.feed((x >> 16) as u8), "random-ish data must pass");
        }
        for _ in 0..20 {
            h.feed(7);
        }
        assert!(h.failed && h.rct_fails >= 1, "stuck source must fail RCT");
        for _ in 0..(2 * APT_WINDOW) {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            h.feed((x >> 16) as u8);
        }
        assert!(!h.failed, "clean window must clear the failure");
    }

    #[test]
    fn failing_source_goes_off() {
        let mut c = Conditioner::new();
        for _ in 0..200 {
            c.feed(Src::Jitter, 5); // stuck: RCT fails every 3 samples at H=2... until off
        }
        assert!(c.off[Src::Jitter as usize], "a source failing {MAX_FAILS} times must go off");
        let before = c.per_src[Src::Jitter as usize];
        for x in 0..=255u8 {
            c.feed(Src::Jitter, x);
        }
        assert_eq!(c.per_src[Src::Jitter as usize], before, "an off source feeds nothing");
        let mut meta = [0u8; 400];
        let counts = c.per_src;
        let ml = chvs_meta(&mut meta, "t", &c, &counts);
        assert!(core::str::from_utf8(&meta[..ml]).unwrap().ends_with(",\"off\":[\"jitter\"]}"));
    }

    #[test]
    fn record_round_trip() {
        let mut c = Conditioner::new();
        let mut x: u32 = 1;
        while !c.ready() {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            c.feed(Src::Rng, (x >> 24) as u8);
        }
        let (block, counts) = c.take();
        let mut meta = [0u8; 640];
        let ml = chvs_meta(&mut meta, "esp32-s3", &c, &counts);
        let ms = core::str::from_utf8(&meta[..ml]).unwrap();
        assert!(ms.starts_with("{\"board\":\"esp32-s3\",\"block\":1,\"alg\":\"sha3-512\""), "{ms}");
        assert!(ms.contains("\"rng\":2048"), "{ms}");
        let mut out = vec![0u8; 512];
        let n = record(&mut out, b"CHVS", &meta[..ml], &block, 42);
        // parse like chvs.nim
        assert_eq!(out[..4], SYNC);
        assert_eq!(&out[4..8], b"CHVS");
        let plen = u32::from_be_bytes(out[8..12].try_into().unwrap()) as usize;
        let flen = 8 + plen + 8;
        assert_eq!(n, 4 + flen + 4);
        let crc = u32::from_be_bytes(out[4 + flen..4 + flen + 4].try_into().unwrap());
        assert_eq!(crc32z(&out[4..4 + flen]), crc);
        let mlen = u16::from_be_bytes(out[12..14].try_into().unwrap()) as usize;
        assert_eq!(mlen, ml);
        assert_eq!(&out[14 + ml..14 + ml + 64], &block[..]);
        assert_eq!(u64::from_be_bytes(out[8 + plen + 4..8 + plen + 12].try_into().unwrap()), 42);
    }
}

#[cfg(test)]
mod v6 {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn names_round_trip() {
        for (i, n) in SRC_NAMES.iter().enumerate() {
            assert_eq!(Src::from_name(n).unwrap() as usize, i);
            assert_eq!(Src::from_u8(i as u8).unwrap() as usize, i);
        }
        assert!(Src::from_name("camera").is_none() && Src::from_u8(10).is_none());
        assert!(Src::RfBt.queued() && !Src::Adc.queued() && !Src::Rng.queued());
    }

    #[test]
    fn meta_with_all_sources_and_guard_fits() {
        let mut c = Conditioner::new();
        for i in 0..N_SRC {
            c.per_src[i] = 999_999;
            c.health[i].rct_fails = 999;
            c.health[i].apt_fails = 999;
            c.off[i] = true;
        }
        let mut g = Guard::new();
        g.last_base = 4_000_000;
        g.last_test = 4_000_000;
        let counts = c.per_src;
        let mut meta = [0u8; 640];
        let ml = chvs_meta_g(&mut meta, "esp32-s3", &c, &counts, Some(&g));
        assert!(ml > 0, "worst-case meta must fit in 640 bytes");
        let m = core::str::from_utf8(&meta[..ml]).unwrap();
        assert!(m.ends_with(",\"g\":{\"lv\":0,\"ble\":100,\"an\":1,\"base\":4000000,\"test\":4000000}}"), "{m}");
        assert!(m.contains("\"touch\":999999") && m.contains("\"rf-bt\":[999,999]"), "{m}");
        // and the frame fits FRAME_MAX (1400) with the 64-byte block
        let mut out = [0u8; 1400];
        assert!(record(&mut out, b"CHVS", &meta[..ml], &[0u8; 64], 1) > 0);
        // a too-small buffer gives 0, never a cut-off meta
        let mut small = [0u8; 100];
        assert_eq!(chvs_meta_g(&mut small, "esp32-s3", &c, &counts, Some(&g)), 0);
        // the stack mark still fits after the worst-case meta, and the frame still fits
        let ml2 = meta_add_stack(&mut meta, ml, 4_294_967_295, 4_294_967_295);
        assert!(ml2 > ml, "stack mark must fit in 640 bytes after the worst case");
        let m = core::str::from_utf8(&meta[..ml2]).unwrap();
        assert!(m.ends_with("\"test\":4000000},\"stk\":4294967295,\"stk_size\":4294967295}"), "{m}");
        assert!(record(&mut out, b"CHVS", &meta[..ml2], &[0u8; 64], 1) > 0);
    }

    #[test]
    fn stack_mark_never_cuts_meta() {
        let mut b = *b"{\"a\":1}\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let n = meta_add_stack(&mut b, 7, 6000, 32768);
        assert_eq!(&b[..n], b"{\"a\":1,\"stk\":6000,\"stk_size\":32768}");
        // too small: unchanged
        let mut s = *b"{\"a\":1}\0\0\0";
        assert_eq!(meta_add_stack(&mut s, 7, 6000, 32768), 7);
        assert_eq!(&s[..7], b"{\"a\":1}");
        // no meta (0) or not finished: unchanged
        assert_eq!(meta_add_stack(&mut b, 0, 1, 1), 0);
        let mut c = *b"{\"a\":1,\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        assert_eq!(meta_add_stack(&mut c, 7, 1, 1), 7);
    }

    /// drive the guard with a P4 link at `rate_off` packets/s with extras off, `rate_on` with them on
    fn run(g: &mut Guard, secs: u64, rate_off: u32, rate_on: impl Fn(Extras) -> u32) -> Vec<Extras> {
        let mut seen = Vec::new();
        let mut count = 0u32;
        let mut e = OFF;
        for ms in (0..secs * 1000).step_by(100) {
            let r = if e == OFF { rate_off } else { rate_on(e) };
            if ms % 1000 == 500 {
                count += r;
            }
            e = g.step(ms, count);
            if seen.last() != Some(&e) {
                seen.push(e);
            }
        }
        seen
    }

    #[test]
    fn guard_keeps_extras_when_the_link_is_fine() {
        let mut g = Guard::new();
        g.start(0, 0);
        let seen = run(&mut g, 120, 20, |_| 20);
        assert_eq!(seen[0], OFF, "baseline first, extras off");
        assert_eq!(g.level, 0);
        assert_eq!(g.extras().ble_ms, 100);
        assert_eq!((g.last_base, g.last_test), (400, 400));
        assert_eq!(g.fails, 0);
    }

    #[test]
    fn guard_backs_off_ble_then_analog() {
        // BLE costs 30% at any burst length, analog costs nothing: BLE goes, analog stays
        let mut g = Guard::new();
        g.start(0, 0);
        run(&mut g, 400, 20, |e| if e.ble_ms > 0 { 14 } else { 20 });
        assert_eq!(g.level, 3, "BLE off, analog kept");
        assert_eq!(g.extras(), Extras { ble_ms: 0, analog: true });
        // analog also costs 20%: everything goes
        let mut g = Guard::new();
        g.start(0, 0);
        run(&mut g, 400, 20, |_| 16);
        assert_eq!(g.level, 4);
        assert_eq!(g.extras(), OFF);
        // a 5% cost is allowed (the limit is 10%)
        let mut g = Guard::new();
        g.start(0, 0);
        run(&mut g, 200, 20, |e| if e.ble_ms > 0 { 19 } else { 20 });
        assert_eq!(g.level, 0);
    }

    #[test]
    fn guard_steps_back_up_after_six_passes() {
        let mut g = Guard::new();
        g.level = 2;
        g.start(0, 0);
        run(&mut g, 6 * 640 + 60, 20, |_| 20);
        assert_eq!(g.level, 1, "six clean rechecks earn one level back");
    }

    #[test]
    fn guard_does_not_judge_a_quiet_link() {
        let mut g = Guard::new();
        g.start(0, 0);
        run(&mut g, 200, 2, |_| 0); // 40 packets a window: can't measure 10%
        assert_eq!(g.level, 0);
        assert_eq!(g.fails, 0);
    }

    fn adv_event(addr: [u8; 6], data: &[u8], rssi: i8) -> Vec<u8> {
        let mut p = std::vec![0x3E, 0, 0x02, 1, 0x00, 0x00];
        p.extend_from_slice(&addr);
        p.push(data.len() as u8);
        p.extend_from_slice(data);
        p.push(rssi as u8);
        p[1] = (p.len() - 2) as u8;
        let mut h = std::vec![0x04];
        h.extend(p);
        h
    }

    #[test]
    fn h4_parses_reports_across_reads() {
        let a1 = adv_event([1, 2, 3, 4, 5, 6], &[0x02, 0x01, 0x06], -60);
        let a2 = adv_event([9, 9, 9, 9, 9, 9], &[0xff], -80);
        let cc = [0x04, 0x0E, 0x04, 0x01, 0x0C, 0x20, 0x00];
        let mut stream = Vec::new();
        stream.extend_from_slice(&cc);
        stream.extend_from_slice(&a1);
        stream.extend_from_slice(&a2);
        let mut got = Vec::new();
        let mut h = H4::new();
        for chunk in stream.chunks(5) {
            h.push(chunk, 42, &mut |a| got.push(a));
        }
        assert_eq!(h.cmd_complete, 1);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].rssi, -60);
        assert_eq!(got[0].pay_xor, 0x02 ^ 0x01 ^ 0x06);
        assert_eq!(got[1].rssi, -80);
        assert_eq!(got[0].tag, adv_tag(42, &[1, 2, 3, 4, 5, 6]));
        assert_ne!(got[0].tag, got[1].tag);
        // the tag depends on the per-boot salt, so it can't be matched across boots
        assert_ne!(adv_tag(1, &[1, 2, 3, 4, 5, 6]), adv_tag(2, &[1, 2, 3, 4, 5, 6]));
        // junk resets the parser, the next good packet still parses
        let mut got2 = Vec::new();
        h.push(&[0x55, 0x66], 42, &mut |a| got2.push(a));
        h.push(&a1, 42, &mut |a| got2.push(a));
        assert_eq!(got2.len(), 1);
        assert!(h.bad >= 1);
    }

    #[test]
    fn peers_give_rssi_change_by_tag() {
        let mut p = Peers::new();
        let a = Adv { tag: 7, rssi: -60, pay_xor: 0 };
        assert_eq!(p.delta(&a, 1), 0);
        assert_eq!(p.delta(&Adv { rssi: -55, ..a }, 2), 5);
        assert_eq!(p.delta(&Adv { rssi: -50, ..a }, 30), 0, "gone over 15 s: new");
        for t in 100..120u16 {
            p.delta(&Adv { tag: t, rssi: -70, pay_xor: 0 }, 40);
        }
    }

    #[test]
    fn small_helpers() {
        assert_eq!(fold32(0x0102_0304), 0x01 ^ 0x02 ^ 0x03 ^ 0x04);
        let mut o = OnChange::new();
        assert_eq!(o.take(0x1234), Some(0x34));
        assert_eq!(o.take(0x1234), None);
        assert_eq!(o.take(0x1235), Some(0x35));
        assert_ne!(rf_wifi_byte(-50, -95, 0), rf_wifi_byte(-50, -95, 2));
        let a = Adv { tag: 1, rssi: -60, pay_xor: 3 };
        assert_ne!(rf_bt_byte(&a, 0, 100), rf_bt_byte(&a, 0, 101));
        assert_eq!(hci_scan_params(48, 44), [0x01, 0x0B, 0x20, 0x07, 0, 48, 0, 44, 0, 0, 0]);
        assert_eq!(hci_scan_enable(true), [0x01, 0x0C, 0x20, 0x02, 1, 0]);
    }
}

#[cfg(test)]
mod cross {
    extern crate std;
    use super::*;

    /// Writes one CHVS and one CHRW record to $CQ_FRAME_OUT, for tessa-motion's parser test.
    #[test]
    fn write_frames_for_go() {
        let Ok(p) = std::env::var("CQ_FRAME_OUT") else { return };
        let mut out = std::vec![0u8; 4096];
        let block = [7u8; 64];
        let n1 = record(&mut out, b"CHVS", br#"{"board":"esp32-s3","block":1}"#, &block, 1);
        let raw: std::vec::Vec<u8> = (0..100u8).collect();
        let n2 = record(&mut out[n1..], b"CHRW", br#"{"board":"esp32-s3","src":"jitter","boot":false,"left":0}"#, &raw, 2);
        std::fs::write(p, &out[..n1 + n2]).unwrap();
    }
}

#[cfg(test)]
mod v7_tests {
    use super::*;

    #[test]
    fn rf_wifi_only_on_change() {
        assert!(!rf_wifi_changed(-36, -36, -95, -95));
        assert!(rf_wifi_changed(-37, -36, -95, -95));
        assert!(rf_wifi_changed(-36, -36, -94, -95));
    }

    #[test]
    fn probe_stuck_pin_is_no_noise() {
        for v in [0u16, 4095] {
            let mut p = NoiseProbe::new();
            for _ in 0..PROBE_N {
                p.feed(v);
            }
            assert_eq!(p.state, Probe::NoNoise);
            assert_eq!(p.distinct(), 1);
        }
        // dead zone with a little flicker: 0 and 1 only
        let mut p = NoiseProbe::new();
        for i in 0..PROBE_N {
            p.feed(i & 1);
        }
        assert_eq!(p.state, Probe::NoNoise);
    }

    #[test]
    fn probe_noisy_pin_is_usable_and_stops() {
        let mut p = NoiseProbe::new();
        let mut x = 1234u32;
        for _ in 0..PROBE_N - 1 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            assert_eq!(p.feed(1800 + ((x >> 16) % 40) as u16), Probe::Running);
        }
        x = x.wrapping_mul(1103515245).wrapping_add(12345);
        assert_eq!(p.feed(1800 + ((x >> 16) % 40) as u16), Probe::Usable);
        assert!(p.min >= 1800 && p.max < 1840);
        assert_eq!(p.feed(0), Probe::Usable); // decided: later readings don't change it
        assert_eq!(p.n, PROBE_N);
    }

    #[test]
    fn levels_and_meta_append() {
        assert_eq!(level_extras(0), Extras { ble_ms: 100, analog: true });
        assert_eq!(level_extras(9), OFF);
        let mut out = [0u8; 64];
        let base = b"{\"a\":1}";
        out[..base.len()].copy_from_slice(base);
        let n = meta_add_raw(&mut out, base.len(), b"\"x\":{\"b\":2}");
        assert_eq!(&out[..n], b"{\"a\":1,\"x\":{\"b\":2}}");
        // too small: unchanged
        let mut small = [0u8; 10];
        small[..base.len()].copy_from_slice(base);
        assert_eq!(meta_add_raw(&mut small, base.len(), b"\"x\":{\"b\":2}"), base.len());
    }
}
