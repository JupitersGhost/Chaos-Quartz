// Entropy side of the CSI firmware (ESP32 and ESP32-S3), included by both crates with #[path].
//
// Movement has priority: this task samples in small batches and yields between them, radio
// callbacks only hand samples over through a lossy queue, output frames are sent by the main loop
// only when it has no CSI frame waiting, and the radio guard (cq_ent::Guard) turns Bluetooth and
// the analog sources down if they cost the P4 link more than 10% of its packets.
//
// Commands (one line each, from Tessa; parsed in ent_command()):
//   ENT ON | ENT OFF          conditioned output on/off (default off; at most ~1 block/s)
//   RAW <src> <n>             stream n raw samples of one source as CHRW records (1 to 1000000)
//   BOOTRAW <src>             the first 1000 samples of <src> since this boot, as one CHRW
//                             (the SP 800-90B restart test: Tessa resets the board 1000 times)
//   ADC ON                    accepted for older hosts; analog sampling now follows the guard
//   XTRA 0..4 | XTRA OFF | XTRA AUTO   (v7) host test only: while ENT ON, hold the extras at one
//                             guard level (0 = most) or off, with the guard paused; AUTO hands
//                             back to the guard, which starts a fresh check. Lets the host time
//                             alternating off/on blocks itself instead of guessing the guard.
// Sources (v6, 2026-12-24): rng, jitter, csi-bits, csi-time, adc, rf-wifi, timing, rf-bt, and
// thermal (S3) or touch (original). All stir only at zero credit.

use core::cell::RefCell;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicI8, AtomicU8, AtomicU16, AtomicU32, Ordering};

use cq_ent::{
    Adv, Buf, Conditioner, Guard, N_SRC, NoiseProbe, OFF, OnChange, Probe, SRC_NAMES, Src, chvs_meta_g, fold32,
    level_extras, meta_add_raw, meta_add_stack, record, rf_bt_byte, rf_wifi_byte, rf_wifi_changed,
};
use critical_section::Mutex as CsMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex as Raw;
use embassy_sync::channel::Channel as EChannel;
use embassy_time::{Duration as EDur, Instant as EInst, Timer as ETimer};

pub const FRAME_MAX: usize = 1400;
const RAW_CHUNK: usize = 1024;
const BOOT_KEEP: usize = 1000;

pub struct Frame {
    pub n: usize,
    pub b: [u8; FRAME_MAX],
}

/// Frames for the main loop to send when CSI is idle.
pub static OUT_Q: EChannel<Raw, Frame, 2> = EChannel::new();
/// Samples from radio callbacks (csi-bits, csi-time, rf-wifi, timing, rf-bt): (src, byte).
/// Lossy: try_send only, a full queue drops the sample.
pub static ENT_Q: EChannel<Raw, (u8, u8), 256> = EChannel::new();

// Off at boot: the entropy task only starts sampling on "ENT ON" (tessa-motion sends it), so a
// board always comes up as a plain CSI sensor first. (2026-12-23: with it on from boot, the S3
// never took the P4 command; this makes that testable step by step.)
pub static ENT_ON: AtomicBool = AtomicBool::new(false);
/// What the guard allows, read by the BLE task.
pub static BLE_MS: AtomicU16 = AtomicU16::new(0);
pub static ANALOG: AtomicBool = AtomicBool::new(false);
/// a raw dump of this source is running (src as u8, 0xff = none): its samples are taken even
/// while entropy is off
static DUMPING: AtomicU8 = AtomicU8::new(0xff);
/// v7 XTRA override: 0xff = the guard decides, 0..=4 = hold that level, 5 = hold extras off
static XTRA: AtomicU8 = AtomicU8::new(0xff);
/// v7 diagnostics: BLE adverts heard (before the entropy filter), so "rf-bt not sampled" can
/// be told apart from "no adverts in range"
static BLE_SEEN: AtomicU32 = AtomicU32::new(0);

/// The last command line received, echoed back by the main loop as "cq: cmd <line>" text
/// (tessa-motion skips text), so the host can see every command arrive.
pub static ACK_Q: EChannel<Raw, ([u8; 64], usize), 4> = EChannel::new();
/// (source, samples left) for a RAW request; BOOTRAW is source | 0x80.
static RAW_REQ: CsMutex<RefCell<Option<(u8, u32)>>> = CsMutex::new(RefCell::new(None));
static BOOT: CsMutex<RefCell<([[u8; BOOT_KEEP]; N_SRC], [usize; N_SRC])>> =
    CsMutex::new(RefCell::new(([[0; BOOT_KEEP]; N_SRC], [0; N_SRC])));

/// Parse the entropy commands; returns true if the line was one of them.
pub fn ent_command(line: &str) -> bool {
    let mut it = line.split_whitespace();
    match (it.next(), it.next(), it.next()) {
        (Some("ENT"), Some("ON"), None) => ENT_ON.store(true, Ordering::Relaxed),
        (Some("ENT"), Some("OFF"), None) => ENT_ON.store(false, Ordering::Relaxed),
        (Some("ADC"), Some("ON"), None) => {}
        (Some("XTRA"), Some("AUTO"), None) => XTRA.store(0xff, Ordering::Relaxed),
        (Some("XTRA"), Some("OFF"), None) => XTRA.store(5, Ordering::Relaxed),
        (Some("XTRA"), Some(l), None) => match l.parse::<u8>() {
            Ok(l) if l <= 4 => XTRA.store(l, Ordering::Relaxed),
            _ => return false,
        },
        (Some("RAW"), Some(s), Some(n)) => {
            if let (Some(src), Ok(n)) = (Src::from_name(s), n.parse::<u32>()) {
                let n = n.clamp(1, 1_000_000);
                critical_section::with(|cs| *RAW_REQ.borrow_ref_mut(cs) = Some((src as u8, n)));
            }
        }
        (Some("BOOTRAW"), Some(s), None) => {
            if let Some(src) = Src::from_name(s) {
                critical_section::with(|cs| *RAW_REQ.borrow_ref_mut(cs) = Some((src as u8 | 0x80, BOOT_KEEP as u32)));
            }
        }
        _ => return false,
    }
    true
}

fn keep_boot(src: Src, x: u8) {
    critical_section::with(|cs| {
        let mut b = BOOT.borrow_ref_mut(cs);
        let i = src as usize;
        let n = b.1[i];
        if n < BOOT_KEEP {
            b.0[i][n] = x;
            b.1[i] = n + 1;
        }
    });
}

/// whether a callback sample of `src` is wanted now
fn wanted(src: Src) -> bool {
    ENT_ON.load(Ordering::Relaxed) || DUMPING.load(Ordering::Relaxed) == src as u8
}

fn put(src: Src, x: u8) {
    let _ = ENT_Q.try_send((src as u8, x));
}

fn cycles() -> u32 {
    esp_hal::xtensa_lx::timer::get_cycle_count()
}

/// timing: the CPU cycle count between two real asynchronous events (a CSI or BLE packet
/// callback), folded to a byte. Called from those callbacks only, never from a loop of its own.
pub fn tap_timing() {
    static LAST: AtomicU32 = AtomicU32::new(0);
    let now = cycles();
    let d = now.wrapping_sub(LAST.swap(now, Ordering::Relaxed));
    if wanted(Src::Timing) {
        put(Src::Timing, fold32(d));
    }
}

/// Called from the CSI callback for every frame it keeps (cheap, never blocks).
/// `link` is 0 for the P4, 1 for the router.
pub fn csi_entropy(iq: &[u8], dt_us: u32, link: usize, rssi: i8, noise: i8) {
    static LAST_RSSI: [AtomicI8; 2] = [AtomicI8::new(0), AtomicI8::new(0)];
    static LAST_NOISE: [AtomicI8; 2] = [AtomicI8::new(0), AtomicI8::new(0)];
    // low 2 bits of the I value of 4 usable subcarriers (k = 2, 7, 12, 17), packed into one byte
    let mut v = 0u8;
    for (j, k) in [2usize, 7, 12, 17].iter().enumerate() {
        if let Some(&i) = iq.get(2 * k) {
            v |= (i & 3) << (2 * j);
        }
    }
    put(Src::CsiBits, v);
    put(Src::CsiTime, dt_us as u8);
    let last = LAST_RSSI[link & 1].swap(rssi, Ordering::Relaxed);
    let last_noise = LAST_NOISE[link & 1].swap(noise, Ordering::Relaxed);
    if wanted(Src::RfWifi) && rf_wifi_changed(rssi, last, noise, last_noise) {
        put(Src::RfWifi, rf_wifi_byte(rssi, noise, rssi.wrapping_sub(last)));
    }
    tap_timing();
}

/// Called by the BLE task for each advert (the address is already reduced to a salted tag).
pub fn ble_adv(a: &Adv, delta: i8, dt_us: u32) {
    BLE_SEEN.fetch_add(1, Ordering::Relaxed);
    if wanted(Src::RfBt) {
        put(Src::RfBt, rf_bt_byte(a, delta, dt_us));
    }
    tap_timing();
}

/// How long the next BLE burst may be: what the guard allows while entropy is on, or 100 ms
/// while an rf-bt dump runs.
pub fn ble_burst_ms() -> u16 {
    if DUMPING.load(Ordering::Relaxed) == Src::RfBt as u8 {
        return 100;
    }
    if ENT_ON.load(Ordering::Relaxed) { BLE_MS.load(Ordering::Relaxed) } else { 0 }
}

/// Hardware sampling the task needs, provided by each chip's main.rs.
pub trait Board {
    fn rng_u32(&mut self) -> u32;
    /// set up the analog sources (ADC1 idle pin, and the touch pad or the temperature sensor)
    fn analog_enable(&mut self);
    /// a 12-bit ADC reading, or None while the ADC is off
    fn adc12(&mut self) -> Option<u16>;
    /// a new temperature reading if the sensor has one ready (never waits), S3 only
    fn thermal_raw(&mut self) -> Option<u32> {
        None
    }
    /// the floating touch pad's count, original ESP32 only
    fn touch_raw(&mut self) -> Option<u16> {
        None
    }
    /// the P4 link's running packet count, the guard's yardstick
    fn p4_count(&self) -> u32;
    /// whether this chip has the source (thermal: S3 only; touch: original only)
    fn has(&self, s: Src) -> bool {
        !matches!(s, Src::Thermal | Src::Touch)
    }
    fn now_ns(&self) -> u64;
}

/// jitter: the TIMG RTC calibration unit counts XTAL cycles over JIT_CYCLES cycles of the RC slow
/// oscillator (about 0.45 ms). The task starts it, yields, and collects the count on a later
/// round, so nothing here times its own delay (the v5 mistake).
const JIT_CYCLES: u16 = 64;

struct Jitter {
    running: u8, // rounds since start, 0 = idle
}

impl Jitter {
    fn poll(&mut self) -> Option<u8> {
        let t = esp_hal::peripherals::TIMG0::regs();
        if self.running > 0 {
            let rdy = t.rtccalicfg().read().rtc_cali_rdy().bit_is_set();
            if !rdy && self.running < 40 {
                self.running += 1;
                return None;
            }
            let v = if rdy { t.rtccalicfg1().read().rtc_cali_value().bits() } else { 0 };
            t.rtccalicfg().modify(|_, w| w.rtc_cali_start().clear_bit());
            self.running = 0;
            return if v == 0 { None } else { Some(v as u8) }; // 0 = timed out: no sample
        }
        t.rtccalicfg().modify(|_, w| w.rtc_cali_start().clear_bit());
        t.rtccalicfg().modify(|_, w| unsafe {
            w.rtc_cali_clk_sel().bits(0); // RC slow clock
            w.rtc_cali_max().bits(JIT_CYCLES);
            w.rtc_cali_start_cycling().clear_bit();
            w.rtc_cali_start().set_bit()
        });
        self.running = 1;
        None
    }
}

fn push(f: Frame) {
    let _ = OUT_Q.try_send(f); // full means CSI is busy: drop, the next block comes soon
}

/// where one sample goes: the restart-test buffer always, then the raw dump if it is the dumped
/// source, else the conditioner while entropy is on
struct Sink {
    dump: Option<Src>,
    on: bool,
    raw: [u8; RAW_CHUNK],
    raw_n: usize,
}

impl Sink {
    fn feed(&mut self, cond: &mut Conditioner, src: Src, x: u8) {
        keep_boot(src, x);
        if self.dump == Some(src) {
            if self.raw_n < RAW_CHUNK {
                self.raw[self.raw_n] = x;
                self.raw_n += 1;
            }
        } else if self.on {
            cond.feed(src, x);
        }
    }
}

pub async fn run<B: Board>(b: &mut B, board: &'static str) {
    let mut cond = Conditioner::new();
    let mut f = Frame { n: 0, b: [0; FRAME_MAX] };
    let mut analog_up = false;
    let mut guard = Guard::new();
    let mut was_on = false;
    let mut jit = Jitter { running: 0 };
    let mut th = OnChange::new();
    let mut slow = 0u8;
    let mut adc_probe = NoiseProbe::new();
    let (mut th_reads, mut th_fed, mut tc_reads) = (0u32, 0u32, 0u32);
    let mut was_xtra = false;
    let mut sink = Sink { dump: None, on: false, raw: [0; RAW_CHUNK], raw_n: 0 };
    // Movement first: at zero credit the entropy output needs no speed, so it is capped at about
    // one SHA3-512 block a second.
    let mut next_block = EInst::now();
    loop {
        let now_ms = EInst::now().as_millis();
        let on = ENT_ON.load(Ordering::Relaxed);
        // radio guard: only while entropy is on; every extra is off otherwise
        let xt = XTRA.load(Ordering::Relaxed);
        let ex = if on && xt != 0xff {
            was_xtra = true; // guard paused while the host holds the level
            if xt >= 5 { OFF } else { level_extras(xt) }
        } else if on {
            if !was_on || was_xtra {
                guard.start(now_ms, b.p4_count());
                was_xtra = false;
            }
            guard.step(now_ms, b.p4_count())
        } else {
            OFF
        };
        was_on = on;
        BLE_MS.store(ex.ble_ms, Ordering::Relaxed);
        ANALOG.store(ex.analog, Ordering::Relaxed);

        let req = critical_section::with(|cs| *RAW_REQ.borrow_ref(cs));
        let dump = req.and_then(|(s, _)| if s & 0x80 == 0 { Src::from_u8(s) } else { None });
        if dump != sink.dump {
            sink.raw_n = 0; // a new request starts clean
        }
        sink.dump = dump;
        sink.on = on;
        DUMPING.store(dump.map(|s| s as u8).unwrap_or(0xff), Ordering::Relaxed);
        let analog_dump = matches!(dump, Some(Src::Adc | Src::Thermal | Src::Touch));
        if (ex.analog || analog_dump) && !analog_up {
            b.analog_enable();
            analog_up = true;
        }

        // 1. polled sources: a small batch per round, then yield
        if on || dump == Some(Src::Rng) {
            for _ in 0..4 {
                for v in b.rng_u32().to_le_bytes() {
                    sink.feed(&mut cond, Src::Rng, v);
                }
            }
            if dump == Some(Src::Rng) {
                while sink.raw_n < RAW_CHUNK {
                    sink.feed(&mut cond, Src::Rng, b.rng_u32() as u8);
                }
            }
        }
        if on || dump == Some(Src::Jitter) {
            if let Some(x) = jit.poll() {
                sink.feed(&mut cond, Src::Jitter, x);
            }
        }
        if (on && ex.analog) || analog_dump {
            for _ in 0..2 {
                if let Some(a) = b.adc12() {
                    // nothing reaches the tests until the probe has seen real noise on the pin
                    if adc_probe.feed(a) == Probe::Usable && adc_probe.n >= cq_ent::PROBE_N {
                        sink.feed(&mut cond, Src::Adc, a as u8);
                    }
                }
            }
            // slow sources, every 10th round (~20 a second): the touch FSM measures about every
            // 30 ms and the temperature sensor slower, so faster reads would only repeat values
            slow += 1;
            if slow >= 10 {
                slow = 0;
                if let Some(v) = b.thermal_raw() {
                    th_reads = th_reads.wrapping_add(1);
                    if let Some(x) = th.take(v) {
                        th_fed = th_fed.wrapping_add(1);
                        sink.feed(&mut cond, Src::Thermal, x);
                    }
                }
                if let Some(t) = b.touch_raw() {
                    tc_reads = tc_reads.wrapping_add(1);
                    sink.feed(&mut cond, Src::Touch, t as u8);
                }
            }
        }
        // 2. queued samples from the radio callbacks, all of them, every round
        while let Ok((s, x)) = ENT_Q.try_receive() {
            if let Some(src) = Src::from_u8(s) {
                sink.feed(&mut cond, src, x);
            }
        }
        // 3. a conditioned block, at most about one a second
        if on && cond.ready() && EInst::now() >= next_block {
            let (block, counts) = cond.take();
            let mut meta = [0u8; 800];
            let ml = chvs_meta_g(&mut meta, board, &cond, &counts, Some(&guard));
            let ml = meta_add_stack(&mut meta, ml, crate::stack::lowest_free(), crate::stack::size());
            // v7 diagnostics: firmware version, XTRA hold, the ADC probe, slow-source reads
            let mut xb = [0u8; 160];
            let mut w = Buf { b: &mut xb, n: 0 };
            let ps = match adc_probe.state { Probe::Running => 0, Probe::Usable => 1, Probe::NoNoise => 2 };
            let _ = write!(w, "\"fw\":7,\"x\":{{\"xtra\":{},\"adc\":[{},{},{},{},{}],\"th\":[{},{}],\"tc\":{},\"bt\":{}}}",
                xt, adc_probe.n, if adc_probe.n > 0 { adc_probe.min } else { 0 }, adc_probe.max,
                adc_probe.distinct(), ps, th_reads, th_fed, tc_reads, BLE_SEEN.load(Ordering::Relaxed));
            let xl = w.n;
            let ml = meta_add_raw(&mut meta, ml, &xb[..xl]);
            f.n = record(&mut f.b, b"CHVS", &meta[..ml], &block, b.now_ns());
            push(Frame { n: f.n, b: f.b });
            next_block = EInst::now() + EDur::from_millis(1000);
        }
        // 4. raw dump for the SP 800-90B assessment
        if let Some((s, left)) = req {
            let boot = s & 0x80 != 0;
            let src = Src::from_u8(s & 0x7f).unwrap_or(Src::Rng);
            let mut out_n = 0usize;
            let mut chunk = [0u8; RAW_CHUNK];
            let missing = !boot && !b.has(src);
            if missing {
                // not on this chip: answer with an empty record so the host isn't left waiting
            } else if boot {
                critical_section::with(|cs| {
                    let bt = BOOT.borrow_ref(cs);
                    out_n = bt.1[src as usize];
                    chunk[..out_n].copy_from_slice(&bt.0[src as usize][..out_n]);
                });
            } else {
                let want = RAW_CHUNK.min(left as usize);
                if sink.raw_n >= want {
                    out_n = want;
                    chunk[..want].copy_from_slice(&sink.raw[..want]);
                    sink.raw.copy_within(want..sink.raw_n, 0);
                    sink.raw_n -= want;
                }
            }
            if out_n > 0 || boot || missing {
                let rest = if boot || missing { 0 } else { left.saturating_sub(out_n as u32) };
                let mut meta = [0u8; 160];
                let mut w = Buf { b: &mut meta, n: 0 };
                let _ = write!(w, "{{\"board\":\"{}\",\"src\":\"{}\",\"boot\":{},\"left\":{}}}", board,
                    SRC_NAMES[src as usize], boot, rest);
                let ml = w.n;
                f.n = record(&mut f.b, b"CHRW", &meta[..ml], &chunk[..out_n], b.now_ns());
                OUT_Q.send(Frame { n: f.n, b: f.b }).await; // raw dumps wait for room, never dropped
                critical_section::with(|cs| {
                    // only clear what we served: a new request that came in meanwhile stays
                    let mut r = RAW_REQ.borrow_ref_mut(cs);
                    if *r == Some((s, left)) {
                        *r = if rest > 0 { Some((s, rest)) } else { None };
                    }
                });
            }
        }
        ETimer::after(EDur::from_millis(5)).await;
    }
}
