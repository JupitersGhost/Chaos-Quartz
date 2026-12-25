//! Tessa CSI sensor + on-board entropy (Chaos Quartz experimental lane; see ../ENTROPY-FIRMWARE.md) (ESP32-S3 port), Rust + Embassy: a listen-only Wi-Fi movement sensor.
//!
//! Same logic and wire format as ../csi-sensor (original ESP32). The only change: output and
//! commands go over the S3's built-in USB Serial/JTAG (USB VID:PID 303a:1001) instead of UART0,
//! so no USB-UART chip is involved and the baud rate does not matter.
//!
//! A rewrite of the C/ESP-IDF firmware (tessa-csi-sensor/main/csi_sensor.c) with the same
//! wire format, so tessa-motion reads it unchanged.
//!
//! It never joins a network and never transmits on purpose. It listens on one 2.4 GHz channel
//! and measures Channel State Information for frames from exactly two transmitters:
//!   src 0: the ChaosWatcher P4 (its Wi-Fi MAC, sent by Tessa)
//!   src 1: the router the P4 talks to (learned from the P4's own frames)
//! Everything else on the air is ignored: no other MACs, no payloads and no SSIDs leave the board.
//!
//! Output over the USB Serial/JTAG port, CHVS-style framing:
//!   SYNC A5 5A C3 3C | FRAME | CRC32 (zlib, big-endian, over FRAME)
//!   "CSI1": u8 src | i8 rssi | i8 noise | u8 ch | u32 t_us | u16 seq | u16 n | i8 iq[n]
//!           (LLTF: 64 subcarriers as imag,real pairs)
//!   "CST1": u32 up_s | u8 ch | u8 locked | u8 p4_set | u8 ap_known | u8 ap_mac[6]
//!           | u32 n_p4 | u32 n_ap | u32 dropped | u32 free_heap        (once a second)
//! Commands from Tessa, one ASCII line each:
//!   P4 xx:xx:xx:xx:xx:xx   which MAC is the P4
//!   CH n                   lock to channel n (1-13); CH 0 = search for the P4 again
//!   STATUS                 send a CST1 now
//!
//! Difference from the C version: settings live in RAM only. After a reboot the board asks for
//! nothing; tessa-motion sends the P4's MAC again (it does whenever CST1 says p4_set = 0), and the
//! channel is found again by hopping, which takes a few seconds.
#![no_std]
#![no_main]
#![deny(clippy::mem_forget)]

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use critical_section::Mutex;
use embassy_executor::Spawner;
use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant as ETime, Timer};
use esp_backtrace as _;
use esp_hal::Async;
use esp_hal::clock::CpuClock;
use esp_hal::time::Instant;
use esp_hal::timer::timg::TimerGroup;
use esp_hal::usb::usb_serial_jtag::{UsbSerialJtag, UsbSerialJtagRx, UsbSerialJtagTx};
use embedded_io_async::Read as _;
use esp_radio::wifi::csi::{CsiConfig, WifiCsiInfo};
use esp_radio::wifi::sniffer::PromiscuousPkt;
use esp_radio::wifi::{PowerSaveMode, SecondaryChannel, WifiController};

extern crate alloc;

#[path = "../../../csi-ent-common/ent_task.rs"]
mod ent;
#[path = "../../../csi-ent-common/stack.rs"]
mod stack;

use esp_hal::analog::adc::{Adc, AdcConfig, AdcPin, Attenuation};
use esp_hal::peripherals::{ADC1, GPIO4};
use esp_hal::rng::Rng;
use esp_radio::ble::controller::BleConnector;

/// The entropy task's view of this chip (esp32s3): hardware RNG, idle ADC1 pin (GPIO4), the
/// on-die temperature sensor (no esp-hal driver for the S3: registers as ESP-IDF's
/// temperature_sensor_ll.h does it).
struct ChipBoard {
    rng: Rng,
    adc_parts: Option<(ADC1<'static>, GPIO4<'static>)>,
    adc: Option<(Adc<'static, ADC1<'static>, esp_hal::Blocking>, AdcPin<GPIO4<'static>, ADC1<'static>>)>,
    tsens_up: bool,
    tsens_asked: bool,
}

impl ent::Board for ChipBoard {
    fn rng_u32(&mut self) -> u32 {
        self.rng.random()
    }
    fn analog_enable(&mut self) {
        if let Some((adc1, pin)) = self.adc_parts.take() {
            let mut cfg = AdcConfig::new();
            let pin = cfg.enable_pin(pin, Attenuation::_0dB) /* v7: 0 dB, an idle pin near 0 V reads in the 11 dB dead zone */;
            self.adc = Some((Adc::new(adc1, cfg), pin));
        }
        if !self.tsens_up {
            let s = esp_hal::peripherals::SENS::regs();
            s.sar_peri_clk_gate_conf().modify(|_, w| w.tsens_clk_en().set_bit());
            s.sar_tsens_ctrl().modify(|_, w| w.sar_tsens_power_up_force().set_bit());
            s.sar_tsens_ctrl2().modify(|_, w| unsafe { w.sar_tsens_xpd_force().bits(1) });
            s.sar_tsens_ctrl().modify(|_, w| w.sar_tsens_power_up().set_bit());
            self.tsens_up = true;
        }
    }
    fn adc12(&mut self) -> Option<u16> {
        let (adc, pin) = self.adc.as_mut()?;
        nb::block!(adc.read_oneshot(pin)).ok()
    }
    fn thermal_raw(&mut self) -> Option<u32> {
        if !self.tsens_up {
            return None;
        }
        let s = esp_hal::peripherals::SENS::regs();
        if !self.tsens_asked {
            s.sar_tsens_ctrl().modify(|_, w| w.sar_tsens_dump_out().set_bit());
            self.tsens_asked = true;
            return None; // collected on a later round: never waits
        }
        if s.sar_tsens_ctrl().read().sar_tsens_ready().bit_is_clear() {
            return None;
        }
        let v = s.sar_tsens_ctrl().read().sar_tsens_out().bits() as u32;
        s.sar_tsens_ctrl().modify(|_, w| w.sar_tsens_dump_out().clear_bit());
        self.tsens_asked = false;
        Some(v)
    }
    fn has(&self, s: cq_ent::Src) -> bool {
        !matches!(s, cq_ent::Src::Touch)
    }
    fn p4_count(&self) -> u32 {
        N[0].load(Ordering::Relaxed)
    }
    fn now_ns(&self) -> u64 {
        Instant::now().duration_since_epoch().as_micros() * 1000
    }
}

#[embassy_executor::task]
async fn ent_task(mut b: ChipBoard) {
    ent::run(&mut b, "esp32-s3").await
}

#[path = "../../../csi-ent-common/ble_task.rs"]
mod ble;

#[embassy_executor::task]
async fn ble_task(c: BleConnector<'static>, salt: u32) {
    ble::run(c, salt).await
}

esp_bootloader_esp_idf::esp_app_desc!();

const IQ_MAX: usize = 128; // LLTF only
const MAX_RATE_HZ: u32 = 100; // per source
const HOP_MS: u64 = 400;

#[derive(Clone, Copy)]
struct CsiRec {
    src: u8,
    rssi: i8,
    noise: i8,
    ch: u8,
    t_us: u32,
    n: u16,
    iq: [i8; IQ_MAX],
}

static CSI_Q: Channel<CriticalSectionRawMutex, CsiRec, 64> = Channel::new();
static CH_REQ: Signal<CriticalSectionRawMutex, u8> = Signal::new(); // 0 = search again
static STATUS_REQ: Signal<CriticalSectionRawMutex, ()> = Signal::new();

static P4: Mutex<Cell<[u8; 6]>> = Mutex::new(Cell::new([0; 6]));
static AP: Mutex<Cell<[u8; 6]>> = Mutex::new(Cell::new([0; 6]));
static P4_SET: AtomicBool = AtomicBool::new(false);
static AP_KNOWN: AtomicBool = AtomicBool::new(false);
static LOCKED: AtomicBool = AtomicBool::new(false);
static CH: AtomicU8 = AtomicU8::new(1);
static N: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
static LAST_US: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
static DROPPED: AtomicU32 = AtomicU32::new(0);

fn now_us() -> u32 {
    Instant::now().duration_since_epoch().as_micros() as u32
}

// ── CRC-32 (zlib) ───────────────────────────────────────────────────────────────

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

fn crc32z(p: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in p {
        c = CRC_TAB[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

async fn write_all(tx: &mut UsbSerialJtagTx<'static, Async>, mut b: &[u8]) {
    while !b.is_empty() {
        match embedded_io_async::Write::write(tx, b).await {
            Ok(0) | Err(_) => return,
            Ok(n) => b = &b[n..],
        }
    }
}

async fn send_frame(tx: &mut UsbSerialJtagTx<'static, Async>, f: &[u8]) {
    let mut out = [0u8; 4 + 16 + IQ_MAX + 4];
    out[..4].copy_from_slice(&[0xA5, 0x5A, 0xC3, 0x3C]);
    out[4..4 + f.len()].copy_from_slice(f);
    out[4 + f.len()..8 + f.len()].copy_from_slice(&crc32z(f).to_be_bytes());
    write_all(tx, &out[..8 + f.len()]).await;
}

async fn send_status(tx: &mut UsbSerialJtagTx<'static, Async>) {
    let mut f = [0u8; 34];
    f[..4].copy_from_slice(b"CST1");
    f[4..8].copy_from_slice(&(Instant::now().duration_since_epoch().as_secs() as u32).to_be_bytes());
    f[8] = CH.load(Ordering::Relaxed);
    f[9] = LOCKED.load(Ordering::Relaxed) as u8;
    f[10] = P4_SET.load(Ordering::Relaxed) as u8;
    let known = AP_KNOWN.load(Ordering::Relaxed);
    f[11] = known as u8;
    if known {
        f[12..18].copy_from_slice(&critical_section::with(|cs| AP.borrow(cs).get()));
    }
    f[18..22].copy_from_slice(&N[0].load(Ordering::Relaxed).to_be_bytes());
    f[22..26].copy_from_slice(&N[1].load(Ordering::Relaxed).to_be_bytes());
    f[26..30].copy_from_slice(&DROPPED.load(Ordering::Relaxed).to_be_bytes());
    f[30..34].copy_from_slice(&(esp_alloc::HEAP.free() as u32).to_be_bytes());
    send_frame(tx, &f).await;
}

// ── radio callbacks ─────────────────────────────────────────────────────────────

/// Promiscuous: only used to learn which router the P4 talks to, and that we are on the P4's
/// channel. Frame contents are never stored or sent.
fn promisc_cb(pkt: PromiscuousPkt<'_>) {
    const WIFI_PKT_DATA: u32 = 2;
    if !P4_SET.load(Ordering::Relaxed) || pkt.frame_type != WIFI_PKT_DATA || pkt.data.len() < 24 {
        return;
    }
    let h = pkt.data;
    let ds = h[1] & 0x03; // ToDS / FromDS
    let p4 = critical_section::with(|cs| P4.borrow(cs).get());
    if ds == 0x01 && h[10..16] == p4 {
        // P4 -> AP: addr1 is the BSSID
        if !AP_KNOWN.load(Ordering::Relaxed) {
            let mut ap = [0u8; 6];
            ap.copy_from_slice(&h[4..10]);
            critical_section::with(|cs| AP.borrow(cs).set(ap));
            AP_KNOWN.store(true, Ordering::Relaxed);
        }
        LOCKED.store(true, Ordering::Relaxed);
    }
}

fn csi_cb(info: WifiCsiInfo<'_>) {
    let mac = *info.mac();
    let (p4, ap) = critical_section::with(|cs| (P4.borrow(cs).get(), AP.borrow(cs).get()));
    let src: usize = if P4_SET.load(Ordering::Relaxed) && mac == p4 {
        0
    } else if AP_KNOWN.load(Ordering::Relaxed) && mac == ap {
        1
    } else {
        return;
    };
    let buf = info.buf();
    if buf.is_empty() {
        return;
    }
    let now = now_us();
    if now.wrapping_sub(LAST_US[src].load(Ordering::Relaxed)) < 1_000_000 / MAX_RATE_HZ {
        return;
    }
    LAST_US[src].store(now, Ordering::Relaxed);
    let n = buf.len().min(IQ_MAX);
    let mut r = CsiRec {
        src: src as u8,
        rssi: info.rssi(),
        noise: info.noise_floor(),
        ch: info.channel(),
        t_us: info.timestamp().duration_since_epoch().as_micros() as u32,
        n: n as u16,
        iq: [0; IQ_MAX],
    };
    r.iq[..n].copy_from_slice(&buf[..n]);
    if info.first_word_invalid() {
        r.iq[..4].fill(0);
    }
    {
        let mut u = [0u8; 40];
        for (d, s) in u.iter_mut().zip(buf.iter()) {
            *d = *s as u8;
        }
        static LAST_ENT_US: AtomicU32 = AtomicU32::new(0);
        let t = r.t_us;
        ent::csi_entropy(&u, t.wrapping_sub(LAST_ENT_US.swap(t, Ordering::Relaxed)), src, r.rssi, r.noise);
    }
    N[src].fetch_add(1, Ordering::Relaxed);
    if CSI_Q.try_send(r).is_err() {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

// ── commands from Tessa ─────────────────────────────────────────────────────────

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut m = [0u8; 6];
    let mut parts = s.trim().split(':');
    for b in m.iter_mut() {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(m)
}

fn command(line: &str) {
    {
        let mut b = [0u8; 64];
        let n = line.len().min(64);
        b[..n].copy_from_slice(&line.as_bytes()[..n]);
        let _ = ent::ACK_Q.try_send((b, n));
    }
    if ent::ent_command(line) {
        STATUS_REQ.signal(());
        return;
    }
    if let Some(rest) = line.strip_prefix("P4 ") {
        if let Some(m) = parse_mac(rest) {
            critical_section::with(|cs| P4.borrow(cs).set(m));
            P4_SET.store(true, Ordering::Relaxed);
            AP_KNOWN.store(false, Ordering::Relaxed);
            LOCKED.store(false, Ordering::Relaxed);
        }
    } else if let Some(rest) = line.strip_prefix("CH ") {
        if let Ok(ch) = rest.trim().parse::<u8>() {
            if (1..=13).contains(&ch) {
                LOCKED.store(true, Ordering::Relaxed);
                CH_REQ.signal(ch);
            } else if ch == 0 {
                LOCKED.store(false, Ordering::Relaxed);
                AP_KNOWN.store(false, Ordering::Relaxed);
            }
        }
    }
    STATUS_REQ.signal(()); // every line, STATUS included, gets a CST1 back
}

#[embassy_executor::task]
async fn rx_task(mut rx: UsbSerialJtagRx<'static, Async>) {
    let mut line = [0u8; 64];
    let mut n = 0usize;
    let mut over = false; // line longer than the buffer: drop all of it
    let mut buf = [0u8; 32];
    loop {
        let Ok(got) = rx.read(&mut buf).await; // USB-serial-JTAG reads cannot fail
        for &c in &buf[..got] {
            match c {
                b'\n' | b'\r' => {
                    if n > 0 && !over {
                        if let Ok(s) = core::str::from_utf8(&line[..n]) {
                            command(s);
                        }
                    }
                    n = 0;
                    over = false;
                }
                0x20..=0x7e if n < line.len() => {
                    line[n] = c;
                    n += 1;
                }
                0x20..=0x7e => over = true,
                // Anything else (esptool's SLIP 0xC0 sync frames, NUL, noise) starts the line over,
                // so binary junk can no longer swallow the next real command (2026-12-24 audit).
                _ => {
                    n = 0;
                    over = false;
                }
            }
        }
    }
}

// ── main ────────────────────────────────────────────────────────────────────────

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    // Boot markers: plain text, which tessa-motion skips (it only takes A5 5A C3 3C frames).
    esp_println::println!("cq: csi-sensor (embassy) boot");
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: 72 * 1024); // v6: +36 KB for the BLE controller
    esp_println::println!("cq: heap");
    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);
    stack::paint(); // main-stack high-water mark, reported as "stk" in each CHVS meta
    esp_println::println!("cq: scheduler");

    let (rx, mut tx) = UsbSerialJtag::new(peripherals.USB_DEVICE).into_async().split();
    write_all(&mut tx, b"\r\ncq: usb-serial-jtag (s3)\r\n").await;
    send_status(&mut tx).await;

    // Station mode, started, never connected: listen only.
    let mut wifi = WifiController::new(peripherals.WIFI, Default::default()).expect("wifi");
    write_all(&mut tx, b"cq: wifi\r\n").await;
    let _ = wifi.set_power_saving(PowerSaveMode::None);
    let mut sniffer = wifi.sniffer();
    sniffer.set_receive_cb(promisc_cb);
    sniffer.set_promiscuous_mode(true).expect("promiscuous");
    let _ = wifi.set_channel(CH.load(Ordering::Relaxed), SecondaryChannel::None);
    wifi.set_csi(
        CsiConfig {
            lltf_en: true,
            htltf_en: false,
            stbc_htltf2_en: false,
            ltf_merge_en: false,
            channel_filter_en: false,
            manu_scale: false,
            shift: 0,
            dump_ack_en: false,
        },
        csi_cb,
    )
    .expect("csi");
    write_all(&mut tx, b"cq: csi on\r\n").await;

    spawner.spawn(rx_task(rx).expect("rx task"));
    // BLE (v6): passive scanning only, in short bursts the radio guard allows, once ENT ON.
    // Wi-Fi first, then the controller: esp-radio's coex arbitrates the shared 2.4 GHz radio.
    let rng = Rng::new();
    match BleConnector::new(peripherals.BT, Default::default()) {
        Ok(c) => {
            spawner.spawn(ble_task(c, rng.random()).expect("ble task"));
            write_all(&mut tx, b"cq: ble ready\r\n").await;
        }
        Err(_) => write_all(&mut tx, b"cq: ble init failed, rf-bt off\r\n").await,
    }
    let board = ChipBoard {
        rng,
        adc_parts: Some((peripherals.ADC1, peripherals.GPIO4)),
        adc: None,
        tsens_up: false,
        tsens_asked: false,
    };
    spawner.spawn(ent_task(board).expect("ent task"));
    write_all(&mut tx, b"cq: entropy on\r\n").await;
    write_all(&mut tx, b"cq: running\r\n").await;

    let mut seq: u16 = 0;
    let mut next_status = ETime::now();
    let mut next_hop = ETime::now() + Duration::from_millis(HOP_MS);
    let mut last_n_p4 = 0u32;
    let mut last_heard = ETime::now();
    let mut f = [0u8; 16 + IQ_MAX];
    loop {
        if let Either::First(r) =
            select(CSI_Q.receive(), Timer::after(Duration::from_millis(100))).await
        {
            f[..4].copy_from_slice(b"CSI1");
            f[4] = r.src;
            f[5] = r.rssi as u8;
            f[6] = r.noise as u8;
            f[7] = r.ch;
            f[8..12].copy_from_slice(&r.t_us.to_be_bytes());
            f[12..14].copy_from_slice(&seq.to_be_bytes());
            f[14..16].copy_from_slice(&r.n.to_be_bytes());
            let n = r.n as usize;
            for (d, s) in f[16..16 + n].iter_mut().zip(&r.iq[..n]) {
                *d = *s as u8;
            }
            seq = seq.wrapping_add(1);
            send_frame(&mut tx, &f[..16 + n]).await;
        }
        while let Ok((b, n)) = ent::ACK_Q.try_receive() {
            write_all(&mut tx, b"cq: cmd ").await;
            write_all(&mut tx, &b[..n]).await;
            write_all(&mut tx, b"\r\n").await;
        }
        // entropy frames only go out when no CSI frame is waiting (movement first)
        if CSI_Q.is_empty() {
            if let Ok(fr) = ent::OUT_Q.try_receive() {
                write_all(&mut tx, &fr.b[..fr.n]).await;
            }
        }
        if let Some(ch) = CH_REQ.try_take() {
            CH.store(ch, Ordering::Relaxed);
            let _ = wifi.set_channel(ch, SecondaryChannel::None);
        }
        let now = ETime::now();
        // If the P4 goes quiet for 10 s while locked (the router changed channel, as it did on
        // 2026-12-23: 6 -> 1), search again instead of staying deaf on the old channel.
        let n_p4 = N[0].load(Ordering::Relaxed);
        if n_p4 != last_n_p4 {
            last_n_p4 = n_p4;
            last_heard = now;
        } else if LOCKED.load(Ordering::Relaxed) && now - last_heard > Duration::from_secs(10) {
            LOCKED.store(false, Ordering::Relaxed);
            AP_KNOWN.store(false, Ordering::Relaxed);
            last_heard = now;
        }
        // Until the P4 is heard, hop channels 1..13.
        if now >= next_hop {
            next_hop = now + Duration::from_millis(HOP_MS);
            if !LOCKED.load(Ordering::Relaxed) && P4_SET.load(Ordering::Relaxed) {
                let ch = CH.load(Ordering::Relaxed) % 13 + 1;
                CH.store(ch, Ordering::Relaxed);
                let _ = wifi.set_channel(ch, SecondaryChannel::None);
            }
        }
        if now >= next_status || STATUS_REQ.try_take().is_some() {
            next_status = now + Duration::from_secs(1);
            send_status(&mut tx).await;
        }
    }
}
