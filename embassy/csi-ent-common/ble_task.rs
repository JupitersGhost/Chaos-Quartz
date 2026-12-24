// BLE side of the v6 entropy firmware (ESP32 and ESP32-S3), included by both crates with #[path].
//
// Passive scanning only: the board never advertises, never connects and never sends a scan
// request. Raw HCI, no host stack: reset, scan parameters, then scan-enable bursts whose length
// the radio guard sets (ent::ble_burst_ms(), 0 = no scanning). Each advert gives RSSI, RSSI change
// (by a salted 16-bit tag, see cq_ent::adv_tag), arrival gap and a payload xor; the address
// itself is never stored, sent or logged, and the salt is new every boot.

use cq_ent::{H4, HCI_RESET, Peers, hci_scan_enable, hci_scan_params};
use embassy_futures::select::{Either, select};
use embassy_time::{Duration, Instant, Timer};
use esp_radio::ble::controller::BleConnector;

/// one burst every PERIOD_MS: 100 ms of 4 s is 2.5% of the radio's time at the top level
const PERIOD_MS: u64 = 4000;

async fn read_for(c: &mut BleConnector<'static>, h4: &mut H4, ms: u64, salt: u32, peers: &mut Peers, last_us: &mut u64) {
    let end = Instant::now() + Duration::from_millis(ms);
    let mut buf = [0u8; 256];
    loop {
        match select(c.read_async(&mut buf), Timer::at(end)).await {
            Either::First(Ok(n)) if n > 0 => {
                let now_us = Instant::now().as_micros();
                let now_s = (now_us / 1_000_000) as u32;
                h4.push(&buf[..n], salt, &mut |a| {
                    let d = peers.delta(&a, now_s);
                    let dt = now_us.wrapping_sub(*last_us) as u32;
                    *last_us = now_us;
                    crate::ent::ble_adv(&a, d, dt);
                });
            }
            Either::First(_) => Timer::after(Duration::from_millis(2)).await,
            Either::Second(_) => return,
        }
    }
}

pub async fn run(mut c: BleConnector<'static>, salt: u32) {
    let mut h4 = H4::new();
    let mut peers = Peers::new();
    let mut last_us = 0u64;
    let _ = c.write_async(&HCI_RESET).await;
    read_for(&mut c, &mut h4, 200, salt, &mut peers, &mut last_us).await;
    // 30 ms interval, 27.5 ms window: inside a burst it sweeps all three advertising channels
    let _ = c.write_async(&hci_scan_params(48, 44)).await;
    read_for(&mut c, &mut h4, 50, salt, &mut peers, &mut last_us).await;
    loop {
        let ms = crate::ent::ble_burst_ms() as u64;
        if ms == 0 {
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        let _ = c.write_async(&hci_scan_enable(true)).await;
        read_for(&mut c, &mut h4, ms, salt, &mut peers, &mut last_us).await;
        let _ = c.write_async(&hci_scan_enable(false)).await;
        // the radio is Wi-Fi's alone until the next burst; drain late events meanwhile
        read_for(&mut c, &mut h4, PERIOD_MS - ms, salt, &mut peers, &mut last_us).await;
    }
}
