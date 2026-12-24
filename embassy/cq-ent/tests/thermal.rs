//! The v6 thermal source (S3 only) against the failure seen on the P4.
//!
//! The P4 firmware emits the low byte of (celsius * 256) when the reading changes. Its sensor
//! moves in whole-degree steps, so every emitted byte is the same (36.5 -> 0x80, 37.5 -> 0x80)
//! and RCT trips about every 5 bytes. The S3 sends the raw 8-bit SAR_TSENS_OUT code instead
//! (the PAC reads it as `bits & 0xff`), so "changed" and "different byte" are the same thing
//! and that trap can't happen. These tests pin both facts down.
use cq_ent::{Health, OnChange, Src, PROVISIONAL_H};

fn h_thermal() -> Health {
    Health::new(PROVISIONAL_H[Src::Thermal as usize])
}

struct Xs(u64);
impl Xs {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn p4_style_wide_reading_repeats_its_low_byte() {
    // what the P4 does: compare the whole scaled reading, send its low byte
    let mut oc = OnChange::new();
    let mut h = h_thermal();
    let mut sent = 0;
    for i in 0..2000u32 {
        let celsius_x256 = (36 + (i % 3)) * 256 + 128; // 36.5, 37.5, 38.5, ...
        if let Some(b) = oc.take(celsius_x256) {
            assert_eq!(b, 0x80, "whole-degree steps leave the low byte unchanged");
            h.feed(b);
            sent += 1;
        }
    }
    assert_eq!(sent, 2000);
    assert!(h.rct_fails > 0, "identical bytes must trip RCT");
}

#[test]
fn s3_raw_code_never_repeats_back_to_back() {
    // raw 8-bit codes drifting with +-1 dither, read 20 times a second; most reads repeat
    let mut oc = OnChange::new();
    let mut h = h_thermal();
    let mut rng = Xs(0x9e37_79b9_7f4a_7c15);
    let mut code: i32 = 120;
    let (mut last, mut sent) = (None, 0u32);
    for _ in 0..2_000_000 {
        match rng.next() % 16 {
            0 => code += 1,
            1 => code -= 1,
            _ => {} // no new conversion yet: the same code is read again
        }
        code = code.clamp(90, 160);
        if let Some(b) = oc.take(code as u32 & 0xff) {
            assert_ne!(Some(b), last, "on-change must never send the same byte twice in a row");
            last = Some(b);
            assert!(h.feed(b));
            sent += 1;
        }
    }
    assert!(sent > 100_000);
    assert_eq!((h.rct_fails, h.apt_fails), (0, 0));
}

#[test]
fn s3_two_code_flicker_is_healthy_at_the_provisional_h() {
    // the worst slow case that still sends: the code flickers between two neighbours
    let mut oc = OnChange::new();
    let mut h = h_thermal();
    for i in 0..100_000u32 {
        if let Some(b) = oc.take(130 + (i & 1)) {
            assert!(h.feed(b));
        }
    }
    assert_eq!((h.rct_fails, h.apt_fails), (0, 0));
}

#[test]
fn s3_stuck_sensor_sends_nothing() {
    let mut oc = OnChange::new();
    let sent = (0..10_000).filter_map(|_| oc.take(131)).count();
    assert_eq!(sent, 1, "a stuck code is sent once, then nothing");
}
