//! The v6 BLE side parses raw HCI from the controller (H4 framing, LE Advertising Reports).
//! These tests feed it malformed, oversized and random input in random read sizes: it must
//! never panic, never report an advert that wasn't sent, give the same adverts however the
//! stream is split into reads, and find its way back to good packets after junk.
use cq_ent::{Adv, H4, adv_tag};

struct Xs(u64);
impl Xs {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> usize {
        (self.next() % n) as usize
    }
}

const SALT: u32 = 0x5EED;

fn adv_event(addr: [u8; 6], data: &[u8], rssi: i8) -> Vec<u8> {
    let mut p = vec![0x3E, 0, 0x02, 1, 0x00, 0x00];
    p.extend_from_slice(&addr);
    p.push(data.len() as u8);
    p.extend_from_slice(data);
    p.push(rssi as u8);
    p[1] = (p.len() - 2) as u8;
    let mut h = vec![0x04];
    h.extend(p);
    h
}

const CC: [u8; 7] = [0x04, 0x0E, 0x04, 0x01, 0x0C, 0x20, 0x00];

fn feed(stream: &[u8], cuts: &mut Xs, max_read: u64) -> (Vec<Adv>, H4) {
    let mut h = H4::new();
    let mut got = Vec::new();
    let mut i = 0;
    while i < stream.len() {
        let k = (1 + cuts.below(max_read)).min(stream.len() - i);
        h.push(&stream[i..i + k], SALT, &mut |a| got.push(a));
        i += k;
    }
    (got, h)
}

/// a random good stream: adverts (data 0..=31 bytes), command completes, ACL packets
fn good_stream(r: &mut Xs, n: usize) -> (Vec<u8>, Vec<Adv>) {
    let mut s = Vec::new();
    let mut want = Vec::new();
    for _ in 0..n {
        match r.below(4) {
            0 => s.extend_from_slice(&CC),
            1 => {
                let len = r.below(40);
                s.extend_from_slice(&[0x02, 0x01, 0x20]);
                s.extend_from_slice(&(len as u16).to_le_bytes());
                for _ in 0..len {
                    s.push(r.next() as u8);
                }
            }
            _ => {
                let mut addr = [0u8; 6];
                for b in addr.iter_mut() {
                    *b = r.next() as u8;
                }
                let dl = r.below(32);
                let data: Vec<u8> = (0..dl).map(|_| r.next() as u8).collect();
                let mut rssi = -(20 + r.below(80) as i32) as i8;
                if r.below(10) == 0 {
                    rssi = 127; // "not available": must not be reported
                }
                s.extend(adv_event(addr, &data, rssi));
                if rssi != 127 {
                    want.push(Adv { tag: adv_tag(SALT, &addr), rssi, pay_xor: data.iter().fold(0, |a, b| a ^ b) });
                }
            }
        }
    }
    (s, want)
}

#[test]
fn same_adverts_however_the_reads_are_split() {
    let mut r = Xs(0x1234_5678_9abc_def1);
    for round in 0..300 {
        let (s, want) = good_stream(&mut r, 60);
        for max_read in [1u64, 3, 17, 64, 256, 1024] {
            let (got, h) = feed(&s, &mut Xs(round as u64 * 7 + max_read + 1), max_read);
            assert_eq!(got, want, "round {round}, reads up to {max_read}");
            assert_eq!(h.bad, 0, "round {round}: a good stream must not count as bad");
        }
    }
}

#[test]
fn random_bytes_never_panic_and_stay_bounded() {
    let mut r = Xs(0xdead_beef_cafe_f00d);
    let mut total = 0usize;
    for _ in 0..200 {
        let n = 1 + r.below(20_000);
        let s: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        let (got, _) = feed(&s, &mut Xs(n as u64), 300);
        // a random stream can contain something shaped like an advert, rarely
        total += got.len();
    }
    assert!(total < 50, "random junk gave {total} adverts");
}

#[test]
fn malformed_adverts_are_ignored() {
    let good = adv_event([1, 2, 3, 4, 5, 6], &[7, 8, 9], -50);
    let mut cases: Vec<Vec<u8>> = Vec::new();
    // data length byte bigger than the event
    let mut a = good.clone();
    a[13] = 200;
    cases.push(a);
    // two reports in one event (our controllers send one; the layout differs, so skip)
    let mut b = good.clone();
    b[4] = 2;
    cases.push(b);
    // wrong subevent (0x0D extended report) and wrong event code
    let mut c = good.clone();
    c[3] = 0x0D;
    cases.push(c);
    let mut d = good.clone();
    d[1] = 0x3F;
    cases.push(d);
    // truncated report: event length says 8, so the report has no room for addr + len
    cases.push(vec![0x04, 0x3E, 0x08, 0x02, 1, 0, 0, 1, 2, 3, 4]);
    // zero-length event, and LE meta with no parameters
    cases.push(vec![0x04, 0x3E, 0x00]);
    cases.push(vec![0x04, 0x0E, 0x00]);
    for (i, s) in cases.iter().enumerate() {
        let (got, _) = feed(s, &mut Xs(9), 4);
        assert!(got.is_empty(), "case {i} gave {got:?}");
    }
    // and a good one after each still parses
    for s in &cases {
        let mut t = s.clone();
        t.extend_from_slice(&good);
        let (got, _) = feed(&t, &mut Xs(5), 8);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].rssi, -50);
    }
}

#[test]
fn oversized_packets() {
    // the biggest legal event (255 parameter bytes) fits the 300-byte buffer: a report with
    // 31 bytes of data padded out is still parsed... and a 255-byte LE meta that is not a
    // report is skipped without trouble
    let mut big = vec![0x04, 0x3E, 255];
    big.extend(std::iter::repeat_n(0xAA, 255));
    let good = adv_event([6, 5, 4, 3, 2, 1], &[1], -70);
    let mut s = big.clone();
    s.extend_from_slice(&good);
    let (got, h) = feed(&s, &mut Xs(3), 50);
    assert_eq!(got.len(), 1);
    assert_eq!(h.bad, 0);
    // an ACL packet claiming 65535 bytes can never fit: counted bad, and the advert after it
    // in the same read is still found
    let mut s = vec![0x02, 0x01, 0x20, 0xFF, 0xFF];
    s.extend_from_slice(&good);
    let mut h = H4::new();
    let mut got = Vec::new();
    h.push(&s, SALT, &mut |a| got.push(a));
    assert!(h.bad >= 1);
    assert_eq!(got.len(), 1, "the advert after an impossible ACL length was lost");
    // a single read far bigger than the buffer, all good packets
    let mut r = Xs(77);
    let (s, want) = good_stream(&mut r, 500);
    assert!(s.len() > 5_000);
    let mut h = H4::new();
    let mut got = Vec::new();
    h.push(&s, SALT, &mut |a| got.push(a));
    assert_eq!(got, want);
}

#[test]
fn finds_good_packets_after_junk_in_the_same_read() {
    let good = adv_event([1, 1, 2, 3, 5, 8], &[0x02, 0x01, 0x06], -42);
    let mut r = Xs(0xfeed);
    let mut lost = 0;
    for _ in 0..1000 {
        // 1..8 junk bytes that are not packet starts, then a good advert, in one read
        let mut s: Vec<u8> = (0..1 + r.below(8))
            .map(|_| loop {
                let b = r.next() as u8;
                if b != 0x04 && b != 0x02 {
                    break b;
                }
            })
            .collect();
        s.extend_from_slice(&good);
        let mut h = H4::new();
        let mut got = Vec::new();
        h.push(&s, SALT, &mut |a| got.push(a));
        if got.len() != 1 {
            lost += 1;
        }
    }
    assert_eq!(lost, 0, "{lost} of 1000 adverts lost after junk");
}
