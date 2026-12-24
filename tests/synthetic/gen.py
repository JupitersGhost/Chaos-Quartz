#!/usr/bin/env python3
"""Chaos Quartz: fixed-seed synthetic samples for the health-test replay in verify.sh.

Writes five 8-bit sample files to OUTDIR. A small xorshift64* generator makes them, so the bytes
are the same on every machine and Python version (Python's own random module is not used).

  healthy    uniform bytes                                  expect no failures
  stuck      one value repeated                             RCT and APT fail throughout
  biased     a third of the bytes are 0x00, rest uniform    APT fails, and RCT on long zero runs
  repeating  a 16-byte cycle                                APT fails (each value ~1/16 of a window)
  runs       each random value held for 7 samples           RCT fails (cutoff 6 at H 6)

usage: gen.py OUTDIR
"""
import os
import sys

N = 262144  # 64 blocks of 4096


class XS:
    def __init__(self, seed):
        self.s = seed & 0xFFFFFFFFFFFFFFFF

    def byte(self):
        x = self.s
        x ^= x >> 12
        x ^= (x << 25) & 0xFFFFFFFFFFFFFFFF
        x ^= x >> 27
        self.s = x
        return ((x * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF) >> 56


def healthy():
    r = XS(0x51A7_0001)
    return bytes(r.byte() for _ in range(N))


def stuck():
    return bytes([0x42]) * N


def biased():
    r = XS(0x51A7_0002)
    out = bytearray()
    for _ in range(N):
        out.append(0 if r.byte() < 85 else r.byte())
    return bytes(out)


def repeating():
    r = XS(0x51A7_0003)
    cyc = bytes(r.byte() for _ in range(16))
    return (cyc * (N // 16 + 1))[:N]


def runs():
    r = XS(0x51A7_0004)
    out = bytearray()
    while len(out) < N:
        out += bytes([r.byte()]) * 7
    return bytes(out[:N])


CASES = {"healthy": healthy, "stuck": stuck, "biased": biased, "repeating": repeating, "runs": runs}

if __name__ == "__main__":
    d = sys.argv[1]
    os.makedirs(d, exist_ok=True)
    for name, f in CASES.items():
        with open(os.path.join(d, name + ".bin"), "wb") as fh:
            fh.write(f())
