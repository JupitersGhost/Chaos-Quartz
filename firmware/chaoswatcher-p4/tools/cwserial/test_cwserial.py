#!/usr/bin/env python3
"""Offline test: build records exactly as cw_serial.c does, mix in boot text
and damage, feed in random-sized pieces, check every good record comes back."""
import json, os, random, struct, sys, zlib
sys.path.insert(0, os.path.dirname(__file__))
from cwserial import Parser, SYNC

def rec(frame): return SYNC + frame + struct.pack(">I", zlib.crc32(frame))
def chvs(seq, payload):
    meta = json.dumps({"vial_id": "chaoswatcher-1", "seq": seq, "minH": 7.9}).encode()
    body = struct.pack(">H", len(meta)) + meta + payload
    return b"CHVS" + struct.pack(">I", len(body)) + body + struct.pack(">Q", seq * 1000)
def chrw(off, data):
    meta = json.dumps({"dump_id": 1, "src": "mic", "offset": off, "n": len(data)}).encode()
    body = struct.pack(">H", len(meta)) + meta + data
    return b"CHRW" + struct.pack(">I", len(body)) + body + struct.pack(">Q", 0)
def chlg(t): t = t.encode(); return b"CHLG" + struct.pack(">H", len(t)) + t

random.seed(1)
stream = b"ESP-ROM:esp32p4\r\nboot text \xA5\x5A junk\r\n"
want_chvs, want_raw, raw_bytes = 0, 0, b""
for i in range(300):
    k = random.random()
    if k < 0.5:
        stream += rec(chvs(i, os.urandom(64))); want_chvs += 1
    elif k < 0.7:
        d = os.urandom(1024); stream += rec(chrw(len(raw_bytes), d)); raw_bytes += d; want_raw += 1
    elif k < 0.9:
        stream += rec(chlg(f"I ({i}) cw_x: line {i}\n"))
    else:
        bad = bytearray(rec(chvs(i, os.urandom(64)))); bad[30] ^= 0xFF   # corrupted: must be dropped
        stream += bytes(bad) + b"stray text"
got_raw = bytearray()
p = Parser(on_raw=lambda m, d, t: got_raw.extend(d))
i = 0
while i < len(stream):
    n = random.randint(1, 700); p.feed(stream[i:i+n]); i += n
print(p.st)
assert p.st["chvs"] == want_chvs, (p.st["chvs"], want_chvs)
assert p.st["raw"] == want_raw and bytes(got_raw) == raw_bytes
assert p.st["crc_bad"] >= 1
print("OK: all good records recovered, damaged ones rejected")
if len(sys.argv) > 1:
    open(sys.argv[1], "wb").write(stream)       # synthetic capture for cross-checking other parsers
