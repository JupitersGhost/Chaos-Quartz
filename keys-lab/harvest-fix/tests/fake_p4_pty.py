# Fake ChaosWatcher on a pseudo-terminal for the sandbox harvester (mediaTest build):
#   fake_p4_pty.py LINK UNIQUE REPEATS
# Makes a pty, links its slave to LINK, then writes UNIQUE healthy CHVS blocks, REPEATS copies of
# blocks it already sent, and a CHLG log line after each block, at about 20 blocks a second. Then
# keeps the pty open (sending one log line a second) until killed. Fixed seed: same run each time.
import os, sys, json, struct, zlib, time, random
link, uniq, reps = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
SYNC = b"\xA5\x5A\xC3\x3C"
def frame(body):
    return SYNC + body + struct.pack(">I", zlib.crc32(body) & 0xffffffff)
def chvs(data, seq):
    meta = json.dumps({"healthy": True, "full_entropy": True, "h_in_bits": 4096.0, "seq": seq}).encode()
    plen = 2 + len(meta) + len(data)
    return frame(b"CHVS" + struct.pack(">IH", plen, len(meta)) + meta + data + struct.pack(">Q", time.monotonic_ns()))
def chlg(text):
    t = text.encode()
    return frame(b"CHLG" + struct.pack(">H", len(t)) + t)
m, s = os.openpty()
try: os.unlink(link)
except FileNotFoundError: pass
os.symlink(os.ttyname(s), link)
rnd = random.Random(20261225)
sent = []
time.sleep(2.0)                          # let the daemon open the port
order = list(range(uniq)) + [-1] * reps
for i, k in enumerate(order):
    if k >= 0:
        b = bytes(rnd.getrandbits(8) for _ in range(64)); sent.append(b)
    else:
        b = sent[rnd.randrange(len(sent))]
    os.write(m, chvs(b, i) + chlg(f"I (test) block {i}"))
    time.sleep(0.05)
while True:
    os.write(m, chlg("I (test) idle"))
    time.sleep(1.0)
