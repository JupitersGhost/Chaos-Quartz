#!/usr/bin/env python3
"""Chaos Quartz: replay raw dumps through three implementations of the online health tests and
diff them: the proved Rattle binary, the harvester's own Nim code (nimreplay/nim_health compiles
daemon.nim's feedHealth verbatim and takes cutoffs from score.nim), and an independent Python
re-implementation of the same logic.

  replay.py [FILES...]     default: every data/*.bin and dumps/*.bin of the harvester

Cutoffs use Nim's formulas (score.nim rctCutoff/aptCutoff) with the daemon's online alpha 2^-30
and each source's claim from claims.json (else the file's Julia H, else 6 bits as a stress value).
Any line that differs is printed and the exit status is 1.
"""
import glob
import hashlib
import json
import math
import os
import subprocess
import sys

H = os.path.expanduser("~/Documents/tessa-bot/tessa-harvest")
BIN = os.environ.get("QUARTZ_HEALTH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "validator", "build", "quartz-health-proved")
NIM = os.environ.get("NIM_HEALTH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "nimreplay", "nim_health")
ALPHA = -30.0
BLOCK = 4096


def rct_cut(h):
    return 1 + math.ceil(-ALPHA / h)


def apt_cut(h, w):
    p = 2.0 ** -h
    t = w - 1
    target = 1.0 - 2.0 ** ALPHA
    cdf = 0.0
    for k in range(t + 1):
        lp = (math.lgamma(t + 1) - math.lgamma(k + 1) - math.lgamma(t - k + 1)
              + k * math.log(p) + (t - k) * math.log(1 - p))
        cdf += math.exp(lp)
        if cdf >= target:
            return k + 1
    return w


def nim_online(data, bits, rc, ac):
    """daemon.nim feedHealth, one sample at a time, state carried across blocks."""
    w = 1024 if bits == 1 else 512
    mask = 255 if bits == 8 else (1 << bits) - 1
    last, run, rf = -1, 0, 0
    pos, ref, hits, af = 0, 0, 0, 0
    lines = []
    for n, i in enumerate(range(0, len(data), BLOCK)):
        chunk = data[i:i + BLOCK]
        r0, a0 = rf, af
        for b in chunk:
            b &= mask
            if b == last:
                run += 1
                if run >= rc:
                    rf += 1
                    run = 1
            else:
                last, run = b, 1
            if pos == 0:
                ref, hits = b, 1
            elif b == ref:
                hits += 1
                if hits == ac:
                    af += 1
            pos += 1
            if pos >= w:
                pos = 0
        lines.append({"block": n, "samples": len(chunk), "rct_fails": rf - r0, "apt_fails": af - a0,
                      "healthy": rf == r0 and af == a0})
    lines.append({"total": True, "samples": len(data), "rct_cut": rc, "apt_cut": ac,
                  "rct_fails": rf, "apt_fails": af, "healthy": rf == 0 and af == 0})
    return lines


def main(files):
    claims = json.load(open(os.path.join(H, "claims.json")))["sources"]
    jh = {}
    try:
        s = json.load(open(os.path.expanduser("~/Documents/tessa-bot/chaos-quartz/julia/results/summary.json")))
        jh = {f["file"]: (f["julia"]["H"], f["bits"]) for f in s["files"]}
    except (OSError, ValueError, KeyError):
        pass
    if not files:
        files = sorted(glob.glob(os.path.join(H, "data", "*.bin")) + glob.glob(os.path.join(H, "dumps", "*.bin")))
    bad = 0
    rows = []
    for f in files:
        rel = os.path.relpath(f, H)
        h, bits = jh.get(rel, (None, 8))
        src = os.path.basename(f).split("-2026")[0].removesuffix(".bin")
        c = claims.get(src, {}).get("h")
        h = c or (h if h and h > 0.05 else 6.0)
        h = min(h, bits)
        w = 1024 if bits == 1 else 512
        rc, ac = rct_cut(h), apt_cut(h, w)
        nc = json.loads(subprocess.run([NIM, "cut", repr(h), str(w)], capture_output=True, check=True).stdout)
        cuts_ok = (nc["rct_cut"], nc["apt_cut"]) == (rc, ac)
        data = open(f, "rb").read()
        want = nim_online(data, bits, rc, ac)
        p = subprocess.run([BIN, str(bits), str(rc), str(ac)], input=data, capture_output=True)
        got = [json.loads(l) for l in p.stdout.decode().splitlines() if l.strip()]
        q = subprocess.run([NIM, str(bits), str(rc), str(ac)], input=data, capture_output=True)
        nim = [json.loads(l) for l in q.stdout.decode().splitlines() if l.strip()]
        same = cuts_ok and got == want and nim == got
        bad += not same
        t = got[-1] if got else {}
        rows.append({"file": rel, "bits": bits, "h": round(h, 4), "rct_cut": rc, "apt_cut": ac,
                     "rct_fails": t.get("rct_fails"), "apt_fails": t.get("apt_fails"),
                     "rattle_eq_nim": nim == got, "rattle_eq_python": got == want, "cuts_eq_score_nim": cuts_ok,
                     "agree": same})
        print(f'{"agree " if same else "DIFFER"} {rel:<50} bits {bits} H {h:.3f} cut {rc}/{ac} '
              f'fails rct {t.get("rct_fails")} apt {t.get("apt_fails")}')
        if not same:
            if not cuts_ok:
                print("   cutoffs: python", (rc, ac), "score.nim", (nc["rct_cut"], nc["apt_cut"]))
            for a, b, c in zip(got, nim, want):
                if not a == b == c:
                    print("   rattle:", a, "\n   nim   :", b, "\n   python:", c)
                    break
    # REPLAY_OUT: write somewhere else (e.g. the ESP32 board dumps), leaving replay.json as it is
    out = os.environ.get("REPLAY_OUT") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "replay.json")
    json.dump({"binary": os.path.basename(BIN), "binary_sha256": hashlib.sha256(open(BIN, "rb").read()).hexdigest(),
               "compared": "rattle binary, daemon.nim feedHealth (compiled verbatim), python re-implementation",
               "files": rows, "agree": len(rows) - bad, "differ": bad}, open(out, "w"), indent=1)
    print(f"\nRattle vs Nim daemon code vs Python: {len(rows) - bad} agree, {bad} differ, over {len(rows)} files")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
