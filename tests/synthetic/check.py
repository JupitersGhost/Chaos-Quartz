#!/usr/bin/env python3
"""Chaos Quartz: replay the synthetic samples through the health tests and compare with the
committed expected counts.

  check.py SAMPLEDIR expected.json python            the Python re-implementation (rattle/replay.py)
  check.py SAMPLEDIR expected.json cmd PROGRAM ...   a program that takes BITS RCT_CUT APT_CUT on
                                                     the command line and samples on stdin, and
                                                     prints JSON lines ending in a total (nim_health,
                                                     the Rattle binary)
  check.py SAMPLEDIR expected.json write             write expected.json from the Python version

Every case uses 8-bit samples, H 6 (the replay's stress value) and alpha 2^-30, so the cutoffs are
RCT 6 and APT 31 over 512-sample windows. Prints one PASS/FAIL line per case; exit 1 on any FAIL.
"""
import importlib.util
import json
import os
import subprocess
import sys

sys.dont_write_bytecode = True   # importing replay.py must not leave __pycache__ in the checkout
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("replay", os.path.join(HERE, "..", "..", "rattle", "replay.py"))
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)

H, BITS = 6.0, 8
RC, AC = replay.rct_cut(H), replay.apt_cut(H, 512)


def run_python(data):
    return replay.nim_online(data, BITS, RC, AC)


def run_cmd(cmd, data):
    p = subprocess.run(cmd + [str(BITS), str(RC), str(AC)], input=data, capture_output=True, timeout=600)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd[0]} exited {p.returncode}: {p.stderr.decode()[:200]}")
    return [json.loads(l) for l in p.stdout.decode().splitlines() if l.strip()]


def summary(lines):
    t = lines[-1]
    return {"rct_fails": t["rct_fails"], "apt_fails": t["apt_fails"],
            "unhealthy_blocks": sum(1 for l in lines[:-1] if not l["healthy"]), "blocks": len(lines) - 1}


def main():
    d, exp_path, mode = sys.argv[1], sys.argv[2], sys.argv[3]
    names = ["healthy", "stuck", "biased", "repeating", "runs"]
    data = {n: open(os.path.join(d, n + ".bin"), "rb").read() for n in names}
    if mode == "write":
        out = {"h": H, "bits": BITS, "rct_cut": RC, "apt_cut": AC, "alpha_log2": -30,
               "cases": {n: summary(run_python(data[n])) for n in names}}
        json.dump(out, open(exp_path, "w"), indent=1)
        print(json.dumps(out, indent=1))
        return 0
    exp = json.load(open(exp_path))
    if (exp["rct_cut"], exp["apt_cut"]) != (RC, AC):
        print(f"FAIL cutoffs: expected {exp['rct_cut']}/{exp['apt_cut']}, replay.py gives {RC}/{AC}")
        return 1
    label = "python" if mode == "python" else os.path.basename(sys.argv[4])
    bad = 0
    for n in names:
        got = summary(run_python(data[n]) if mode == "python" else run_cmd(sys.argv[4:], data[n]))
        ok = got == exp["cases"][n]
        bad += not ok
        print(f"{'PASS' if ok else 'FAIL'} {label:<12} {n:<10} rct {got['rct_fails']} apt {got['apt_fails']} "
              f"unhealthy blocks {got['unhealthy_blocks']}/{got['blocks']}"
              + ("" if ok else f"   expected {exp['cases'][n]}"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
