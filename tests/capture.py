#!/usr/bin/env python3
"""Chaos Quartz: collect the harvester's conditioned output from harvest.sock.

  capture.py BYTES OUT [--share 0.8]     write BYTES conditioned bytes to OUT (appends, resumes)
  capture.py BYTES -                     stream to stdout (pipe into RNG_test / tu01)

The socket protocol is the harvester's own: send "N\\n", get up to N bytes, each byte served
once. --share keeps the capture to that fraction of the output rate, so the bot (and anything
else that asks the socket) still gets bytes while a multi-day capture runs.
"""
import json
import os
import socket
import sys
import time

SOCK = os.path.expanduser("~/Documents/tessa-bot/tessa-harvest/harvest.sock")
STATUS = os.path.expanduser("~/Documents/tessa-bot/tessa-harvest/status.json")


def out_rate():
    try:
        with open(STATUS) as f:
            return json.load(f)["pool"]["out_bytes_total"]
    except (OSError, ValueError, KeyError):
        return None


def ask(n):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(SOCK)
    s.sendall(b"%d\n" % n)
    buf = bytearray()
    while len(buf) < n:
        part = s.recv(n - len(buf))
        if not part:
            break
        buf += part
    s.close()
    return bytes(buf)


def main():
    args = sys.argv[1:]
    share = 0.8
    if "--share" in args:
        i = args.index("--share")
        share = float(args[i + 1])
        del args[i:i + 2]
    want, out = int(float(args[0])), args[1]
    f = sys.stdout.buffer if out == "-" else open(out, "ab")
    have = 0 if out == "-" else os.path.getsize(out)
    t0, got0, last_note = time.time(), have, 0.0
    while have < want:
        # ask for our share of what the pool produced in the last couple of seconds
        a = out_rate()
        time.sleep(2)
        b = out_rate()
        made = (b - a) if (a is not None and b is not None and b >= a) else 4096
        n = max(64, min(65536, int(made * share), want - have))
        try:
            d = ask(n)
        except OSError as e:
            print(f"capture: socket: {e}, retrying", file=sys.stderr)
            time.sleep(10)
            continue
        if d:
            f.write(d)
            f.flush()
            have += len(d)
        if out != "-" and time.time() - last_note > 600:
            last_note = time.time()
            rate = (have - got0) / max(1, time.time() - t0)
            left = (want - have) / rate / 3600 if rate > 0 else float("inf")
            print(f"capture: {have}/{want} bytes, {rate:.0f} B/s, about {left:.1f} h left", file=sys.stderr)
    if out != "-":
        f.close()


if __name__ == "__main__":
    main()
