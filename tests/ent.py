#!/usr/bin/env python3
"""Chaos Quartz: quick byte checks in the style of Fourmilab's `ent` (not packaged on Fedora).

  ent.py FILE  ->  one JSON line: entropy per byte, chi-square and its p-value, mean,
                   Monte Carlo pi error, serial correlation.
Reads in 1 MiB chunks, so any size works. Display/sanity only: a pass here proves little,
a failure means stop and look.
"""
import json
import math
import sys


def chi2_sf(x, k):
    """Upper tail of chi-square with k degrees of freedom (Wilson-Hilferty, fine for k=255)."""
    z = ((x / k) ** (1 / 3) - (1 - 2 / (9 * k))) / math.sqrt(2 / (9 * k))
    return 0.5 * math.erfc(z / math.sqrt(2))


def main(path):
    counts = [0] * 256
    n = 0
    total = 0
    inside = tries = 0
    # serial correlation of consecutive bytes
    s1 = s2 = s12 = 0.0
    first = prev = None
    carry = b""
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            for b in chunk:
                counts[b] += 1
            n += len(chunk)
            total += sum(chunk)
            # Monte Carlo pi: 6 bytes = (x, y) of 24 bits each, as ent does
            data = carry + chunk
            usable = len(data) - len(data) % 6
            for i in range(0, usable, 6):
                x = int.from_bytes(data[i:i + 3], "big")
                y = int.from_bytes(data[i + 3:i + 6], "big")
                tries += 1
                if x * x + y * y <= (2 ** 24 - 1) ** 2:
                    inside += 1
            carry = data[usable:]
            for b in chunk:
                if first is None:
                    first = b
                else:
                    s12 += prev * b
                s1 += b
                s2 += b * b
                prev = b
    if n == 0:
        print(json.dumps({"error": "empty file"}))
        return 1
    s12 += prev * first  # ent wraps the last byte to the first
    ent = -sum(c / n * math.log2(c / n) for c in counts if c)
    e = n / 256
    chi = sum((c - e) ** 2 / e for c in counts)
    sc_num = n * s12 - s1 * s1
    sc_den = n * s2 - s1 * s1
    serial = sc_num / sc_den if sc_den else 0.0
    pi = 4 * inside / tries if tries else 0.0
    out = {
        "bytes": n,
        "entropy_bits_per_byte": round(ent, 6),
        "chi_square": round(chi, 2),
        "chi_square_p": round(chi2_sf(chi, 255), 4),
        "mean": round(total / n, 4),
        "monte_carlo_pi": round(pi, 6),
        "pi_error_pct": round(100 * abs(pi - math.pi) / math.pi, 3),
        "serial_correlation": round(serial, 6),
    }
    # loose sanity bands, scaled to the sample size
    ok = (out["chi_square_p"] > 0.001 and out["chi_square_p"] < 0.999
          and abs(out["mean"] - 127.5) < 5 * 73.9 / math.sqrt(n)
          and abs(serial) < 5 / math.sqrt(n))
    out["state"] = "pass" if ok else "look"
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
