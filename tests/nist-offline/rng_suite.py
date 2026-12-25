#!/usr/bin/env python3
"""Chaos Quartz offline suite, randomness side (called by nist-offline.sh, inside its no-network
sandbox; also runs alone):  rng_suite.py quick|full OUTDIR [--estimate]

NIST SP 800-90B, with NIST's own C++ tool (ea_non_iid, ea_restart, ea_conditioning, ea_iid):
  - non-IID estimate of every stored raw dump (harvester sources and the ESP32 boards' finished
    dumps); quick = the first 100,000 samples, full = the whole file. In full mode a file that
    already has a stored NIST result must reproduce it exactly.
  - Julia comparison: Chaos Quartz's own Julia re-implementation of the same estimators on the
    same samples; it must agree with NIST's tool (within 1e-3 bits on H_original).
  - restart test on every stored restart matrix, with the H_I it was assessed with.
  - conditioning: SHA3-512 as a vetted function at the pool's live input, and at the gate's
    minimum; the harvester's claimed output must not exceed what the formula allows.
  - full only: IID permutation test on 1,000,000 bytes of conditioned output.
NIST SP 800-22 (STS 2.1.2) and FIPS 140-2 on conditioned output, plus a NON-NIST section
(ent, TestU01, PractRand, Dieharder) via run-all.sh: quick = 16 MiB, full = 64 MiB (or the
whole 1 GiB capture once capture.py has finished with it).

The conditioned-output sample comes from ~/quartz-capture.bin, read only. While capture.py is
still writing it, only bytes already written are read (a copy in /dev/shm), and nothing waits on
or slows the writer (idle IO class). Raw sampling (nist-v7.py) files still being written are
skipped. Results are numbers or PASS / FAIL / NOT RUN, never a pass for something not run.
"""
import glob, hashlib, json, os, re, shutil, subprocess, sys, time

HOME = os.path.expanduser("~")
TB = os.environ.get("CQ_TB", f"{HOME}/Documents/tessa-bot")      # where tessa-harvest/ and tessa-motion/ live
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.environ.get("CQ_BIN", f"{HOME}/.local/bin")             # NIST's ea_* tools
TESTS = os.path.dirname(HERE)                                    # chaos-quartz/tests
JULIA = os.environ.get("CQ_JULIA", os.path.join(TESTS, "..", "julia"))
CAPTURE = os.environ.get("CQ_CAPTURE", f"{HOME}/quartz-capture.bin")
NOT_INSTALLED = "skipped, not installed: "


def installed(tool):
    """True if the tool can run: a path must be executable, a bare name must be on PATH."""
    return os.access(tool, os.X_OK) if os.sep in tool else shutil.which(tool) is not None
SHM = "/dev/shm"


def run(cmd, **kw):
    return subprocess.run(["nice", "-n", "19", "ionice", "-c3"] + cmd, capture_output=True, text=True, **kw)


def sha(path, limit=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        left = limit if limit else 1 << 62
        while left > 0:
            b = f.read(min(1 << 20, left))
            if not b:
                break
            h.update(b)
            left -= len(b)
    return h.hexdigest()


def writing_now():
    """Files nist-v7.py or capture.py may still be appending to."""
    busy = set()
    ps = subprocess.run(["ps", "-eo", "args="], capture_output=True, text=True).stdout
    for line in ps.splitlines():
        if "nist-v7.py" in line:
            m = re.search(r"nist-v7.py (\d) (\S+)", line)
            if m:
                board = "esp32" if m.group(1) == "1" else "esp32-s3"
                try:
                    done = {k for k, v in json.load(open(f"{TB}/tessa-harvest/reports/nist-v7/status-{board}.json"))["sources"].items()
                            if v.get("state") in ("scoring", "scored")}
                except (OSError, ValueError, KeyError):
                    done = set()
                for s in m.group(2).split(","):
                    if s not in done:          # still sampling, or not started: may still grow
                        busy.add(f"{TB}/tessa-motion/dumps/{board}-{s}.bin")
        if "capture.py" in line:
            busy.add(CAPTURE)
    return busy


def dumps():
    """(path, bits, label) for every finished raw dump."""
    out = []
    for b in sorted(glob.glob(f"{TB}/tessa-harvest/dumps/*.bin")) + sorted(glob.glob(f"{TB}/tessa-harvest/lab/mic-share/*.bin")):
        if os.path.basename(b).startswith("restart-"):
            continue
        j = b[:-4] + ".json"
        try:
            bits = int(json.load(open(j))["bits_per_symbol"])
        except (OSError, KeyError, ValueError):
            continue
        out.append((b, bits, "harvester " + ("shared " if "/mic-share/" in b else "") + os.path.basename(b)[:-4]))
    busy = writing_now()
    for b in sorted(glob.glob(f"{TB}/tessa-motion/dumps/esp32*-*.bin")):
        n = os.path.basename(b)
        if ".probe" in n or ".partial" in n or b in busy or os.path.getsize(b) < 1000000:
            continue
        out.append((b, 8, "board " + n[:-4]))
    return out


def claims_and_variants():
    """claims.json h/role per source, and the live collector's note per source (harvest.nim.move,
    the installed source), to tell whether a dump came from the collector that runs today."""
    try:
        cl = json.load(open(f"{TB}/tessa-harvest/claims.json"))["sources"]
    except (OSError, ValueError, KeyError):
        cl = {}
    notes = {}
    try:
        src = open(f"{TB}/tessa-harvest/harvest.nim.move").read()
        # live variant = same collector note AND same device as the installed source today
        for m in re.finditer(r'Source\(name: "([^"]+)"(.*?)note: "([^"]*)"', src, re.S):
            dv = re.search(r'device: "([^"]*)"', m.group(2))
            notes.setdefault(m.group(1), (m.group(3), dv.group(1) if dv else None))
    except OSError:
        pass
    return cl, notes


def stored_results():
    """sha256 -> H_original from every stored NIST run that names its file's hash."""
    res = {}
    files = glob.glob(f"{TB}/tessa-harvest/data/ea-*.txt") + glob.glob(f"{TB}/tessa-harvest/assess-*.txt") + \
        glob.glob(f"{TB}/tessa-harvest/reports/nist-v7/assess-*.txt")
    for f in files:
        txt = open(f, errors="replace").read()
        for block in re.split(r"(?=Opening file)", txt):
            m = re.search(r"SHA-256 hash ([0-9a-f]{64})", block)
            h = re.search(r"H_original: ([0-9.]+)", block)
            if m and h and "Loaded 1000000 samples" in block:
                res.setdefault(m.group(1), (float(h.group(1)), os.path.basename(f)))
    return res


def ea_non_iid(path, bits):
    r = run([f"{BIN}/ea_non_iid", "-v", path, str(bits)])
    txt = r.stdout + r.stderr
    h = re.search(r"H_original: ([0-9.]+)", txt)
    hb = re.search(r"H_bitstring: ([0-9.]+)", txt)
    hm = re.search(r"min\(H_original, \d+ X H_bitstring\): ([0-9.]+)", txt)
    return (float(h.group(1)) if h else None, float(hb.group(1)) if hb else None, float(hm.group(1)) if hm else None, txt)


def estimate(mode, ds, mats, cap_bytes):
    n = 100000 if mode == "quick" else 1000000
    t = len(ds) * (2 if mode == "quick" else 10)            # ea_non_iid: ~2 s per 100k, ~9 s per 1M (8-bit)
    t += 40 + len(ds) * (3 if mode == "quick" else 25)      # Julia: start-up, then per file
    t += len(mats) * 60                                     # ea_restart: about a minute a matrix
    if mode == "full":
        t += 3600                                           # ea_iid: 10,000 permutations of 1M bytes
    t += 600 if cap_bytes <= 16 << 20 else 1500 if cap_bytes <= 64 << 20 else 4 * 3600
    return t, n


def main():
    mode, out = sys.argv[1], sys.argv[2]
    est_only = "--estimate" in sys.argv
    os.makedirs(out, exist_ok=True)
    rows = []
    ds = dumps()
    mats = sorted(glob.glob(f"{TB}/tessa-harvest/dumps/restart-*.bin")) + sorted(glob.glob(f"{TB}/tessa-harvest/lab/mic-share/restart-*.bin"))
    cap_done = os.path.exists(CAPTURE) and CAPTURE not in writing_now() and os.path.getsize(CAPTURE) >= 1 << 30
    cap_bytes = (16 << 20) if mode == "quick" else ((os.path.getsize(CAPTURE) if cap_done else 64 << 20))
    t, n = estimate(mode, ds, mats, cap_bytes)
    print(f"   randomness side, {mode}: {len(ds)} raw dumps, {len(mats)} restart matrices, "
          f"{cap_bytes >> 20} MiB of conditioned output; estimated {t // 60} min at low priority")
    if est_only:
        return 0
    stored = stored_results() if mode == "full" else {}
    claims, live_notes = claims_and_variants()

    # 1. SP 800-90B non-IID, NIST C++ and Julia, same samples
    jl_in = []
    print("   SP 800-90B non-IID (NIST ea_non_iid)")
    for path, bits, label in ds:
        src = path
        if mode == "quick":
            src = f"{SHM}/cq-suite-{os.getpid()}-{len(jl_in)}.bin"
            with open(path, "rb") as f, open(src, "wb") as g:
                g.write(f.read(n))
            os.chmod(src, 0o600)
        h, hb, hm, txt = ea_non_iid(src, bits)
        with open(os.path.join(out, "ea-" + re.sub(r"[^A-Za-z0-9.-]", "_", label) + ".txt"), "w") as f:
            f.write(txt)
        row = {"section": "SP 800-90B", "check": f"non-IID {label}", "bits": bits, "samples": n,
               "H_original": h, "H_bitstring": hb, "H": hm}
        meta = {}
        if label.startswith("harvester"):
            try:
                meta = json.load(open(path[:-4] + ".json"))
            except (OSError, ValueError):
                pass
        name = meta.get("source")
        c = claims.get(name) if name else None
        ln = live_notes.get(name, (None, None))
        live = name is not None and meta.get("note") == ln[0] and (ln[1] is None or meta.get("device") in (None, ln[1]))
        if c:
            row.update(claim=c.get("h"), role=c.get("role"), live_variant=live)
        if h is None and not installed(f"{BIN}/ea_non_iid"):
            row.update(result="NOT RUN", detail=NOT_INSTALLED + f"{BIN}/ea_non_iid")
        elif h is None:
            row.update(result="FAIL", detail="ea_non_iid gave no result")
        elif mode == "quick":
            row.update(result="INFO", detail=f"min(H) {hm:.6f} per {bits}-bit sample: a {n:,}-sample quick figure, "
                       "NOT comparable with the claims (they come from 1,000,000 samples)")
        elif not c:
            row.update(result="INFO", detail=f"min(H) {hm:.6f} per {bits}-bit sample (no claim: zero credit)")
        else:
            claim = float(c["h"])
            gap = hm - claim
            base = f"min(H) {hm:.6f} vs claim {claim} ({c.get('role')})"
            if gap >= 0:
                row.update(result="PASS", detail=f"{base}: at or above the claim by {gap:.4f}", verdict="fine")
            elif live:
                row.update(result="WARN", detail=f"{base}: BELOW the claim by {-gap:.4f}, from the collector that runs today",
                           verdict=f"overclaim by {-gap:.4f}")
            else:
                row.update(result="LOOK", detail=f"{base}: below the claim by {-gap:.4f}, but from an older collector "
                           f"variant ({meta.get('note')!r} on {meta.get('device')!r}; today: {ln[0]!r} on {ln[1]!r})", verdict="not live")
            if mode == "full":
                k = sha(path)
                if k in stored:
                    same = abs(stored[k][0] - h) < 1e-6
                    if not same:
                        row["result"] = "FAIL"
                    row["detail"] += f"; stored {stored[k][1]} {'reproduced' if same else 'NOT reproduced: ' + str(stored[k][0])}"
        rows.append(row)
        print(f"     {row['result']:5s} {label:44s} {row['detail']}" + ("   <-- WARNING" if row["result"] == "WARN" else ""))
        jl_in.append((src, bits, label, h))

    # Julia, one process for all files
    print("   Julia re-implementation, same samples")
    lst = os.path.join(out, "julia-in.txt")
    with open(lst, "w") as f:
        for src, bits, label, h in jl_in:
            f.write(f"{src}\t{bits}\n")
    jl_ok = installed("julia") and os.path.isdir(JULIA)
    jl = run(["julia", f"--project={JULIA}", os.path.join(HERE, "jl_compare.jl"), lst], timeout=7200) \
        if jl_ok and jl_in else subprocess.CompletedProcess([], 127, "", "")
    jh = {}
    for line in jl.stdout.splitlines():
        p = line.split("\t")
        if len(p) == 2:
            jh[p[0]] = float(p[1])
    with open(os.path.join(out, "julia.txt"), "w") as f:
        f.write(jl.stdout + jl.stderr)
    for src, bits, label, h in jl_in:
        j = jh.get(src)
        if not jl_ok:
            r = {"result": "NOT RUN", "detail": NOT_INSTALLED + ("julia" if not installed("julia") else JULIA)}
        elif j is None or h is None:
            r = {"result": "FAIL" if h is not None else "NOT RUN", "detail": "Julia gave no result" if j is None else "no NIST result to compare"}
        else:
            ok = abs(j - h) <= 1e-3
            r = {"result": "PASS" if ok else "FAIL", "detail": f"Julia {j:.6f} vs NIST {h:.6f} (diff {abs(j - h):.2e})"}
        rows.append({"section": "SP 800-90B", "check": f"Julia vs NIST {label}", **r})
        print(f"     {r['result']:5s} {label:44s} {r['detail']}")
    if mode == "quick":
        for src, *_ in jl_in:
            os.unlink(src)

    # 2. restart matrices, with the H_I they were assessed with
    print("   SP 800-90B restart (NIST ea_restart)")
    hi = {}
    try:
        for m in re.finditer(r"== (restart-\S+) bits=(\d+) H=([0-9.]+)", open(f"{TB}/tessa-harvest/assess-restart.txt").read()):
            hi[m.group(1)] = (int(m.group(2)), float(m.group(3)))
    except OSError:
        pass
    try:
        claims = json.load(open(f"{TB}/tessa-harvest/claims.json"))["sources"]
    except (OSError, ValueError, KeyError):
        claims = {}
    hi_from = {}
    for mat in mats:
        name = os.path.basename(mat)[:-4]
        if name in hi:
            hi_from[name] = "assess-restart.txt"
            continue
        try:
            meta = json.load(open(mat[:-4] + ".json"))
            c = claims[meta["source"]]
            m = re.search(r"H_I ([0-9.]+)", c.get("from", ""))
            hi[name] = (int(meta["bits_per_symbol"]), float(m.group(1)) if m else float(c["h"]))
            hi_from[name] = "claims.json " + ("recorded H_I" if m else "claim")
        except (OSError, ValueError, KeyError):
            pass
    for mat in mats:
        name = os.path.basename(mat)[:-4]
        if name not in hi:
            rows.append({"section": "SP 800-90B", "check": f"restart {name}", "result": "NOT RUN", "detail": "no recorded H_I for this matrix"})
            print(f"     NOT RUN {name}: no recorded H_I")
            continue
        bits, H = hi[name]
        if not installed(f"{BIN}/ea_restart"):
            rows.append({"section": "SP 800-90B", "check": f"restart {name}", "result": "NOT RUN", "detail": NOT_INSTALLED + f"{BIN}/ea_restart"})
            print(f"     NOT RUN {name}: {NOT_INSTALLED}ea_restart")
            continue
        r = run([f"{BIN}/ea_restart", "-v", mat, str(bits), str(H)])
        txt = r.stdout + r.stderr
        with open(os.path.join(out, f"ea_restart-{name}.txt"), "w") as f:
            f.write(txt)
        passed = "Validation Test Passed" in txt
        mh = re.search(r"min\(H_r, H_c, H_I\): ([0-9.]+)", txt)
        res = "PASS" if passed and mh else "FAIL"
        det = f"H_I {H} (from {hi_from.get(name, '?')}), min(H_r, H_c, H_I) {mh.group(1) if mh else '?'}" + ("" if passed else "; validation failed")
        rows.append({"section": "SP 800-90B", "check": f"restart {name}", "result": res, "detail": det})
        print(f"     {res:5s} {name:44s} {det}")

    # 3. conditioning: SHA3-512, vetted
    print("   SP 800-90B conditioning (NIST ea_conditioning, SHA3-512 vetted)")
    try:
        st = json.load(open(f"{TB}/tessa-harvest/status.json"))
        pool = st["pool"]
        hin, gate, hout, ns = float(pool["h_in_bits"]), float(pool["min_credit_bits"]), float(pool["h_out_bits"]), int(pool["pool_samples"])
        for label, h_in in (("live input", hin), ("gate minimum", gate)):
            if not installed(f"{BIN}/ea_conditioning"):
                rows.append({"section": "SP 800-90B", "check": "conditioning", "result": "NOT RUN", "detail": NOT_INSTALLED + f"{BIN}/ea_conditioning"})
                print(f"     NOT RUN conditioning: {NOT_INSTALLED}ea_conditioning")
                break
            r = run([f"{BIN}/ea_conditioning", "-v", str(ns * 8), "512", "512", str(h_in)])
            m = re.search(r"\(Vetted\) h_out = ([0-9.]+)", r.stdout + r.stderr)
            f = float(m.group(1)) if m else None
            ok = f is not None and hout <= f + 1e-9
            det = f"h_in {h_in:.1f} bits into {ns} samples: formula allows {f} bits; harvester claims {hout}"
            rows.append({"section": "SP 800-90B", "check": f"conditioning at {label}", "result": "PASS" if ok else "FAIL", "detail": det})
            print(f"     {'PASS' if ok else 'FAIL':5s} {label:44s} {det}")
    except (OSError, KeyError, ValueError) as e:
        rows.append({"section": "SP 800-90B", "check": "conditioning", "result": "NOT RUN", "detail": f"status.json not readable: {e}"})

    # 4. the conditioned-output sample
    have = os.path.getsize(CAPTURE) if os.path.exists(CAPTURE) else 0
    take = min(cap_bytes, have)
    sample = None
    if take >= 1 << 20:
        if cap_done and take == have:
            sample = CAPTURE                                  # finished capture: read in place
        else:
            sample = f"{SHM}/cq-suite-cap-{os.getpid()}.bin"   # only bytes already written
            with open(CAPTURE, "rb") as f, open(sample, "wb") as g:
                left = take
                while left:
                    b = f.read(min(1 << 20, left))
                    if not b:
                        break
                    g.write(b)
                    left -= len(b)
                    time.sleep(0.005)                         # stay out of the writer's way
            os.chmod(sample, 0o600)
    if mode == "full" and sample and not installed(f"{BIN}/ea_iid"):
        rows.append({"section": "SP 800-90B", "check": "IID test, conditioned output", "result": "NOT RUN", "detail": NOT_INSTALLED + f"{BIN}/ea_iid"})
    elif mode == "full" and sample:
        print("   SP 800-90B IID permutation test on 1,000,000 conditioned bytes (NIST ea_iid)")
        one = f"{SHM}/cq-suite-iid-{os.getpid()}.bin"
        with open(sample, "rb") as f, open(one, "wb") as g:
            g.write(f.read(1000000))
        r = run([f"{BIN}/ea_iid", "-v", one, "8"])
        os.unlink(one)
        txt = r.stdout + r.stderr
        with open(os.path.join(out, "ea_iid-conditioned.txt"), "w") as f:
            f.write(txt)
        need = ("Chi square tests: Passed", "Length of longest repeated substring test: Passed", "IID permutation tests: Passed")
        alt = ("** Passed chi square tests", "** Passed length of longest repeated substring test", "** Passed IID permutation tests")
        ok = all(a in txt or b in txt for a, b in zip(need, alt))
        h = re.search(r"min\(H_original, \d+ X H_bitstring\): ([0-9.]+)", txt) or re.search(r"H_original: ([0-9.]+)", txt)
        det = ("IID assumption holds" if ok else "IID assumption rejected") + (f"; H {h.group(1)}" if h else "")
        rows.append({"section": "SP 800-90B", "check": "IID test, conditioned output", "result": "PASS" if ok else "FAIL", "detail": det})
        print(f"     {'PASS' if ok else 'FAIL':5s} {det}")
    if sample:
        print(f"   SP 800-22, FIPS 140-2 and the non-NIST batteries on {take >> 20} MiB of conditioned output (run-all.sh)")
        link = os.path.join(TESTS, "reports", "latest")
        before = os.readlink(link) if os.path.islink(link) else None
        r = run(["bash", os.path.join(TESTS, "run-all.sh"), sample], timeout=6 * 3600)
        after = os.readlink(link) if os.path.islink(link) else None
        with open(os.path.join(out, "run-all.txt"), "w") as f:
            f.write(r.stdout + r.stderr)
        latest = os.path.join(TESTS, "reports", "latest", "summary.json")
        try:
            sm = json.load(open(latest))
            if sm.get("capture") != os.path.realpath(sample):
                raise ValueError("run-all.sh did not finish this capture")
            for s in sm["suites"]:
                nist = s["suite"].startswith("NIST") or s["suite"].startswith("FIPS")
                st = s["state"]
                # "error" = the suite did not finish (run-all.sh's verdicts.sh): a failure of this run,
                # never a pass and never quietly "not run"
                res = st.upper() if st in ("pass", "fail") else \
                    {"error": "FAIL", "weak": "LOOK", "look": "LOOK", "needs data": "NOT RUN"}.get(st, "FAIL")
                rows.append({"section": "SP 800-22 / FIPS 140-2" if nist else "non-NIST batteries", "check": s["suite"],
                             "result": res, "detail": f"{st}: {s['detail']}"})
                print(f"     {res:7s} {s['suite']:28s} {st}: {s['detail']}")
        except (OSError, ValueError, KeyError) as e:
            rows.append({"section": "SP 800-22 / FIPS 140-2", "check": "run-all.sh", "result": "FAIL", "detail": str(e)})
        if sample.startswith(SHM) and before and after != before:
            # a slice (quick 16 MiB or full 64 MiB) must not replace the control room's Validators
            # result for the whole capture (run-all.sh points "latest" at its newest run); the
            # slice's own folder stays
            tmp = link + ".tmp"
            os.symlink(before, tmp)
            os.replace(tmp, link)
        if sample.startswith(SHM):
            os.unlink(sample)
    else:
        rows.append({"section": "SP 800-22 / FIPS 140-2", "check": "conditioned output", "result": "NOT RUN", "detail": "no capture of 1 MiB or more yet"})
    with open(os.path.join(out, "rng.json"), "w") as f:
        json.dump(rows, f, indent=1)
    return 1 if any(r["result"] == "FAIL" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
