#!/usr/bin/env python3
"""Runs NIST's published ACVP test vectors (and RFC 7748 for X25519) against the system OpenSSL
through kat_ossl. usage: run_vectors.py quick|full OUT.json

Every vector is counted as pass, fail or skipped (with the reason); a skipped vector is never
counted as a pass, and a set with any failure fails. The vector files are checked against
SHA256SUMS first; any mismatch stops the run."""
import hashlib, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "vectors")
ACVP = [d for d in os.listdir(VEC) if d.startswith("acvp-")]
assert len(ACVP) == 1, "expected exactly one acvp-<commit> folder"
ACVP = os.path.join(VEC, ACVP[0])


CAVP = os.path.join(VEC, "cavp-drbg")
RFC = os.path.join(VEC, "rfc7748")
CORRUPT = False


def check_sums():
    bad = []
    for base in (ACVP, CAVP, RFC):
        for line in open(os.path.join(base, "SHA256SUMS")):
            h, p = line.split(None, 1)
            p = p.strip()
            if not os.path.exists(os.path.join(base, p)):
                bad.append(os.path.join(os.path.basename(base), p) + " (missing: run tests/fetch-vectors.sh)")
            elif hashlib.sha256(open(os.path.join(base, p), "rb").read()).hexdigest() != h:
                bad.append(os.path.join(os.path.basename(base), p))
    return bad


class Kat:
    def __init__(self, exe="kat_ossl", clean=False):
        self.clean = clean  # a reference side of a differential test is never damaged
        self.p = subprocess.Popen([os.path.join(HERE, exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def __call__(self, *f):
        self.p.stdin.write(" ".join(x if x else "-" for x in f) + "\n")
        self.p.stdin.flush()
        r = self.p.stdout.readline().split()
        if CORRUPT and not self.clean and len(r) > 1 and r[0] == "OK":
            # negative self-test: flip one bit of the first answer field, so every check must fail
            c = r[1][0]
            r[1] = ("1" if c == "0" else "0") + r[1][1:] if c in "0123456789ABCDEFabcdef" else "X" + r[1][1:]
        return r


def load(name):
    return json.load(open(os.path.join(ACVP, name, "internalProjection.json")))["testGroups"]


class Tally:
    def __init__(self, name, scope):
        self.name, self.scope = name, scope
        self.p = self.f = 0
        self.skip = {}
        self.fails = []

    def res(self, ok, tc):
        if ok:
            self.p += 1
        else:
            self.f += 1
            if len(self.fails) < 5:
                self.fails.append(tc)

    def skipped(self, why, n=1):
        self.skip[why] = self.skip.get(why, 0) + n

    def row(self):
        st = "FAIL" if self.f else ("PASS" if self.p else "NOT RUN")
        return {"set": self.name, "scope": self.scope, "result": st, "passed": self.p, "failed": self.f,
                "skipped": sum(self.skip.values()), "skipped_why": self.skip, "first_failures": self.fails}


def sha3(k, mode, bits, who=""):
    T = Tally(f"{who}SHA3-{bits}", "NIST ACVP SHA3-%d-2.0 (AFT, MCT, LDT)" % bits)
    for g in load(f"SHA3-{bits}-2.0"):
        for t in g["tests"]:
            L = int(t["len"])
            if g["testType"] == "AFT":
                if L % 8:
                    T.skipped("bit-length message (the harness hashes whole bytes)")
                    continue
                r = k("sha3", str(bits), t["msg"][: L // 4])
                T.res(r[:1] == ["OK"] and r[1].upper() == t["md"].upper(), t["tcId"])
            elif g["testType"] == "MCT":
                if L % 8:
                    T.skipped("bit-length MCT seed")
                    continue
                r = k("sha3mct", str(bits), t["msg"])
                want = [x["md"].upper() for x in t["resultsArray"]]
                T.res(r[:1] == ["OK"] and [x.upper() for x in r[1:]] == want, t["tcId"])
            elif g["testType"] == "LDT":
                lm = t["largeMsg"]
                if mode != "full":
                    T.skipped("large-data test (full mode only)")
                    continue
                if lm["expansionTechnique"] != "repeating" or lm["contentLength"] % 8 or lm["fullLength"] % 8:
                    T.skipped("LDT form not handled")
                    continue
                if who and lm["fullLength"] // 8 > (2 << 30):
                    T.skipped("large-data test over 2 GiB (the board's SHA3 is one-shot, so the message must fit in RAM)")
                    continue
                r = k("sha3ldt", str(bits), lm["content"], str(lm["fullLength"] // 8))
                T.res(r[:1] == ["OK"] and r[1].upper() == t["md"].upper(), t["tcId"])
    return T


def hmac(k, name, dig, who="", maxmac=None):
    T = Tally(who + name, f"NIST ACVP {name}-2.0 (AFT)")
    for g in load(f"{name}-2.0"):
        for t in g["tests"]:
            if int(t["keyLen"]) % 8 or int(t["msgLen"]) % 8 or int(t["macLen"]) % 8:
                T.skipped("bit-length field")
                continue
            if maxmac and int(t["macLen"]) > maxmac:
                T.skipped(f"MAC longer than {maxmac} bits")
                continue
            r = k("hmac", dig, t["key"], t["msg"], str(int(t["macLen"]) // 8))
            T.res(r[:1] == ["OK"] and r[1].upper() == t["mac"].upper(), t["tcId"])
    return T


def gcm(k):
    T = Tally("AES-GCM", "NIST ACVP ACVP-AES-GCM-1.0 (AFT, external IV)")
    for g in load("ACVP-AES-GCM-1.0"):
        for t in g["tests"]:
            if g.get("ivGen") != "external":
                T.skipped("internal IV generation")
                continue
            if g["direction"] == "encrypt":
                r = k("gcmenc", t["key"], t["iv"], t["aad"], t["pt"], str(g["tagLen"] // 8))
                T.res(r[:1] == ["OK"] and r[1].replace("-", "").upper() == t["ct"].upper() and r[2].upper() == t["tag"].upper(), t["tcId"])
            else:
                r = k("gcmdec", t["key"], t["iv"], t["aad"], t["ct"], t["tag"])
                passed = str(t.get("testPassed", "True")) == "True"
                if passed:
                    T.res(r[:1] == ["OK"] and r[1] != "FAIL" and r[1].replace("-", "").upper() == t["pt"].upper(), t["tcId"])
                else:
                    T.res(r == ["OK", "FAIL"], t["tcId"])
    return T


def mlkem(k, only=None):
    T = Tally("board ML-KEM-1024 (mlkem-native)" if only else "ML-KEM",
              "NIST ACVP ML-KEM-keyGen-FIPS203 + ML-KEM-encapDecap-FIPS203 " + ("(1024, the boards' set)" if only else "(512/768/1024)"))
    for g in load("ML-KEM-keyGen-FIPS203"):
        if only and g["parameterSet"] != only:
            T.skipped("parameter set the boards don't use", len(g["tests"]))
            continue
        for t in g["tests"]:
            r = k("kemkeygen", g["parameterSet"], t["d"], t["z"])
            T.res(r[:1] == ["OK"] and r[1].upper() == t["ek"].upper() and r[2].upper() == t["dk"].upper(), t["tcId"])
    for g in load("ML-KEM-encapDecap-FIPS203"):
        ps, fn = g["parameterSet"], g["function"]
        if only and ps != only:
            T.skipped("parameter set the boards don't use", len(g["tests"]))
            continue
        for t in g["tests"]:
            passed = str(t.get("testPassed", "True")) == "True"
            if fn == "encapsulation":
                r = k("kemencap", ps, t["ek"], t["m"])
                T.res(r[:1] == ["OK"] and r[1].upper() == t["c"].upper() and r[2].upper() == t["k"].upper(), t["tcId"])
            elif fn == "decapsulation":
                r = k("kemdecap", ps, t["dk"], t["c"])
                # implicit rejection: a bad ciphertext still yields the expected (pseudorandom) k
                T.res(r[:1] == ["OK"] and r[1].upper() == t["k"].upper(), t["tcId"])
            elif fn in ("encapsulationKeyCheck", "decapsulationKeyCheck"):
                r = k("kemekcheck" if fn[0] == "e" else "kemdkcheck", ps, t["ek"] if fn[0] == "e" else t["dk"])
                T.res(r == ["OK", "PASS" if passed else "FAIL"], t["tcId"])
            else:
                T.skipped(f"function {fn}")
    return T


def mldsa(k, only=None):
    T = Tally("board ML-DSA-87 (mldsa-native)" if only else "ML-DSA",
              "NIST ACVP ML-DSA-keyGen/sigGen/sigVer-FIPS204 " + ("(87, the boards' set)" if only else "(44/65/87)"))
    for g in load("ML-DSA-keyGen-FIPS204"):
        if only and g["parameterSet"] != only:
            T.skipped("parameter set the boards don't use", len(g["tests"]))
            continue
        for t in g["tests"]:
            r = k("dsakeygen", g["parameterSet"], t["seed"])
            T.res(r[:1] == ["OK"] and r[1].upper() == t["pk"].upper() and r[2].upper() == t["sk"].upper(), t["tcId"])
    for fn in ("sigGen", "sigVer"):
        for g in load(f"ML-DSA-{fn}-FIPS204"):
            if g.get("preHash") == "preHash":
                T.skipped("HashML-DSA (pre-hash) interface", len(g["tests"]))
                continue
            if only and g["parameterSet"] != only:
                T.skipped("parameter set the boards don't use", len(g["tests"]))
                continue
            iface = "mu" if g.get("externalMu") else ("int" if g["signatureInterface"] == "internal" else "ext")
            for t in g["tests"]:
                msg = t["mu"] if iface == "mu" else t["message"]
                ctx = t.get("context", "")
                if fn == "sigGen":
                    rnd = "" if g.get("deterministic") else t["rnd"]
                    r = k("dsasign", g["parameterSet"], t["sk"], msg, ctx, rnd, iface)
                    T.res(r[:1] == ["OK"] and r[1].upper() == t["signature"].upper(), t["tcId"])
                else:
                    passed = str(t.get("testPassed", "True")) == "True"
                    r = k("dsaverify", g["parameterSet"], t["pk"], msg, ctx, t["signature"], iface)
                    T.res(r == ["OK", "PASS" if passed else "FAIL"], t["tcId"])
    return T


def x25519(k, mode):
    T = Tally("X25519", "RFC 7748 sections 5.2 and 6.1 (IETF, not NIST)")
    txt = open(os.path.join(VEC, "rfc7748", "rfc7748.txt")).read()
    sec = txt[txt.rindex("5.2.  Test Vectors"): txt.rindex("6.  Diffie-Hellman")]
    x2 = sec[: sec.index("X448:")]
    hexes = lambda s: re.sub(r"\s+", "", s)
    for m in re.finditer(r"Input scalar:\s+([0-9a-f]{64})\s.*?Input u-coordinate:\s+([0-9a-f]{64})\s.*?Output u-coordinate:\s+([0-9a-f]{64})", x2, re.S):
        s, u, o = m.groups()
        r = k("x25519", s, u)
        T.res(r[:1] == ["OK"] and r[1].lower() == o, "5.2")
    if T.p + T.f != 2:
        T.res(False, "5.2: expected 2 X25519 vectors in the RFC text")
    # iterated: k = u = 9; the first three "After ..." values are X25519's (the next three are X448's)
    vals = re.findall(r"After (one|1,000|1,000,000) iterations?:\s+([0-9a-f]{64})\s", sec)[:3]
    it = {{"one": 1, "1,000": 1000, "1,000,000": 1000000}[n]: v for n, v in vals}
    if len(it) != 3:
        T.res(False, "iteration vectors not found in the RFC text")
    kk = uu = "09" + "00" * 31
    last = 1000000 if mode == "full" else 1000
    for i in range(1, last + 1):
        r = k("x25519", kk, uu)
        if r[:1] != ["OK"]:
            T.res(False, f"iter {i}")
            break
        kk, uu = r[1].lower(), kk
        if i in it:
            T.res(kk == it[i], f"iter {i}")
    if mode != "full":
        T.skipped("1,000,000-iteration vector (full mode only)")
    d6 = txt[txt.rindex("6.1.  Curve25519"): txt.rindex("6.2.  Curve448")]
    v = dict(re.findall(r"(Alice's private key, a|Alice's public key, X25519\(a, 9\)|Bob's private key, b|Bob's public key, X25519\(b, 9\)|Their shared secret, K):\s+([0-9a-f]{64})", d6))
    if len(v) == 5:
        r1 = k("x25519", v["Alice's private key, a"], v["Bob's public key, X25519(b, 9)"])
        r2 = k("x25519", v["Bob's private key, b"], v["Alice's public key, X25519(a, 9)"])
        T.res(r1[:1] == ["OK"] and r1[1].lower() == v["Their shared secret, K"], "6.1 alice")
        T.res(r2[:1] == ["OK"] and r2[1].lower() == v["Their shared secret, K"], "6.1 bob")
    else:
        T.res(False, "6.1 vectors not found in the RFC text")
    return T


def hkdf(k):
    """SP 800-56C Rev2 two-step KDF with HMAC (HKDF). Hybrid secret Z' = Z || T. FixedInfo for the
    pattern uPartyInfo||vPartyInfo||l is partyId||ephemeralData for each party, then L in bits as a
    32-bit big-endian integer. VAL cases must come out as the file says (testPassed)."""
    T = Tally("HKDF", "NIST ACVP KDA-HKDF-Sp800-56Cr2 (AFT+VAL, incl. multi-expansion)")
    for g in load("KDA-HKDF-Sp800-56Cr2"):
        for t in g["tests"]:
            want_ok = t.get("testPassed", True)
            if g.get("multiExpansion"):
                q = t["kdfMultiExpansionParameter"]
                ikm = q["z"] + q.get("t", "")
                got = []
                for it in q["iterationParameters"]:
                    if it["l"] % 8:
                        got = None
                        break
                    r = k("hkdf", q["hmacAlg"], q["salt"], ikm, it["fixedInfo"], str(it["l"] // 8))
                    got.append(r[1].upper() if r[:1] == ["OK"] and len(r) > 1 else None)
                if got is None:
                    T.skipped("bit-length output")
                    continue
                match = got == [d.upper() for d in t["dkms"]]
            else:
                q = t["kdfParameter"]
                if q["fixedInfoPattern"] != "uPartyInfo||vPartyInfo||l" or q["fixedInputEncoding"] != "concatenation" or q["l"] % 8:
                    T.skipped(f"fixedInfo pattern {q['fixedInfoPattern']} not handled")
                    continue
                u, v = t["fixedInfoPartyU"], t["fixedInfoPartyV"]
                info = u["partyId"] + u.get("ephemeralData", "") + v["partyId"] + v.get("ephemeralData", "") + f"{q['l']:08X}"
                r = k("hkdf", q["hmacAlg"], q["salt"], q["z"] + q.get("t", ""), info, str(q["l"] // 8))
                match = r[:1] == ["OK"] and len(r) > 1 and r[1].upper() == t["dkm"].upper()
            T.res(match == want_ok, t["tcId"])
    return T


def ctr_drbg(k):
    """NIST CAVP SP 800-90A CTR_DRBG vectors against OpenSSL's CTR-DRBG, the DRBG type OpenSSL uses
    for RAND_bytes / RAND_priv_bytes (and so for Tessa's CWL1 keys). All three CAVP sets: no
    reseed, reseed (prediction resistance off) and prediction resistance on; AES-128/192/256, with
    and without the derivation function. TDEA cases are counted as skipped: OpenSSL has no TDEA
    CTR-DRBG."""
    T = Tally("CTR_DRBG", "NIST CAVP SP 800-90A CTR_DRBG (no_reseed, pr_false, pr_true; AES, df and no df)")
    for sub in ("no_reseed", "pr_false", "pr_true"):
        hdr, cur = None, None
        def flush(c):
            if c is None:
                return
            ci, df = hdr
            if ci is None:
                T.skipped("3KeyTDEA (OpenSSL has no TDEA CTR-DRBG)")
                return
            ad = c.get("AdditionalInput", ["", ""])
            if sub == "pr_true":
                pr, e1, ar, e2 = "1", c["EntropyInputPR"][0], "", c["EntropyInputPR"][1]
            else:
                pr, e1, ar, e2 = "0", c.get("EntropyInputReseed", [""])[0], c.get("AdditionalInputReseed", [""])[0], ""
            want = c["ReturnedBits"][0]
            r = k("ctrdrbg", ci, df, pr, c["EntropyInput"][0], c.get("Nonce", [""])[0], c.get("PersonalizationString", [""])[0],
                  e1, ar, ad[0], e2, ad[1], str(len(want) // 2))
            T.res(r[:1] == ["OK"] and len(r) > 1 and r[1].upper() == want.upper(), f"{sub} {ci} df={df} {c['COUNT'][0]}")
        for line in open(os.path.join(CAVP, sub, "CTR_DRBG.rsp")):
            line = line.strip()
            m = re.match(r"^\[(AES-128|AES-192|AES-256|3KeyTDEA) (use df|no df)\]$", line)
            if m:
                flush(cur); cur = None
                hdr = (None if m.group(1) == "3KeyTDEA" else m.group(1) + "-CTR", "1" if m.group(2) == "use df" else "0")
                continue
            m = re.match(r"^(\w+) = ?([0-9a-fA-F]*)$", line)
            if m and hdr:
                key, val = m.groups()
                if key == "COUNT":
                    flush(cur); cur = {}
                if cur is not None:
                    cur.setdefault(key, []).append(val)
        flush(cur)
    return T


def board_diff(kb, ko):
    """Not NIST vectors: the P4's CWL1 HKDF-SHA3-256 and its split SHA3-256(a||b) against OpenSSL
    on 2000 reproducible pseudo-random inputs each (inputs from SHAKE-256 of a counter)."""
    T = Tally("board CWL1 HKDF/SHA3 split vs OpenSSL", "differential test, not NIST vectors: cwl_hkdf_sha3_256 and cw_sha3_256_2 vs OpenSSL")
    def blob(i, tag, n):
        return hashlib.shake_256(f"{tag}:{i}".encode()).hexdigest(n) if n else ""
    for i in range(2000):
        sl, il = (i * 7) % 200, 1 + (i * 13) % 300
        nl = 1 + (i * 5) % 60
        info = bytes(0x20 + b % 0x5f for b in bytes.fromhex(blob(i, "info", nl))).hex()   # printable, no zero byte
        s, ikm = blob(i, "salt", sl), blob(i, "ikm", il)
        r1 = kb("hkdf3", s, ikm, info)
        r2 = ko("hkdf", "SHA3-256", s, ikm, info, "32")
        T.res(r1[:1] == ["OK"] and r2[:1] == ["OK"] and r1[1] == r2[1], f"hkdf {i}")
        al, bl = (i * 11) % 400, (i * 17) % 400
        a_, b_ = blob(i, "a", al), blob(i, "b", bl)
        r1 = kb("sha3_2", a_, b_)
        r2 = ko("sha3", "256", a_ + b_)
        T.res(r1[:1] == ["OK"] and r2[:1] == ["OK"] and r1[1] == r2[1], f"split {i}")
    return T


def board(mode, out):
    """The boards' own code, built for this machine from the same sources (see board/)."""
    kk, kd, ks, ko = Kat("board/kat_board_mlkem"), Kat("board/kat_board_mldsa"), Kat("board/kat_board_sha3"), Kat(clean=True)
    t0 = time.time()
    rows = []
    for fn in (lambda: mlkem(kk, "ML-KEM-1024"), lambda: mldsa(kd, "ML-DSA-87"),
               lambda: sha3(ks, mode, 256, "board "), lambda: sha3(ks, mode, 512, "board "),
               lambda: hmac(ks, "HMAC-SHA3-256", "SHA3-256", "board CWL1 ", 256), lambda: board_diff(ks, ko)):
        T = fn()
        rows.append(T.row())
        r = rows[-1]
        print(f"{r['result']:8s} {r['set']:38s} passed {r['passed']:5d}  failed {r['failed']:3d}  skipped {r['skipped']:4d}", flush=True)
        for why, n in r["skipped_why"].items():
            print(f"{'':9s}skipped {n}: {why}")
    return rows, round(time.time() - t0, 1)


def main():
    global CORRUPT
    mode, out = sys.argv[1], sys.argv[2]
    if mode == "selftest":
        # same sets as quick, but every answer from the library is damaged on the way back: each
        # set must come out FAIL. If one shows PASS, the runner can't see failures there.
        CORRUPT, mode = True, "quick"
    bad = check_sums()
    if bad:
        print("vector files changed since they were fetched: " + ", ".join(bad) + " -- refusing to run")
        sys.exit(2)
    k = Kat()
    t0 = time.time()
    rows = []
    for fn in (lambda: sha3(k, mode, 256), lambda: sha3(k, mode, 512), lambda: hmac(k, "HMAC-SHA2-256", "SHA2-256"),
               lambda: hmac(k, "HMAC-SHA3-256", "SHA3-256"), lambda: gcm(k), lambda: mlkem(k), lambda: mldsa(k), lambda: x25519(k, mode), lambda: hkdf(k), lambda: ctr_drbg(k)):
        T = fn()
        rows.append(T.row())
        r = rows[-1]
        print(f"{r['result']:8s} {r['set']:14s} passed {r['passed']:5d}  failed {r['failed']:3d}  skipped {r['skipped']:4d}  {r['scope']}", flush=True)
        for why, n in r["skipped_why"].items():
            print(f"{'':9s}skipped {n}: {why}")
    if os.path.exists(os.path.join(HERE, "board", "kat_board_sha3")):
        print("the boards' own code (built for this machine from the same sources):")
        rows += board(mode, out)[0]
    else:
        rows.append({"set": "board code", "scope": "board/ harness", "result": "NOT RUN", "passed": 0, "failed": 0, "skipped": 0,
                     "skipped_why": {"board harness not built": 1}, "first_failures": []})
    res = {"tool": "nist-offline vectors", "mode": mode, "library": subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip(),
           "vectors": os.path.basename(ACVP), "seconds": round(time.time() - t0, 1), "rows": rows,
           "overall": "FAIL" if any(r["result"] == "FAIL" for r in rows) else "PASS with gaps" if any(r["result"] != "PASS" or r["skipped"] for r in rows) else "PASS",
           "wording": "passes NIST's published test vectors for the sets marked PASS; not a NIST certification or validation"}
    if CORRUPT:
        # a set that was not run at all (board harness not built) is not blind: it is listed as not run
        notrun = [r["set"] for r in rows if r["result"] == "NOT RUN" and r["passed"] == 0 and r["failed"] == 0]
        blind = [r["set"] for r in rows if r["result"] != "FAIL" and r["set"] not in notrun]
        res = {"tool": "nist-offline vectors negative self-test", "blind_sets": blind, "not_run": notrun,
               "overall": "PASS" if not blind else "FAIL",
               "meaning": ("every set that ran reported FAIL when the library's answers were damaged" +
                           (" (not run: " + ", ".join(notrun) + ")" if notrun else "")) if not blind else
                          "these sets did not report FAIL on damaged answers: " + ", ".join(blind)}
    with open(out, "w") as f:
        json.dump(res, f, indent=1)
    print("overall:", res["overall"])
    sys.exit(1 if res["overall"] == "FAIL" else 0)


if __name__ == "__main__":
    main()
