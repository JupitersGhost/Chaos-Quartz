#!/usr/bin/env bash
# Chaos Quartz offline NIST suite. One command, no sudo, no network: it re-runs itself inside a
# user namespace with no network (unshare -rn), so nothing can be fetched or sent while it runs.
#
#   nist-offline.sh quick [--vectors-only]   a short sample of everything (about 20 min;
#                                            --vectors-only: the known-answer part, seconds)
#   nist-offline.sh full  [--vectors-only]   everything (an hour or two; prints an estimate first)
#
# Steps, in order:
#   1. negative self-test: every vector set must report FAIL when the library's answers are
#      damaged on purpose; if one doesn't, the suite stops (a blind check could hide a failure)
#   2. NIST ACVP vectors (ML-KEM, ML-DSA, SHA3, HMAC, AES-GCM, HKDF), RFC 7748 X25519 and NIST
#      CAVP CTR_DRBG, all against the system OpenSSL (what the harvester links for CWL1)
#      and the boards' own code built for this machine from the same files (mlkem-native
#      ML-KEM-1024, mldsa-native ML-DSA-87, the P4's SHA3 and CWL1 HMAC/HKDF; see board/)
#   3. NIST CAVP HMAC_DRBG vectors against Chaos Quartz's own drbg.c (tests/drbg)
#   4. the randomness side (rng_suite.py): SP 800-90B with NIST's C++ tool (non-IID on every
#      stored raw dump, restart matrices, SHA3-512 conditioning, and in full mode the IID test
#      on conditioned output), the Julia re-implementation compared against it, SP 800-22 and
#      FIPS 140-2 on conditioned output, and a separate non-NIST section (ent, TestU01,
#      PractRand, Dieharder). Entropy estimates are numbers (INFO), not passes.
# A failed or skipped check is never shown as a pass. Wording: "passes NIST's published test
# vectors" for sets marked PASS. Not "NIST certified" or "validated".
# Result: reports/<stamp>/summary.json and reports/latest.json (0600), for the control room.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mode=${1:-quick}
vonly=0; [[ ${2:-} == --vectors-only ]] && vonly=1
[[ $mode == quick || $mode == full ]] || { echo "usage: $0 quick|full [--vectors-only]"; exit 2; }
if [[ ${NIST_OFFLINE_NS:-} != 1 ]]; then
  exec env NIST_OFFLINE_NS=1 unshare -rn nice -n 10 bash "$0" "$@"
fi
umask 077
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out=$here/reports/$stamp
mkdir -p "$out"
# Paths: each can be set from outside (the defaults are this machine's layout).
ev=${CQ_EVENTS:-$HOME/Documents/tessa-bot/tessa-harvest/reports/overnight-20261224/events.log}
log() { [[ -w $ev ]] && printf '%s nist-offline: %s\n' "$(date -u +%FT%TZ)" "$*" >> "$ev"; }
log "start $mode ($out)"
net=$(ip -o link show 2>/dev/null | grep -vc ': lo:')
echo "Chaos Quartz offline NIST suite, $mode, $(openssl version), network interfaces visible: $net"
[[ $vonly == 1 ]] || python3 -I "$here/rng_suite.py" "$mode" "$out/rng" --estimate

# build the harnesses every run, so a stale binary can never be what gets tested
CW=${CQ_CW_COMPONENTS:-$HOME/Documents/tessa-bot/tessa-chaos-watcher/components}
[[ -d $CW || ! -d $here/../../firmware/chaoswatcher-p4/components ]] || CW=$here/../../firmware/chaoswatcher-p4/components
B=$here/board
gcc -O2 -Wall -Wextra "$here/kat_ossl.c" -lcrypto -o "$here/kat_ossl" || { echo "harness build failed"; exit 1; }
rm -f -- "$B/kat_board_mlkem" "$B/kat_board_mldsa" "$B/kat_board_sha3"   # never test a stale build
if [[ ! -d $CW/cwlink/pq/mlkem ]]; then
  echo "board sources not found ($CW): the board-code rows will show NOT RUN"
else
gcc -O2 -Wall -Wextra -DBOARD_KEM -I"$B" -I"$CW/cwlink/pq/mlkem" "$B/kat_board.c" -o "$B/kat_board_mlkem" &&
gcc -O2 -Wall -Wextra -DBOARD_DSA -I"$B" -I"$CW/cwlink/pq/mldsa" "$B/kat_board.c" -o "$B/kat_board_mldsa" &&
gcc -O2 -Wall -Wextra -I"$B/shim" -I"$CW/mixers/include" -I"$CW/cwlink/include" "$B/kat_board_sha3.c" \
    "$CW/mixers/cw_sha3.c" "$CW/cwlink/cwlink_proto.c" -o "$B/kat_board_sha3" || { echo "harness build failed"; exit 1; }
fi

echo; echo "1. negative self-test"
python3 -I "$here/run_vectors.py" selftest "$out/selftest.json" > "$out/selftest.txt" 2>&1
st=$?
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print("  ", d["overall"], "-", d["meaning"])' "$out/selftest.json" 2>/dev/null || echo "   FAIL - self-test did not finish"
if [[ $st -ne 0 ]]; then echo "self-test failed: stopping (see $out/selftest.txt)"; log "end $mode: selftest FAIL"; exit 1; fi

echo; echo "2. vectors against OpenSSL"
python3 -I "$here/run_vectors.py" "$mode" "$out/vectors.json" | tee "$out/vectors.txt"
vs=${PIPESTATUS[0]}

echo; echo "3. HMAC_DRBG (drbg.c) against NIST CAVP"
drbg=$here/drbg_kat                                     # built from drbg.c on every run, like the harnesses
rm -f -- "$drbg"
gcc -O2 -Wall -Wextra "$here/../drbg.c" -lcrypto -o "$drbg" 2>"$out/drbg-build.txt" || echo "   drbg.c did not build (see $out/drbg-build.txt)"
cav=${CQ_CAVP_HMAC:-$here/../vectors/cavp-drbg}            # from tests/fetch-vectors.sh
if [[ -x $drbg && -f $cav/no_reseed/HMAC_DRBG.rsp && -f $cav/pr_false/HMAC_DRBG.rsp ]]; then
  "$drbg" --kat "$cav/no_reseed/HMAC_DRBG.rsp" > "$out/hmac-drbg.txt" 2>&1 && \
  "$drbg" --kat "$cav/pr_false/HMAC_DRBG.rsp" >> "$out/hmac-drbg.txt" 2>&1
  ds=$?
  sed 's/^/   /' "$out/hmac-drbg.txt"
else
  ds=-1; echo "   NOT RUN: drbg binary or CAVP HMAC_DRBG files missing" | tee "$out/hmac-drbg.txt"
fi

echo; echo "4. randomness side"
if [[ $vonly == 1 ]]; then echo "   NOT RUN (--vectors-only)"; else python3 -I "$here/rng_suite.py" "$mode" "$out/rng"; fi

echo; echo "summary"
python3 -I - "$out" "$mode" "$vs" "$ds" "$vonly" <<'EOF'
import glob, json, os, re, sys
out, mode, vs, ds, vonly = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5] == "1"
rows = []
v = json.load(open(os.path.join(out, "vectors.json"))) if os.path.exists(os.path.join(out, "vectors.json")) else None
s = json.load(open(os.path.join(out, "selftest.json")))
rows.append({"check": "negative self-test", "result": s["overall"], "detail": s["meaning"]})
if v:
    for r in v["rows"]:
        rows.append({"check": r["set"], "result": r["result"], "detail": f"{r['passed']} passed, {r['failed']} failed, {r['skipped']} skipped; {r['scope']}",
                     "skipped_why": r["skipped_why"], "first_failures": r["first_failures"]})
else:
    rows.append({"check": "vectors", "result": "FAIL", "detail": "vector run did not finish"})
txt = open(os.path.join(out, "hmac-drbg.txt")).read()
if ds == -1:
    rows.append({"check": "HMAC_DRBG (drbg.c)", "result": "NOT RUN", "detail": txt.strip()})
else:
    fails = sum(int(x) for x in re.findall(r"(\d+) failed", txt))
    rows.append({"check": "HMAC_DRBG (drbg.c)", "result": "PASS" if ds == 0 and fails == 0 and "vectors" in txt else "FAIL",
                 "detail": " / ".join(l.strip() for l in txt.splitlines() if l.strip())})
rp = os.path.join(out, "rng", "rng.json")
if vonly:
    rows.append({"section": "randomness", "check": "randomness side", "result": "NOT RUN", "detail": "--vectors-only"})
elif os.path.exists(rp):
    rows += json.load(open(rp))
else:
    rows.append({"section": "randomness", "check": "randomness side", "result": "FAIL", "detail": "rng_suite.py did not finish"})
est = [{"check": r["check"], "H_original": r.get("H_original"), "H": r.get("H"), "bits": r.get("bits")} for r in rows if r.get("result") == "INFO"]
res_ = [r["result"] for r in rows if r["result"] != "INFO"]       # INFO = an entropy estimate, a number
# WARN = a measured shortfall against a live claim: never hidden in "gaps", always named
warns = [r for r in rows if r["result"] == "WARN"]
gaps = any(r["result"] not in ("PASS", "WARN") for r in rows if r["result"] != "INFO") or any(r.get("skipped_why") for r in rows)
overall = "FAIL" if "FAIL" in res_ else ("PASS with warnings" + (" and gaps" if gaps else "")) if warns else "PASS with gaps" if gaps else "PASS"
summ = {"tool": "Chaos Quartz offline NIST suite", "mode": mode, "library": v["library"] if v else None, "network": "none (unshare -rn)",
        "rows": rows, "warnings": [r["check"] for r in warns], "sp800_90b_estimates": est, "counts": {k: res_.count(k) for k in sorted(set(res_))}, "overall": overall,
        "wording": "passes NIST's published test vectors for the rows marked PASS; skipped cases are listed; not a NIST certification or validation"}
for p in (os.path.join(out, "summary.json"), os.path.join(out, "..", "latest.json")):
    with open(p, "w") as f:
        json.dump(summ, f, indent=1)
    os.chmod(p, 0o600)
print()
for r in rows:
    if r["result"] != "INFO":
        print(f"   {r['result']:15s} {r.get('section', 'vectors') + ': ' if r.get('section') else ''}{r['check']}")
print(f"   ({len(est)} SP 800-90B entropy estimates listed above and in summary.json)")
if warns:
    print("\n   WARNINGS (a live claim above what was measured; the claims are the maintainer's to change):")
    for r in warns:
        print(f"   WARN  {r['check']}: {r.get('detail', '')}")
print(f"\noverall: {overall}")
sys.exit(1 if overall == "FAIL" else 0)
EOF
rc=$?
log "end $mode: rc $rc"
exit $rc
