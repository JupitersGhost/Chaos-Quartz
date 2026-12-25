#!/usr/bin/env bash
# Chaos Quartz: the big batteries on an SP 800-90A HMAC_DRBG (SHA-512) seeded and reseeded from
# Tessa's conditioned output (drbg.c, checked against NIST's CAVP vectors).
#
# LABEL THIS CORRECTLY: these results are about the DRBG construction (entropy source -> DRBG, as
# in SP 800-90C), i.e. what a Tessa entropy service would serve. A DRBG passes these batteries
# even with a poor seed, so they say nothing about the entropy sources themselves.
#
#   drbg-batteries.sh [crush] [big] [dieharder] [practrand]      (default: all four, in order)
#
# Wait until the Rattle bootstrap has finished: each run keeps a core busy for hours.
# Times on this i5-9600K (DRBG makes about 44 MB/s on one core):
#   Crush      about 2^35 words (128 GiB): DRBG about 50 min plus the tests, roughly 2-4 h
#   BigCrush   about 2^38 words (1 TiB):   DRBG about 7 h plus the tests, roughly 10-14 h
#   Dieharder -a with default sizes:        a few hours
#   PractRand to 1 TB:                      about 7-10 h
# Reseed every 64 MiB (32 bytes each): 1 TiB of output uses about 0.5 MiB of Tessa's output.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
O=${RNGTESTS:-$HOME/.local/opt/rngtests/usr}
PRACTRAND=${PRACTRAND:-$HOME/src/practrand/RNG_test}
DIEHARDER=${DIEHARDER:-dieharder}
TU01=${TU01:-$here/tu01}
DRBG=${DRBG:-$here/drbg}
CAVP=${CAVP:-$(cd "$(dirname "$0")" && pwd)/vectors/cavp-drbg}   # from tests/fetch-vectors.sh
export LD_LIBRARY_PATH=$O/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
RESEED=$(( 64 << 20 ))
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out=$here/reports/drbg-$stamp
mkdir -p "$out"
rows=$out/rows.jsonl; : > "$rows"
run() { nice -n 19 ionice -c3 "$@"; }
row() {
  python3 -I -c 'import json,sys; n,s,d,secs=sys.argv[1:5]
print(json.dumps({"suite":n,"state":s,"detail":d,"seconds":round(float(secs),1)}))' "$@" >> "$rows"
}
. "$here/verdicts.sh"
"$DRBG" --kat "$CAVP/no_reseed/HMAC_DRBG.rsp" > "$out/cavp.txt" &&
"$DRBG" --kat "$CAVP/pr_false/HMAC_DRBG.rsp" >> "$out/cavp.txt" || {
  echo "drbg failed its NIST vectors: not running anything"; cat "$out/cavp.txt"; exit 1; }
row "HMAC_DRBG vs NIST CAVP" pass "$(paste -sd' ' "$out/cavp.txt")" 0

suites=("$@"); [ ${#suites[@]} -eq 0 ] && suites=(crush big dieharder practrand)
for s in "${suites[@]}"; do
  t=$SECONDS
  case $s in
    crush|big)
      "$DRBG" -r $RESEED | run "$TU01" "$s" - > "$out/testu01-$s.txt" 2>&1; rc=${PIPESTATUS[1]}
      name=$([ $s = crush ] && echo Crush || echo BigCrush)
      row "TestU01 $name (DRBG)" "$(tu01_state "$out/testu01-$s.txt" $rc)" "$(grep -m1 -o 'TU01-USED.*' "$out/testu01-$s.txt")" $((SECONDS-t)) ;;
    dieharder)
      "$DRBG" -r $RESEED | run "$DIEHARDER" -a -g 200 > "$out/dieharder.txt" 2>&1; rc=${PIPESTATUS[1]}
      f=$(grep -c FAILED "$out/dieharder.txt"); w=$(grep -c WEAK "$out/dieharder.txt"); p=$(grep -c PASSED "$out/dieharder.txt")
      st=$(dh_state "$out/dieharder.txt" $rc)
      row "Dieharder -a (DRBG)" "$st" "$([ $st = error ] && echo "did not finish (exit $rc)" || echo "$p passed, $w weak, $f failed")" $((SECONDS-t)) ;;
    practrand)
      # PractRand stops when stdin closes; with -tlmax 1TB the run is complete only at 2^40 bytes.
      # The drbg exits from SIGPIPE when PractRand is done, so only PractRand's status counts.
      "$DRBG" -r $RESEED | run "$PRACTRAND" stdin8 -tlmax ${PR_TLMAX:-1TB} -multithreaded > "$out/practrand.txt" 2>&1; rc=${PIPESTATUS[1]}
      st=$(pr_state "$out/practrand.txt" ${PR_LOG2:-40} $rc)
      row "PractRand (DRBG)" "$st" "$([ $st = error ] && echo "did not reach 2^${PR_LOG2:-40} bytes (exit $rc)" || echo "to $(grep -oE 'length= [^(]+' "$out/practrand.txt" | tail -1 | cut -c9-)")" $((SECONDS-t)) ;;
  esac
done

python3 -I - "$rows" "$out" <<'EOF'
import json, sys, datetime
rows = [json.loads(l) for l in open(sys.argv[1])]
json.dump({"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "what": "HMAC_DRBG (SHA-512) seeded and reseeded every 64 MiB from Tessa's conditioned output",
           "tests": "the DRBG construction (SP 800-90C style), not the entropy sources",
           "suites": rows}, open(sys.argv[2] + "/summary.json", "w"), indent=1)
for r in rows: print(f'{r["suite"]:<28} {r["state"]:<6} {r["detail"]}')
EOF
ln -sfn "drbg-$stamp" "$here/reports/drbg-latest"
