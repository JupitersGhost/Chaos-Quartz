#!/usr/bin/env bash
# Chaos Quartz: the statistical test arsenal, run on one capture of the harvester's CONDITIONED
# output (what users get from harvest.sock). Raw sources are SP 800-90B's job (Julia + NIST);
# this checks that the output looks like ideal random bytes.
#
#   run-all.sh CAPTURE.bin            run every suite the capture is big enough for
#   run-all.sh --capture BYTES FILE   first collect BYTES from the socket (0.8 of the output
#                                     rate, so the bot still gets bytes), then run
#
# Each suite only runs if the capture holds enough bytes for it. Nothing is ever rewound or
# reused: a suite that would need more data is listed as "needs N bytes", never run on repeats.
# Results: reports/<UTC stamp>/ (full outputs) and reports/latest/summary.json, one row per
# suite, which the control room's Validators card reads. Runs at nice 19 / idle IO.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# Tool locations, each can be set from the environment:
O=${RNGTESTS:-$HOME/.local/opt/rngtests/usr}          # TestU01 install (lib64)
STS=${STS:-$HOME/src/sts-2.1.2/sts-2.1.2}              # NIST STS 2.1.2 source dir (with ./assess)
PRACTRAND=${PRACTRAND:-$HOME/src/practrand/RNG_test}
DIEHARDER=${DIEHARDER:-dieharder}
TU01=${TU01:-$here/tu01}
ENT=${ENT:-$here/ent.py}
. "$here/verdicts.sh"
export LD_LIBRARY_PATH=$O/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}

if [ "${1:-}" = "--capture" ]; then
  nice -n 19 python3 "$here/capture.py" "$2" "$3" || exit 1
  set -- "$3"
fi
cap=$(realpath "${1:?usage: run-all.sh CAPTURE.bin | --capture BYTES FILE}")
size=$(stat -c %s "$cap")
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out=$here/reports/$stamp
mkdir -p "$out"
rows=$out/rows.jsonl
: > "$rows"
run() { nice -n 19 ionice -c3 "$@"; }
row() {  # name state detail bytes_needed seconds
  python3 -I -c 'import json,sys; n,s,d,need,secs=sys.argv[1:6]
print(json.dumps({"suite":n,"state":s,"detail":d,"bytes_needed":int(need),"seconds":round(float(secs),1)}))' "$@" >> "$rows"
}
echo "capture: $cap ($size bytes), results in $out"

# 1) ent-style byte checks (any size)
t=$SECONDS; run python3 "$ENT" "$cap" > "$out/ent.json"; rc=$?
if [ $rc -eq 0 ] && python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))["entropy_bits_per_byte"]' "$out/ent.json" 2>/dev/null; then
  row "ent (bytes)" "$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["state"])' "$out/ent.json")" \
      "$(python3 -I -c 'import json,sys;d=json.load(open(sys.argv[1]));print("entropy %.6f/8, chi-square p %.3f, serial %.5f"%(d["entropy_bits_per_byte"],d["chi_square_p"],d["serial_correlation"]))' "$out/ent.json")" 0 $((SECONDS-t))
else
  row "ent (bytes)" error "ent.py exit $rc, no result" 0 $((SECONDS-t))
fi

# 2) FIPS 140-2 (TestU01, first 20000 bits)
t=$SECONDS; run "$TU01" fips "$cap" > "$out/fips140-2.txt" 2>&1; rc=$?
st=$(fips_state "$out/fips140-2.txt" $rc)
row "FIPS 140-2" "$st" "$([ $st = error ] && echo "did not finish (exit $rc)" || echo "monobit, poker, runs, long run")" 2500 $((SECONDS-t))

# 3) NIST SP 800-22 STS 2.1.2: up to 100 streams of 1 Mbit
streams=$(( size / 125000 )); [ $streams -gt 100 ] && streams=100
if [ $streams -ge 10 ]; then
  t=$SECONDS; : > "$out/.sts-start"; sleep 1     # the report must be newer than this marker
  ( cd "$STS" && printf '0\n%s\n1\n0\n%d\n1\n' "$cap" "$streams" | run ./assess 1000000 > "$out/sts-console.txt" 2>&1 ); rc=$?
  rep=$(sts_report "$STS/experiments/AlgorithmTesting/finalAnalysisReport.txt" "$out/.sts-start")
  if [ $rc -eq 0 ] && [ -n "$rep" ]; then
    cp "$rep" "$out/sts-finalAnalysisReport.txt"
    bad=$(grep -cE '\*' "$out/sts-finalAnalysisReport.txt")
    row "NIST SP 800-22 (STS 2.1.2)" "$([ "$bad" -eq 0 ] && echo pass || echo look)" "$streams x 1 Mbit, $bad results flagged with *" 12500000 $((SECONDS-t))
  else
    row "NIST SP 800-22 (STS 2.1.2)" error "no report from this run (assess exit $rc)" 12500000 $((SECONDS-t))
  fi
else
  row "NIST SP 800-22 (STS 2.1.2)" "needs data" "needs at least 10 x 1 Mbit" 1250000 0
fi

# 4) TestU01 Rabbit and Alphabit on the whole file (any size; meaningful from about 32 MB)
for b in rabbit alphabit; do
  if [ "$size" -ge 33554432 ]; then
    t=$SECONDS; run "$TU01" $b "$cap" > "$out/testu01-$b.txt" 2>&1; rc=$?
    row "TestU01 ${b^}" "$(tu01_state "$out/testu01-$b.txt" $rc)" "$((size/1048576)) MiB" 33554432 $((SECONDS-t))
  else
    row "TestU01 ${b^}" "needs data" "wants 32 MiB or more" 33554432 0
  fi
done

# 5) TestU01 SmallCrush / Crush / BigCrush: they read a fixed amount (measured with tu01 count);
#    they stop with an error rather than wrap if the capture is short
need_small=908540336                 # measured: 227,135,084 words
need_crush=$(( 1 << 37 ))            # about 2^35 words (TestU01 guide), so about 128 GiB
need_big=$(( 1 << 40 ))              # about 2^38 words, so about 1 TiB
for b in small:SmallCrush:$need_small crush:Crush:$need_crush big:BigCrush:$need_big; do
  IFS=: read -r k name need <<< "$b"
  if [ "$size" -ge "$need" ]; then
    t=$SECONDS; run "$TU01" "$k" "$cap" > "$out/testu01-$k.txt" 2>&1; rc=$?
    row "TestU01 $name" "$(tu01_state "$out/testu01-$k.txt" $rc)" "$(grep -c 'p-value' "$out/testu01-$k.txt") statistics" "$need" $((SECONDS-t))
  else
    row "TestU01 $name" "needs data" "reads about $((need/1048576)) MiB" "$need" 0
  fi
done

# 6) PractRand: the whole capture, as far as it goes (powers of two from 1 MB)
if [ "$size" -ge 1048576 ]; then
  t=$SECONDS
  mb=1; n=20; while [ $(( mb * 2 * 1048576 )) -le "$size" ]; do mb=$(( mb * 2 )); n=$(( n + 1 )); done
  run "$PRACTRAND" stdin8 -tlmin 1MB -tlmax ${mb}MB -multithreaded < "$cap" > "$out/practrand.txt" 2>&1; rc=$?
  st=$(pr_state "$out/practrand.txt" $n $rc)
  row "PractRand" "$st" "$([ $st = error ] && echo "did not reach 2^$n bytes (exit $rc)" || echo "to $(grep -oE 'length= [^(]+' "$out/practrand.txt" | tail -1 | cut -c9-)")" 1048576 $((SECONDS-t))
else
  row "PractRand" "needs data" "wants 1 MiB or more" 1048576 0
fi

# 7) Dieharder -a reads gigabytes with its default sample sizes and silently rewinds a short
#    file (then the results mean nothing), so it runs only on a capture of 4 GiB or more
need_dh=4294967296
if [ "$size" -ge "$need_dh" ]; then
  t=$SECONDS
  run "$DIEHARDER" -a -g 201 -f "$cap" > "$out/dieharder.txt" 2>&1; rc=$?
  rew=$(grep -ciE 'rewound' "$out/dieharder.txt")
  fails=$(grep -c 'FAILED' "$out/dieharder.txt"); weak=$(grep -c 'WEAK' "$out/dieharder.txt")
  st=$(dh_state "$out/dieharder.txt" $rc)
  if [ "$rew" -gt 0 ]; then
    row "Dieharder" "needs data" "file rewound $rew times: results not valid at this size" "$need_dh" $((SECONDS-t))
  elif [ $st = error ]; then
    row "Dieharder" error "did not finish (exit $rc)" "$need_dh" $((SECONDS-t))
  else
    row "Dieharder" "$st" "$fails failed, $weak weak" "$need_dh" $((SECONDS-t))
  fi
else
  row "Dieharder" "needs data" "wants 4 GiB (it rewinds short files)" "$need_dh" 0
fi

# summary for the Validators card
python3 -I - "$rows" "$out" "$cap" "$size" <<'EOF'
import json, sys, datetime
rows_path, out, cap, size = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
rows = [json.loads(l) for l in open(rows_path)]
summary = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "capture": cap, "bytes": size, "what": "harvester conditioned output (harvest.sock)",
           "suites": rows,
           "note": "A suite runs only when the capture holds enough bytes for it; nothing is rewound or reused."}
json.dump(summary, open(out + "/summary.json", "w"), indent=1)
for r in rows: print(f'{r["suite"]:<28} {r["state"]:<11} {r["detail"]}')
EOF
ln -sfn "$stamp" "$here/reports/latest"
