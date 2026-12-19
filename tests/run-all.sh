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
O=$HOME/.local/opt/rngtests/usr
STS=$HOME/src/sts-2.1.2/sts-2.1.2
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
tu01_state() {  # TestU01 report -> pass / weak (suspect p in the table) / fail (p beyond 1e-10)
  if grep -q "All tests were passed" "$1"; then echo pass; return; fi
  # rows of the p-value table look like "  1  MultinomialBitsOver            1 -  3.4e-7"
  local worst
  worst=$(awk '/^ -+$/{t=!t; next} t && NF>=3 {print $NF}' "$1" | python3 -I -c '
import sys
w = 1.0
for tok in sys.stdin.read().split():
    v = 1e-300 if tok.startswith("eps") else float(tok)
    w = min(w, v)
print(w)')
  python3 -I -c 'import sys; print("fail" if float(sys.argv[1]) < 1e-10 else "weak")' "$worst"
}
echo "capture: $cap ($size bytes), results in $out"

# 1) ent-style byte checks (any size)
t=$SECONDS; run python3 "$here/ent.py" "$cap" > "$out/ent.json"
row "ent (bytes)" "$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["state"])' "$out/ent.json")" \
    "$(python3 -I -c 'import json,sys;d=json.load(open(sys.argv[1]));print("entropy %.6f/8, chi-square p %.3f, serial %.5f"%(d["entropy_bits_per_byte"],d["chi_square_p"],d["serial_correlation"]))' "$out/ent.json")" 0 $((SECONDS-t))

# 2) FIPS 140-2 (TestU01, first 20000 bits)
t=$SECONDS; run "$here/tu01" fips "$cap" > "$out/fips140-2.txt" 2>&1
row "FIPS 140-2" "$(grep -q 'All values are within the required intervals' "$out/fips140-2.txt" && echo pass || echo fail)" "monobit, poker, runs, long run" 2500 $((SECONDS-t))

# 3) NIST SP 800-22 STS 2.1.2: up to 100 streams of 1 Mbit
streams=$(( size / 125000 )); [ $streams -gt 100 ] && streams=100
if [ $streams -ge 10 ]; then
  t=$SECONDS
  ( cd "$STS" && printf '0\n%s\n1\n0\n%d\n1\n' "$cap" "$streams" | run ./assess 1000000 > "$out/sts-console.txt" 2>&1 )
  cp "$STS/experiments/AlgorithmTesting/finalAnalysisReport.txt" "$out/sts-finalAnalysisReport.txt"
  bad=$(grep -cE '\*' "$out/sts-finalAnalysisReport.txt")
  row "NIST SP 800-22 (STS 2.1.2)" "$([ "$bad" -eq 0 ] && echo pass || echo look)" "$streams x 1 Mbit, $bad results flagged with *" 12500000 $((SECONDS-t))
else
  row "NIST SP 800-22 (STS 2.1.2)" "needs data" "needs at least 10 x 1 Mbit" 1250000 0
fi

# 4) TestU01 Rabbit and Alphabit on the whole file (any size; meaningful from about 32 MB)
for b in rabbit alphabit; do
  if [ "$size" -ge 33554432 ]; then
    t=$SECONDS; run "$here/tu01" $b "$cap" > "$out/testu01-$b.txt" 2>&1
    row "TestU01 ${b^}" "$(tu01_state "$out/testu01-$b.txt")" "$((size/1048576)) MiB" 33554432 $((SECONDS-t))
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
    t=$SECONDS; run "$here/tu01" "$k" "$cap" > "$out/testu01-$k.txt" 2>&1
    row "TestU01 $name" "$(tu01_state "$out/testu01-$k.txt")" "$(grep -c 'p-value' "$out/testu01-$k.txt") statistics" "$need" $((SECONDS-t))
  else
    row "TestU01 $name" "needs data" "reads about $((need/1048576)) MiB" "$need" 0
  fi
done

# 6) PractRand: the whole capture, as far as it goes (powers of two from 1 MB)
if [ "$size" -ge 1048576 ]; then
  t=$SECONDS
  mb=1; while [ $(( mb * 2 * 1048576 )) -le "$size" ]; do mb=$(( mb * 2 )); done
  run "$HOME/src/practrand/RNG_test" stdin8 -tlmin 1MB -tlmax ${mb}MB -multithreaded < "$cap" > "$out/practrand.txt" 2>&1
  pr_state=pass; grep -qE 'FAIL' "$out/practrand.txt" && pr_state=fail
  [ $pr_state = pass ] && grep -qE 'suspicious' "$out/practrand.txt" && pr_state=look
  row "PractRand" "$pr_state" "to $(grep -oE 'length= [^(]+' "$out/practrand.txt" | tail -1 | cut -c9-)" 1048576 $((SECONDS-t))
else
  row "PractRand" "needs data" "wants 1 MiB or more" 1048576 0
fi

# 7) Dieharder -a reads gigabytes with its default sample sizes and silently rewinds a short
#    file (then the results mean nothing), so it runs only on a capture of 4 GiB or more
need_dh=4294967296
if [ "$size" -ge "$need_dh" ]; then
  t=$SECONDS
  run dieharder -a -g 201 -f "$cap" > "$out/dieharder.txt" 2>&1
  rew=$(grep -ciE 'rewound' "$out/dieharder.txt")
  fails=$(grep -c 'FAILED' "$out/dieharder.txt"); weak=$(grep -c 'WEAK' "$out/dieharder.txt")
  if [ "$rew" -gt 0 ]; then
    row "Dieharder" "needs data" "file rewound $rew times: results not valid at this size" "$need_dh" $((SECONDS-t))
  else
    row "Dieharder" "$([ "$fails" -eq 0 ] && echo pass || echo fail)" "$fails failed, $weak weak" "$need_dh" $((SECONDS-t))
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
