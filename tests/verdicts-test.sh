#!/usr/bin/env bash
# Test: a battery that never ran, crashed or stopped short is "error", never "pass".
#   verdicts-test.sh [run-all.sh to test]     (default: the one next to this file)
# 1. The verdict functions on hand-made outputs (complete, cut short, empty, stale).
# 2. run-all.sh end to end on a sparse 4 GiB capture with stand-in tools that all crash at once
#    with no output, and with an STS report left over from an earlier run: every suite row must
#    be "error". Then the same with stand-ins that print a complete run: every row is "pass".
# Needs no test tools installed and reads no real data. Writes only to a temp folder.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
RA=$(realpath "${1:-$here/run-all.sh}")
T=$(mktemp -d "${TMPDIR:-/tmp}/cq-verdicts.XXXX"); trap 'rm -rf "${T:?}"' EXIT
fails=0
ck() { if [ "$2" = "$3" ]; then echo "  ok   $1: $2"; else echo "  FAIL $1: got '$2', want '$3'"; fails=$((fails+1)); fi; }

echo "1. verdict functions"
. "$here/verdicts.sh"
printf 'length= 32 megabytes (2^25 bytes), time= 3.3 seconds\n  no anomalies in 150 test result(s)\n' > "$T/pr-short.txt"
printf 'length= 64 megabytes (2^26 bytes), time= 4.1 seconds\n  no anomalies in 159 test result(s)\n' > "$T/pr-full.txt"
: > "$T/empty.txt"
ck "PractRand cut short (2^25 of 2^26)" "$(pr_state "$T/pr-short.txt" 26 0)" error
ck "PractRand empty"                   "$(pr_state "$T/empty.txt" 26 0)" error
ck "PractRand full, non-zero exit"     "$(pr_state "$T/pr-full.txt" 26 1)" error
ck "PractRand full"                    "$(pr_state "$T/pr-full.txt" 26 0)" pass
printf '   diehard_birthdays|   0|       100|     100|0.03287191|  PASSED\n' > "$T/dh.txt"
ck "Dieharder empty, exit 0"           "$(dh_state "$T/empty.txt" 0)" error
ck "Dieharder PASSED lines, exit 1"    "$(dh_state "$T/dh.txt" 1)" error
ck "Dieharder complete"                "$(dh_state "$T/dh.txt" 0)" pass
printf '  1  BirthdaySpacings   eps\n' > "$T/tu-cut.txt"
printf '========= Summary results of SmallCrush =========\n All tests were passed\n' > "$T/tu-full.txt"
ck "TestU01 without its summary"       "$(tu01_state "$T/tu-cut.txt" 0)" error
ck "TestU01 empty"                     "$(tu01_state "$T/empty.txt" 0)" error
ck "TestU01 complete, crashed after"   "$(tu01_state "$T/tu-full.txt" 139)" error
ck "TestU01 complete"                  "$(tu01_state "$T/tu-full.txt" 0)" pass
printf '== Summary results of FIPS-140-2 ==\n All values are within the required intervals\n' > "$T/fips.txt"
ck "FIPS empty"                        "$(fips_state "$T/empty.txt" 0)" error
ck "FIPS complete"                     "$(fips_state "$T/fips.txt" 0)" pass
printf 'RESULTS FOR THE UNIFORMITY OF P-VALUES AND THE PROPORTION OF PASSING SEQUENCES\n P-VALUE  PROPORTION\n' > "$T/sts.txt"
touch -d '2026-01-01' "$T/sts.txt"; : > "$T/marker"
ck "STS report older than this run"    "$(sts_report "$T/sts.txt" "$T/marker")" ""
sleep 1; touch "$T/sts.txt"
ck "STS report from this run"          "$(sts_report "$T/sts.txt" "$T/marker")" "$T/sts.txt"

echo "2. run-all.sh end to end: $RA"
mk() {  # mk DIR MODE: stand-in tools. MODE crash: exit 1, no output. MODE ok: a complete run.
  local d=$1 m=$2; mkdir -p "$d/sts/experiments/AlgorithmTesting"
  # a complete report left over from an earlier run: must never be picked up
  cp "$T/sts.txt" "$d/sts/experiments/AlgorithmTesting/finalAnalysisReport.txt"
  touch -d '2026-01-01' "$d/sts/experiments/AlgorithmTesting/finalAnalysisReport.txt"
  if [ "$m" = crash ]; then
    for t in tu01 RNG_test dieharder; do printf '#!/bin/sh\nexit 1\n' > "$d/$t"; done
    printf 'import sys\nsys.exit(1)\n' > "$d/ent.py"
    printf '#!/bin/sh\nexit 1\n' > "$d/sts/assess"
  else
    cat > "$d/tu01" <<'EOF'
#!/bin/sh
if [ "$1" = fips ]; then printf '== Summary results of FIPS-140-2 ==\n All values are within the required intervals\n'
else printf '========= Summary results of %s =========\n All tests were passed\n' "$1"; fi
EOF
    cat > "$d/RNG_test" <<'EOF'
#!/bin/sh
# planned length from -tlmax NNNMB: print every power of two up to it
max=$(echo "$*" | sed -n 's/.*-tlmax \([0-9]*\)MB.*/\1/p'); mb=1; n=20
while [ $mb -le "$max" ]; do echo "length= $mb megabytes (2^$n bytes), time= 1 seconds"; echo "  no anomalies in 100 test result(s)"; mb=$((mb*2)); n=$((n+1)); done
EOF
    printf '#!/bin/sh\necho "   diehard_birthdays|   0|  100|  100|0.5|  PASSED"\n' > "$d/dieharder"
    printf 'import json\nprint(json.dumps({"state": "pass", "entropy_bits_per_byte": 7.99, "chi_square_p": 0.5, "serial_correlation": 0.0}))\n' > "$d/ent.py"
    cat > "$d/sts/assess" <<'EOF'
#!/bin/sh
cat > /dev/null
printf 'RESULTS FOR THE UNIFORMITY OF P-VALUES AND THE PROPORTION OF PASSING SEQUENCES\n P-VALUE  PROPORTION\n' > experiments/AlgorithmTesting/finalAnalysisReport.txt
EOF
  fi
  chmod 755 "$d"/* "$d/sts/assess" 2>/dev/null
}
e2e() {  # e2e MODE WANT
  local d=$T/tools-$1 w=$T/work-$1; mk "$d" "$1"; mkdir -p "$w"
  # an older run-all.sh has its tool paths fixed: point them at the stand-ins (no-op on this one)
  sed -e 's#"$HOME/src/practrand/RNG_test"#"$PRACTRAND"#' -e 's#run dieharder #run "$DIEHARDER" #' \
      -e 's#"$here/tu01"#"$TU01"#g' -e 's#"$here/ent.py"#"$ENT"#' -e 's#^STS=$HOME.*#STS=$STS#' \
      "$RA" > "$w/run-all.sh"
  cp "$here/verdicts.sh" "$w/" 2>/dev/null
  truncate -s 4294967296 "$w/cap.bin"      # sparse: needs no disk; the stand-ins never read it
  TU01=$d/tu01 PRACTRAND=$d/RNG_test DIEHARDER=$d/dieharder ENT=$d/ent.py STS=$d/sts \
    bash "$w/run-all.sh" "$w/cap.bin" > "$w/out.txt" 2>&1
  python3 -I - "$w/reports/latest/summary.json" "$2" <<'EOF'
import json, sys
rows = json.load(open(sys.argv[1]))["suites"]; want = sys.argv[2]
ran = [r for r in rows if r["state"] != "needs data"]
bad = [f'{r["suite"]}={r["state"]}' for r in ran if r["state"] != want]
print(f"  {len(ran)} suites ran; not {want}: {', '.join(bad) or 'none'}")
sys.exit(1 if bad or len(ran) < 8 else 0)
EOF
}
if e2e crash error; then echo "  ok   every suite that crashed is error"; else echo "  FAIL a crashed suite is not error"; fails=$((fails+1)); fi
if e2e ok pass;     then echo "  ok   every complete suite is pass"; else echo "  FAIL a complete suite is not pass"; fails=$((fails+1)); fi

[ $fails -eq 0 ] && echo "ALL PASSED" || echo "FAILED ($fails)"
exit $fails
