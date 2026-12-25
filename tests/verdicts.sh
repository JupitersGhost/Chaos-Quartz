# Chaos Quartz: verdicts for the output batteries, shared by run-all.sh and drbg-batteries.sh.
# Sourced, not run. Each function prints one state:
#   pass | weak | look | fail   the suite finished and this is what it found
#   error                       the suite did not finish (crashed, missing, cut short, or its
#                               output is not the one this run made). Never shown as a pass.
# Every pass needs proof of completion in the suite's own output.

# TestU01 batteries (Rabbit, Alphabit, SmallCrush, Crush, BigCrush): finished only if the report
# has its "Summary results of" block. Then pass / weak (suspect p in the table) / fail (p beyond
# 1e-10). $2: the tool's exit code (non-zero = error).
tu01_state() {
  local f=$1 rc=${2:-0}
  if [ "$rc" -ne 0 ] || [ ! -s "$f" ] || ! grep -q 'Summary results of' "$f"; then echo error; return; fi
  if grep -q "All tests were passed" "$f"; then echo pass; return; fi
  # rows of the p-value table look like "  1  MultinomialBitsOver            1 -  3.4e-7"
  local worst
  worst=$(awk '/^ -+$/{t=!t; next} t && NF>=3 {print $NF}' "$f" | python3 -I -c '
import sys
w = 1.0
for tok in sys.stdin.read().split():
    try: v = 1e-300 if tok.startswith("eps") else float(tok)
    except ValueError: continue
    w = min(w, v)
print(w)')
  python3 -I -c 'import sys; print("fail" if float(sys.argv[1]) < 1e-10 else "weak")' "$worst"
}

# FIPS 140-2 (TestU01's FIPS block): finished only with its own summary; pass only if TestU01
# says every value is in range.
fips_state() {
  local f=$1 rc=${2:-0}
  if [ "$rc" -ne 0 ] || ! grep -q 'Summary results of FIPS-140-2' "$f" 2>/dev/null; then echo error; return; fi
  grep -q 'All values are within the required intervals' "$f" && echo pass || echo fail
}

# PractRand: finished only if its last "length=" line is the planned length, 2^N bytes ($2 = N).
pr_state() {
  local f=$1 n=$2 rc=${3:-0}
  local last
  last=$(grep -oE 'length= [^,]+' "$f" 2>/dev/null | tail -1)
  if [ "$rc" -ne 0 ] || [[ $last != *"(2^$n bytes)"* ]]; then echo error; return; fi
  grep -q 'FAIL' "$f" && { echo fail; return; }
  grep -q 'suspicious' "$f" && { echo look; return; }
  echo pass
}

# Dieharder: finished only with exit code 0 and at least one PASSED line.
dh_state() {
  local f=$1 rc=$2
  if [ "$rc" -ne 0 ] || ! grep -q 'PASSED' "$f" 2>/dev/null; then echo error; return; fi
  grep -q 'FAILED' "$f" && echo fail || echo pass
}

# NIST STS: its report file is reused between runs, so take it only if it is newer than this
# run's start marker ($2) and has the uniformity table. Prints the path to use, or nothing.
sts_report() {
  local rep=$1 marker=$2
  [ -f "$rep" ] && [ "$rep" -nt "$marker" ] &&
    grep -q 'RESULTS FOR THE UNIFORMITY OF P-VALUES' "$rep" && grep -q 'PROPORTION' "$rep" &&
    echo "$rep"
}
