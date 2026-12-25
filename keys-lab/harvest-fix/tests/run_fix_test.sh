#!/usr/bin/env bash
# run_fix_test.sh BINARY: the sandbox harvester (mediaTest build, P4 on /dev/shm/cqfix-pty, Wi-Fi
# port 47999) in a /dev/shm folder, beside the live one and touching nothing of it.
#  1. repeats: a fake P4 sends 20 unique blocks and 10 repeats -> 20 counted, 10 dropped
#  2. log writes fail (data/ is a file, not a folder): the P4 port must not look lost
#  3. a full disk for status.json (RLIMIT_FSIZE): the daemon keeps serving, logs it once, and
#     logs again when writing works (limit raised with prlimit)
#  4. five silent local clients: a normal request behind them is answered in under 2 s
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
BIN=$(realpath "$1"); W=$(mktemp -d /dev/shm/cqfix-XXXX); PTY=/dev/shm/cqfix-pty
fails=0; ck() { if eval "$2"; then echo "  ok   $1"; else echo "  FAIL $1"; fails=$((fails+1)); fi; }
cleanup() { [ -n "${DP:-}" ] && kill $DP 2>/dev/null; [ -n "${FP:-}" ] && kill $FP 2>/dev/null; rm -f "$PTY"; rm -rf "${W:?}"; }
trap cleanup EXIT
cp $HOME/Documents/tessa-bot/tessa-harvest/claims.json "$W/"
cd "$W"; : > data                       # 2: a file where the P4 data folder should be
python3 -I "$here/fake_p4_pty.py" "$PTY" 20 10 & FP=$!
sleep 0.5
# a full disk gives ENOSPC, not a signal: ignore SIGXFSZ so a write over the limit just fails
# (EFBIG), and log through a pipe so the limit doesn't apply to the log itself
python3 -I -c 'import os, signal, sys; signal.signal(signal.SIGXFSZ, signal.SIG_IGN); os.execv(sys.argv[1], sys.argv[1:])' \
  "$(command -v prlimit)" --fsize=200:unlimited -- "$BIN" daemon claims.json status.json harvest.sock > >(cat > daemon.log) 2>&1 & DP=$!
sleep 5
J() { python3 -I -c "import json,sys; d=json.load(open('status.json')); p=[s for s in d['sources'] if s['name']=='p4'][0]; print($1)" 2>/dev/null; }
echo "3. status.json under a 200-byte file-size limit"
ck "daemon still running" 'kill -0 $DP 2>/dev/null'
ck "it said once that it can't write status.json" '[ "$(grep -c "can.t write status.json" daemon.log)" = 1 ]'
ck "no status.json yet (writes fail)" '[ ! -s status.json ]'
prlimit --pid $DP --fsize=unlimited
for i in $(seq 30); do [ -s status.json ] && break; sleep 0.5; done   # next status write (every few s)
ck "it says status.json is written again" 'grep -q "status.json written again" daemon.log'
ck "status.json is whole JSON now" 'python3 -I -c "import json; json.load(open(\"status.json\"))"'
echo "1. repeated blocks"
ck "20 blocks counted"        '[ "$(J "p[\"board_ok_blocks\"]")" = 20 ]'
ck "10 repeats dropped"       '[ "$(J "p[\"repeated_blocks_dropped\"]")" = 10 ]'
echo "2. P4 log writes failing"
ck "p4 port kept (no errors, not offline)" '[ "$(J "p[\"errors\"]")" = 0 ] && [ "$(J "p.get(\"status\")")" != offline ]'
ck "said so once"             '[ "$(grep -c "p4 log line not saved" daemon.log)" = 1 ]'
echo "4. silent local clients"
python3 -I - <<'PY'
import socket, time, json
sil = []
for _ in range(5):
    s = socket.socket(socket.AF_UNIX); s.connect("harvest.sock"); sil.append(s)
t0 = time.monotonic()
c = socket.socket(socket.AF_UNIX); c.settimeout(15); c.connect("harvest.sock"); c.sendall(b"0\n")
try:
    while c.recv(4096): pass
except OSError: pass
open("latency", "w").write("%.2f" % (time.monotonic() - t0))
PY
ck "normal request answered in $(cat latency) s (< 2)" 'python3 -c "import sys; sys.exit(0 if float(open(\"latency\").read()) < 2 else 1)"'
ck "daemon still running at the end" 'kill -0 $DP 2>/dev/null'
[ $fails -eq 0 ] && echo "ALL PASSED" || { echo "FAILED ($fails)"; echo "--- daemon.log:"; tail -15 daemon.log; echo "--- p4 row:"; J "{k: v for k, v in p.items() if k not in (\"note\", \"claim_from\")}"; ls -la; }
exit $fails
