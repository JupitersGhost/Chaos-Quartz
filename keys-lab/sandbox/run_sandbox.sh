#!/usr/bin/env bash
# Keys lab: the experimental harvester (mediaTest sandbox build of harvest-pool) next to the live
# one, without touching it. Its own network namespace (unshare -rn: loopback only, so it can't
# see the ChaosWatcher or the live link's port), its own work folder in /dev/shm with throwaway
# test keys, a pseudo-terminal instead of /dev/ttyACM0, and a fake CWL1 board built from the
# board's own code. Nothing here reads the live keys folder, harvest.sock or any device.
#   run_sandbox.sh        prints ok/FAIL lines and the pool_input metadata; exit 1 on a FAIL
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
HP=${CQ_SB_HP:-$here/../harvest-pool/harvest-pool-sandbox}   # CQ_SB_HP=another sandbox build
FB=$here/fake_cwl1_board
if [[ ${CQ_SB_NS:-} != 1 ]]; then exec env CQ_SB_NS=1 unshare -rn bash "$0" "$@"; fi
ip link set lo up
W=/dev/shm/cqlab-sb-$$
mkdir -m 700 "$W" "$W/keys"
cp "${CQ_SB_CLAIMS:-$HOME/Documents/tessa-bot/tessa-harvest/claims.json}" "$W/claims.json"   # CQ_SB_CLAIMS=file to test other claims
cd "$W"
fails=0
waitj() {  # waitj N: wait (max 30 s) for status.json to show N ok handshakes; sets j
  for _ in $(seq 60); do j=$(pinfo); [[ $j == *"\"handshakes_ok\": $1,"* ]] && return 0; sleep 0.5; done; return 1; }
ck() { if eval "$2"; then echo "  ok   $1"; else echo "  FAIL $1"; fails=$((fails+1)); fi; }
pinfo() { python3 -I -c '
import json,sys
d=json.load(open("status.json"))
for s in d["sources"]:
    pq=s.get("pq")
    if pq: print(json.dumps({"handshakes_ok":pq["handshakes_ok"],"handshakes_failed":pq["handshakes_failed"],**pq["pool_input"]}))' 2>/dev/null | tail -1; }

# a pty standing in for the P4's USB port (nothing on the other end)
python3 -I -c '
import os, pty, sys, time
m, s = pty.openpty()
os.symlink(os.ttyname(s), "/dev/shm/cqlab-pty")
open(sys.argv[1], "w").write(str(os.getpid()))
time.sleep(600)' "$W/pty.pid" &
sleep 0.5
# a fake pool socket (random bytes), for the "pool" path
python3 -I -c '
import os, socket, sys, threading
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(8)
def h(c):
    try: n = int(c.recv(32).split()[0]); c.sendall(os.urandom(min(n, 65536)))
    finally: c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()' "$W/fakepool.sock" &
FP=$!

"$FB" tessa-id keys >/dev/null && "$FB" init keys >/dev/null
start() { CQ_POOL_SOCK="$1" CQ_POOL_HEALTHY="$2" "$HP" daemon claims.json status.json harvest.sock > daemon.log 2>&1 & HPID=$!; sleep 3; }
stop() { kill -TERM $HPID 2>/dev/null; wait $HPID 2>/dev/null; }

echo "1. pool path: fake pool socket, health forced on (sandbox build only)"
start "$W/fakepool.sock" 1
"$FB" run keys 2 | sed 's/^/     /'
waitj 2; echo "     status: $j"
ck "2 handshakes, both with pool input" '[[ $j == *"\"handshakes_ok\": 2"* && $j == *"\"handshakes_with_pool\": 2"* && $j == *"\"last\": \"pool\""* ]]'
ck "status claim_h of every source = the claims file" 'python3 -I -c "
import json,sys
c=json.load(open(\"claims.json\"))[\"sources\"]; d=json.load(open(\"status.json\"))[\"sources\"]
bad=[s[\"name\"] for s in d if s[\"name\"] in c and abs(s[\"claim_h\"]-c[s[\"name\"]][\"h\"])>1e-9]
print(\"     cam claim_h in status:\", [s[\"claim_h\"] for s in d if s[\"name\"]==\"cam\"])
sys.exit(1 if bad else 0)"'
stop

echo "2. the sandbox's own harvest.sock (no sources running: nothing to give)"
start "" 1
"$FB" run keys 1 | sed 's/^/     /'
waitj 1; echo "     status: $j"
ck "handshake ok, recorded as a fallback" '[[ $j == *"\"handshakes_ok\": 1"* && $j == *"\"handshakes_without\": 1"* && $j == *"fallback"* ]]'
stop

echo "3. health flag off (as with no healthy credited source)"
start "$W/fakepool.sock" 0
"$FB" run keys 1 | sed 's/^/     /'
waitj 1; echo "     status: $j"
ck "handshake ok, fallback: unhealthy" '[[ $j == *"\"handshakes_ok\": 1"* && $j == *"fallback: unhealthy"* ]]'
stop

echo "4. off switch (pool-keys.off)"
touch pool-keys.off
start "$W/fakepool.sock" 1
"$FB" run keys 1 | sed 's/^/     /'
waitj 1; echo "     status: $j"
ck "handshake ok, pool input off" '[[ $j == *"\"handshakes_ok\": 1"* && $j == *"\"last\": \"off (pool-keys.off)\""* ]]'
stop
rm -f pool-keys.off

echo "5. pool socket stops answering mid-run"
start "$W/fakepool.sock" 1
"$FB" run keys 1 >/dev/null
kill $FP; sleep 0.3
"$FB" run keys 1 | sed 's/^/     /'
waitj 2; echo "     status: $j"
ck "second handshake still ok, recorded as fallback: socket" '[[ $j == *"\"handshakes_ok\": 2"* && $j == *"fallback: socket"* ]]'
stop

kill "$(cat "$W/pty.pid")" 2>/dev/null
rm -f /dev/shm/cqlab-pty
cd /
rm -rf "${W:?}"      # throwaway test keys and sockets made by this script only
echo "$([[ $fails == 0 ]] && echo ALL PASSED || echo FAILED) ($fails failures)"
exit $((fails > 0))
