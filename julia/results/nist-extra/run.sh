#!/usr/bin/env bash
# ea_non_iid on the 12 dumps that had Julia results but no NIST run. Low priority, one at a time.
# Output: one ea-<name>.txt per dump here. Nothing in tessa-harvest is written.
set -uo pipefail
O=$(cd "$(dirname "$0")" && pwd)
D=$HOME/Documents/tessa-bot/tessa-harvest
EV=$D/reports/overnight-20261224/events.log
echo "$(date -u +%FT%TZ) ea_non_iid on 12 dumps start (nice 19)" >> "$EV"
while read -r f b; do
  n=$(basename "$f" .bin)
  s=$(date +%s)
  (cd "$D" && nice -n 19 ea_non_iid -v "$f" "$b") > "$O/ea-$n.txt" 2>&1; rc=$?
  echo "$f bits $b exit $rc $(( $(date +%s) - s )) s $(grep -h 'min(H_original' "$O/ea-$n.txt" | tail -1)" >> "$O/runs.log"
done <<'L'
dumps/jitter-20261216-150711.bin 8
dumps/jitter-20261216-150819.bin 8
dumps/jitter-20261216-153528.bin 8
dumps/jitter-20261216-153531.bin 8
dumps/mic-cam-20261216-060127.bin 8
dumps/restart-alc892-20261216-063131.bin 4
dumps/restart-hdd-20261216-190723.bin 8
dumps/restart-jitter-20261216-150746.bin 8
dumps/restart-jitter-20261216-153554.bin 8
dumps/restart-mic-cam-20261216-061506.bin 8
dumps/restart-mic-usb-20261216-060701.bin 8
dumps/restart-tpm-20261216-063934.bin 8
L
echo "$(date -u +%FT%TZ) ea_non_iid on 12 dumps end" >> "$EV"
