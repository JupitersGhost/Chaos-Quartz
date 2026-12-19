#!/usr/bin/env bash
# One look at the Rattle overnight build: stage, elapsed, RAM, CPU temp, load, last log line.
here=$(cd "$(dirname "$0")" && pwd)
log=$here/bootstrap.log; st=$here/status.txt
stage=$(grep -o '^Stage [0-9]' "$log" 2>/dev/null | tail -1)
start=$(head -1 "$st" 2>/dev/null | cut -c1-19)
el=""; [ -n "$start" ] && el=$(( ($(date +%s) - $(date -d "$start" +%s)) / 60 ))
n=${stage#Stage }; [ -z "$n" ] && n=-
echo "Rattle: ${stage:-not started} of Stage 5 (stage $n/5)${el:+, ${el} min in}"
echo "RAM free: $(awk '/MemAvailable/{printf "%.1f GiB", $2/1048576}' /proc/meminfo)   CPU: $(sensors 2>/dev/null | awk '/Package id 0/{print $4}')   load: $(cut -d' ' -f1-3 /proc/loadavg)"
grep -E 'PAUSED|resumed|STOPPED|DONE|ended' "$st" 2>/dev/null | tail -1
echo "log: $(tail -1 "$log" 2>/dev/null | cut -c1-110)"
