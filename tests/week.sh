#!/usr/bin/env bash
# Chaos Quartz: the week-long output test plan, run at the lowest priority.
#  1) capture 64 MiB of conditioned output (about 8-10 h at 80% of 2.3 kB/s), then run the quick
#     suites on it (ent, FIPS 140-2, STS, Rabbit, Alphabit, PractRand 64 MB)
#  2) keep capturing into the same file to 1 GiB (about a week), then run again: that adds
#     SmallCrush and PractRand 1 GB
# Start detached:  setsid nohup ~/Documents/tessa-bot/chaos-quartz/tests/week.sh > ~/quartz-week.log 2>&1 < /dev/null &
# Stop any time:   pkill -f chaos-quartz/tests/week.sh; pkill -f chaos-quartz/tests/capture.py
#                  (capture.py resumes where the file ends when started again)
here=$(cd "$(dirname "$0")" && pwd)
cap=${1:-$HOME/quartz-capture.bin}
echo "$(date -u +%FT%TZ) week.sh: 64 MiB stage, file $cap"
"$here/run-all.sh" --capture 67108864 "$cap"
echo "$(date -u +%FT%TZ) week.sh: 1 GiB stage"
"$here/run-all.sh" --capture 1073741824 "$cap"
echo "$(date -u +%FT%TZ) week.sh: done"
