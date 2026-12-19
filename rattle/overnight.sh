#!/usr/bin/env bash
# Chaos Quartz: build the Rattle compiler overnight without starving Tessa.
#  - lowest CPU and disk priority (nice 19, ionice idle), at most 4 parallel jobs
#    (a fake `nproc` says 4; stage 1 runs JOBS=3, each takes up to 4 GiB)
#  - watchdog: if available memory drops under 4 GiB it PAUSES the build (SIGSTOP),
#    resumes over 7 GiB, and stops the build for good after 90 minutes paused.
#    It only ever signals the build, never a service.
#  - status for the morning: status.txt beside this script; full log: bootstrap.log
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=$HOME/src/rattle/rattle
status=$here/status.txt
log=$here/bootstrap.log
shim=$here/.shim
mkdir -p "$shim"
printf '#!/bin/sh\necho 4\n' > "$shim/nproc"; chmod +x "$shim/nproc"
say() { echo "$(date '+%F %T') $*" | tee -a "$status"; }

# adopt a build that is already running (e.g. the watchdog was restarted), else start one
pid=$(pgrep -u "$USER" -f '^/bin/bash ./bootstrap.sh' | while read -r p; do [ "$(readlink /proc/$p/cwd)" = "$src" ] && echo "$p"; done | head -1)
if [ -n "$pid" ]; then
  pgid=$(ps -o pgid= "$pid" | tr -d ' ')
  say "watchdog re-attached to the running build, pid $pid, process group $pgid ($(awk '/MemAvailable/{printf "%.1f GiB free", $2/1048576}' /proc/meminfo))"
  adopted=1
else
  : > "$status"
  say "start: rattle $(git -C "$src/.." rev-parse --short HEAD), $(awk '/MemAvailable/{printf "%.1f GiB free", $2/1048576}' /proc/meminfo)"
  cd "$src"
  PATH=$shim:$HOME/.local/bin:$HOME/.cargo/bin:$PATH JOBS=3 CARGO_BUILD_JOBS=4 \
    setsid nice -n 19 ionice -c3 ./bootstrap.sh < /dev/null > "$log" 2>&1 &
  pid=$!
  pgid=$(ps -o pgid= "$pid" | tr -d ' ')
  say "bootstrap running, pid $pid, process group $pgid"
  adopted=0
fi

paused=0; paused_since=0; last_stage=""
while kill -0 "$pid" 2>/dev/null; do
  sleep 30
  avail=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)   # MiB
  stage=$(grep -o '^Stage [0-9]' "$log" | tail -1)
  [ "$stage" != "$last_stage" ] && { say "${stage:-Stage 0} ($((avail/1024)) GiB free)"; last_stage=$stage; }
  if [ $paused -eq 0 ] && [ "$avail" -lt 4096 ]; then
    kill -STOP -- "-$pgid" && paused=1 && paused_since=$(date +%s) && say "PAUSED: only ${avail} MiB free"
  elif [ $paused -eq 1 ] && [ "$avail" -gt 7168 ]; then
    kill -CONT -- "-$pgid" && paused=0 && say "resumed: ${avail} MiB free"
  elif [ $paused -eq 1 ] && [ $(( $(date +%s) - paused_since )) -gt 5400 ]; then
    say "STOPPED: memory stayed tight for 90 minutes; the build is cancelled, services untouched"
    kill -CONT -- "-$pgid"; kill -TERM -- "-$pgid"; sleep 10; kill -KILL -- "-$pgid" 2>/dev/null
    break
  fi
done
if [ "$adopted" = 1 ]; then   # not our child: judge by the log's last line
  rc=1; grep -q 'Stages 4 and 5 are equal' "$log" && rc=0
else
  wait "$pid" 2>/dev/null; rc=$?
fi
if [ -x "$src/build/rattle" ] && [ $rc -eq 0 ]; then
  say "DONE: $src/build/rattle ($(du -h "$src/build/rattle" | cut -f1)), exit $rc"
else
  say "ended with exit $rc; last lines:"; tail -15 "$log" >> "$status"
fi
