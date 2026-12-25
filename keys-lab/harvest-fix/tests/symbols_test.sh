#!/usr/bin/env bash
# symbols_test.sh BINARY: restart and dump sidecars must give the width the samples really have
# (cam keeps 4 bits of luma change, alc892/rear 4 low audio bits, the rest 8): the same rule the
# health tests use. The old binary had no such rule for restart files (cam was written as 8).
B=$1; want="alc892 4|rear 4|cam 4|mic-usb 8|mic-cam 8|tpm 8|jitter 8"
out=$("$B" symbols 2>&1) || { echo "FAIL: no 'symbols' command (restart sidecars use their own rule)"; exit 1; }
f=0; IFS='|'; for w in $want; do grep -qx "$w" <<< "$out" && echo "  ok   $w" || { echo "  FAIL $w (got: $(grep "^${w% *} " <<< "$out"))"; f=1; }; done
[ $f = 0 ] && echo "ALL PASSED" || echo FAILED; exit $f
