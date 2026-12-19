#!/usr/bin/env bash
# Chaos Quartz / Embassy toolchain, user-space only. Low priority.
set -euo pipefail
cd "$(dirname "$0")"
export CARGO_BUILD_JOBS=4
t0=$(date +%s)
for c in espup espflash esp-generate; do
  echo "== cargo install $c"; nice -n 19 ionice -c3 cargo install --locked "$c"
done
echo "== espup install (Xtensa Rust for the original ESP32)"
nice -n 19 ionice -c3 espup install --targets esp32 --export-file "$PWD/export-esp.sh"
echo "== template build (esp32, embassy, no flashing)"
. "$PWD/export-esp.sh"
rm -rf quartz-blinky
esp-generate --headless -s -o esp32 -o embassy -o unstable-hal -o alloc -o wifi -o log -o esp-backtrace quartz-blinky
cd quartz-blinky && nice -n 19 cargo build --release
echo "== done in $(( $(date +%s) - t0 )) s"
