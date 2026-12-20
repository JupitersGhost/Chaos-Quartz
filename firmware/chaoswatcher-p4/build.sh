#!/usr/bin/env bash
# Build ChaosWatcher on Tessa (Linux twin of build.ps1). Builds only: it
# never flashes. Output goes to build/ and a copy of the flashable files to
# ../cw-builds/<label>/ when a label is given.
#
#   ./build.sh            build
#   ./build.sh camctl     build and save the images to ../cw-builds/camctl/
#
# IDF_COMPONENT_CHECK_NEW_VERSION=0: with it on, the component manager looks
# at esp_hosted 3.x (newer than the locked 2.12.8), trips on that version's
# USB Kconfig options and stops with "Missing required kconfig option".
# Turning the check off changes nothing else; the lock file still decides.
set -euo pipefail
cd "$(dirname "$0")"
IDF="${IDF_PATH:-$HOME/esp/esp-idf}"
# shellcheck disable=SC1091
. "$IDF/export.sh" >/dev/null
export IDF_COMPONENT_CHECK_NEW_VERSION=0
idf.py build
if [ "${1:-}" != "" ]; then
  out="../cw-builds/$1"
  mkdir -p "$out"
  cp build/chaoswatcher.bin build/bootloader/bootloader.bin \
     build/partition_table/partition-table.bin build/ota_data_initial.bin \
     build/flash_args "$out/"
  (cd "$out" && md5sum ./*.bin > md5sums.txt && cat md5sums.txt)
fi
