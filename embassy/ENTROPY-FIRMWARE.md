# ESP32 entropy firmware (Rust + Embassy)

Two small ESP32 boards sense Wi-Fi channel state (CSI) for the movement service. Since
December 2026 they are also entropy sources, built the same way as the ChaosWatcher P4: raw
samples, SP 800-90B health tests on the board, SHA3-512 conditioning on the board, CHVS frames
to the host, and a second round of health tests and SHA3-512 mixing in the host's pool.

**Lane: experimental.** Both boards are stir-only rows in the harvester (`esp32`,
`esp32-s3`): their blocks are mixed in at **zero credit** until every source on each board has
been assessed with NIST's `ea_non_iid` and restart tests. They can only add to the pool.

| Board | Chip | Link to the host |
|---|---|---|
| sensor 1 | ESP32-D0WD-V3 (Xtensa LX6, 2 cores) | CP2102 UART, 921600 baud |
| sensor 2 | ESP32-S3 (Xtensa LX7, 2 cores, 8 MB PSRAM) | native USB Serial/JTAG |

## Folders

| Folder | What it is |
|---|---|
| `cq-ent/` | Shared `no_std` library: RCT/APT with SP 800-90B cutoffs, SHA3-512 (FIPS 202 KAT), CHVS/CHRW records byte-compatible with `nim/chvs.nim`, the radio guard, the passive BLE advert parser. Host tests: `cargo test` here. |
| `csi-ent-common/` | The entropy task and the BLE scan task, shared by both boards. |
| `csi-ent/` | Firmware for the original ESP32 (CSI sensor + entropy). |
| `csi-ent-s3/` | Firmware for the ESP32-S3 (CSI sensor + entropy). |
| `csi-sensor/`, `csi-sensor-s3/` | The earlier CSI-only firmware for each board. |
| `patches/xtensa-lx-rt/` | A small startup fix needed on the current esp toolchain. |

## Versions

- **v5:** five sources: hardware RNG, clock jitter, CSI low bits, CSI timing, ADC1 noise.
- **v6:** ten sources. It adds Wi-Fi RSSI/noise changes (`rf-wifi`), cycle-count timing at the
  CSI and BLE callbacks (`timing`), passive BLE advert timing and RSSI (`rf-bt`), the S3's
  temperature sensor (`thermal`, change only) and the original ESP32's touch pad (`touch`).
- **v7 (this source, running on both boards):** v6 plus a hold for the host's off/on restart
  test, an ADC noise probe, `rf-wifi` only on change, and slow-source and BLE diagnostics in
  each block's metadata. Every source is at zero credit on the host.
- Not contributing yet on v7: the S3's temperature reading stalls, and the original ESP32's
  ADC, touch and BLE sources add no samples. Fixes are drafted for v8 (not flashed).

## Rules the firmware keeps

- **Movement first.** CSI capture and its frames come first. A radio guard measures CSI packets
  from the P4 for 20 s with the extra sources off, then 20 s with them on. If the rate drops by
  more than 10%, it steps BLE scanning down (100, 50, 25, then 0 ms per 4 s) and then turns
  the analog sources off. It rechecks every 10 minutes. Its level is in each block's metadata.
- **BLE is passive.** The board only listens for advertisements. Each device address is turned
  into a salted 16-bit tag on the board; addresses never leave the board and are never logged.
- **Listen-only Wi-Fi.** Only frames from two known transmitters are used. No payloads, SSIDs or
  other addresses leave the board.
- **Off until asked.** Entropy sampling starts only on `ENT ON` from the host.
- **Health tests per source.** A source that fails RCT or APT is left out of the block and the
  failure is reported in the metadata. Three strikes turn it off until the next boot.
- **About one block a second** at most, 64 bytes each, so the serial link keeps its room for CSI.
- **Raw dumps only on request** (`RAW <source> <n>`), one source at a time, for the assessment.
  They go to disk on the host and never into a pool.

## Health-test cutoffs

APT window 512, false-alarm rate 2^-20, checked against an exact binomial in the tests:
H = 1 gives a cutoff of 311, H = 2 gives 177, H = 4 gives 62. Until a source is assessed it uses
a provisional H for its cutoffs, never for credit.

## Open items

- Finish the SP 800-90B assessment of every source per board (1,000,000 samples plus 1000
  restarts). Done so far, 1,000,000 samples each, min(H) per sample: original ESP32 hardware
  RNG 7.32 and clock jitter 1.65; ESP32-S3 hardware RNG 7.33, ADC 1.50 and clock jitter 1.91.
  CSI bits are being collected. No restart tests yet, so no credit.
- Check the CSI rows of the two boards against each other: both hear the same transmitters.
- v8: the stalled and silent sources above, and a soak for reboots, heap and stack.
- esp-hal 1.3 and esp-radio 1.0.0-rc.0 are out; the move is planned, not done.
