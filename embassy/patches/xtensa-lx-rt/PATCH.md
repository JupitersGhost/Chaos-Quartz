# Local patch of xtensa-lx-rt 0.23.0

Upstream: https://github.com/esp-rs/esp-hal (crate `xtensa-lx-rt`), licensed MIT OR Apache-2.0.
This is the crates.io 0.23.0 source with two changes in `src/lib.rs`, used by
`embassy/csi-sensor` through `[patch.crates-io]`. Without them the ESP32 hung after the bootloader
("Loaded app from partition", then nothing).

1. **Reset in one asm block.** Upstream builds `Reset` from three `global_asm!` blocks and relies on
   rustc emitting them back to back. The esp toolchain (rustc 1.100 nightly) emitted the last block,
   which sets VECBASE and calls `__post_init` and `main`, *before* `Reset`, so `Reset` ran into
   `__naked_user_exception`. The tail now sits inside the `Reset` block (CCOMPARE0-2 for the ESP32).
2. **FPU on at reset.** esp-hal's default `float-save-restore` saves FPU registers in every
   interrupt. The ESP-IDF v6.1 bootloader shipped with espflash 4.7 starts the app with
   CPENABLE = 0, so the first interrupt took a "coprocessor 0 disabled" fault inside the handler
   (a double exception). `Reset` now writes CPENABLE = 1.

Both were found by running the image in Espressif's QEMU (`qemu-system-xtensa -machine esp32`)
and stepping it with gdb.
