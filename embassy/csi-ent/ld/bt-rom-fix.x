/* v6 (2026-12-24): three classic-BT ROM callbacks that libbtdm_app.a (esp-wifi-sys-esp32 0.3.0)
   references but esp-rom-sys 0.1.5's esp32.rom.ld doesn't list. Addresses copied verbatim from
   Espressif's ROM map as shipped in esp-rom-sys 0.1.6, ld/esp32/rom/esp32.rom.ld lines 678, 781,
   788. They are only reached by classic-BT inquiry/page code, which this firmware never starts
   (BLE passive scan only); the linker needs them to resolve the library. */
PROVIDE ( ld_pscan_evt_start_cbk = 0x4003e924 );
PROVIDE ( ld_iscan_evt_start_cbk = 0x4003b58c );
PROVIDE ( ld_page_evt_start_cbk = 0x4003cf40 );
