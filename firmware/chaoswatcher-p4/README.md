# ChaosWatcher P4 firmware (C, ESP-IDF)

This is the firmware that runs today on the Chaos Quartz watcher board: an **ESP32-P4** with an
**ESP32-C6** as its Wi-Fi 6 coprocessor (esp_hosted over SDIO). It is plain C on ESP-IDF 5.x.
A Rust/Embassy port of the P4 is not possible yet, so this stays C; the smaller ESP32 CSI sensor
is the board being moved to Embassy (see `embassy/csi-sensor/`).

## What it does

- **Entropy sources.** Raw camera sensor LSBs (photon shot noise), the ES8311 microphone noise
  floor, floating ADC pins, temperature sensor jitter and timing jitter. Each source has its own
  health tests before anything is credited.
- **Conditioning.** SHA3-512 over pooled samples, with SP 800-90B style estimators and online
  RCT/APT health tests on the board (`components/mixers`).
- **Framing.** Records go out as CHVS frames (`components/entropy`) to the Nim harvester on the
  host, over the USB serial cable or TCP.
- **CWL1 link.** Over the cable, frames can be sealed with CWL1: X25519 + ML-KEM-1024 key
  exchange, ML-DSA-87 signatures and AES-256-GCM (`components/cwlink`). The post-quantum code is
  vendored from [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
  [mldsa-native](https://github.com/pq-code-package/mldsa-native); versions in
  `components/cwlink/pq/VERSIONS`, licenses next to each.
- **Watcher side.** Camera (with firmware auto-exposure locked to whole mains-light periods),
  mic listen mode, motion detection, an optional CSI "illuminator" (steady UDP packets for the
  CSI sensor), and a small dashboard with JSON/MJPEG/WebSocket APIs (`components/web`).

Camera frames and audio never leave the board over plain LAN. The host-side tools in
`tools/cwserial` read the serial protocol; `tools/cwlink_test` tests CWL1 against OpenSSL on a PC.

## Build

```sh
cp main/secrets.h.example main/secrets.h   # then fill in your Wi-Fi, or use menuconfig
idf.py set-target esp32p4
./build.sh                                  # needs ESP-IDF in ~/esp/esp-idf or $IDF_PATH
```

`build.sh` only builds, it never flashes. Flash with `idf.py flash` when you are ready.
Pinned component versions are in `dependencies.lock`; `sdkconfig.defaults` holds the settings
that differ from ESP-IDF's defaults.

## Not included

Wi-Fi credentials (`main/secrets.h`), the full `sdkconfig`, build output, downloaded
`managed_components/`, and the CWL1 key pair used by the test tool. Make your own keys for testing.
