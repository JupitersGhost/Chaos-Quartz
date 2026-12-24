# ChaosWatcher P4 firmware (C, ESP-IDF)

This is the firmware that runs today on the Chaos Quartz watcher board: an **ESP32-P4** with an
**ESP32-C6** as its Wi-Fi 6 coprocessor (esp_hosted over SDIO). It is plain C on ESP-IDF 5.x.
A Rust/Embassy port of the P4 is not possible yet, so this stays C; the two smaller ESP32 CSI
sensor boards already run Rust/Embassy (see `embassy/`).

## What it does

- **Entropy sources.** Raw camera sensor LSBs (photon shot noise), the ES8311 microphone noise
  floor, floating ADC pins, temperature sensor jitter and timing jitter. Each source has its own
  health tests before anything is credited.
- **Conditioning.** SHA3-512 over pooled samples, with SP 800-90B style estimators and online
  RCT/APT health tests on the board (`components/mixers`).
- **Framing.** Records go out as CHVS frames (`components/entropy`) to the Nim harvester on the
  host, over the USB serial cable or TCP over Wi-Fi.
- **CWL1 link.** Over Wi-Fi, once the board is paired with the host, CHVS frames are sealed
  with CWL1: X25519 + ML-KEM-1024 key exchange, ML-DSA-87 signatures and AES-256-GCM
  (`components/cwlink`). Before pairing, Wi-Fi frames are plaintext and the host only stirs
  them in at zero credit; after pairing it refuses plaintext. Over the USB cable, frames go as
  plain CHVS records. The post-quantum code is
  vendored from [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
  [mldsa-native](https://github.com/pq-code-package/mldsa-native); versions in
  `components/cwlink/pq/VERSIONS`, licenses next to each.
- **Watcher side.** Camera (with firmware auto-exposure locked to whole mains-light periods),
  mic listen mode, motion detection, an optional CSI "illuminator" (steady UDP packets for the
  CSI sensor), and a small dashboard with JSON/MJPEG/WebSocket APIs (`components/web`).

Entropy sent to the host goes over the USB cable or the CWL1-encrypted Wi-Fi link. The board
also serves its own local web page (dashboard, camera, mic) on the LAN. The host-side tools in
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
