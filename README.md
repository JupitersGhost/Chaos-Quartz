# Chaos Quartz

![Chaos Quartz](docs/images/hero.jpg)

Entropy harvester utilizing machine + environment with NIST 800-90B tests. Built with Nim,
Rattle, Julia, Rust/Embassy (the ESP32 CSI sensor) and C/ESP-IDF (the ESP32-P4 board) on x86_64
and embedded hardware (ESP32-P4 RISC-V, ESP32 Xtensa).

## Why

Every key, nonce and session token starts as random bits, and most computers get them from a
source you can't look inside. Chaos Quartz is a home lab built to answer a plain question
honestly: **how much real randomness can one ordinary PC and a few cheap boards collect from
the physical world, and how do you prove it?**

So the goal isn't just "make random bytes". It is to:

- **Collect** noise from physical processes: microphones, a webcam, analog inputs, CPU timing
  jitter, a spinning hard disk, a TPM, GPU shader-clock races, ESP32 sensor boards, Wi-Fi radio
  channel measurements.
- **Measure** each source the way NIST SP 800-90B says to, and give it credit only for the
  min-entropy it has earned in testing, with a margin.
- **Watch** every source live with the standard health tests, so a broken or unplugged
  source stops counting within seconds instead of quietly pouring predictable data in.
- **Check the checker**: the health tests are re-implemented in a second language and formally
  proved in a third, and all of them must agree on the same raw samples.
- **Test the output** with every standard battery that's freely available, not only the
  ones that are easy to pass.

It is also a learning project and a showcase: one person's lab, written in four languages,
each picked for the job it does best. The next step is to offer the pool as a small entropy
service, protected with post-quantum cryptography (ML-KEM-1024, ML-DSA-87, SLH-DSA).

## What it does

```
 physical sources ──▶ per-source sampler ──▶ online health tests (RCT, APT) ──▶ credit
   (mic, cam, ADC,        (raw samples,          a failing source is benched     │
    TPM, disk, jitter,     never leave           for 60 s and earns nothing      ▼
    GPU, ESP32 boards)     the machine)                                  round-robin pool
                                                                        (4096 samples/block)
 stir-only sources ─────────────────────────────────────────────────────────┤
   (sys, RDRAND, RDSEED, experimental lane: no credit, can only add)        ▼
                                                    SHA3-512 conditioning, only when the
                                                    block holds ≥ 1024 credited bits
                                                                             │
                                                                             ▼
                                                    64-byte full-entropy output blocks
                                                    (SP 800-90B 3.1.5.1.2: 2x oversampled)
```

1. **Sampling.** Each source has its own thread and keeps only the bits that testing showed
   to be noisy (for example the low byte of a USB microphone, or bits 4-11 of a disk's seek
   latency in nanoseconds).
2. **Health tests.** Every sample goes through the SP 800-90B Repetition Count Test and
   Adaptive Proportion Test, with cutoffs from the source's claimed min-entropy at a false
   alarm rate of 2^-30. A source that fails sits out for 60 seconds.
3. **Credit.** A sample is credited at the smaller of its assessed claim and the 99% lower
   confidence bound of its last 8192 samples, and only while the source is warm and healthy.
4. **Pool and conditioning.** Sources are interleaved into 4096-sample blocks. A block is
   conditioned with SHA3-512 only once it carries at least 1024 credited bits, twice the 512
   bits that come out, so each output block is full entropy by the 90B rule.
5. **Output.** Conditioned bytes are served once each over a local Unix socket, at about
   2.3 kB/s. Nothing raw is served, and no camera frame or audio ever leaves the machine.

### Two lanes

- **Credited (frozen baseline):** sources whose claims passed NIST's `ea_non_iid` and restart
  tests. Their claims, conditioning and tests are frozen once assessed.
- **Experimental lane:** new sources and ideas are stir-only. They mix into the pool but earn
  zero credit, so they can't weaken it. They move over only after the full test suite passes.

## Sources

Claims are min-entropy in bits per sample, from NIST `ea_non_iid` (and restart tests where
noted), rounded down.

| Source | What it samples | Bits used | Claim | Lane |
|---|---|---|---|---|
| `mic-usb` | USB microphone, room noise | low byte | 3.67 | credited |
| `mic-cam` | webcam microphone, left+right average | low byte | 3.50 | credited |
| `alc892` | onboard audio input (Realtek ALC892) | low 4 bits | 3.55 | credited |
| `rear` | onboard rear line-in, checked independent of `alc892` | low 4 bits | 3.49 | credited |
| `cam` | webcam video, frame-to-frame luma change | 4 bits | 0.29 | credited (provisional, dim light) |
| `tpm` | TPM hardware RNG | 8 bits | 6.63 | credited |
| `jitter` | CPU timing jitter around a data-dependent DRAM/L3 walk | TSC delta bits 1-8 | 2.63 | credited |
| `hdd` | spinning WD 500 GB disk: seek latency of random 4 KiB direct reads | ns bits 4-11 | 6.63 | credited |
| `p4` | ChaosWatcher ESP32-P4 board (its own mic, camera, ADC, timing), conditioned on the board, sent over USB or the post-quantum Wi-Fi link | 8 bits | 2.0/byte fixed | credited, conservatively |
| `sys` | `/proc/interrupts` deltas, temperatures, Wi-Fi level changes | | 0 | stir |
| `rdrand`, `rdseed` | the CPU's own RNG instructions | 64-bit | 0 | stir (black box) |
| `gpu-w5500` | GPU race: shader-clock cycles of workgroups contending on atomics, Radeon Pro W5500 | low byte | 0 (tests at about 7.0) | experimental |
| `gpu-rx470` | the same race on an RX 470 (its clock counts in steps of 4, so bits 2-9) | bits 2-9 | 0 (tests at about 7.1) | experimental |
| `csi` | Wi-Fi channel state information from an ESP32 sensor | low 2 bits of I values + timing | 0 | experimental |
| `p4-usbtime` | arrival time jitter of the P4 board's USB records | ns bits 6-13 | 0 | experimental |
| `p4-wifi` | P4 blocks over plain Wi-Fi before pairing | | 0 | stir; refused once paired |

The board link (CWL1) is a hybrid post-quantum channel: X25519 + ML-KEM-1024 key exchange,
ML-DSA-87 signatures and AES-256-GCM, using mlkem-native and mldsa-native in C on the board.
Once a board is paired, plain-text Wi-Fi blocks are refused.

## How it's checked

| Layer | Language | What it shows |
|---|---|---|
| Live health tests | Nim | RCT and APT on every sample, in the harvester itself (`nim/daemon.nim`). |
| Assessment | NIST C++ (`ea_non_iid`) | The reference min-entropy estimate for each source's sample files. |
| Statistical validator | Julia | All ten SP 800-90B non-IID estimators re-implemented and compared with NIST's tool, estimator by estimator, on every sample file, plus IID permutation tests, autocorrelation, spectra and drift. On the latest run, 296 of 296 estimates agree over 37 files. |
| Proved health tests | Rattle | RCT and APT written in Rattle, with the theorem checker proving (verified build, no `--unproved`) that they compute the spec's folds and can't overflow. Replayed on 36 raw dumps, it agrees with the Nim daemon's own code on every count. |
| Output batteries | C, Python, shell | ent, FIPS 140-2, NIST SP 800-22 STS, TestU01 (Rabbit, Alphabit, SmallCrush, Crush, BigCrush), PractRand and Dieharder. |

### Output test results so far

On 64 MiB of conditioned output: ent, FIPS 140-2, TestU01 Rabbit and Alphabit, and PractRand
pass. NIST STS flags 1 of its 188 tests at 95/100 against a 96 minimum, about what chance
gives. The larger batteries need more data than the pool makes in a day, so a capture to
1 GiB is running.

The big batteries also run on an SP 800-90A HMAC_DRBG (SHA-512) seeded and reseeded from the
pool, checked first against NIST's CAVP vectors (240/240). That tests the construction a
service would actually serve, not the sources. TestU01 Crush: pass (1 h). TestU01 BigCrush:
pass (10 h, 1.4 TB of output). Dieharder and PractRand to 1 TB are running.

## What is proved (Rattle), precisely

The Rattle validator is an **experimental cross-validator**. It only reads copies of raw samples;
it never feeds the pool, so nothing it does can change what the harvester credits.

**How it is built.** It is a verified build: `bazel build :quartz_health` runs Rattle's theorem
checker on every goal, with the default `grind_qf` tactic and two hand-written loop invariants
([`rattle/validator/proofs/Invariants.antt`](rattle/validator/proofs/Invariants.antt)). It is **not** built with `rattle build --unproved`
(that build exists only as a quick development binary). Rattle refuses proofs with holes or extra
axioms, so the build passing means every goal below was checked. Built against Rattle commit
`3237c14` (initial release); the compiler bootstrapped on this machine (stages 4 and 5 equal).

<details>
<summary>Build log: the theorem check, and the binary's hash</summary>

The proof check for this crate re-run on 19 Dec 2026 (Rattle's standard library came from Bazel's
cache). Rattle prints no goal list when everything passes: a theorem with a hole or an extra axiom
fails the build.

```
$ bazel build :quartz_health
INFO: Analyzed target //:quartz_health (0 packages loaded, 0 targets configured).
[6 / 10] Checking the theorem of //:quartz_health; 1s linux-sandbox
INFO: Found 1 target...
Target //:quartz_health up-to-date:
  bazel-bin/quartz_health
INFO: Elapsed time: 9.736s, Critical Path: 9.52s
INFO: 4 processes: 1 action cache hit, 1 internal, 3 linux-sandbox.
INFO: Build completed successfully, 4 total actions

$ bazel aquery 'mnemonic(".*", :quartz_health)' --output=summary   (Rattle steps, condensed)
  RattleContracts: 1   RattleTheorem: 1   RattleVerdict: 1   RattleMir: 1   RattleBodies: 1
  RattleInterface: 1   RattleObject: 4    RattleTestList: 1  RattlePublish: 1

$ sha256sum bazel-bin/quartz_health
d89b730b5cbe5cdc0c327a624dec05aeaf8bc6beb6afaabb4ec0cdcebf8bfcb7  bazel-bin/quartz_health
```

The same hash is in [`rattle/proof.json`](rattle/proof.json) and in `binary_sha256` of
[`rattle/replay.json`](rattle/replay.json), so the replay ran this exact binary. An excerpt of
`replay.json`:

```json
{"binary": "quartz-health-proved",
 "binary_sha256": "d89b730b5cbe5cdc0c327a624dec05aeaf8bc6beb6afaabb4ec0cdcebf8bfcb7",
 "compared": "rattle binary, daemon.nim feedHealth (compiled verbatim), python re-implementation",
 "agree": 36, "differ": 0,
 "files": [{"file": "data/p4-camera-restart-FAILED-blankframes.bin", "bits": 8, "h": 6.0,
            "rct_cut": 6, "apt_cut": 31, "rct_fails": 57900, "apt_fails": 562,
            "rattle_eq_nim": true, "rattle_eq_python": true, "cuts_eq_score_nim": true, "agree": true}, ...]}
```
</details>

**What the checker proved** (contracts in [`rattle/validator/src/`](rattle/validator/src)
([`rct.rt`](rattle/validator/src/rct.rt), [`apt.rt`](rattle/validator/src/apt.rt),
[`main.rt`](rattle/validator/src/main.rt)), spec in
[`rattle/validator/specs/Lib.antt`](rattle/validator/specs/Lib.antt)):

- `rct_block` returns exactly the Repetition Count Test fold defined in the spec, and none of its
  arithmetic can overflow.
- `apt_block` returns exactly the Adaptive Proportion Test fold defined in the spec, and none of its
  arithmetic can overflow.
- `main` never overflows and always meets those two functions' preconditions. (It prints, so it is
  `#[unconfined]` and, by Rattle's rules, can't carry an `ensures` of its own.)
- And, from Rattle itself: the executable has no undefined behaviour for any input.

**What is not proved yet** (written as `TODO(proof)` comments, not as contracts):

- that RCT fails if and only if a run of at least `cut` equal samples exists;
- that the APT failure count equals the number of failing windows.

So the proof ties the code to the spec's fold functions; that those folds match the plain-English
SP 800-90B wording is still checked by testing, not proof.

**Two changes made for the proof**, both behaviour-preserving on real data: the APT hit counter
stops at the window size (from a fresh start it can never reach it), and `main` checks the block
functions' preconditions at run time instead of carrying them as loop invariants.

**What is trusted.** As Rattle's threat model (`docs/THREAT_MODEL.md` in the Rattle repository)
lays out: its AnTT kernel, front end, definitions, x86/Linux machine model and driver, plus the
contracts and spec written here, which a reader should review. The cutoffs come in as numbers
(Julia computes the binomial quantile); the proof covers the counting given those numbers.

**Testing on top.** [`rattle/replay.py`](rattle/replay.py) replays every raw dump through three
implementations and compares every per-block line:

- the proved Rattle binary;
- the harvester's own Nim code: [`rattle/nimreplay/nim_health.nim`](rattle/nimreplay/nim_health.nim)
  reads [`nim/daemon.nim`](nim/daemon.nim) at compile time and compiles its `feedHealth` (and the
  state and constants it uses) verbatim, with the cutoffs from [`nim/score.nim`](nim/score.nim).
  It is not a port; it is the code the live daemon runs;
- an independent Python re-implementation.

36 of 36 dumps agree three ways, and the cutoffs agree with `score.nim`
([`rattle/replay.json`](rattle/replay.json)). Two dumps with no claim are replayed at a stress
H of 6 bits, where failures are frequent: 57,930 RCT and 1,636 APT failures, all matched.

To build it, link your Rattle checkout next to the module: `ln -s /path/to/rattle rattle/validator/rattle-src`.

## Hardware

- **Host:** Intel i5-9600K, 32 GB RAM, Fedora-based Linux. Onboard Realtek ALC892 audio, a TPM,
  a WD 500 GB spinning disk, a USB microphone and a webcam.
- **GPUs:** Radeon Pro W5500 and Radeon RX 470. They run the lab's local LLM (split across
  both cards) and, when idle, the GPU race sources. The race backs off whenever anything else
  uses the card.
- **Boards:** a Waveshare ESP32-P4 ("ChaosWatcher", RISC-V) with its own sensors and
  post-quantum link, and ESP32 boards for Wi-Fi CSI sensing (Xtensa). The ChaosWatcher runs C
  firmware on ESP-IDF (in `firmware/chaoswatcher-p4/`): it samples its sensors, conditions them
  with SHA3-512 and speaks the CWL1 post-quantum link. It stays C until Embassy supports the P4.
  The CSI sensor runs Rust/Embassy firmware (`embassy/csi-sensor/`, esp-hal + esp-radio, same
  wire format as the C version it replaced): it listens on the router's channel and streams CSI
  from the router and the P4, about 25 frames a second each, to the movement service.

## Folders

| Folder | Language | Job |
|---|---|---|
| `nim/` | Nim | The harvester: samplers, health tests, credit, pool, conditioning, socket. |
| `julia/` | Julia | The statistical validator and its results (`julia/results/`). |
| `rattle/` | Rattle | The proved health tests and the replay harness. |
| `firmware/chaoswatcher-p4/` | C (ESP-IDF) | The firmware running on the ESP32-P4 ChaosWatcher: sensor sources, on-board health tests and SHA3-512, CHVS framing, the CWL1 post-quantum link, dashboard. Wi-Fi credentials and keys are not included. |
| `embassy/` | Rust + Embassy | `csi-sensor/`: the ESP32 CSI sensor firmware, running on the board. `patches/xtensa-lx-rt/`: a small startup fix it needs on the current esp toolchain (the same fix as upstream xtensa-lx-rt 0.24) (see `PATCH.md`). `quartz-blinky/`: the starter project. |
| `tests/` | C, Python, shell | The output test suites, the capture tool and the HMAC_DRBG. |

## The control room

A read-only page on the lab's private network that shows the harvester live.

| | |
|---|---|
| ![Entropy tab](docs/images/entropy.png) | ![Movement tab](docs/images/movement.png) |
| **Entropy**: the pool, conditioned output, credit by source, and every source's live health tests. Credited sources in green, stir-only (experimental) in violet. | **Movement**: Wi-Fi CSI presence sensing from two links, with live subcarrier waterfalls. |
| ![Brain tab](docs/images/brain.png) | ![Validator per-file results](docs/images/validators-files.png) |
| **Brain**: the local LLM split across a Radeon Pro W5500 and an RX 470. | **Validators**: Julia against NIST `ea_non_iid`, file by file, with each source's min-entropy against its claim. |

![Validators card](docs/images/validators.png)

**Validators card**: the four checks side by side (Nim live tests, NIST's tool, Julia, Rattle), the output test suites on the pool's own bytes, the DRBG batteries, and the Julia against NIST plots.

## Roadmap

- Finish the two remaining Rattle theorems (the folds against the plain-English 90B definitions).
- Complete the 1 GiB capture and run SmallCrush on the pool's own output. (Crush and BigCrush
  need 128 GiB and 1 TiB, years of output at 2.3 kB/s, which is why they run on the DRBG.)
- Port the P4 to Embassy once it is supported, move to esp-hal 1.3 (and drop the startup patch), and add a third board.
- Offer the pool as an entropy service over a post-quantum channel (ML-KEM-1024, ML-DSA-87,
  SLH-DSA), with NIST ACVP vectors for FIPS 203, 204 and 205.

## License

Apache-2.0, see `LICENSE`.

## Notes

- This is a periodically synced snapshot of a private workspace, made by an export script that
  keeps an allowlist of files and removes machine paths, addresses and IDs. Paths in the code
  point at the author's layout under `~`; adjust them for yours.
- "NIST tests" here means NIST's published methods and tools run by the author. This is not a
  NIST validation: there is no CMVP or ESV certificate, and none is claimed.
- No raw samples, keys or device credentials are in this repository.
