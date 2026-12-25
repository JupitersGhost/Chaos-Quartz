# Chaos Quartz

![Chaos Quartz](docs/images/hero.jpg)

Entropy harvester utilizing machine + environment with NIST SP 800-90B methods. Built with Nim,
Rattle, Julia, Rust/Embassy (the two ESP32 sensor boards) and C/ESP-IDF (the ESP32-P4 board) on
x86_64 and embedded hardware (ESP32-P4 RISC-V, ESP32 and ESP32-S3 Xtensa).

## Why I'm building this

**You cannot close source the universe.**

The hum of a room, the timing of a processor, Wi-Fi bending around me and my cat: part of it is
unpredictable, and nobody owns it. Chaos Quartz measures how much, turns that part into
randomness you can check for yourself, and it already goes into real encryption keys as extra
input.

I'm budget constrained, so I build with recycled hardware. One of the graphics cards in this lab
cost $33. Bleeding edge doesn't have to cost millions of dollars.

Take my 2010 Dell Precision M4500. It runs Void Linux and a sibling project (not Chaos Quartz)
that mixes its own disk, network and USB timing with Linux's random generator, and it has made
99 post-quantum keypairs so far (ML-KEM-1024 and ML-DSA-87). It was built six years before NIST
even asked the world for post-quantum algorithms, and it still does the job.

That's my whole point. **Old doesn't mean obsolete.**

There are aging servers, desktops and laptops all over this country, in counties, cities, schools
and small businesses that can't afford to replace them. Many of those machines can still run
modern encryption. They need software that supports them, and someone willing to show it works.

### This is the backup

I'm not reinventing the wheel, and I'm not saying I'm better than the big providers. They
probably do most of this better than I do. But providers get hacked, go down, raise prices and
shut off services. When that happens, what does the little guy do?

I want there to be an answer that doesn't need a subscription: something open that supplements
what you already pay for, and keeps working when it goes away.

### What works today

- Randomness from microphones, a webcam, CPU timing, a TPM and the ESP32-P4 board, where each
  source only gets credit for what it earns in testing. The two smaller ESP32 boards and the
  other experimental sources are mixed in at zero credit until they earn it.
- A hybrid post-quantum link (X25519 + ML-KEM-1024, ML-DSA-87 signatures) between the P4 board
  and the lab
- NIST's own test tools, plus separate re-checks in Julia and a health test proved in Rattle, so
  you don't have to take my word for it

### What I'm building toward

- Many devices, old and new, feeding one shared pool, so losing any single one doesn't matter
- Recovery keys split across devices, so no one machine holds the whole secret
- A setup simple enough for someone with one old PC and one cheap board

Chaos Quartz is one piece of that. Its sibling, Chaos Blue, turns my guitar into randomness.
Together they're the most ambitious thing I've ever made.

This is a home lab, not a certified product, and nobody independent has audited it yet. If you
know this field, please try to break it and tell me what you find.

We can do better. We can be resilient.

## Why

Every key, nonce and session token starts as random bits, and most computers get them from a
source you can't look inside. Chaos Quartz is a home lab built to answer a plain question
honestly: **how much real randomness can one ordinary PC and a few cheap boards collect from
the physical world, and how do you prove it?**

So the goal isn't just "make random bytes". It is to:

- **Collect** noise from physical processes: microphones, a webcam, analog inputs, CPU timing
  jitter, a spinning hard disk (stir only since 23 Dec 2026), a TPM, GPU shader-clock races,
  ESP32 sensor boards, Wi-Fi radio
  channel measurements.
- **Measure** each source the way NIST SP 800-90B says to, and give it credit only for the
  min-entropy it has earned in testing, with a margin.
- **Watch** every source live with the standard health tests, so a broken or unplugged
  source stops counting within seconds instead of quietly pouring predictable data in.
- **Check the checker**: the health tests are re-implemented in a second language and formally
  proved in a third, and all of them must agree on the same raw samples.
- **Test the output** with every standard battery that's freely available, not only the
  ones that are easy to pass.

It is also a learning project and a showcase: one person's lab, written in five languages,
each picked for the job it does best. The board link already uses post-quantum key exchange and
signatures (see [Post-quantum cryptography](#post-quantum-cryptography-what-is-in-the-code-today)).
The next step is to offer the pool as a small entropy service over a post-quantum channel.

## What it does

```
 physical sources ──▶ per-source sampler ──▶ online health tests (RCT, APT) ──▶ credit
   (mic, cam, ADC,        (raw audio and         a failing chunk is dropped;     │
    TPM, jitter,           video stay in         3 failures in 60 s bench the    ▼
    GPU, ESP32 boards)     memory only)          source for 60 s         round-robin pool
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
   to be noisy (for example the low byte of a USB microphone).
2. **Health tests.** Every sample of a source with a claim goes through the SP 800-90B
   Repetition Count Test and Adaptive Proportion Test, with cutoffs from the source's claimed
   min-entropy at a false alarm rate of 2^-30. A chunk that fails is dropped at once; three
   failures within 60 seconds bench the source for 60 seconds. Rows without a claim (the
   stir-only rows) have no cutoffs in the harvester; the ESP32 boards run their own tests on
   the board.
3. **Credit.** A sample is credited at the smaller of its assessed claim and the 99% lower
   confidence bound of its last 8192 samples, and only while the source is warm and healthy.
4. **Pool and conditioning.** Samples are taken in turn from whatever sources have data
   waiting, into 4096-sample blocks, so a block's mix varies. A block is conditioned with
   SHA3-512 only once it carries at least 1024 credited bits, twice the 512 bits that come
   out, so each output block is full entropy by the 90B rule.
5. **Output.** Conditioned bytes are served once each over a local Unix socket, at about
   2.3 kB/s (measured on 24 Dec 2026: 138,368 bytes in 60 s). Nothing raw is served. Raw
   audio and video samples stay in memory on this machine and are never stored or served; a
   short capture you ask for (for example a clip to share) is taken out of the stream instead
   of copied, so it never enters the pool.

### Two lanes

- **Credited (frozen baseline):** sources whose claims come from NIST's `ea_non_iid` (and, for
  the TPM, `rear` and `jitter`, its restart test too). Their claims, conditioning and tests are
  frozen once assessed.
- **Jitter, fresh-start restart test (2026-12-25):** the earlier jitter restart dumps kept the
  sampler's state between rows, so they could not show a pattern that repeats on every fresh
  start. A new test used 3 sets of 1,000 true process starts x 1,000 samples of the harvester's
  own sampler. All 3 passed NIST's restart sanity check (X_max 16 to 17, cutoff 219 to 220) and
  validation at H_I = 2.63 (H_r 7.85 to 7.87, H_c 6.64 to 7.52). The claim stays at 2.63.
- **Experimental lane:** new sources and ideas are stir-only. They mix into the pool but earn
  zero credit, so they can't weaken it. They move over only after the full test suite passes.

## Sources

Claims are min-entropy in bits per sample, from NIST `ea_non_iid` (and restart tests where
noted), rounded down. Claims live in [`nim/claims.json`](nim/claims.json).

| Source | What it samples | Bits used | Claim | Lane |
|---|---|---|---|---|
| `mic-usb` | USB microphone, room noise | low byte | 3.67 | credited |
| `mic-cam` | webcam microphone, left+right average | low byte | 3.50 | credited |
| `alc892` | onboard audio input (Realtek ALC892) | low 4 bits | 3.55 | credited |
| `rear` | onboard rear line-in, checked independent of `alc892` | low 4 bits | 3.49 | credited |
| `cam` | webcam video, frame-to-frame luma change | 4 bits | 0.28 | credited (provisional, dim light) |
| `tpm` | TPM hardware RNG | 8 bits | 6.63 | credited |
| `jitter` | CPU timing jitter around a data-dependent DRAM/L3 walk | TSC delta bits 1-8 | 2.63 | credited |
| `hdd` | spinning WD 500 GB disk: seek latency of random 4 KiB direct reads | ns bits 4-11 | 0 (tested at 6.63) | retired 23 Dec 2026: it kept the drive busy all day |
| `hdd-idle` | the same disk, passively: timing of activity something else causes, from `/sys/block` stats; never reads or wakes the drive | | 0 | experimental |
| `p4` | ChaosWatcher ESP32-P4 board (on-board ADC, timing and radio sources, plus its mic and camera when they answer on I2C; today they don't, so they add nothing), conditioned on the board, sent over USB or the post-quantum Wi-Fi link | 8 bits | 2.0/byte fixed | credited, conservatively |
| `sys` | `/proc/interrupts` deltas, temperatures, Wi-Fi level changes | | 0 | stir |
| `rdrand`, `rdseed` | the CPU's own RNG instructions | 64-bit | 0 | stir (black box) |
| `gpu-w5500` | GPU race: shader-clock cycles of workgroups contending on atomics, Radeon Pro W5500 | low byte | 0 (tests at about 7.0) | experimental |
| `gpu-rx470` | the same race on an RX 470 (its clock counts in steps of 4, so bits 2-9) | bits 2-9 | 0 (tests at about 7.1) | experimental, not in the current build |
| `csi` | Wi-Fi channel state information from an ESP32 sensor | low 2 bits of I values + timing | 0 | experimental |
| `esp32`, `esp32-s3` | the two ESP32 sensor boards' own SHA3-512 blocks: hardware RNG, clock jitter, CSI bits and timing, ADC noise, health-tested on the board ([`embassy/ENTROPY-FIRMWARE.md`](embassy/ENTROPY-FIRMWARE.md)) | 8 bits | 0 | experimental |
| `p4-usbtime` | arrival time jitter of the P4 board's USB records | ns bits 6-13 | 0 | experimental |
| `p4-wifi` | P4 blocks over plain Wi-Fi before pairing | | 0 | stir; refused once paired |

**Black boxes.** The TPM and the CPU's RDRAND/RDSEED are all black boxes: their output is
conditioned inside the chip, so a high test score says little about the noise underneath.
Crediting the TPM and not RDRAND is a trust choice, not a measurement: the TPM is a separate
chip from another vendor and passed the restart test, while RDRAND/RDSEED share the CPU that
runs everything else. The pool doesn't depend on it: with the TPM counted as zero, an average
block would still carry about 13,700 credited bits, 13 times the 1,024 the gate needs (from the
harvester's credited-bit totals on 24 Dec 2026).

## Post-quantum cryptography: what is in the code today

- **The P4 board link (CWL1)**, used for its blocks over Wi-Fi: X25519 + ML-KEM-1024 hybrid key
  exchange, ML-DSA-87 signatures (pinned identity keys on both ends), HKDF-SHA3-256 and
  AES-256-GCM with counters. On the board: mlkem-native and mldsa-native (C, vendored, commits
  in `firmware/chaoswatcher-p4/components/cwlink/pq/VERSIONS`). On the host: OpenSSL 4.0
  (`nim/cwlink_tessa.c`). Before pairing, Wi-Fi blocks are plaintext and stirred at zero
  credit; after pairing, plaintext is refused. Over the USB cable, blocks are plain CHVS records.
- **The pool in the link's session keys** (experimental, zero credit, since 25 Dec 2026): right
  before each CWL1 handshake, 64 bytes of the pool go into OpenSSL's random generator as
  additional input (SP 800-90A/90C), next to Linux's own entropy, which is always used too. That
  reaches the session's ephemeral X25519 and ML-KEM keys and the handshake signature's
  randomness, not the long-term identity keys. The pool bytes get no entropy credit. It is
  designed so it can't be weaker than Linux alone, and tested against a dead, stuck or hostile
  pool; if the pool can't answer within 250 ms the handshake goes ahead on Linux alone and the
  reason is recorded. This is not a FIPS 140-validated module. Design, failure cases and lab
  results: [docs/POOL-IN-SESSION-KEYS.md](docs/POOL-IN-SESSION-KEYS.md).
- **Not yet:** SLH-DSA, a post-quantum channel for serving the pool, signed releases or
  firmware images. The two ESP32 boards talk over USB and serial only, with no link encryption.
  This is a hybrid post-quantum link, not a full post-quantum suite.

## How it's checked

| Layer | Language | What it shows |
|---|---|---|
| Live health tests | Nim | RCT and APT on every sample of each source with a claim, in the harvester itself (`nim/daemon.nim`). |
| Assessment | NIST C++ (`ea_non_iid`) | The reference min-entropy estimate for each source's sample files. |
| Statistical validator | Julia | All ten SP 800-90B non-IID estimators re-implemented and compared with NIST's tool, estimator by estimator, plus IID permutation tests, autocorrelation, spectra and drift. On the latest run, 536 of 536 comparisons agree, across all 37 files, and every file has a NIST run (25 with all 20 values, 12 with the 3 overall values) ([`julia/results/summary.json`](julia/results/summary.json)). Two P4 lab dumps (200,000 and 20,000 samples) are below the 1,000,000 samples 90B asks for: they only check that the two codes agree and back no claim. The `ea-restart-*.txt` files in `julia/results/nist-extra/` are `ea_non_iid` runs on restart dumps, not `ea_restart` output. A synthetic cross-check (`julia/crosscheck/`) runs both tools on four fixed-seed files with known structure: 72 of 72 values agree, the largest difference 4.9e-7 (25 Dec 2026). |
| Proved health tests | Rattle | RCT and APT written in Rattle, with the theorem checker proving (verified build, no `--unproved`) that they compute the spec's folds and can't overflow; two theorems are still open. Replayed on 36 raw dumps, it agrees with the Nim daemon's own code on every count. |
| Output batteries | C, Python, shell | ent, FIPS 140-2, NIST SP 800-22 STS, TestU01 (Rabbit, Alphabit, SmallCrush, Crush, BigCrush), PractRand and Dieharder. |

### Output test results so far

The pool's own output passes the 64 MiB tests with one near-miss of 188 in the NIST STS: ent,
FIPS 140-2, TestU01 Rabbit and Alphabit, and PractRand pass, and STS flags 1 of its 188 tests at
95/100 against a 96 minimum, about what chance gives (run of 19 Dec 2026). TestU01 SmallCrush
passes on the pool's own output: 907,191,288 bytes, all 15 statistics within range (captured
25 Dec 2026, 04:48 to 08:26 UTC). That is one run on one harvester build's output, not a
property of every build. Crush, BigCrush and Dieharder need far more of the pool's output (up
to 1 TiB, years of it).

So the big batteries run on an SP 800-90A HMAC_DRBG (SHA-512) seeded and reseeded every 64 MiB
from the pool, checked first against NIST's CAVP HMAC_DRBG SHA-512 vectors (240 of 240: the
120 without reseeding and the 120 with reseeding, no prediction resistance). That tests the
construction a service would actually serve, not the sources. BigCrush was passed by this DRBG
(10 h, 1.4 TB of output), and so were TestU01 Crush (1 h), PractRand to 1 TB (no anomalies in
209 results) and Dieharder (113 passed, 1 weak, 0 failed). Results from 20 Dec 2026.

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
([`rattle/replay.json`](rattle/replay.json)). Six dumps (GPU race and P4 restart files) are
replayed at an H of 6 bits, where failures are frequent: 57,930 RCT and 1,636 APT failures
between them, all matched.

To build it, link your Rattle checkout next to the module: `ln -s /path/to/rattle rattle/validator/rattle-src`.

## Hardware

- **Host:** Intel i5-9600K, 32 GB RAM, Fedora-based Linux. Onboard Realtek ALC892 audio, a TPM,
  a WD 500 GB spinning disk, a USB microphone and a webcam.
- **GPUs:** Radeon Pro W5500 and Radeon RX 470. They run the lab's local LLM (split across
  both cards) and, when idle, the GPU race sources. The race backs off whenever anything else
  uses the card.
- **Boards:** a Waveshare ESP32-P4 ("ChaosWatcher", RISC-V) with its own sensors and
  post-quantum link, and two ESP32 boards (an original ESP32 and an ESP32-S3, Xtensa) for Wi-Fi
  CSI sensing. The ChaosWatcher runs C firmware on ESP-IDF (in `firmware/chaoswatcher-p4/`): it
  samples its sensors, conditions them with SHA3-512 and speaks the CWL1 post-quantum link. It
  stays C until Embassy supports the P4. The two sensor boards run Rust/Embassy firmware
  (`embassy/`, esp-hal + esp-radio): each listens on the router's channel, streams CSI from the
  router and the P4 to the movement service, and is also an entropy source of its own, with
  health tests and SHA3-512 on the board ([`embassy/ENTROPY-FIRMWARE.md`](embassy/ENTROPY-FIRMWARE.md)).

## Folders

| Folder | Language | Job |
|---|---|---|
| `nim/` | Nim, C | The harvester: samplers, health tests, credit, pool, conditioning, socket; `claims.json`; `cwlink_tessa.c`, the host side of the CWL1 link (OpenSSL). |
| `gpu/` | C, GLSL | `gpurace`, the GPU race sampler (Vulkan compute). |
| `julia/` | Julia | The statistical validator and its results (`julia/results/`). |
| `rattle/` | Rattle | The proved health tests and the replay harness. |
| `firmware/chaoswatcher-p4/` | C (ESP-IDF) | The firmware running on the ESP32-P4 ChaosWatcher: sensor sources, on-board health tests and SHA3-512, CHVS framing, the CWL1 post-quantum link, dashboard. Wi-Fi credentials and keys are not included. |
| `embassy/` | Rust + Embassy | The two ESP32 sensor boards: `cq-ent/` (shared health tests, SHA3-512, framing; host tests), `csi-ent/` and `csi-ent-s3/` (CSI + entropy, v7, running on both boards at zero credit), `csi-ent-common/`, and the earlier CSI-only `csi-sensor/` and `csi-sensor-s3/`. `patches/xtensa-lx-rt/`: a small startup fix for the current esp toolchain (see `PATCH.md`). `quartz-blinky/`: the starter project. See [`embassy/ENTROPY-FIRMWARE.md`](embassy/ENTROPY-FIRMWARE.md). |
| `tests/` | C, Python, shell | The output test suites, the capture tool, the HMAC_DRBG, the offline NIST suite (`nist-offline/`) and the vectors fetch script. |
| `keys-lab/` | C, Nim, shell | The pool-in-session-keys lab (`cwlt_pool.c`, its tests and a sandbox with a fake CWL1 board) and `harvest-fix/`, the next harvester build with its tests (built and tested, not installed yet). |
| `scripts/` | shell | The public-copy scanner, its planted-fake test and the pre-push hook ([why](docs/WHY-A-SEPARATE-PUBLIC-COPY.md)). |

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
- Run the other batteries on the full 1 GiB capture. (Crush and BigCrush need 128 GiB and
  1 TiB, years of the pool's output, which is why they run on the DRBG.)
- Finish assessing the ESP32 boards' sources (1,000,000 samples plus restart tests per source,
  per board), and fix the ones that don't contribute yet on v7: the S3's temperature reading
  stalls, and the original ESP32's ADC, touch and BLE sources add nothing (fixes drafted).
- Port the P4 to Embassy once it is supported, move to esp-hal 1.3 (and drop the startup patch).
- Offer the pool as an entropy service over a post-quantum channel (ML-KEM-1024, ML-DSA-87;
  both already pass NIST's ACVP vectors for FIPS 203 and 204 in the offline suite); consider SLH-DSA (FIPS 205) as a second,
  hash-based signature on long-lived things such as releases and firmware images.

## Open items

- `cam` was lowered from 0.29 to 0.28 bits per sample on 25 Dec 2026, just under the 0.2896
  NIST's `ea_non_iid` measured. It has no restart test yet (SP 800-90B 3.1.4), and it is the
  smallest credited source (about 0.006% of credited bits).
- Two Rattle theorems are open (above).
- The ESP32 boards run v7, all at zero credit. Scores so far (1,000,000 samples each, min(H) per
  sample): original ESP32 hardware RNG 7.32 and clock jitter 1.65; ESP32-S3 hardware RNG 7.33,
  ADC 1.50 and clock jitter 1.91. CSI bits are being collected, and there are no restart tests
  yet, so they earn no credit.

## Building from a clone

**One command:** `./verify.sh` builds and runs everything below that your machine has the tools
for, printing PASS, SKIP or FAIL for each step, and exits non-zero if anything fails. It also
replays five fixed-seed synthetic sample files (healthy, stuck, biased, repeating, long runs)
through the health tests in Python and in the harvester's own Nim code (and in the proved Rattle
binary if you have one), and checks each count against `tests/synthetic/expected.json`. The DRBG
step downloads NIST's vectors and checks their SHA-256 (`--offline` skips it). Everything builds
in a temp folder, and the last step checks the checkout is unchanged. The same script runs on
every push in GitHub Actions (`.github/workflows/verify.yml`: a clean Fedora container,
read-only token, the action pinned by commit and the image by digest, Nim from its release
tarball checked against a pinned SHA-256 by `scripts/ci-tools.sh`).

What builds without the lab's hardware:

- **Harvester:** `cd nim && nim c -d:release --threads:on harvest.nim` (Nim 2.x, OpenSSL 3.5 or
  newer for ML-KEM and ML-DSA). It runs only with the lab's devices; `./harvest list` shows the
  source table.
- **CWL1 interop test:** `firmware/chaoswatcher-p4/tools/cwlink_test/build.sh` builds the board's
  CWL1 code and the host side against OpenSSL and runs on a PC.
- **ESP32 shared library tests:** `cd embassy/cq-ent && cargo test` (stable Rust).
- **DRBG:** `cc -O2 -o drbg tests/drbg.c -lcrypto`, then `./drbg --kat HMAC_DRBG.rsp` with the
  `no_reseed` and `pr_false` files from NIST's CAVP DRBG test vectors (`drbgtestvectors.zip`).
- **Offline NIST suite:** `tests/fetch-vectors.sh` downloads the vectors (NIST ACVP-Server at a
  pinned commit, NIST CAVP DRBG, RFC 7748) and keeps them only if every file matches the SHA-256
  sums in git; the vectors themselves are not in git. Then `tests/nist-offline/nist-offline.sh
  quick --vectors-only` runs with no network (a user namespace, `unshare -rn`): first a negative
  self-test (every set must report FAIL when the library's answers are damaged on purpose), then
  SHA3-256/512, HMAC, AES-GCM, ML-KEM, ML-DSA, X25519, HKDF and CTR_DRBG against the system
  OpenSSL, the boards' own ML-KEM-1024, ML-DSA-87, SHA3 and CWL1 HKDF code built for the PC, and
  drbg.c against CAVP HMAC_DRBG. Paths can be set with `CQ_*` variables; a tool or file that
  isn't there shows as NOT RUN, never as a pass. Wording: the rows marked PASS pass NIST's
  published test vectors; that is not a NIST certification or validation.
- **Julia against NIST on known data:** `julia --project=julia julia/crosscheck/crosscheck.jl`
  (needs NIST's `ea_non_iid`) makes four fixed-seed files with known structure and requires all
  72 estimator values to match NIST's tool within 1e-5.
- **Scanner:** `scripts/test-scan.sh`.
- **Firmware images** need the esp Rust toolchain (`espup`) or ESP-IDF 5.5; the Rattle proof
  needs a Rattle checkout (see above).

## License

Apache-2.0, see `LICENSE`.

## Notes

- This is a periodically synced snapshot of a private workspace, made by an export script that
  keeps an allowlist of files and removes machine paths, addresses and IDs, then scans the
  result and fails closed. See [docs/WHY-A-SEPARATE-PUBLIC-COPY.md](docs/WHY-A-SEPARATE-PUBLIC-COPY.md).
  Paths in the code point at the author's layout under `~`; adjust them for yours.
- "NIST tests" here means NIST's published methods and tools run by the author. This is not a
  NIST validation: there is no CMVP or ESV certificate, and none is claimed.
- No raw samples, keys or device credentials are in this repository.
