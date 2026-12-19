# Chaos Quartz

![Chaos Quartz](docs/images/hero.jpg)

Entropy harvester utilizing machine + environment with NIST 800-90B tests. Built with Nim,
Rattle, Julia and Embassy on x86_64 and embedded hardware (ESP32-P4 RISC-V, ESP32 Xtensa).

An entropy harvester for a home lab, with its health tests checked three ways and its output put
through the standard randomness test batteries. Four languages, each with one job:

| Folder | Language | Job |
|---|---|---|
| `nim/` | Nim | The harvester: sources (webcam, mic, ADC, ESP32 boards, GPU shader-clock races, Wi-Fi CSI), the SP 800-90B online health tests (RCT, APT), conditioning, the pool. |
| `julia/` | Julia | Statistical validator: SP 800-90B min-entropy estimators, IID permutation tests, autocorrelation and spectra, plots. Checked against NIST's `ea_non_iid` on every sample file. |
| `rattle/` | Rattle | A formally proved re-implementation of the RCT and APT health tests that replays the same raw samples and must agree with the Nim harvester on every count. |
| `embassy/` | Rust + Embassy | Firmware for the ESP32 sensor boards (early: a template that builds). |
| `tests/` | C, Python, shell | The output test suites (ent, FIPS 140-2, NIST STS, TestU01, PractRand, Dieharder) and an SP 800-90A HMAC_DRBG (SHA-512) checked against NIST's CAVP vectors. |

## What is proved (Rattle)

`rattle/validator` builds with the Rattle theorem checker (`bazel build :quartz_health`):

- `rct_block` returns exactly the Repetition Count Test fold of the spec, with no overflow.
- `apt_block` returns exactly the Adaptive Proportion Test fold of the spec, with no overflow.
- `main` never overflows and always meets those functions' preconditions.

Not proved yet, marked `TODO(proof)`: that RCT fails if and only if a run of at least `cut`
equal samples exists, and that the APT failure count equals the number of failing windows.
`rattle/replay.py` runs the proved binary against a re-implementation of the Nim logic on every
raw dump; the latest result is in `rattle/replay.json`.

To build it, link your Rattle checkout next to the module: `ln -s /path/to/rattle rattle/validator/rattle-src`.

## Results

- `julia/results/summary.json` and `julia/results/plots/`: the Julia estimators against NIST's
  tool, file by file.
- `rattle/replay.json`: Rattle against the Nim health-test logic, dump by dump.

## The control room

A read-only page on the tailnet that shows the harvester live.

| | |
|---|---|
| ![Entropy tab](docs/images/entropy.png) | ![Movement tab](docs/images/movement.png) |
| **Entropy**: the pool, conditioned output, credit by source, and every source's live health tests. Credited sources in green, stir-only (experimental) in violet. | **Movement**: Wi-Fi CSI presence sensing from two links, with live subcarrier waterfalls. |
| ![Brain tab](docs/images/brain.png) | ![Validator per-file results](docs/images/validators-files.png) |
| **Brain**: the local LLM split across a Radeon Pro W5500 and an RX 470. The W5500 also runs a GPU shader-clock race source (stir only); the RX 470's is in testing. | **Validators**: Julia against NIST `ea_non_iid`, file by file, with each source's min-entropy against its claim. |

## License

Apache-2.0, see `LICENSE`.

## Notes

- This is a periodically synced snapshot of a private workspace, made by an export script that
  keeps an allowlist of files and removes machine paths, addresses and IDs. Paths in the code
  point at the author's layout under `~`; adjust them for yours.
- No raw samples, keys or device credentials are in this repository.
- The harvester's credited sources and claims are a frozen, assessed baseline. New sources and
  methods start in an experimental lane (stir only, never credited) until the full test suite
  passes.
