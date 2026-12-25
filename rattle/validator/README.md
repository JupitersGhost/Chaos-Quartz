# Chaos Quartz: the Rattle validator

This is the fourth language in Chaos Quartz. It replays the harvester's two live health tests on
raw samples, written in a language whose compiler proves the code does what its contract says,
all the way down to the machine code. It is a verified build: `bazel build :quartz_health` checks
every goal (19 Dec 2026). What is proved and what is still open is listed at the end; the two
open theorems are `TODO(proof)` comments, not contracts.

## Rattle in plain English

Rattle is Anthropic's language. It is a research preview from December 2026.

- **It looks like Rust.** You get structs, enums, `match`, loops, `&` and `&mut` borrows.
- **Every function can carry a contract.**
  - `requires { ... }` is what the caller must guarantee.
  - `ensures { ... }` is what the function promises back.
  - `#[total]` means it never panics and always finishes.
- **Contracts are maths, not code.** They are written in AnTT, a proof language a bit like Lean
  or Agda. In a contract, a `u8` is just a number and a slice is just a list.
- **The compiler hands you a list of "goals"** (facts it needs) and you prove them in AnTT.
  - Most goals are proved by a built-in tactic.
  - Loops need an *invariant*: a fact that is true on every pass of the loop.
- **The proofs go down to x86.** The checked result covers the executable itself, not just the
  source code. That's the unusual part.
- **Things it cannot prove, it trusts.** A call into C is taken on trust (its contract becomes an
  axiom). So are reading stdin and printing, which have no functional contract yet.
- **Rules that bite:**
  - `a + b` must be *proved* not to overflow. Nothing is checked at run time.
  - The same goes for `a[i]` being in bounds.

An example from the guide (docs/GUIDE.md), with the contract read aloud:

```rattle
#[total]                                   // never panics, always returns
pub fn max(x: u8, y: u8) -> u8
    ensures { result ≡ specs.larger x y }  // "the answer equals the larger of x and y"
{
    if x < y { y } else { x }
}
```

`specs.larger` is defined in AnTT, in `specs/Lib.antt`:

```antt
abbrev pub larger : ℕ → ℕ → ℕ
larger x y = cond (ltb x y) y x            -- if x < y then y else x
```

## What this validator proves

There are two tests, from SP 800-90B. Each is written exactly the way `tessa-harvest/daemon.nim`
(`feedHealth`) runs it live, so the failure counts match Nim's one for one.

**Repetition Count Test** (`src/rct.rt`):

```rattle
#[total]
pub fn rct_block(samples: &[u8], cut: u32, last: u32, run: u32, fails: u64) -> (u32, u32, u64)
    requires { 2 ≤ cut }
    requires { run < cut }
    requires { fails + length samples.now ≤ 18446744073709551615 }
    ensures { result ≡ specs.rct_fold cut (last , run , fails) samples.now }
```

In words: *the counts this code returns are exactly what the spec's step-by-step definition
gives*. The function carries its state between blocks, so a long stream can be fed in pieces.

On top of that sits the property the test exists for:

```rattle
pub fn rct_flags(samples: &[u8], cut: u32) -> bool
    ensures { (result ≡ true) ↔ specs.HasRun cut samples.now }
```

In words: *it flags if and only if some `cut` samples in a row are all equal*. Here
`cut = 1 + ceil(-log2(alpha) / H)`.

**Adaptive Proportion Test** (`src/apt.rt`):

- The data is cut into windows of 512 samples (1024 for 1-bit sources).
- A window fails when its first sample shows up at least `cut` times inside it.
- The contract: *the failure count equals the number of windows that fail*.
- The cutoff is a binomial quantile. Proving that is hard, so Julia computes it with the same
  formula as `score.nim:52` and the program takes it as a number. The proof covers the counting,
  given that number.

**What is proven vs. trusted:**

| Part | Status |
|---|---|
| RCT and APT counting, overflow, no panics, termination | proved (verified build) |
| "flags iff a run of `cut` equal samples" (RCT) | not proved yet: a `TODO(proof)` comment in `src/rct.rt`, sketch in `proofs/Lib.antt` |
| "failures = failing windows" (APT) | not proved yet: a `TODO(proof)` comment in `src/apt.rt` |
| The cutoff numbers | computed by Julia, cross-checked against Nim's `score.nim` on every replay |
| Reading stdin, parsing arguments, printing JSON | trusted (library code with no functional contract) |
| The CPU and the Linux kernel behaving as documented | trusted (Rattle's threat model) |

## How it fits Chaos Quartz

| Language | Job |
|---|---|
| **Nim** | Runs live. It harvests, runs RCT/APT on every sample, conditions and credits. It is the frozen, NIST-assessed baseline and is not changed. |
| **Julia** | Statistics. It is the second opinion on all 20 non-IID estimators and agrees with NIST to 6 decimals on 536 of 536 values, across all 37 files. It also runs the structure screens and the nightly run. |
| **Rattle** | Proof. It replays the raw dumps through RCT/APT with code that is proved to match the spec, and checks that Nim counted the same failures. |
| **Embassy** | The firmware side: v7 Rust firmware on both ESP32 boards (RCT/APT and SHA3-512 on the board), at zero credit. |

## Running it (after the bootstrap)

```
quartz-health BITS RCT_CUT APT_CUT [BLOCK] < dumps/some-source.bin
{"block":0,"samples":4096,"rct_fails":0,"apt_fails":0,"healthy":true}
...
{"total":true,"samples":1048576,"rct_cut":32,"apt_cut":410,"rct_fails":0,"apt_fails":0,"healthy":true}
```

The field names are the harvester's own, so comparing with Nim is a line diff.

## How it is checked

1. `bazel build :quartz_health` runs the theorem checker on every goal (no `--unproved`).
2. `../replay.py` replays every raw dump through three implementations and diffs them line by line:
   - this proved binary,
   - the harvester's own Nim code: `../nimreplay/nim_health` compiles `daemon.nim`'s `feedHealth`
     verbatim at compile time and takes the cutoffs from `score.nim`,
   - an independent Python re-implementation.
3. The result (`../replay.json`) feeds the Validators card. Any disagreement goes red there.
   Nothing gets changed automatically.

One note on Nim: it has two flavours of the test. The live one (`daemon.nim`) restarts a run
after each failure and also counts the last, partial window. The offline one (`score.nim`) counts
a long run once and uses full windows only. This validator matches the **live** one. If the
replay ever needs the offline numbers, that is a second small spec, not a change to Nim.

## Files

- `src/main.rt`: reads stdin, feeds the two tests block by block, prints JSON
- `src/rct.rt`, `src/apt.rt`: the tests and their contracts
- `specs/Lib.antt`: what the contracts mean (step-by-step folds plus the plain-English properties)
- `proofs/Invariants.antt`: loop invariants
- `proofs/Lib.antt`: the default tactic, plus sketches of the two open proofs
- `BUILD.bazel`: the `rattle_binary` rule

The files are modelled on these parts of the Rattle repo:
- docs/GUIDE.md
- docs/REFERENCE.md ("A loop")
- examples/chunks
- tests/programs/cat (stdin)
- tests/alignment/main.rt (arguments)
- tests/programs/separate/a (the proof file layout)

## What the proved build checks (19 Dec 2026)

`bazel build :quartz_health` passes the theorem check. Proved:

- `rct_block` returns exactly the RCT fold of the spec, and nothing in it can overflow.
- `apt_block` returns exactly the APT fold of the spec, and nothing in it can overflow.
- `main` never overflows and always meets the block functions' requires (checked at run time).

Not yet proved (written as TODO(proof) comments in src/):

- `rct_flags`: "some failure" is the same as "a run of at least cut equal samples exists".
- `apt_fails`: the failure count equals the number of failing windows.

The proved binary agrees with the Nim daemon's own code and the Python port on all 36 dumps (`replay.py`).
