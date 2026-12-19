# Chaos Quartz: the Rattle validator (draft)

This is the fourth language in Chaos Quartz. It replays the harvester's two live health tests on
raw samples, written in a language whose compiler proves the code does what its contract says,
all the way down to the machine code. It is a **draft**: the Rattle compiler is still building
overnight, so none of this has been compiled or checked yet. Wherever I wasn't sure of the
syntax, there is a `TODO`.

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
| RCT and APT counting, overflow, no panics, termination | proved (once compiled) |
| "flags iff a run of `cut` equal samples" (RCT) | proof sketched, left as `?` holes in `proofs/Lib.antt` |
| "failures = failing windows" (APT) | proof sketched, left as `?` holes |
| The cutoff numbers | computed by Julia, cross-checked against Nim's `score.nim` |
| Reading stdin, parsing arguments, printing JSON | trusted (library code with no functional contract) |
| The CPU and the Linux kernel behaving as documented | trusted (Rattle's threat model) |

## How it fits Chaos Quartz

| Language | Job |
|---|---|
| **Nim** | Runs live. It harvests, runs RCT/APT on every sample, conditions and credits. It is the frozen, NIST-assessed baseline and is not changed. |
| **Julia** | Statistics. It is the second opinion on all 20 non-IID estimators and agrees with NIST to 6 decimals on 256 of 256 values. It also runs the structure screens and the nightly run. |
| **Rattle** | Proof. It replays the raw dumps through RCT/APT with code that is proved to match the spec, and checks that Nim counted the same failures. |
| **Embassy** | The firmware side (ESP32), for later. |

## Running it (after the bootstrap)

```
quartz-health BITS RCT_CUT APT_CUT [BLOCK] < dumps/some-source.bin
{"block":0,"samples":4096,"rct_fails":0,"apt_fails":0,"healthy":true}
...
{"total":true,"samples":1048576,"rct_cut":32,"apt_cut":410,"rct_fails":0,"apt_fails":0,"healthy":true}
```

The field names are the harvester's own, so comparing with Nim is a line diff.

## The plan

1. When `build/rattle` exists, I build this crate with proofs on.
   - First I fix the `TODO` syntax spots against the goals the compiler prints.
   - Then I fill the two `?` proofs.
2. A small wrapper (Julia) does the replay:
   - takes each dump,
   - computes the cutoffs from the claimed H, using the same formulas as Nim,
   - runs `quartz-health`,
   - and runs Nim's own counter on the same dump (the same code path as the live tests).
3. Any disagreement between Rattle and Nim on a dump goes red on the Validators card and is
   posted as an alert. Nothing gets changed automatically.
4. The Validators card's "Rattle: pending" light turns into a real result.

One note on Nim: it has two flavours of the test. The live one (`daemon.nim`) restarts a run
after each failure and also counts the last, partial window. The offline one (`score.nim`) counts
a long run once and uses full windows only. This validator matches the **live** one. If the
replay ever needs the offline numbers, that is a second small spec, not a change to Nim.

## Files

- `src/main.rt`: reads stdin, feeds the two tests block by block, prints JSON
- `src/rct.rt`, `src/apt.rt`: the tests and their contracts
- `specs/Lib.antt`: what the contracts mean (step-by-step folds plus the plain-English properties)
- `proofs/Invariants.antt`: loop invariants
- `proofs/Lib.antt`: the default tactic plus the two hard proofs, sketched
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

The proved binary agrees with the Nim harvester's logic on all 36 dumps (`replay.py`).
