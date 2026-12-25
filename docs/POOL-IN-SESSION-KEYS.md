# Tessa's pool in the CWL1 session keys: design and lab results

Status: installed 2026-12-25. The key report has since shown sessions with pool input (and the
expected first fallback after the restart, when the pool starts empty). Credit stays at zero.

## 1. Where Tessa makes key material today

All of it is in `nim/cwlink_tessa.c`, linked into the harvester and run on its
`p4TcpThread` (one thread, one handshake at a time), on the system OpenSSL 4.0.4.

| What | Call | OpenSSL generator it draws from (checked in the 4.0.4 source) |
|---|---|---|
| X25519 ephemeral key (per handshake) | `EVP_PKEY_Q_keygen(.., "X25519")` | private: `RAND_priv_bytes_ex` (providers/implementations/keymgmt/ecx_kmgmt.c:1088) |
| ML-KEM-1024 ephemeral key pair (per handshake) | `EVP_PKEY_Q_keygen(.., "ML-KEM-1024")` | private: `RAND_priv_bytes_ex` for the 64-byte seed (crypto/ml_kem/ml_kem.c:1929) |
| 32-byte handshake nonce in M2 | `RAND_bytes` | public |
| ML-DSA-87 hedged signature on M2 and on admin commands | `EVP_PKEY_sign` | private: `RAND_priv_bytes_ex` for `rnd` (providers/implementations/signature/ml_dsa_sig.c:280, 316) |
| Session keys | HKDF over the two shared secrets | no randomness of its own |
| Long-term ML-DSA-87 identity | loaded from `keys/cwlink-tessa.key` | not touched by this design (replacing it means re-pairing the board) |

Not keys: the bot's Discord confirm tokens (Go `crypto/rand`, 8 bytes, in memory a few minutes).
The LLM gate makes no keys. ML-KEM encapsulation happens on the board, not on Tessa.

The board's side (P4): `cwlink_randombytes()` in `cwlink_platform_esp.c` gives
SHA3-256(key || counter || 32 fresh `esp_fill_random` bytes); the key starts from the hardware RNG
and is re-keyed with every conditioned block of the board's own pool. Its X25519, ML-KEM
encapsulation and ML-DSA signing randomness come from there. This design does not change the board.

Today no byte of Tessa's pool reaches any of the rows above.

## 2. The combination: reseed with additional input

Right before each handshake, on the handshake thread, take 64 fresh pool bytes and call, for that
thread's private and public generators:

    EVP_RAND_reseed(drbg, /*prediction_resistance*/ 1, /*entropy*/ NULL, 0, /*adin*/ pool, 64)

What the 4.0.4 source does with that (providers/implementations/rands/drbg.c,
`ossl_prov_drbg_reseed_unlocked`):
- `ent == NULL`, so the application supplies no entropy. The DRBG calls `get_entropy()` itself
  (from its parent chain, ending at the operating system's seed source), with prediction
  resistance requested, and fails if it gets less than `min_entropylen`.
- It then runs the mechanism's reseed with that entropy and `adin` = the pool bytes. That is the
  SP 800-90A Rev. 1 Reseed_function (section 9.2): entropy_input from the source,
  additional_input from the caller. Additional input is not counted as entropy.

Why not `RAND_add`: in the 4.0.4 source, outside FIPS mode with no separate entropy source,
`RAND_add` passes the buffer as `ent` (crypto/rand/rand_lib.c:307). The DRBG then reseeds once
with the application's bytes as entropy input, and again from its own sources. SP 800-90A says
entropy input shall not come from the consuming application. Also, a buffer shorter than
`min_entropylen` puts the DRBG into its error state. The adin route has neither problem.

Why not a KDF wrapper (64 B getrandom + 64 B pool, then a labelled KDF): it can only feed the keys
whose seeds can be supplied (X25519 raw private key, ML-KEM `seed` parameter), not the ML-DSA
hedged-signing randomness or `RAND_bytes`. It also means more of our own code on the key path.
The reseed reaches all four rows through OpenSSL's existing, tested DRBG.

Never weaker than Linux alone: the DRBG's state after the reseed is a function of the OS entropy it
pulled and of its old state, with the pool bytes as extra input. If the pool bytes were all zeros
or chosen by an attacker, the result is the same as an ordinary prediction-resistant reseed with a
known additional input. The tests below pin this.

What we will not claim: no entropy credit for the pool bytes, no claim that the keys are "stronger"
by any number. The claim is only "the pool's output is also mixed in, as SP 800-90A additional
input, and Linux's entropy is still always used". Section 7 checks this wording against
SP 800-90C (final, September 2025) and SP 800-133 Rev. 2.

## 3. Failure cases

Pool bytes are read over `harvest.sock` (the harvester's own socket: each byte handed out once,
two readers never get the same bytes), with a 250 ms total timeout.

| Case | Behaviour |
|---|---|
| Socket missing, refused, timed out | no reseed call; handshake continues on Linux alone; key report: `fallback: socket` |
| Short read (< 64 bytes) | the partial bytes are wiped, not used; Linux alone; `fallback: short` |
| Harvester status says the pool is unhealthy (status.json: no healthy credited source) | Linux alone; `fallback: unhealthy` |
| Reseed call fails | OpenSSL has set that DRBG to its error state; the next RAND call tries `rand_drbg_restart` from the OS. If that fails too, keygen fails and the handshake fails closed (no weak bytes). `fallback: reseed-failed` |
| Fork / restart | the harvester doesn't fork; OpenSSL 4 reseeds on fork itself. After a restart the next handshake draws fresh bytes. |

Bytes are used once, wiped with `OPENSSL_cleanse` right after the reseed, never logged. The key
report gets metadata only: time, `pool: yes|no`, fallback reason, bytes drawn (64), latency.

Inside the harvester: the draw is a socket read from the link thread, served by the main loop
like any other reader. The main loop never waits on the link thread, so it can't deadlock; a
timeout drops to Linux alone. The 64 bytes are the normal output debit (like any harvest.sock
reader) and change no entropy accounting.

## 4. Inside or outside the harvester

The handshake already lives in the harvester (cwlink_tessa.c, called from p4TcpThread), and the
harvester owns the P4's TCP socket and the identity key. A separate handshake process would mean
moving the link, the key file and the decrypted-frame path out of the harvester: a much bigger
change to the harvester than adding one call. So the change is inside, and small:
- cwlink_tessa.c: **not edited** (lab update, 2026-12-25). `cwlt_pool_mix()` lives in its own file
  (keys-lab/cwlt_pool.c) and the caller runs it on the link thread right before the unchanged
  `cwlt_handshake2`, or calls `cwlt_handshake2_pool()`, which does both. The OpenSSL DRBGs are
  per thread, so reseeding just before the call on the same thread reaches the keygens inside it.
- harvest.nim / daemon.nim: the socket path passed in, and the metadata written to the key report.
- Unchanged, to be shown byte-identical with `cmp` against the previous tree: claims.json, every
  credited source's code, conditioning, health tests, the regression tests (which must pass).

## 5. Tests (lab build, sandbox only, never the live link)

- Pinned OpenSSL behaviour: a TEST-RAND parent with controlled entropy and a CTR-DRBG child; after
  `reseed(entropy=NULL, adin)`, output must change when the parent's entropy changes and when adin
  changes. Fails loudly if a future OpenSSL stops pulling from the parent.
- Pool all zeros, pool attacker-chosen: output still depends on the OS bytes.
- OS bytes fixed (test build only, TEST-RAND parent): output depends on the pool bytes.
- Proof the right generators were reseeded: reseed counters of this thread's private and public
  DRBGs step before keygen; on another thread they don't.
- Socket dead, short read, timeout, unhealthy flag: handshake completes, fallback recorded.
- Forced reseed failure followed by a full handshake: either recovered from the OS, or fails closed.
- Two processes drawing at once: no overlapping bytes.
- 1 million draws: no duplicate 64-byte values.
- Latency of the handshake before/after.
- Interop: a full CWL1 handshake against the board-side code built for the host
  (firmware/chaoswatcher-p4/tools/cwlink_test), not against the live board.

## 6. Lab results (2026-12-25, OpenSSL 4.0.4, before the install)

Files: keys-lab/cwlt_pool.{h,c}, keys-lab/test_pool.c, keys-lab/lab_shim.c. Built against the
harvester's cwlink_tessa.c unchanged (md5 f4848f84c4646eb31af0b2edb11422d5, mtime 2026-12-18).

- Pinned OpenSSL behaviour (TEST-RAND parent): with an all-zero pool and with a fixed
  "attacker-chosen" pool the output still changes with the OS bytes; with the OS bytes fixed the
  output changes with the pool bytes; same inputs give the same output (control). All ok.
- Right generators: this thread's private and public DRBG reseed counts step by one; another
  thread's private DRBG is not reseeded.
- Fallbacks: socket missing, short read (partial bytes wiped, 0 used), silent harvester (gives up
  at 250 ms), harvester with nothing to give, pool unhealthy (socket not read). After each,
  RAND_priv_bytes still works.
- Forced reseed failure (test DRBG whose parent has no entropy): the reseed reports failure, the
  next generate writes no bytes (DRBG in error state), and it recovers once the parent has
  entropy again. Fails closed, never weak output.
- 1,000,000 reseed + 64-byte draws with an all-zero pool: no repeated 16-byte prefix.
  5.3 us per reseed+draw.
- Two processes drawing at once: fake socket 2000 + 2000 draws, live harvest.sock 100 + 100
  draws (12.8 KB, an ordinary reader's debit): no shared or repeated bytes.
- Interop: tools/cwlink_test (the board-side CWL1 code built for the host) passes in full with
  the pool step in front of every Tessa handshake, with a working pool socket and with no socket
  (fallback). The test identity lived in a scratch folder, never the real keys folder.
- Latency: the Tessa-side handshake, median of 10 runs, 3.35 ms plain vs 3.4 ms after a pool
  step (max 4.9 vs 7.5 ms). The pool step itself takes about 0.1 ms with a working socket, at
  most 250 ms if the harvester doesn't answer.

Harvester build and sandbox (2026-12-25, before the install):
- `keys-lab/harvest-pool/`: the installed sources plus the pool step (CHANGES.diff: 9 lines in
  harvest.nim, 39 in daemon.nim, one status line extended). chvs.nim, score.nim, sha3.nim and
  cwlink_tessa.c are `cmp`-identical to the live files. The offline scorer gives the same output
  as the installed binary; the health-test replay passes 5/5 against the new daemon.nim.
- `keys-lab/sandbox/run_sandbox.sh`: the sandbox build in its own network namespace with test
  keys and a fake CWL1 board. ALL PASSED: pool input on 2 handshakes; fallback: socket;
  fallback: unhealthy; off switch; pool socket dying mid-run. Also run on the cam 0.28 claims
  file: every status claim_h matches the file.
- The install script (not in this repository: it is specific to one machine) checks md5s and the
  claims diff, keeps backups, restarts, checks every source by name, waits up to 5 minutes for a
  new CWL1 session, rolls the binary and claims back on any failure, and has an off switch
  (`pool-keys.off`). It was tested against a fake status writer first: OK, lost source (rolled
  back), stir-only row down (no rollback), no pool_input (rolled back). The first session after a
  restart is normally a fallback (the pool starts empty); a later one must show pool input.

Credit stays at zero.

## 7. Wording against SP 800-90C and SP 800-133 Rev. 2 (re-read 2026-12-25)

What the documents say, and what that means for how this is described:

- SP 800-90C section 2.4.1: a DRBG "may be implemented to accept additional input ... from inside
  or outside of the cryptographic module", which "could ... contain entropy collected during
  system activity (e.g., from a validated or non-validated entropy source)". Footnote 5: "Entropy
  provided in additional input does not affect the instantiated security strength of the DRBG
  instantiation. However, it is good practice to include any additional entropy when available".
  And in section 2.6 (Assumptions and Assertions): "The output of non-validated entropy
  sources is only used in a personalization string or as additional input." This is exactly the
  pool step: additional input, zero credit, the one place a non-validated source may go. Say "additional input (SP 800-90A/90C)", never "seeds the keys" or "adds N bits".
- SP 800-90C names four construction classes: RBG1, RBG2 (RBG2(P) with a physical entropy
  source, RBG2(NP) with a non-physical one), RBG3 (RBG3(XOR), RBG3(RS)) and RBGC. Each requires a
  validated SP 800-90B entropy source. Neither Linux's generator nor this harvester has been
  validated, so the keys are not made by a "conforming RBG2 construction" or any other named
  construction. Say "OpenSSL's SP 800-90A DRBG, seeded by the operating system", nothing more.
- SP 800-90C on CBC-MAC conditioning for CTR_DRBG forbids additional input during reseeding in
  that one setup. Not ours: OpenSSL's CTR_DRBG here is seeded through its derivation function
  from the OS, not through a CBC-MAC-conditioned entropy source. Noted so nobody trips on it.
- SP 800-133 Rev. 2 section 4: key bits B = U xor V, where U comes from an approved RBG and V is
  independent of U, and "a conservative approach necessitates an assumption that the process used
  to select U provides most (if not all) of the required entropy". Section 6.3 allows combining
  independently generated keys and other data (the Di "need not be kept secret"). The pool step
  is neither: it doesn't XOR anything into key bits, it goes into the DRBG as additional input.
  So don't cite 800-133 as covering it. The 800-133 idea it does match: the strength rests on the
  approved generator alone, and the extra input must never be able to weaken it.
- SP 800-133 Rev. 2 section 3.2: "Cryptographic keys shall be generated within FIPS
  140-validated cryptographic modules." OpenSSL's default provider used here is not a FIPS
  140-validated module, and nothing in this project is. Never write "validated", "certified",
  "FIPS-compliant" or "NIST-approved keys". What may be written: "the algorithms pass NIST's
  published test vectors (ACVP/CAVP) in the offline suite".

Wording for the README (the install is live and a later session showed pool input):

> Before each post-quantum link handshake, 64 bytes of the pool go into OpenSSL's random
> generator as additional input (SP 800-90A/90C). They get no entropy credit, and Linux's own
> entropy is always used too, so the keys are never weaker than Linux alone. This is not a
> FIPS 140-validated module.
