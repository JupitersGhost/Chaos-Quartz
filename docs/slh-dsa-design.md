# Do we need SLH-DSA? Where signatures are used today, and a dual-signing design

Design and measurement only, 24 Dec 2026. Nothing in the link changed and no keys were made.

## Every signature and key exchange in use today

| Where | What it does | Algorithm | Library | Key lifetime | Size |
|---|---|---|---|---|---|
| CWL1 handshake, M2 (Tessa to board) | Tessa signs the transcript hash h2, ctx `cwl1-tessa`; the board checks it against the pinned Tessa key | ML-DSA-87 | Tessa: OpenSSL 4.0.4 (`cwlink_tessa.c`). Board verifies with mldsa-native | identity key made once (16 Dec 2026), file `keys/cwlink-tessa.key` (0600); no rotation yet | sig 4,627 B, pk 2,592 B |
| CWL1 handshake, M3 (board to Tessa) | The board signs h3, ctx `cwl1-board`; Tessa checks it against the pinned board key | ML-DSA-87 | board: mldsa-native (C, commit dc29c50); Tessa verifies with OpenSSL | identity from a 32-byte seed in the board's NVS, made once; no rotation | sig 4,627 B |
| CWL1 key exchange | fresh per connection, both sides; keys are thrown away at the end of the session (at most 3600 s or 2^20 frames) | X25519 + ML-KEM-1024, then HKDF-SHA3-256 | board: mlkem-native (commit e03f864) + the ESP platform's X25519; Tessa: OpenSSL | ephemeral | ek 1,568 B, ct 1,568 B |
| CWL1 admin operations (pair, unpair, plaintext fallback) | Tessa signs nonce, op, SHA3-256(payload) and the board fingerprint, ctx `cwl1-admin`; the board checks it | ML-DSA-87 | OpenSSL on Tessa, mldsa-native on the board | same Tessa identity key | sig 4,627 B |
| Firmware images (P4, ESP32 boards) | none: flashed over USB by hand, no signature checked | none | | | |
| GitHub releases / public snapshot | none: commits are not signed; integrity is the hosting's | none | | | |
| Harvester status, health log, assessment results | none: plain JSON on disk | none | | | |
| The pool's output | not signed (it is random data; a service would protect it in transit instead) | | | | |

So the code agrees with the starting view: **SLH-DSA isn't needed in the live link.** The link's
signatures are online and short-lived in meaning (each one only authenticates one handshake),
both ends already pin ML-DSA-87 keys, and an SLH-DSA-256f signature (49,856 B) would be over
seven times the size of the whole M2 message today (6,260 B). If ML-DSA were ever broken, the
fix for the link is to replace the algorithm and re-pair, which takes minutes.

Where SLH-DSA does make sense is on **long-lived things that someone checks later**: a signed
release of the public snapshot, firmware images, and an append-only health log or assessment
record. There a signature has to stay trustworthy for years, and SLH-DSA's security rests only
on the hash function, a different assumption from ML-DSA's lattices. Signing those with both
means one broken assumption isn't enough to forge them.

## Measured on Tessa (OpenSSL 4.0.4, i5-9600K, one core, run at nice 19 during the overnight test)

| Algorithm | Keygen | Sign | Verify | Signature | Public key |
|---|---|---|---|---|---|
| ML-DSA-87 | 1.7 ms | 1.1 ms | 0.29 ms | 4,627 B | 2,592 B |
| SLH-DSA-SHA2-256s | 44 ms | 627 ms | 0.83 ms | 29,792 B | 64 B |
| SLH-DSA-SHA2-256f | 2.8 ms | 60 ms | 1.6 ms | 49,856 B | 64 B |
| SLH-DSA-SHAKE-256s | 101 ms | 1,118 ms | 1.6 ms | 29,792 B | 64 B |
| SLH-DSA-SHAKE-256f | 5.8 ms | 120 ms | 3.2 ms | 49,856 B | 64 B |

(ML-DSA averaged over 200 signatures, the f variants over 20, the s variants over 3.)

For release-type signing, **SLH-DSA-SHA2-256s** fits best: signing is rare, so 0.6 s doesn't
matter, and its signature is the smaller one (29.8 kB). Verification is under 1 ms.

## Dual-signing design (both must verify)

- **What gets signed:** a small manifest, not the files themselves: format version, artifact
  name, version, UTC time, and the SHA3-512 of each file (for a release: the git tree hash and a
  tarball hash; for firmware: the image hash plus chip and version; for the health log: the hash
  of the previous entry, so the log is a chain).
- **Signatures:** `sig_mldsa = ML-DSA-87(sk1, manifest, ctx "cq-release-v1")` and
  `sig_slh = SLH-DSA-SHA2-256s(sk2, manifest, ctx "cq-release-v1")`. They go in a detached file
  `manifest.sig` holding both, with the fingerprints (SHA3-256) of both public keys.
- **Verify rule:** accept only if **both** verify against the pinned public keys, and the
  manifest hashes match the files. Any other result is a fail; there is no "either one".
- **Keys:** two new long-lived release keys, separate from the CWL1 identity keys (a release key
  should never sign handshakes). Kept offline, or at least outside the running services' reach;
  the public keys are published in the repository and the README. Planned rotation: yearly, with
  the new keys signed by the old ones.
- **Libraries:** OpenSSL 3.5 or newer has both (used above, already installed). For a board
  that would check firmware itself, mldsa-native is already there and `slhdsa-c` from the same
  PQ Code Package project is the matching C option; that is a later step, since the boards
  don't verify firmware today.
- **Cost:** about 0.6 s and 34 kB per signed release. Negligible.

## What it doesn't change

The CWL1 link, its keys and its pairing stay as they are. Nothing here needs a new NIST
assessment of any source: signatures protect records about the pool, not the entropy itself.

## Suggested order, for the maintainer to decide

1. Dual-signed manifests for the public snapshot (a `scripts/sign-release.sh` and
   `scripts/verify-release.sh`; the keys made by the maintainer, offline).
2. The same for the firmware images in the flash scripts (verify before flashing).
3. A hash-chained, dual-signed daily record of the assessment results and health counts.
