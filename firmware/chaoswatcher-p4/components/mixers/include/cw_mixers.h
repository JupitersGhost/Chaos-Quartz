/*
 * ChaosWatcher v2 — Mixers Component (public header)
 *
 * Two jobs:
 *   1. Conditioning: SHA3-256 / SHA3-512 over the raw entropy pool,
 *      producing the conditioned output block. Vendored Keccak so the
 *      build does not depend on mbedTLS SHA3 availability across IDF
 *      versions.
 *   2. Estimation + validation: NIST SP 800-90B min-entropy estimation
 *      and health tests (RCT / APT) on raw sources, plus SP 800-22
 *      style output diagnostics (Shannon, Monobit, Runs).
 *
 * ── Scoring-window discipline ────────────────────────────────────────
 * Entropy estimators are biased by their own sample count. The 90B
 * most-common-value estimator can never report more than log2(N) bits
 * per symbol, so scoring a 32-byte batch caps the estimate at 5.0
 * bits/byte no matter how good the source is. Measured on true random
 * data (400 trials per size):
 *
 *     N bytes    Shannon (mean)    MCV H_min (mean)
 *        256         7.178              4.638
 *       1024         7.810              5.749
 *       4096         7.955              6.606
 *       8192         7.978              6.932
 *      16384         7.989              7.192
 *
 * Every estimator here therefore refuses to score below
 * CW_MIN_SCORE_BYTES and reports 0.0 instead of a misleadingly low
 * number. Callers must accumulate a full scoring window first.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "chaoswatcher.h"   /* cw_sha3_bits_t */

#ifdef __cplusplus
extern "C" {
#endif

/* Minimum samples an estimator will accept. Below this the estimate is
 * dominated by the window size rather than the source. Tied to the ring
 * size in chaoswatcher.h so the two can never drift apart. */
#define CW_MIN_SCORE_BYTES   ((size_t)CW_SCORE_RING)

/* Health-test false-positive rate, as a negative power of two.
 * NIST SP 800-90B §4.4 recommends alpha in [2^-40, 2^-20]. */
#define CW_HEALTH_ALPHA_EXP  20

/* NIST SP 800-90B §4.4.2 recommended APT window for non-binary sources. */
#define CW_APT_WINDOW        512u

/* ── SHA3 one-shot ────────────────────────────────
 * bits = 256 -> 32-byte digest; bits = 512 -> 64-byte digest.
 * out must hold at least (bits/8) bytes. Returns digest length, or 0. */
size_t cw_sha3(cw_sha3_bits_t bits, const uint8_t *in, size_t in_len, uint8_t *out);

/* SHA3-256 over a || b, without copying them together (used by the CWL1 link). */
void cw_sha3_256_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]);

/* ── Conditioning ─────────────────────────────────
 * Condition `raw` (the entropy pool) into `out`. Optionally folds a
 * Tier-2 "stir" buffer into the sponge after the credited raw bytes
 * (stir may be NULL/0). Returns conditioned length (bits/8). */
size_t cw_condition(cw_sha3_bits_t bits,
                    const uint8_t *raw, size_t raw_len,
                    const uint8_t *stir, size_t stir_len,
                    uint8_t *out);

/* ════════════════════════════════════════════════════
 *  Entropy estimation
 * ════════════════════════════════════════════════════ */

/* Per-byte Shannon entropy, 0..8 bits. Returns 0.0 for len == 0.
 * Note this is NOT a min-entropy estimate and must not be credited. */
float cw_shannon_bytes(const uint8_t *buf, size_t len);

/* NIST SP 800-90B §6.3.1 most-common-value min-entropy estimator.
 *
 * Reports TWO numbers, and the distinction matters for interop:
 *
 *   point : H = -log2(p_hat),  p_hat = mode/N
 *           The plain estimate. This is what most fleet dashboards show,
 *           and what a per-window "how is this source doing" figure
 *           should be compared against.
 *
 *   lower : H = -log2(p_u),  p_u = p_hat + 2.576*sqrt(p_hat(1-p_hat)/(N-1))
 *           The 99% upper confidence bound on p_max, i.e. the LOWER
 *           confidence bound on entropy. This is the only number that
 *           may be credited toward an entropy budget.
 *
 * Publishing one without saying which it is makes two nodes look
 * different when they are measuring the same thing. Both are exported.
 *
 * Either pointer may be NULL. Both are set to 0.0 if
 * len < CW_MIN_SCORE_BYTES — an honest "not enough data" rather than a
 * window-limited underestimate. `force` bypasses that check for offline
 * analysis of a known-size capture. */
void cw_min_entropy_mcv_ex(const uint8_t *buf, size_t len, bool force,
                           float *point, float *lower);

/* Backwards-compatible shorthand: returns the LOWER bound (creditable). */
float cw_min_entropy_mcv(const uint8_t *buf, size_t len, bool force);

/* Convenience: Shannon + MCV lower bound over one buffer. */
void cw_score(const uint8_t *buf, size_t len, float *shannon, float *min_entropy);

/* ════════════════════════════════════════════════════
 *  Conditioned-output entropy (SP 800-90B §3.1.5.1.2)
 * ════════════════════════════════════════════════════ */

/* Output entropy of a VETTED conditioning function.
 *
 * Running a min-entropy ESTIMATOR over conditioned output is a category
 * error. A histogram of SHA3 output measures the sampling noise of the
 * histogram, not the entropy of the bytes: 16 KB of perfect SHA3-512
 * output "measures" ~6.99 bits/byte by MCV, which would under-claim the
 * real figure by 13%. SP 800-90B does not estimate conditioned output —
 * it DERIVES it from the input entropy and the conditioner's geometry:
 *
 *     n'     = min(n, nw)
 *     U      = 2^(n-n') + sqrt(2 * n' * 2^(n-n') * ln 2)
 *     P_high = 2^(-h_in)
 *     P_low  = (1 - 2^(-h_in)) / (2^n' - 1)
 *     h_out  = -log2(max(P_high, U * P_low))
 *
 * which reduces to h_out = min(h_in, n' - log2(U)). The ceiling term is
 * why a vetted conditioner never quite reaches its output width:
 *
 *     SHA3-256 (n = nw = 256):  ceiling 251.690 bits  (7.8653 bits/byte)
 *     SHA3-512 (n = nw = 512):  ceiling 507.211 bits  (7.9252 bits/byte)
 *
 * SHA3 is a vetted conditioning function under 90B Table 1. `nw` is the
 * narrowest internal width; for a hash used as a conditioner that is the
 * digest length.
 *
 * Arguments and result are in BITS. h_in is the credited min-entropy fed
 * into the conditioner. */
float cw_cond_output_entropy(uint32_t n_bits, uint32_t nw_bits, float h_in_bits);

/* SP 800-90C full-entropy criterion for a vetted conditioner: the output
 * may be treated as full entropy when the input carries at least the
 * output width plus a 64-bit margin. */
#define CW_FULL_ENTROPY_MARGIN_BITS  64
bool cw_cond_is_full_entropy(uint32_t n_bits, float h_in_bits);

/* Pearson chi-square goodness-of-fit over the 256 byte values:
 *   X2 = sum_i (o_i - e)^2 / e,  e = len / 256
 * For uniform input the expectation is 255 (the degrees of freedom).
 *
 * The fleet convention (Kagura ofuda.py) is that a chi-square below
 * CW_CHI_MIN_SAMPLES samples is small-sample noise rather than a quality
 * signal and must be reported as "not sufficient" instead of as a
 * number. Returns 0.0 below that threshold. */
#define CW_CHI_MIN_SAMPLES  1280u
float cw_chi_square_bytes(const uint8_t *buf, size_t len);

/* ════════════════════════════════════════════════════
 *  NIST SP 800-90B §4.4 continuous health tests
 * ════════════════════════════════════════════════════ */

/* Cutoff for the Repetition Count Test given a claimed per-symbol
 * min-entropy: C = 1 + ceil(alpha_exp / H). (90B §4.4.1) */
uint32_t cw_rct_cutoff(float h_claim);

/* Cutoff for the Adaptive Proportion Test over `window` 8-bit symbols
 * given a claimed per-symbol min-entropy. Derived from the binomial
 * tail at alpha = 2^-CW_HEALTH_ALPHA_EXP. (90B §4.4.2)
 *
 * Reference values at window = 512:
 *     H = 8.0 -> 13    H = 6.0 -> 25    H = 2.0 -> 177
 *     H = 7.0 -> 17    H = 4.0 -> 62    H = 1.0 -> 310
 *
 * The previous build hardcoded 410 (~80%), which a source stuck on a
 * single byte 199 times out of 256 would still pass. */
uint32_t cw_apt_cutoff(float h_claim, uint32_t window);

/* Streaming health-test state (cw_health_t) is declared in
 * chaoswatcher.h, because it is embedded in cw_src_stat_t in the shared
 * global state. Only the operations on it live here — defining the
 * struct in both headers is a redefinition error. */

/* Initialise (or re-arm) health state for a claimed min-entropy. */
void cw_health_init(cw_health_t *h, float h_claim, uint32_t apt_window);

/* Feed samples. Returns the current ok state (false == tripped).
 * Once tripped, stays tripped until cw_health_rearm(). */
bool cw_health_feed(cw_health_t *h, const uint8_t *buf, size_t len);

/* Clear the tripped flag and restart both windows, preserving the
 * cumulative failure counters. Used by the recovery path so a transient
 * stall does not disable a source permanently. */
void cw_health_rearm(cw_health_t *h);

/* ════════════════════════════════════════════════════
 *  SP 800-22 output diagnostics
 * ════════════════════════════════════════════════════ */

typedef struct {
    float    shannon;       /* per-byte Shannon entropy, 0..8 bits      */
    float    min_entropy;   /* 90B MCV, 0.0 if below the scoring window */
    bool     monobit_ok;    /* balanced 0/1 bits within tolerance       */
    float    monobit_p;     /* monobit p-value (erfc-based)             */
    bool     runs_ok;       /* runs test within tolerance               */
    float    runs_p;        /* runs p-value                             */
    uint32_t ones;          /* bit count (diagnostic)                   */
    uint32_t total_bits;
} cw_test_result_t;

/* Shannon + MCV + Monobit + Runs over a block. */
void cw_validate(const uint8_t *buf, size_t len, cw_test_result_t *r);

/* ── One-shot windowed APT, for offline analysis of a captured buffer ──
 * Returns true if no window reached `cutoff`. Prefer cw_health_feed()
 * on the live path; this exists for host-side validation. */
bool cw_apt(const uint8_t *buf, size_t len, uint32_t window, uint32_t cutoff);

#ifdef __cplusplus
}
#endif
