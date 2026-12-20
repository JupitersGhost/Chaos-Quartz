/*
 * ChaosWatcher v2 — Entropy estimation + NIST health tests
 *
 * Raw-source estimation (what may be credited):
 *   - SP 800-90B §6.3.1 most-common-value min-entropy, 99% upper bound
 *   - SP 800-90B §4.4.1 Repetition Count Test   (streaming)
 *   - SP 800-90B §4.4.2 Adaptive Proportion Test (streaming, W=512)
 *
 * Output diagnostics (never credited, published for the dashboard):
 *   - Per-byte Shannon entropy
 *   - Monobit frequency test  (SP 800-22 §2.1, erfc p-value)
 *   - Runs test               (SP 800-22 §2.3, erfc p-value)
 *
 * p-value convention: pass if p >= 0.01 (the 1% significance level used
 * throughout SP 800-22). Health-test alpha is 2^-20 per 90B §4.4.
 */

#include "cw_mixers.h"
#include <math.h>
#include <string.h>

/* M_LN2 is an X/Open extension, not ISO C. Newlib only exposes it under
 * __USE_MISC / _DEFAULT_SOURCE, which is not guaranteed across IDF
 * toolchain versions. Define it if the header did not. */
#ifndef M_LN2
#define M_LN2  0.69314718055994530942
#endif

#define CW_ALPHA 0.01f   /* SP 800-22 significance level */

/* 99% two-sided normal quantile, for the 90B MCV confidence bound. */
#define CW_Z_99  2.576

/* ── Per-byte Shannon entropy ─────────────────────── */
float cw_shannon_bytes(const uint8_t *buf, size_t len)
{
    if (!buf || len == 0) return 0.0f;
    uint32_t hist[256] = {0};
    for (size_t i = 0; i < len; i++) hist[buf[i]]++;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (hist[i]) {
            double p = (double)hist[i] / (double)len;
            h -= p * log2(p);
        }
    }
    return (float)h;   /* 0..8 bits per byte */
}

/* ── SP 800-90B §6.3.1 most-common-value min-entropy ──
 * p_hat = mode / N
 * p_u   = min(1, p_hat + Z * sqrt(p_hat * (1 - p_hat) / (N - 1)))
 * H_min = -log2(p_u)
 *
 * The confidence bound is what makes this conservative: it credits the
 * *worst plausible* p_max at 99%, not the observed one. */
static float clamp_h(double h)
{
    if (!(h == h)) return 0.0f;          /* NaN */
    if (h > 8.0) h = 8.0;
    if (h < 0.0) h = 0.0;
    return (float)h;
}

void cw_min_entropy_mcv_ex(const uint8_t *buf, size_t len, bool force,
                           float *point, float *lower)
{
    if (point) *point = 0.0f;
    if (lower) *lower = 0.0f;
    if (!buf || len < 2) return;
    if (!force && len < CW_MIN_SCORE_BYTES) return;

    uint32_t hist[256] = {0};
    for (size_t i = 0; i < len; i++) hist[buf[i]]++;

    uint32_t mode = 0;
    for (int i = 0; i < 256; i++) if (hist[i] > mode) mode = hist[i];

    double p_hat = (double)mode / (double)len;
    if (p_hat <= 0.0) return;

    /* Point estimate: the plain MCV figure. */
    if (point) *point = clamp_h(-log2(p_hat));

    /* Lower confidence bound: 99% upper bound on p_max. */
    if (lower) {
        double p_u = p_hat + CW_Z_99 * sqrt(p_hat * (1.0 - p_hat) / (double)(len - 1));
        if (p_u > 1.0) p_u = 1.0;
        *lower = (p_u > 0.0) ? clamp_h(-log2(p_u)) : 8.0f;
    }
}

float cw_min_entropy_mcv(const uint8_t *buf, size_t len, bool force)
{
    float lb = 0.0f;
    cw_min_entropy_mcv_ex(buf, len, force, NULL, &lb);
    return lb;
}

void cw_score(const uint8_t *buf, size_t len, float *shannon, float *min_entropy)
{
    if (shannon)     *shannon     = cw_shannon_bytes(buf, len);
    if (min_entropy) *min_entropy = cw_min_entropy_mcv(buf, len, false);
}

/* ── SP 800-90B §3.1.5.1.2 vetted-conditioner output entropy ──
 * Computed in log space: 2^512 is not representable, and the closed
 * form h_out = min(h_in, n' - log2(U)) avoids ever forming it.
 *
 *   log2(P_high) = -h_in
 *   log2(P_low)  = log2(1 - 2^-h_in) - log2(2^n' - 1)
 *   log2(omega)  = log2(U) + log2(P_low)
 *   h_out        = -max(log2(P_high), log2(omega))
 *                = min(h_in, -log2(omega))
 */
float cw_cond_output_entropy(uint32_t n_bits, uint32_t nw_bits, float h_in_bits)
{
    if (n_bits == 0 || nw_bits == 0) return 0.0f;
    if (!(h_in_bits > 0.0f)) return 0.0f;          /* also catches NaN */

    double n  = (double)n_bits;
    double np = (double)((nw_bits < n_bits) ? nw_bits : n_bits);   /* n' */
    double d  = n - np;                                            /* n - n' */

    /* U = 2^d + sqrt(2 * n' * 2^d * ln2). d is 0 for a hash conditioner
     * (output width == narrowest internal width); guard anyway. */
    if (d > 64.0) d = 64.0;                        /* keep pow() sane */
    double two_d = pow(2.0, d);
    double U = two_d + sqrt(2.0 * np * two_d * M_LN2);
    if (!(U > 0.0)) return 0.0f;

    double h_in = (double)h_in_bits;

    /* log2(1 - 2^-h_in): for h_in above ~40 this is indistinguishable
     * from 0, and log1p keeps it accurate below that. */
    double log2_one_minus = (h_in > 40.0)
        ? 0.0
        : log1p(-pow(2.0, -h_in)) / M_LN2;

    /* log2(2^n' - 1) = n' + log2(1 - 2^-n') */
    double log2_denom = np + ((np > 40.0) ? 0.0 : log1p(-pow(2.0, -np)) / M_LN2);

    double log2_omega = (log2(U) + log2_one_minus) - log2_denom;
    double h_from_omega = -log2_omega;

    double h_out = (h_in < h_from_omega) ? h_in : h_from_omega;
    if (h_out < 0.0) h_out = 0.0;
    if (h_out > n)   h_out = n;
    return (float)h_out;
}

bool cw_cond_is_full_entropy(uint32_t n_bits, float h_in_bits)
{
    return h_in_bits >= (float)n_bits + (float)CW_FULL_ENTROPY_MARGIN_BITS;
}

/* Pearson chi-square over the 256 byte values. Expectation for uniform
 * input is 255 (df). Kagura's ingest reads this out of the CHVS meta as
 * `chiSq`, so it must be the same statistic its own math.rs computes. */
float cw_chi_square_bytes(const uint8_t *buf, size_t len)
{
    if (!buf || len < CW_CHI_MIN_SAMPLES) return 0.0f;

    uint32_t hist[256] = {0};
    for (size_t i = 0; i < len; i++) hist[buf[i]]++;

    double e = (double)len / 256.0;
    double x2 = 0.0;
    for (int i = 0; i < 256; i++) {
        double d = (double)hist[i] - e;
        x2 += (d * d) / e;
    }
    return (float)x2;
}

/* ════════════════════════════════════════════════════
 *  90B §4.4 health-test cutoffs
 * ════════════════════════════════════════════════════ */

/* RCT: C = 1 + ceil(alpha_exp / H). A source claiming H bits/symbol
 * should not repeat one symbol more than C times in a row. */
uint32_t cw_rct_cutoff(float h_claim)
{
    if (h_claim <= 0.0f) return UINT32_MAX;   /* nothing claimed, never trips */
    double c = 1.0 + ceil((double)CW_HEALTH_ALPHA_EXP / (double)h_claim);
    if (c < 2.0) c = 2.0;
    if (c > (double)UINT32_MAX) return UINT32_MAX;
    return (uint32_t)c;
}

/* APT: with p = 2^-H and n = window - 1 trials, find the smallest k
 * whose binomial CDF reaches 1 - alpha, then add one for the reference
 * sample itself. Summed in log space so the p -> 1 tail (low claimed
 * entropy, where q^n underflows) stays numerically sound.
 *
 * Init-time only: ~window iterations with two lgamma calls each. */
uint32_t cw_apt_cutoff(float h_claim, uint32_t window)
{
    if (window < 2) return 2;
    if (h_claim <= 0.0f) return window;       /* nothing claimed, never trips */
    if (h_claim > 8.0f) h_claim = 8.0f;

    double p = pow(2.0, -(double)h_claim);
    if (p >= 1.0) return window;
    double q = 1.0 - p;

    const double alpha  = pow(2.0, -(double)CW_HEALTH_ALPHA_EXP);
    const double target = 1.0 - alpha;

    uint32_t n = window - 1;
    double lognf = lgamma((double)n + 1.0);
    double lp = log(p), lq = log(q);

    double cdf = 0.0;
    uint32_t k = 0;
    for (; k <= n; k++) {
        double lpmf = lognf
                    - lgamma((double)k + 1.0)
                    - lgamma((double)(n - k) + 1.0)
                    + (double)k * lp
                    + (double)(n - k) * lq;
        cdf += exp(lpmf);
        if (cdf >= target) break;
    }
    if (k > n) k = n;

    uint32_t c = k + 1;
    if (c > window) c = window;
    if (c < 2) c = 2;
    return c;
}

/* ════════════════════════════════════════════════════
 *  Streaming health tests
 * ════════════════════════════════════════════════════ */

void cw_health_init(cw_health_t *h, float h_claim, uint32_t apt_window)
{
    if (!h) return;
    memset(h, 0, sizeof(*h));
    if (apt_window < 2) apt_window = CW_APT_WINDOW;
    h->h_claim    = h_claim;
    h->rct_cutoff = cw_rct_cutoff(h_claim);
    h->apt_window = apt_window;
    h->apt_cutoff = cw_apt_cutoff(h_claim, apt_window);
    h->rct_primed = false;
    h->rct_run    = 0;
    h->apt_pos    = 0;
    h->apt_hits   = 0;
    h->ok         = true;
}

void cw_health_rearm(cw_health_t *h)
{
    if (!h) return;
    h->ok         = true;
    h->rct_primed = false;
    h->rct_run    = 0;
    h->apt_pos    = 0;
    h->apt_hits   = 0;
    /* rct_fails / apt_fails deliberately preserved — they are the
     * cumulative record the dashboard and the CHVS frame report. */
}

bool cw_health_feed(cw_health_t *h, const uint8_t *buf, size_t len)
{
    if (!h) return true;
    if (!buf || len == 0) return h->ok;

    for (size_t i = 0; i < len; i++) {
        uint8_t x = buf[i];

        /* ── RCT (90B §4.4.1): consecutive identical symbols ── */
        if (!h->rct_primed) {
            h->rct_last   = x;
            h->rct_run    = 1;
            h->rct_primed = true;
        } else if (x == h->rct_last) {
            h->rct_run++;
            if (h->rct_run >= h->rct_cutoff) {
                h->ok = false;
                h->rct_fails++;
                h->rct_run = 1;      /* restart the run, stay tripped */
            }
        } else {
            h->rct_last = x;
            h->rct_run  = 1;
        }

        /* ── APT (90B §4.4.2): non-overlapping windows, first sample of
         * each window is the reference; count how many of the window's
         * samples equal it (reference included). ── */
        if (h->apt_pos == 0) {
            h->apt_ref  = x;
            h->apt_hits = 1;         /* the reference counts as a match */
            h->apt_pos  = 1;
        } else {
            if (x == h->apt_ref) h->apt_hits++;
            h->apt_pos++;
        }

        if (h->apt_hits >= h->apt_cutoff) {
            h->ok = false;
            h->apt_fails++;
            h->apt_pos  = 0;         /* close the window early */
            h->apt_hits = 0;
        } else if (h->apt_pos >= h->apt_window) {
            h->apt_pos  = 0;         /* window passed */
            h->apt_hits = 0;
        }
    }
    return h->ok;
}

/* ════════════════════════════════════════════════════
 *  SP 800-22 output diagnostics
 * ════════════════════════════════════════════════════ */

static inline int get_bit(const uint8_t *buf, size_t bit_idx)
{
    return (buf[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1;
}

/* Monobit frequency test (SP 800-22 §2.1):
 * S_n = sum of +/-1 over all bits; s_obs = |S_n|/sqrt(n);
 * p = erfc(s_obs / sqrt(2)). */
static float monobit(const uint8_t *buf, size_t len, uint32_t *ones_out, uint32_t *bits_out)
{
    size_t n = len * 8;
    if (n == 0) { if (ones_out)*ones_out=0; if (bits_out)*bits_out=0; return 0.0f; }

    long s = 0;
    uint32_t ones = 0;
    for (size_t i = 0; i < n; i++) {
        if (get_bit(buf, i)) { s += 1; ones++; }
        else                 { s -= 1; }
    }
    if (ones_out) *ones_out = ones;
    if (bits_out) *bits_out = (uint32_t)n;

    double s_obs = fabs((double)s) / sqrt((double)n);
    return (float)erfc(s_obs / sqrt(2.0));
}

/* Runs test (SP 800-22 §2.3). Prereq: proportion of ones within tau of
 * 0.5; then count runs V_n and compute the erfc p-value. */
static float runs(const uint8_t *buf, size_t len)
{
    size_t n = len * 8;
    if (n < 2) return 0.0f;

    size_t ones = 0;
    for (size_t i = 0; i < n; i++) ones += get_bit(buf, i);
    double pi = (double)ones / (double)n;

    double tau = 2.0 / sqrt((double)n);
    if (fabs(pi - 0.5) >= tau) return 0.0f;   /* fails prerequisite */

    size_t vn = 1;                            /* V_n = 1 + transitions */
    for (size_t i = 1; i < n; i++)
        if (get_bit(buf, i) != get_bit(buf, i - 1)) vn++;

    double num = fabs((double)vn - 2.0 * (double)n * pi * (1.0 - pi));
    double den = 2.0 * sqrt(2.0 * (double)n) * pi * (1.0 - pi);
    if (den == 0.0) return 0.0f;
    return (float)erfc(num / den);
}

void cw_validate(const uint8_t *buf, size_t len, cw_test_result_t *r)
{
    if (!r) return;
    memset(r, 0, sizeof(*r));
    if (!buf || len == 0) return;

    r->shannon     = cw_shannon_bytes(buf, len);
    /* force=false on purpose. A conditioned block is 64 bytes, and the
     * MCV estimator over 64 samples is capped near 3 bits/byte even for
     * a perfect SHA3 digest. Reporting that number would be the exact
     * small-window trap this rewrite exists to remove, so the estimator
     * returns 0.0 instead. The orchestrator accumulates conditioned
     * output into a full 8192-byte window and scores that. */
    r->min_entropy = cw_min_entropy_mcv(buf, len, false);
    r->monobit_p   = monobit(buf, len, &r->ones, &r->total_bits);
    r->monobit_ok  = (r->monobit_p >= CW_ALPHA);
    r->runs_p      = runs(buf, len);
    r->runs_ok     = (r->runs_p >= CW_ALPHA);
}

/* ── One-shot windowed APT for offline analysis ─────── */
bool cw_apt(const uint8_t *buf, size_t len, uint32_t window, uint32_t cutoff)
{
    if (!buf || len == 0 || window < 2 || cutoff == 0) return true;

    size_t i = 0;
    while (i + window <= len) {
        uint8_t ref = buf[i];
        uint32_t count = 1;   /* the reference sample counts as 1 per 90B */
        for (uint32_t j = 1; j < window; j++) {
            if (buf[i + j] == ref) {
                count++;
                if (count >= cutoff) return false;   /* window failed */
            }
        }
        i += window;
    }
    return true;
}
