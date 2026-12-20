/*
 * ChaosWatcher v2 — SHA3 conditioning (vendored Keccak, FIPS 202)
 *
 * Compact, dependency-free Keccak-f[1600] + SHA3-256/512. Verified
 * against the FIPS 202 known-answer vectors for the empty message:
 *   SHA3-256("") = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
 *   SHA3-512("") = a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6
 *                  15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26
 *
 * Conditioning: hash credited raw bytes, then optionally fold a Tier-2
 * stir buffer into the same absorb. Output is the digest.
 */

#include "cw_mixers.h"
#include <string.h>

/* ── Keccak-f[1600] ───────────────────────────────── */
#define KECCAK_ROUNDS 24

static const uint64_t RC[KECCAK_ROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const int RHO[24] = {
     1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
    27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44,
};

static const int PI[24] = {
    10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
    15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1,
};

static inline uint64_t rol64(uint64_t x, int n) { return (x << n) | (x >> (64 - n)); }

static void keccak_f(uint64_t st[25])
{
    for (int round = 0; round < KECCAK_ROUNDS; round++) {
        uint64_t bc[5], t;

        /* Theta */
        for (int i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rol64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }

        /* Rho + Pi */
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = PI[i];
            bc[0] = st[j];
            st[j] = rol64(t, RHO[i]);
            t = bc[0];
        }

        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++)
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }

        /* Iota */
        st[0] ^= RC[round];
    }
}

/* ── SHA3 (FIPS 202): rate r = 1600 - 2*capacity; pad 0x06 ... 0x80 ── */
static void sha3_core(const uint8_t *in, size_t in_len,
                      const uint8_t *in2, size_t in2_len,
                      uint8_t *out, size_t out_len, size_t rate_bytes)
{
    uint64_t st[25];
    memset(st, 0, sizeof(st));
    uint8_t *sb = (uint8_t *)st;   /* byte view (LE absorb, FIPS 202 on LE) */

    size_t pt = 0;

    /* Absorb a logical concatenation of in || in2 without copying. */
    for (int pass = 0; pass < 2; pass++) {
        const uint8_t *p = (pass == 0) ? in : in2;
        size_t n        = (pass == 0) ? in_len : in2_len;
        for (size_t i = 0; i < n; i++) {
            sb[pt++] ^= p[i];
            if (pt == rate_bytes) { keccak_f(st); pt = 0; }
        }
    }

    /* Padding: 0x06 at current position, 0x80 at last rate byte. */
    sb[pt] ^= 0x06;
    sb[rate_bytes - 1] ^= 0x80;
    keccak_f(st);

    /* Squeeze (single permutation suffices: out_len <= rate for 256/512). */
    size_t got = 0;
    while (got < out_len) {
        size_t take = out_len - got;
        if (take > rate_bytes) take = rate_bytes;
        memcpy(out + got, sb, take);
        got += take;
        if (got < out_len) keccak_f(st);
    }
}

size_t cw_sha3(cw_sha3_bits_t bits, const uint8_t *in, size_t in_len, uint8_t *out)
{
    size_t out_len, rate;
    if (bits == CW_SHA3_512) { out_len = 64; rate = 72;  /* 1600-1024=576 bits */ }
    else                     { out_len = 32; rate = 136; /* 1600-512 =1088 bits*/ }
    sha3_core(in, in_len, NULL, 0, out, out_len, rate);
    return out_len;
}

void cw_sha3_256_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32])
{
    sha3_core(a, alen, b, blen, out, 32, 136);
}

size_t cw_condition(cw_sha3_bits_t bits,
                    const uint8_t *raw, size_t raw_len,
                    const uint8_t *stir, size_t stir_len,
                    uint8_t *out)
{
    size_t out_len, rate;
    if (bits == CW_SHA3_512) { out_len = 64; rate = 72; }
    else                     { out_len = 32; rate = 136; }
    /* Hash credited raw bytes, then fold the Tier-2 stir into the same
     * sponge. Stir adds defense-in-depth but is NOT counted toward the
     * min-entropy budget (the orchestrator handles that accounting). */
    sha3_core(raw, raw_len, stir, stir_len, out, out_len, rate);
    return out_len;
}
