/* kat_board_sha3: the P4's own SHA3 (components/mixers/cw_sha3.c) and the CWL1 HMAC-SHA3-256 /
 * HKDF-SHA3-256 (components/cwlink/cwlink_proto.c), unchanged, built for the host. Same line
 * protocol as kat_ossl:
 *   sha3 <256|512> <msg>                          -> digest (cw_sha3)
 *   sha3mct <256|512> <seed>                      -> 100 digests (ACVP MCT)
 *   sha3ldt <256|512> <content> <fullLenBytes>    -> digest of content repeated (built in RAM)
 *   sha3_2 <msgA> <msgB>                          -> SHA3-256(A||B) (cw_sha3_256_2, as CWL1 uses it)
 *   hmac SHA3-256 <key> <msg> <lenBytes>          -> cwl_hmac_sha3_256, first lenBytes
 *   hkdf3 <salt> <ikm> <infoHex>                  -> cwl_hkdf_sha3_256 (32 bytes)
 * The platform hooks map cwp_sha3_256_2 to cw_sha3_256_2, exactly as cwlink_platform_esp.c does.
 * The handshake's other hooks are link stubs that fail: no handshake runs here. */
#include "cw_mixers.h"
#include "cwlink_proto.h"
#include "cwlink_platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void cwp_sha3_256_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]) { cw_sha3_256_2(a, alen, b, blen, out); }
void cwp_wipe(void *p, size_t n) { volatile uint8_t *q = p; while (n--) *q++ = 0; }
int cwp_x25519_keygen(uint8_t sk[32], uint8_t pk[32]) { (void)sk; (void)pk; return -1; }
int cwp_x25519(uint8_t ss[32], const uint8_t sk[32], const uint8_t p[32]) { (void)ss; (void)sk; (void)p; return -1; }
int cwp_gcm_seal(const uint8_t k[32], const uint8_t iv[12], const uint8_t *aad, size_t al, const uint8_t *pt, size_t n, uint8_t *ct, uint8_t tag[16])
{ (void)k; (void)iv; (void)aad; (void)al; (void)pt; (void)n; (void)ct; (void)tag; return -1; }
int cwp_gcm_open(const uint8_t k[32], const uint8_t iv[12], const uint8_t *aad, size_t al, const uint8_t *ct, size_t n, const uint8_t tag[16], uint8_t *pt)
{ (void)k; (void)iv; (void)aad; (void)al; (void)ct; (void)n; (void)tag; (void)pt; return -1; }
int cwlink_randombytes(uint8_t *out, size_t n) { (void)out; (void)n; return -1; }
int cw_mlkem_enc(uint8_t ct[CW_MLKEM_CT], uint8_t ss[CW_MLKEM_SS], const uint8_t pk[CW_MLKEM_PK]) { (void)ct; (void)ss; (void)pk; return -1; }
int cw_mldsa_signature(uint8_t sig[CW_MLDSA_SIG], const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t sk[CW_MLDSA_SK])
{ (void)sig; (void)m; (void)mlen; (void)ctx; (void)ctxlen; (void)sk; return -1; }
int cw_mldsa_verify(const uint8_t sig[CW_MLDSA_SIG], const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t pk[CW_MLDSA_PK])
{ (void)sig; (void)m; (void)mlen; (void)ctx; (void)ctxlen; (void)pk; return -1; }

#define MAXB (1 << 20)
static unsigned char *hx(const char *s, size_t *n) {
    static unsigned char *bufs[4]; static int k;
    unsigned char *b = bufs[k] ? bufs[k] : (bufs[k] = malloc(MAXB));
    k = (k + 1) % 4; *n = 0;
    if (!s || !strcmp(s, "-")) return b;
    for (size_t i = 0; s[i] && s[i + 1] && *n < MAXB; i += 2) { unsigned v; sscanf(s + i, "%2x", &v); b[(*n)++] = (unsigned char)v; }
    return b;
}
static void ph(const unsigned char *b, size_t n) { putchar(' '); for (size_t i = 0; i < n; i++) printf("%02X", b[i]); }

int main(void) {
    static char line[4 << 20];
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof line, stdin)) {
        char *t[8] = {0}; int nt = 0;
        for (char *s = strtok(line, " \n"); s && nt < 8; s = strtok(NULL, " \n")) t[nt++] = s;
        size_t a, b, c; uint8_t o[64];
        if (nt == 3 && !strcmp(t[0], "sha3")) {
            unsigned char *m = hx(t[2], &a);
            int bits = atoi(t[1]);
            if (bits != 256 && bits != 512) { puts("ERR bits"); continue; }
            size_t n = cw_sha3(bits == 512 ? CW_SHA3_512 : CW_SHA3_256, m, a, o);
            fputs("OK", stdout); ph(o, n); putchar('\n');
        } else if (nt == 3 && !strcmp(t[0], "sha3mct")) {
            int bits = atoi(t[1]); size_t L = bits / 8;
            unsigned char *seed = hx(t[2], &a), md[64];
            if ((bits != 256 && bits != 512) || a != L) { puts("ERR mct"); continue; }
            memcpy(md, seed, L);
            fputs("OK", stdout);
            for (int j = 0; j < 100; j++) {
                for (int i = 0; i < 1000; i++) cw_sha3(bits == 512 ? CW_SHA3_512 : CW_SHA3_256, md, L, md);
                ph(md, L);
            }
            putchar('\n');
        } else if (nt == 4 && !strcmp(t[0], "sha3ldt")) {
            /* cw_sha3 is one-shot (as on the board), so the whole message is built in memory */
            int bits = atoi(t[1]); unsigned char *ct = hx(t[2], &a); unsigned long long full = strtoull(t[3], NULL, 10);
            if (!a || full > (2ULL << 30) || full % a) { puts("ERR ldt"); continue; }
            unsigned char *big = malloc(full);
            if (!big) { puts("ERR memory"); continue; }
            for (unsigned long long off = 0; off < full; off += a) memcpy(big + off, ct, a);
            size_t n = cw_sha3(bits == 512 ? CW_SHA3_512 : CW_SHA3_256, big, full, o);
            free(big);
            fputs("OK", stdout); ph(o, n); putchar('\n');
        } else if (nt == 3 && !strcmp(t[0], "sha3_2")) {
            unsigned char *x = hx(t[1], &a), *y = hx(t[2], &b);
            cw_sha3_256_2(x, a, y, b, o);
            fputs("OK", stdout); ph(o, 32); putchar('\n');
        } else if (nt == 5 && !strcmp(t[0], "hmac") && !strcmp(t[1], "SHA3-256")) {
            unsigned char *k = hx(t[2], &a), *m = hx(t[3], &b); size_t want = atoi(t[4]);
            if (want > 32) { puts("ERR len"); continue; }
            cwl_hmac_sha3_256(k, a, m, b, o);
            fputs("OK", stdout); ph(o, want); putchar('\n');
        } else if (nt == 4 && !strcmp(t[0], "hkdf3")) {
            unsigned char *s = hx(t[1], &a), *k = hx(t[2], &b), *in = hx(t[3], &c);
            char info[64];
            if (c >= 63 || memchr(in, 0, c)) { puts("ERR info"); continue; }
            memcpy(info, in, c); info[c] = 0;
            cwl_hkdf_sha3_256(s, a, k, b, info, o);
            fputs("OK", stdout); ph(o, 32); putchar('\n');
        } else if (nt == 2 && !strcmp(t[0], "hmac")) {
            puts("ERR set");
        } else puts("ERR bad command");
    }
    return 0;
}
