/* kat_board: the boards' own post-quantum code (mlkem-native for ML-KEM-1024, mldsa-native for
 * ML-DSA-87, as vendored in tessa-chaos-watcher/components/cwlink/pq, unchanged), built for the
 * host and driven by the same line protocol as kat_ossl:
 *   kemkeygen ML-KEM-1024 <d> <z>        kemencap ML-KEM-1024 <ek> <m>    kemdecap ML-KEM-1024 <dk> <c>
 *   kemekcheck|kemdkcheck ML-KEM-1024 <key>
 *   dsakeygen ML-DSA-87 <seed>   dsasign ML-DSA-87 <sk> <msg> <ctx> <rnd|-> <ext|int|mu>
 *   dsaverify ML-DSA-87 <pk> <msg> <ctx> <sig> <ext|int|mu>
 * Other parameter sets answer "ERR set": the boards only use these two. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef BOARD_KEM
#define MLK_CONFIG_FILE "kat_mlkem_config.h"
#include "mlkem_native.c"
#include "mlkem_native.h"
#define SET "ML-KEM-1024"
#else
#define MLD_CONFIG_FILE "kat_mldsa_config.h"
#include "mldsa_native.c"
#include "mldsa_native.h"
#define SET "ML-DSA-87"
#endif

#define MAXB (1 << 16)
static unsigned char *hx(const char *s, size_t *n) {
    static unsigned char bufs[8][MAXB]; static int k;
    unsigned char *b = bufs[k]; k = (k + 1) % 8;
    *n = 0;
    if (!s || !strcmp(s, "-")) return b;
    for (size_t i = 0; s[i] && s[i + 1] && *n < MAXB; i += 2) { unsigned v; sscanf(s + i, "%2x", &v); b[(*n)++] = (unsigned char)v; }
    return b;
}
static void ph(const unsigned char *b, size_t n) { putchar(' '); for (size_t i = 0; i < n; i++) printf("%02X", b[i]); }

int main(void) {
    static char line[1 << 18];
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof line, stdin)) {
        char *t[10] = {0}; int nt = 0;
        for (char *s = strtok(line, " \n"); s && nt < 10; s = strtok(NULL, " \n")) t[nt++] = s;
        if (nt < 2) { puts("ERR bad command"); continue; }
        if (strcmp(t[1], SET)) { puts("ERR set"); continue; }
        size_t a, b, c, d; (void)c; (void)d;
#ifdef BOARD_KEM
        static uint8_t pk[MLKEM1024_PUBLICKEYBYTES], sk[MLKEM1024_SECRETKEYBYTES], ct[MLKEM1024_CIPHERTEXTBYTES], ss[MLKEM_BYTES];
        if (!strcmp(t[0], "kemkeygen") && nt == 4) {
            uint8_t coins[64]; unsigned char *dd = hx(t[2], &a), *z = hx(t[3], &b);
            if (a != 32 || b != 32) { puts("ERR len"); continue; }
            memcpy(coins, dd, 32); memcpy(coins + 32, z, 32);
            if (cw_mlkem_keypair_derand(pk, sk, coins)) { puts("ERR keygen"); continue; }
            fputs("OK", stdout); ph(pk, sizeof pk); ph(sk, sizeof sk); putchar('\n');
        } else if (!strcmp(t[0], "kemencap") && nt == 4) {
            unsigned char *ek = hx(t[2], &a), *m = hx(t[3], &b);
            if (a != sizeof pk || b != 32 || cw_mlkem_enc_derand(ct, ss, ek, m)) { puts("OK FAIL"); continue; }
            fputs("OK", stdout); ph(ct, sizeof ct); ph(ss, sizeof ss); putchar('\n');
        } else if (!strcmp(t[0], "kemdecap") && nt == 4) {
            unsigned char *dk = hx(t[2], &a), *c_ = hx(t[3], &b);
            if (a != sizeof sk || b != sizeof ct || cw_mlkem_dec(ss, c_, dk)) { puts("OK FAIL"); continue; }
            fputs("OK", stdout); ph(ss, sizeof ss); putchar('\n');
        } else if (!strcmp(t[0], "kemekcheck") && nt == 3) {
            unsigned char *k = hx(t[2], &a);
            puts(a == sizeof pk && cw_mlkem_check_pk(k) == 0 ? "OK PASS" : "OK FAIL");
        } else if (!strcmp(t[0], "kemdkcheck") && nt == 3) {
            unsigned char *k = hx(t[2], &a);
            puts(a == sizeof sk && cw_mlkem_check_sk(k) == 0 ? "OK PASS" : "OK FAIL");
        } else puts("ERR bad command");
#else
        static uint8_t pk[MLDSA87_PUBLICKEYBYTES], sk[MLDSA87_SECRETKEYBYTES], sig[MLDSA87_BYTES];
        if (!strcmp(t[0], "dsakeygen") && nt == 3) {
            unsigned char *s = hx(t[2], &a);
            if (a != MLDSA_SEEDBYTES || cw_mldsa_keypair_internal(pk, sk, s)) { puts("ERR keygen"); continue; }
            fputs("OK", stdout); ph(pk, sizeof pk); ph(sk, sizeof sk); putchar('\n');
        } else if ((!strcmp(t[0], "dsasign") || !strcmp(t[0], "dsaverify")) && nt == 7) {
            int sign = t[0][3] == 's';
            unsigned char *k = hx(t[2], &a), *m = hx(t[3], &b), *cx = hx(t[4], &c), *x5 = hx(t[5], &d);
            const char *iface = t[6];
            int mu = !strcmp(iface, "mu"), ext = !strcmp(iface, "ext");
            uint8_t pre[2 + 255]; size_t prelen = 0;
            if (ext) { if (c > 255) { puts(sign ? "ERR ctx" : "OK FAIL"); continue; } pre[0] = 0; pre[1] = (uint8_t)c; memcpy(pre + 2, cx, c); prelen = 2 + c; }
            if (sign) {
                uint8_t rnd[MLDSA_RNDBYTES] = {0};
                if (d && d != sizeof rnd) { puts("ERR rnd"); continue; }
                if (d) memcpy(rnd, x5, d);
                if (a != sizeof sk || cw_mldsa_signature_internal(sig, m, b, pre, prelen, rnd, k, mu)) { puts("ERR sign"); continue; }
                fputs("OK", stdout); ph(sig, sizeof sig); putchar('\n');
            } else {
                int ok = a == sizeof pk && d == sizeof sig && cw_mldsa_verify_internal(x5, m, b, pre, prelen, k, mu) == 0;
                puts(ok ? "OK PASS" : "OK FAIL");
            }
        } else puts("ERR bad command");
#endif
    }
    return 0;
}
