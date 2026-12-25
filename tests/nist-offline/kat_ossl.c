/* kat_ossl: runs one known-answer operation per input line on the system OpenSSL (the same
 * libcrypto Tessa's harvester links for CWL1). Input lines, hex fields, "-" = empty:
 *   sha3 <256|512> <msg>                          -> digest
 *   hkdf <digest> <salt> <ikm> <info> <lenBytes>   -> derived key (HKDF extract+expand)
 *   ctrdrbg <cipher> <df> <pr> <ent> <nonce> <perso> <entR|entPR1> <adinR> <adin1> <entPR2> <adin2> <bytes>
 *   sha3mct <256|512> <seed>                      -> 100 digests (standard ACVP MCT), space-separated
 *   sha3ldt <256|512> <content> <fullLenBytes>    -> digest of content repeated to fullLen bytes
 *   hmac <SHA2-256|SHA3-256> <key> <msg> <macbytes> -> mac
 *   gcmenc <key> <iv> <aad> <pt> <tagbytes>       -> ct tag
 *   gcmdec <key> <iv> <aad> <ct> <tag>            -> pt | FAIL
 *   kemkeygen <ML-KEM-n> <d> <z>                  -> ek dk
 *   kemencap <ML-KEM-n> <ek> <m>                  -> c k
 *   kemdecap <ML-KEM-n> <dk> <c>                  -> k | FAIL
 *   kemekcheck <ML-KEM-n> <ek>                    -> PASS | FAIL      (key import check)
 *   kemdkcheck <ML-KEM-n> <dk>                    -> PASS | FAIL
 *   dsakeygen <ML-DSA-n> <seed>                   -> pk sk
 *   dsasign <ML-DSA-n> <sk> <msg|mu> <ctx> <rnd|-> <iface:ext|int|mu> -> sig
 *   dsaverify <ML-DSA-n> <pk> <msg|mu> <ctx> <sig> <iface> -> PASS | FAIL
 *   x25519 <scalar> <u>                           -> out
 * Output: "OK <fields...>" or "ERR <why>". Nothing here touches Tessa's keys or pool. */
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXB (1 << 20)
static unsigned char *hx(const char *s, size_t *n) {
    static unsigned char *bufs[8]; static int k;
    unsigned char *b = bufs[k] ? bufs[k] : (bufs[k] = malloc(MAXB));
    k = (k + 1) % 8;
    *n = 0;
    if (!s || !strcmp(s, "-")) return b;
    size_t l = strlen(s);
    for (size_t i = 0; i + 1 < l && *n < MAXB; i += 2) { unsigned v; sscanf(s + i, "%2x", &v); b[(*n)++] = (unsigned char)v; }
    return b;
}
static void ph(const unsigned char *b, size_t n) { if (!n) { fputs(" -", stdout); return; } putchar(' '); for (size_t i = 0; i < n; i++) printf("%02X", b[i]); }

static int sha3(int bits, const unsigned char *m, size_t n, unsigned char *out) {
    unsigned int ol; return EVP_Digest(m, n, out, &ol, bits == 256 ? EVP_sha3_256() : EVP_sha3_512(), NULL);
}

static EVP_PKEY *raw(const char *alg, const unsigned char *b, size_t n, int priv) {
    return priv ? EVP_PKEY_new_raw_private_key_ex(NULL, alg, NULL, b, n) : EVP_PKEY_new_raw_public_key_ex(NULL, alg, NULL, b, n);
}
static int export(EVP_PKEY *k, const char *name, unsigned char *out, size_t cap, size_t *n) {
    return EVP_PKEY_get_octet_string_param(k, name, out, cap, n);
}
static EVP_PKEY *keygen_seed(const char *alg, const unsigned char *seed, size_t sl) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[] = { OSSL_PARAM_construct_octet_string("seed", (void *)seed, sl), OSSL_PARAM_construct_end() };
    if (c && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_CTX_set_params(c, p) == 1) EVP_PKEY_generate(c, &k);
    EVP_PKEY_CTX_free(c);
    return k;
}

int main(void) {
    static char line[8 * MAXB];
    static unsigned char o1[MAXB], o2[MAXB];
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof line, stdin)) {
        char *t[16] = {0}; int nt = 0;
        for (char *s = strtok(line, " \n"); s && nt < 16; s = strtok(NULL, " \n")) t[nt++] = s;
        if (!nt) continue;
        size_t a, b, c, d, e, n1 = 0, n2 = 0;
        const char *cmd = t[0];
        int ok = 0;
        if (!strcmp(cmd, "sha3") && nt == 3) {
            unsigned char *m = hx(t[2], &a); int bits = atoi(t[1]);
            if ((ok = sha3(bits, m, a, o1))) { fputs("OK", stdout); ph(o1, bits / 8); putchar('\n'); }
        } else if (!strcmp(cmd, "sha3mct") && nt == 3) {
            int bits = atoi(t[1]); size_t L = bits / 8;
            unsigned char *seed = hx(t[2], &a), md[64]; memcpy(md, seed, L);
            fputs("OK", stdout); ok = 1;
            for (int j = 0; j < 100 && ok; j++) {
                for (int i = 0; i < 1000 && ok; i++) ok = sha3(bits, md, L, md);
                ph(md, L);
            }
            putchar('\n');
        } else if (!strcmp(cmd, "sha3ldt") && nt == 4) {
            int bits = atoi(t[1]); unsigned char *ct = hx(t[2], &a); unsigned long long full = strtoull(t[3], NULL, 10);
            EVP_MD_CTX *x = EVP_MD_CTX_new(); unsigned int ol;
            static unsigned char blk[1 << 20];
            ok = a > 0 && EVP_DigestInit_ex(x, bits == 256 ? EVP_sha3_256() : EVP_sha3_512(), NULL);
            size_t per = (sizeof blk / a) * a;
            for (size_t i = 0; i < per; i++) blk[i] = ct[i % a];
            for (unsigned long long done = 0; ok && done < full;) {
                size_t take = full - done < per ? (size_t)(full - done) : per;
                ok = EVP_DigestUpdate(x, blk, take); done += take;
            }
            ok = ok && EVP_DigestFinal_ex(x, o1, &ol);
            EVP_MD_CTX_free(x);
            if (ok) { fputs("OK", stdout); ph(o1, ol); putchar('\n'); }
        } else if (!strcmp(cmd, "hmac") && nt == 5) {
            unsigned char *k = hx(t[2], &a), *m = hx(t[3], &b); size_t want = atoi(t[4]), ol = 0;
            EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL); EVP_MAC_CTX *x = EVP_MAC_CTX_new(mac);
            OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string("digest", t[1], 0), OSSL_PARAM_construct_end() };
            ok = x && EVP_MAC_init(x, k, a, p) && EVP_MAC_update(x, m, b) && EVP_MAC_final(x, o1, &ol, sizeof o1) && want <= ol;
            EVP_MAC_CTX_free(x); EVP_MAC_free(mac);
            if (ok) { fputs("OK", stdout); ph(o1, want); putchar('\n'); }
        } else if (!strcmp(cmd, "ctrdrbg") && nt == 13) {
            /* CAVP CTR_DRBG: cipher df pr entropy nonce perso entReseed|entPR1 adinReseed adin1 entPR2 adin2 retBytes
             * pr=0: instantiate, reseed if entReseed given, generate twice, print the second output.
             * pr=1: each generate asks for prediction resistance with fresh entropy. The entropy
             * comes from a TEST-RAND parent loaded with exactly the vector's bytes before each step. */
            size_t le, ln, lp, lr, lar, la1, lp2, la2, want = atoi(t[12]);
            int df = atoi(t[2]), pr = atoi(t[3]);
            unsigned char *en = hx(t[4], &le), *no = hx(t[5], &ln), *pe = hx(t[6], &lp), *er = hx(t[7], &lr),
                          *ar = hx(t[8], &lar);
            unsigned char *a1 = hx(t[9], &la1), *e2 = hx(t[10], &lp2), *a2 = hx(t[11], &la2);
            unsigned int st = 256;
            EVP_RAND *tr = EVP_RAND_fetch(NULL, "TEST-RAND", NULL), *cr = EVP_RAND_fetch(NULL, "CTR-DRBG", NULL);
            EVP_RAND_CTX *par = EVP_RAND_CTX_new(tr, NULL), *ch = NULL;
            OSSL_PARAM pp[] = { OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &st),
                                OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, en, le),
                                OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_NONCE, no, ln), OSSL_PARAM_construct_end() };
            OSSL_PARAM cp[] = { OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER, t[1], 0),
                                OSSL_PARAM_construct_int(OSSL_DRBG_PARAM_USE_DF, &df), OSSL_PARAM_construct_end() };
            ok = par && EVP_RAND_instantiate(par, st, 0, NULL, 0, pp) && (ch = EVP_RAND_CTX_new(cr, par)) &&
                 EVP_RAND_CTX_set_params(ch, cp) && EVP_RAND_instantiate(ch, 0, 0, pe, lp, NULL) && want <= sizeof o1;
            #define SETENT(B, L) do { OSSL_PARAM q_[] = { OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, B, L), OSSL_PARAM_construct_end() }; ok = ok && EVP_RAND_CTX_set_params(par, q_); } while (0)
            if (!pr && lr) { SETENT(er, lr); ok = ok && EVP_RAND_reseed(ch, 0, NULL, 0, ar, lar); }
            if (pr) SETENT(er, lr);
            ok = ok && EVP_RAND_generate(ch, o1, want, 0, pr, a1, la1);
            if (pr) SETENT(e2, lp2);
            ok = ok && EVP_RAND_generate(ch, o1, want, 0, pr, a2, la2);
            #undef SETENT
            EVP_RAND_CTX_free(ch); EVP_RAND_CTX_free(par); EVP_RAND_free(tr); EVP_RAND_free(cr);
            if (ok) { fputs("OK", stdout); ph(o1, want); putchar('\n'); }
        } else if (!strcmp(cmd, "hkdf") && nt == 6) {
            /* SP 800-56C one-step-extract + expand (RFC 5869 HKDF): digest salt ikm info lenBytes */
            unsigned char *s_ = hx(t[2], &a), *ik = hx(t[3], &b), *in = hx(t[4], &c); size_t want = atoi(t[5]);
            EVP_KDF *kd = EVP_KDF_fetch(NULL, "HKDF", NULL); EVP_KDF_CTX *x = EVP_KDF_CTX_new(kd);
            OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string("digest", t[1], 0),
                               OSSL_PARAM_construct_octet_string("salt", s_, a),
                               OSSL_PARAM_construct_octet_string("key", ik, b),
                               OSSL_PARAM_construct_octet_string("info", in, c), OSSL_PARAM_construct_end() };
            ok = x && want > 0 && want <= sizeof o1 && EVP_KDF_derive(x, o1, want, p) > 0;
            EVP_KDF_CTX_free(x); EVP_KDF_free(kd);
            if (ok) { fputs("OK", stdout); ph(o1, want); putchar('\n'); }
        } else if ((!strcmp(cmd, "gcmenc") || !strcmp(cmd, "gcmdec")) && nt == 6) {
            int enc = cmd[3] == 'e';
            unsigned char *k = hx(t[1], &a), *iv = hx(t[2], &b), *aad = hx(t[3], &c), *in = hx(t[4], &d), *tg = hx(t[5], &e);
            size_t taglen = enc ? (size_t)atoi(t[5]) : e;
            const EVP_CIPHER *ci = a == 16 ? EVP_aes_128_gcm() : a == 24 ? EVP_aes_192_gcm() : EVP_aes_256_gcm();
            EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); int l = 0, l2 = 0;
            ok = EVP_CipherInit_ex(x, ci, NULL, NULL, NULL, enc) && EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_SET_IVLEN, (int)b, NULL) &&
                 EVP_CipherInit_ex(x, NULL, NULL, k, iv, enc) && (c == 0 || EVP_CipherUpdate(x, NULL, &l, aad, (int)c)) &&
                 (d == 0 || EVP_CipherUpdate(x, o1, &l, in, (int)d));
            if (!d) l = 0;
            if (ok && !enc) ok = EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_SET_TAG, (int)taglen, tg);
            int fin = ok && EVP_CipherFinal_ex(x, o1 + l, &l2);
            if (enc && fin) fin = EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_GET_TAG, (int)taglen, o2);
            EVP_CIPHER_CTX_free(x);
            if (!ok) { /* setup error */ }
            else if (enc && fin) { fputs("OK", stdout); ph(o1, l + l2); ph(o2, taglen); putchar('\n'); }
            else if (!enc) { if (fin) { fputs("OK", stdout); ph(o1, l + l2); putchar('\n'); } else puts("OK FAIL"); }
            ok = ok && (fin || !enc);
        } else if (!strcmp(cmd, "kemkeygen") && nt == 4) {
            unsigned char *dd = hx(t[2], &a), *z = hx(t[3], &b), seed[64];
            memcpy(seed, dd, 32); memcpy(seed + 32, z, 32);
            EVP_PKEY *k = keygen_seed(t[1], seed, 64);
            ok = k && export(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, o1, sizeof o1, &n1) && export(k, OSSL_PKEY_PARAM_PRIV_KEY, o2, sizeof o2, &n2);
            EVP_PKEY_free(k);
            if (ok) { fputs("OK", stdout); ph(o1, n1); ph(o2, n2); putchar('\n'); }
        } else if (!strcmp(cmd, "kemencap") && nt == 4) {
            unsigned char *ek = hx(t[2], &a), *m = hx(t[3], &b);
            EVP_PKEY *k = raw(t[1], ek, a, 0); EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
            OSSL_PARAM p[] = { OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m, b), OSSL_PARAM_construct_end() };
            n1 = sizeof o1; n2 = sizeof o2;
            ok = x && EVP_PKEY_encapsulate_init(x, p) == 1 && EVP_PKEY_encapsulate(x, o1, &n1, o2, &n2) == 1;
            EVP_PKEY_CTX_free(x); EVP_PKEY_free(k);
            if (ok) { fputs("OK", stdout); ph(o1, n1); ph(o2, n2); putchar('\n'); }
        } else if (!strcmp(cmd, "kemdecap") && nt == 4) {
            unsigned char *dk = hx(t[2], &a), *ct = hx(t[3], &b);
            EVP_PKEY *k = raw(t[1], dk, a, 1); EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
            n1 = sizeof o1;
            int r = x && EVP_PKEY_decapsulate_init(x, NULL) == 1 && EVP_PKEY_decapsulate(x, o1, &n1, ct, b) == 1;
            EVP_PKEY_CTX_free(x); EVP_PKEY_free(k);
            ok = 1;
            if (r) { fputs("OK", stdout); ph(o1, n1); putchar('\n'); } else puts("OK FAIL");
        } else if ((!strcmp(cmd, "kemekcheck") || !strcmp(cmd, "kemdkcheck")) && nt == 3) {
            unsigned char *kb = hx(t[2], &a);
            EVP_PKEY *k = raw(t[1], kb, a, cmd[3] == 'd');
            ok = 1; puts(k ? "OK PASS" : "OK FAIL"); EVP_PKEY_free(k);
        } else if (!strcmp(cmd, "dsakeygen") && nt == 3) {
            unsigned char *s = hx(t[2], &a);
            EVP_PKEY *k = keygen_seed(t[1], s, a);
            ok = k && export(k, OSSL_PKEY_PARAM_PUB_KEY, o1, sizeof o1, &n1) && export(k, OSSL_PKEY_PARAM_PRIV_KEY, o2, sizeof o2, &n2);
            EVP_PKEY_free(k);
            if (ok) { fputs("OK", stdout); ph(o1, n1); ph(o2, n2); putchar('\n'); }
        } else if ((!strcmp(cmd, "dsasign") && nt == 7) || (!strcmp(cmd, "dsaverify") && nt == 7)) {
            int sign = cmd[3] == 's';
            unsigned char *kb = hx(t[2], &a), *m = hx(t[3], &b), *ctx = hx(t[4], &c), *x5 = hx(t[5], &d);
            const char *iface = t[6];
            EVP_PKEY *k = raw(t[1], kb, a, sign);
            EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
            EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, t[1], NULL);
            int one = 1, zero = 0;
            OSSL_PARAM p[6]; int np = 0;
            if (!strcmp(iface, "ext")) p[np++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, c);
            if (!strcmp(iface, "int")) p[np++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &zero);
            if (!strcmp(iface, "mu")) p[np++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &one);
            if (sign && d) p[np++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, x5, d);
            if (sign && !d) p[np++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &one);
            p[np] = OSSL_PARAM_construct_end();
            if (sign) {
                n1 = sizeof o1;
                ok = x && alg && EVP_PKEY_sign_message_init(x, alg, p) == 1 && EVP_PKEY_sign(x, o1, &n1, m, b) == 1;
                if (ok) { fputs("OK", stdout); ph(o1, n1); putchar('\n'); }
            } else {
                int r = x && alg && EVP_PKEY_verify_message_init(x, alg, p) == 1 && EVP_PKEY_verify(x, x5, d, m, b) == 1;
                ok = x && alg; if (ok) puts(r ? "OK PASS" : "OK FAIL");
            }
            EVP_SIGNATURE_free(alg); EVP_PKEY_CTX_free(x); EVP_PKEY_free(k);
        } else if (!strcmp(cmd, "x25519") && nt == 3) {
            unsigned char *s = hx(t[1], &a), *u = hx(t[2], &b);
            EVP_PKEY *sk = raw("X25519", s, a, 1), *pk = raw("X25519", u, b, 0);
            EVP_PKEY_CTX *x = sk ? EVP_PKEY_CTX_new_from_pkey(NULL, sk, NULL) : NULL;
            n1 = sizeof o1;
            ok = x && pk && EVP_PKEY_derive_init(x) == 1 && EVP_PKEY_derive_set_peer_ex(x, pk, 0) == 1 && EVP_PKEY_derive(x, o1, &n1) == 1;
            EVP_PKEY_CTX_free(x); EVP_PKEY_free(sk); EVP_PKEY_free(pk);
            if (ok) { fputs("OK", stdout); ph(o1, n1); putchar('\n'); }
        }
        if (!ok) { unsigned long er = ERR_get_error(); printf("ERR %s\n", er ? ERR_reason_error_string(er) : "bad command"); ERR_clear_error(); }
    }
    return 0;
}
