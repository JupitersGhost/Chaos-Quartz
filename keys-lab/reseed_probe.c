/* Probe: how OpenSSL 4 treats EVP_RAND_reseed inputs. A CTR-DRBG (AES-256) child of a
 * TEST-RAND parent whose "entropy" we control. Question 1: with entropy=NULL and adin set, does
 * the child still pull entropy from its parent (so the parent's bytes matter) AND use adin?
 * Question 2: with entropy=buf (what RAND_add hands in), is the parent still consulted?
 * Test-only: TEST-RAND is OpenSSL's deterministic test generator; nothing here is a real key. */
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

static EVP_RAND_CTX *mk_parent(unsigned char fill) {
    EVP_RAND *r = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    EVP_RAND_CTX *p = EVP_RAND_CTX_new(r, NULL);
    EVP_RAND_free(r);
    unsigned char ent[4096]; memset(ent, fill, sizeof ent);
    for (size_t i = 0; i < sizeof ent; i++) ent[i] ^= (unsigned char)(i * 131);
    unsigned int st = 256;
    OSSL_PARAM ps[] = {
        OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &st),
        OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, ent, sizeof ent),
        OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_NONCE, ent, 64),
        OSSL_PARAM_construct_end() };
    if (!EVP_RAND_instantiate(p, st, 0, NULL, 0, ps)) { ERR_print_errors_fp(stderr); return NULL; }
    return p;
}

/* out = 32 bytes after instantiate, reseed(mode), generate */
static void set_parent_entropy(EVP_RAND_CTX *p, unsigned char fill) {
    unsigned char ent[4096]; memset(ent, fill, sizeof ent);
    for (size_t i = 0; i < sizeof ent; i++) ent[i] ^= (unsigned char)(i * 131);
    OSSL_PARAM ps[] = { OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, ent, sizeof ent), OSSL_PARAM_construct_end() };
    EVP_RAND_CTX_set_params(p, ps);
}

/* instantiate with the parent at fill 1, then set the parent to `fill`, reseed(mode), generate:
 * so `fill` can only reach the output through the reseed */
static int run(unsigned char fill, int mode, const unsigned char *adin, unsigned char out[32]) {
    EVP_RAND_CTX *p = mk_parent(1);
    EVP_RAND *r = EVP_RAND_fetch(NULL, "CTR-DRBG", NULL);
    EVP_RAND_CTX *c = EVP_RAND_CTX_new(r, p);
    EVP_RAND_free(r);
    OSSL_PARAM ps[] = { OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER, "AES-256-CTR", 0), OSSL_PARAM_construct_end() };
    if (!c || !EVP_RAND_instantiate(c, 256, 0, (const unsigned char *)"probe", 5, ps)) { ERR_print_errors_fp(stderr); return 0; }
    int ok = 1;
    set_parent_entropy(p, fill);
    if (mode == 1) ok = EVP_RAND_reseed(c, 1, NULL, 0, adin, 64);       /* recommended: adin only */
    if (mode == 2) ok = EVP_RAND_reseed(c, 0, adin, 64, NULL, 0);       /* what RAND_add does: buf as entropy */
    ok = ok && EVP_RAND_generate(c, out, 32, 256, 0, NULL, 0);
    if (!ok) ERR_print_errors_fp(stderr);
    EVP_RAND_CTX_free(c); EVP_RAND_CTX_free(p);
    return ok;
}

int main(void) {
    unsigned char a[64], b[64]; memset(a, 0x11, 64); memset(b, 0x22, 64);
    unsigned char o1[32], o2[32], o3[32], o4[32];
    int ok = 1;
    /* mode 1: change parent only, then adin only */
    ok &= run(1, 1, a, o1); ok &= run(2, 1, a, o2); ok &= run(1, 1, b, o3);
    printf("reseed(entropy=NULL, adin): parent entropy matters: %s; adin matters: %s\n",
           memcmp(o1, o2, 32) ? "YES" : "NO", memcmp(o1, o3, 32) ? "YES" : "NO");
    /* mode 2: change parent only with the same buf */
    ok &= run(1, 2, a, o1); ok &= run(2, 2, a, o4); ok &= run(1, 2, b, o3);
    printf("reseed(entropy=buf) [RAND_add path]: parent entropy matters: %s; buf matters: %s\n",
           memcmp(o1, o4, 32) ? "YES" : "NO", memcmp(o1, o3, 32) ? "YES" : "NO");
    return ok ? 0 : 1;
}
