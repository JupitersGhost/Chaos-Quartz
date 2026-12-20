/* Host stand-in for components/cwlink/cwlink_platform_esp.c, on OpenSSL. */
#include "cwlink_platform.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <string.h>

void cwp_sha3_256_2(const uint8_t *a, size_t al, const uint8_t *b, size_t bl, uint8_t out[32])
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned n = 32;
    EVP_DigestInit_ex(c, EVP_sha3_256(), NULL);
    if (al) EVP_DigestUpdate(c, a, al);
    if (bl) EVP_DigestUpdate(c, b, bl);
    EVP_DigestFinal_ex(c, out, &n);
    EVP_MD_CTX_free(c);
}

int cwp_x25519_keygen(uint8_t sk[32], uint8_t pk[32])
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    size_t n = 32, m = 32;
    int ok = k && EVP_PKEY_get_raw_private_key(k, sk, &n) == 1 && EVP_PKEY_get_raw_public_key(k, pk, &m) == 1;
    EVP_PKEY_free(k);
    return ok ? 0 : -1;
}

int cwp_x25519(uint8_t ss[32], const uint8_t sk[32], const uint8_t peer[32])
{
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, sk, 32);
    EVP_PKEY *p = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer, 32);
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new(k, NULL) : NULL;
    size_t n = 32;
    int ok = c && p && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, p) == 1 &&
             EVP_PKEY_derive(c, ss, &n) == 1;
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(k); EVP_PKEY_free(p);
    return ok ? 0 : -1;
}

static int gcm(int enc, const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t al,
               const uint8_t *in, size_t n, uint8_t *out, uint8_t *tag)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len, ok = EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv, enc) == 1;
    if (ok && al) ok = EVP_CipherUpdate(c, NULL, &len, aad, (int)al) == 1;
    if (ok && n) ok = EVP_CipherUpdate(c, out, &len, in, (int)n) == 1;
    if (ok && !enc) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
    if (ok) ok = EVP_CipherFinal_ex(c, out + n, &len) == 1;
    if (ok && enc) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}
int cwp_gcm_seal(const uint8_t k[32], const uint8_t iv[12], const uint8_t *a, size_t al,
                 const uint8_t *pt, size_t n, uint8_t *ct, uint8_t tag[16]) { return gcm(1, k, iv, a, al, pt, n, ct, tag); }
int cwp_gcm_open(const uint8_t k[32], const uint8_t iv[12], const uint8_t *a, size_t al,
                 const uint8_t *ct, size_t n, const uint8_t tag[16], uint8_t *pt)
{ return gcm(0, k, iv, a, al, ct, n, pt, (uint8_t *)tag); }
int cwlink_randombytes(uint8_t *o, size_t n) { return RAND_bytes(o, (int)n) == 1 ? 0 : -1; }
void cwp_wipe(void *p, size_t n) { OPENSSL_cleanse(p, n); }
