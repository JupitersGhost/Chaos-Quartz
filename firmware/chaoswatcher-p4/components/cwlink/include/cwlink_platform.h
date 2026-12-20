#pragma once
/* Primitives the portable CWL1 core needs from its platform: mbedTLS + the
 * board's SHA3 on the ESP32-P4 (cwlink_platform_esp.c), OpenSSL in the host
 * interop test (tools/cwlink_test). All return 0 on success. */
#include <stdint.h>
#include <stddef.h>

/* SHA3-256 over the concatenation a || b (either may be empty). */
void cwp_sha3_256_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]);

int  cwp_x25519_keygen(uint8_t sk[32], uint8_t pk[32]);
int  cwp_x25519(uint8_t ss[32], const uint8_t sk[32], const uint8_t peer_pk[32]);

int  cwp_gcm_seal(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                  const uint8_t *pt, size_t n, uint8_t *ct, uint8_t tag[16]);
int  cwp_gcm_open(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                  const uint8_t *ct, size_t n, const uint8_t tag[16], uint8_t *pt);

/* Cryptographic randomness. Also what mlkem-native / mldsa-native call. */
int  cwlink_randombytes(uint8_t *out, size_t n);

/* Wipe secrets in a way the compiler keeps. */
void cwp_wipe(void *p, size_t n);
