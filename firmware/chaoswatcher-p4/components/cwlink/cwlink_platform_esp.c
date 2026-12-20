/* CWL1 platform layer on the ESP32-P4: the board's own SHA3, mbedTLS X25519
 * and AES-256-GCM (hardware AES), and a SHA3-based random generator keyed by
 * conditioned pool output plus the hardware RNG. */
#include "cwlink_platform.h"
#include "cw_mixers.h"
#include "esp_random.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/platform_util.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include <string.h>

void cwp_sha3_256_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32])
{
    cw_sha3_256_2(a, alen, b, blen, out);
}

void cwp_wipe(void *p, size_t n) { mbedtls_platform_zeroize(p, n); }

/* ── random ──
 * out = SHA3-256(key || counter || 32 fresh hardware-RNG bytes), 32 B at a
 * time. key starts as hardware RNG output and is re-keyed with every
 * conditioned pool block the entropy task hands the link (blocks that are
 * never sent anywhere), so link randomness never rests on esp_random alone
 * once the pool is running. */
static uint8_t  s_key[32];
static uint64_t s_ctr;
static bool     s_init;
static portMUX_TYPE s_rng_lock = portMUX_INITIALIZER_UNLOCKED;

void cwp_rng_mix(const uint8_t *block, size_t len)
{
    uint8_t k[32], nk[32];
    portENTER_CRITICAL(&s_rng_lock);
    memcpy(k, s_key, 32);
    portEXIT_CRITICAL(&s_rng_lock);
    cw_sha3_256_2(k, 32, block, len, nk);
    portENTER_CRITICAL(&s_rng_lock);
    memcpy(s_key, nk, 32);
    s_init = true;
    portEXIT_CRITICAL(&s_rng_lock);
    mbedtls_platform_zeroize(k, 32);
    mbedtls_platform_zeroize(nk, 32);
}

int cwlink_randombytes(uint8_t *out, size_t n)
{
    uint8_t in[32 + 8 + 32], blk[32];
    while (n > 0) {
        portENTER_CRITICAL(&s_rng_lock);
        if (!s_init) { esp_fill_random(s_key, 32); s_init = true; }
        memcpy(in, s_key, 32);
        uint64_t c = ++s_ctr;
        portEXIT_CRITICAL(&s_rng_lock);
        memcpy(in + 32, &c, 8);
        esp_fill_random(in + 40, 32);
        cw_sha3_256_2(in, sizeof in, NULL, 0, blk);
        size_t take = n < 32 ? n : 32;
        memcpy(out, blk, take);
        out += take;
        n -= take;
    }
    mbedtls_platform_zeroize(in, sizeof in);
    mbedtls_platform_zeroize(blk, sizeof blk);
    return 0;
}

static int rng_cb(void *ctx, unsigned char *out, size_t n)
{
    (void)ctx;
    return cwlink_randombytes(out, n);
}

/* ── X25519 (RFC 7748 encodings: little-endian scalar and u-coordinate) ── */
int cwp_x25519_keygen(uint8_t sk[32], uint8_t pk[32])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point q;
    size_t olen = 0;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&q);
    int rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (!rc) rc = mbedtls_ecp_gen_keypair(&grp, &d, &q, rng_cb, NULL);
    if (!rc) rc = mbedtls_mpi_write_binary_le(&d, sk, 32);
    if (!rc) rc = mbedtls_ecp_point_write_binary(&grp, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, pk, 32);
    if (!rc && olen != 32) rc = -1;
    mbedtls_ecp_point_free(&q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return rc ? -1 : 0;
}

int cwp_x25519(uint8_t ss[32], const uint8_t sk[32], const uint8_t peer[32])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d, z;
    mbedtls_ecp_point p;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&p);
    int rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (!rc) rc = mbedtls_ecp_point_read_binary(&grp, &p, peer, 32);
    if (!rc) rc = mbedtls_mpi_read_binary_le(&d, sk, 32);
    if (!rc) rc = mbedtls_ecdh_compute_shared(&grp, &z, &p, &d, rng_cb, NULL);
    if (!rc) rc = mbedtls_mpi_write_binary_le(&z, ss, 32);
    if (!rc) {                       /* RFC 7748 6.1: refuse an all-zero shared secret */
        uint8_t acc = 0;
        for (int i = 0; i < 32; i++) acc |= ss[i];
        if (!acc) rc = -1;
    }
    mbedtls_ecp_point_free(&p);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return rc ? -1 : 0;
}

/* ── AES-256-GCM ── */
int cwp_gcm_seal(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                 const uint8_t *pt, size_t n, uint8_t *ct, uint8_t tag[16])
{
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    int rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (!rc) rc = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, n, iv, 12, aad, aadlen, pt, ct, 16, tag);
    mbedtls_gcm_free(&g);
    return rc ? -1 : 0;
}

int cwp_gcm_open(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                 const uint8_t *ct, size_t n, const uint8_t tag[16], uint8_t *pt)
{
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    int rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (!rc) rc = mbedtls_gcm_auth_decrypt(&g, n, iv, 12, aad, aadlen, tag, 16, ct, pt);
    mbedtls_gcm_free(&g);
    return rc ? -1 : 0;
}
