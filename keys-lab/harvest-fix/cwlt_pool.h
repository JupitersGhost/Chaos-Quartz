/* Keys lab (experimental lane, not installed): Tessa's pool as additional input to the OpenSSL
 * DRBGs that make the CWL1 session keys. See docs/pool-keys-design.md.
 *
 * cwlink_tessa.c (the harvester's CWL1 code) is NOT edited: the caller runs cwlt_pool_mix() on
 * the link thread right before cwlt_handshake2(), or calls cwlt_handshake2_pool(), which does
 * both. So the frozen file stays byte-identical. */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define CWLT_POOL_BYTES      64
#define CWLT_POOL_TIMEOUT_MS 250

typedef enum {
    CWLT_POOL_OK = 0,          /* 64 pool bytes went in as additional input to both reseeds */
    CWLT_POOL_FB_SOCKET,       /* socket missing, refused, or timed out: Linux alone */
    CWLT_POOL_FB_SHORT,        /* fewer than 64 bytes came back: partial bytes wiped, Linux alone */
    CWLT_POOL_FB_UNHEALTHY,    /* the caller says the pool has no healthy credited source */
    CWLT_POOL_FB_RESEED,       /* a reseed call failed (OpenSSL sets that DRBG to error; next use
                                  restarts it from the OS, or keygen fails closed) */
} cwlt_pool_result;

/* Metadata for the key report. Never holds pool bytes, key bytes or fingerprints of either. */
typedef struct {
    cwlt_pool_result result;
    int              bytes_used;   /* 64 or 0 */
    double           ms;           /* time spent in cwlt_pool_mix */
} cwlt_pool_meta;

const char *cwlt_pool_reason(cwlt_pool_result r);

/* Draw 64 bytes from harvest.sock (each byte is handed out once by the harvester) within
 * timeout_ms, then reseed this thread's private and public DRBGs with them as additional input
 * (EVP_RAND_reseed: fresh entropy from OpenSSL's own sources plus our bytes, SP 800-90A 9.2).
 * The bytes are wiped before returning. Returns the result also stored in *meta. */
cwlt_pool_result cwlt_pool_mix(const char *sock_path, int pool_healthy, int timeout_ms, cwlt_pool_meta *meta);

/* The reseed step alone, on any two DRBGs (tests use TEST-RAND-parented ones). 0 = both ok. */
struct evp_rand_ctx_st;
int cwlt_pool_reseed(struct evp_rand_ctx_st *priv, struct evp_rand_ctx_st *pub, const uint8_t *adin, size_t n);

/* cwlt_pool_mix, then the unchanged cwlt_handshake2 from cwlink_tessa.c. */
int cwlt_handshake2_pool(const char *sock_path, int pool_healthy, cwlt_pool_meta *meta,
                         int fd, const uint8_t board_pk[2592], uint8_t k_b2t[32], uint8_t *k_t2b_out,
                         double *ms_total, char *err, size_t errlen);
