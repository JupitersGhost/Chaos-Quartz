#pragma once
/* The two PQC primitives the link uses, with the namespaces set in
 * mlkem/cw_mlkem_config.h and mldsa/cw_mldsa_config.h. */
#include <stdint.h>
#include <stddef.h>

#define CW_MLKEM_PK   1568
#define CW_MLKEM_CT   1568
#define CW_MLKEM_SS   32
#define CW_MLDSA_PK   2592
#define CW_MLDSA_SK   4896
#define CW_MLDSA_SIG  4627
#define CW_MLDSA_SEED 32

int cw_mlkem_enc(uint8_t ct[CW_MLKEM_CT], uint8_t ss[CW_MLKEM_SS], const uint8_t pk[CW_MLKEM_PK]);
int cw_mlkem_check_pk(const uint8_t pk[CW_MLKEM_PK]);
int cw_mldsa_keypair_internal(uint8_t pk[CW_MLDSA_PK], uint8_t sk[CW_MLDSA_SK], const uint8_t seed[CW_MLDSA_SEED]);
int cw_mldsa_signature(uint8_t sig[CW_MLDSA_SIG], const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t sk[CW_MLDSA_SK]);
int cw_mldsa_verify(const uint8_t sig[CW_MLDSA_SIG], const uint8_t *m, size_t mlen,
                      const uint8_t *ctx, size_t ctxlen, const uint8_t pk[CW_MLDSA_PK]);
