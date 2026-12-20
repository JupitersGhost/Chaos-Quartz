/* CWL1 protocol core, board (client) side. See include/cwlink_proto.h. */
#include "cwlink_proto.h"
#include "cwlink_platform.h"
#include <stdlib.h>
#include <string.h>

#define SHA3_256_RATE 136

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put_be64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

void cwl_nonce(uint64_t ctr, uint8_t iv[12])
{
    memset(iv, 0, 4);
    put_be64(iv + 4, ctr);
}

void cwl_hmac_sha3_256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen,
                       uint8_t out[CWL_HASH])
{
    uint8_t k0[SHA3_256_RATE];
    uint8_t pad[SHA3_256_RATE];
    uint8_t inner[CWL_HASH];
    memset(k0, 0, sizeof k0);
    if (klen > SHA3_256_RATE) cwp_sha3_256_2(key, klen, NULL, 0, k0);
    else memcpy(k0, key, klen);
    for (size_t i = 0; i < SHA3_256_RATE; i++) pad[i] = k0[i] ^ 0x36;
    cwp_sha3_256_2(pad, sizeof pad, msg, mlen, inner);
    for (size_t i = 0; i < SHA3_256_RATE; i++) pad[i] = k0[i] ^ 0x5c;
    cwp_sha3_256_2(pad, sizeof pad, inner, sizeof inner, out);
    cwp_wipe(k0, sizeof k0);
    cwp_wipe(pad, sizeof pad);
    cwp_wipe(inner, sizeof inner);
}

/* RFC 5869 with SHA3-256, L = 32 (a single expand block). */
void cwl_hkdf_sha3_256(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen,
                       const char *info, uint8_t out[CWL_KEY])
{
    uint8_t prk[CWL_HASH];
    uint8_t msg[64];
    size_t il = strlen(info);
    cwl_hmac_sha3_256(salt, slen, ikm, ilen, prk);
    memcpy(msg, info, il);
    msg[il] = 0x01;
    cwl_hmac_sha3_256(prk, sizeof prk, msg, il + 1, out);
    cwp_wipe(prk, sizeof prk);
}

void cwl_fpr(const uint8_t pk[CW_MLDSA_PK], uint8_t out[CWL_HASH])
{
    cwp_sha3_256_2(pk, CW_MLDSA_PK, NULL, 0, out);
}

static int send_msg(const cwl_io_t *io, const uint8_t *body, size_t n)
{
    uint8_t len[4];
    put_be32(len, (uint32_t)n);
    if (io->send_all(io->io, len, 4) != 0) return CWL_E_IO;
    if (io->send_all(io->io, body, n) != 0) return CWL_E_IO;
    return CWL_OK;
}

/* Receive one message whose body must be exactly `want` bytes of type `type`. */
static int recv_msg(const cwl_io_t *io, uint8_t *body, size_t want, uint8_t type, int timeout_ms)
{
    uint8_t len[4];
    if (io->recv_all(io->io, len, 4, timeout_ms) != 0) return CWL_E_IO;
    uint32_t n = get_be32(len);
    if (n != want) return CWL_E_PROTO;
    if (io->recv_all(io->io, body, n, timeout_ms) != 0) return CWL_E_IO;
    if (body[0] != type) return CWL_E_PROTO;
    return CWL_OK;
}

int cwl_client_handshake(const cwl_io_t *io,
                         const uint8_t board_sk[CW_MLDSA_SK],
                         const uint8_t board_pk[CW_MLDSA_PK],
                         const uint8_t tessa_pk[CW_MLDSA_PK],
                         cwl_sess_t *out, cwl_hs_stats_t *st,
                         uint32_t (*now_ms)(void))
{
    int rc = CWL_E_NOMEM;
    uint8_t xsk[32], ss[CWL_X25519 + CW_MLKEM_SS], h2[CWL_HASH], h3[CWL_HASH], salt[CWL_HASH];
    uint8_t m1[CWL_M1_LEN];
    uint8_t *m2 = malloc(CWL_M2_LEN);
    uint8_t *m3 = malloc(CWL_M3_LEN);
    uint8_t *tbuf = malloc(CWL_HASH + CW_MLDSA_SIG + CWL_M3_UNSIGNED);
    uint32_t t0 = now_ms(), t;
    memset(st, 0, sizeof *st);
    memset(ss, 0, sizeof ss);
    if (!m2 || !m3 || !tbuf) goto done;

    /* M1 */
    m1[0] = CWL_T_M1;
    memcpy(m1 + 1, CWL_MAGIC, 4);
    rc = CWL_E_CRYPTO;
    if (cwp_x25519_keygen(xsk, m1 + 5) != 0) goto done;
    if (cwlink_randombytes(m1 + 5 + CWL_X25519, CWL_NONCE) != 0) goto done;
    cwl_fpr(board_pk, m1 + 5 + CWL_X25519 + CWL_NONCE);
    if ((rc = send_msg(io, m1, sizeof m1)) != CWL_OK) goto done;

    /* M2: Tessa's ephemeral keys, signed by her pinned identity key */
    t = now_ms();
    if ((rc = recv_msg(io, m2, CWL_M2_LEN, CWL_T_M2, 10000)) != CWL_OK) goto done;
    st->ms_wait_m2 = now_ms() - t;
    cwp_sha3_256_2(m1, sizeof m1, m2, CWL_M2_UNSIGNED, h2);
    t = now_ms();
    if (cw_mldsa_verify(m2 + CWL_M2_UNSIGNED, h2, sizeof h2,
                        (const uint8_t *)CWL_CTX_TESSA, strlen(CWL_CTX_TESSA), tessa_pk) != 0) {
        rc = CWL_E_SIG;
        goto done;
    }
    st->ms_verify = now_ms() - t;
    const uint8_t *xT = m2 + 1;
    const uint8_t *ekT = m2 + 1 + CWL_X25519;

    /* M3: encapsulate to Tessa's ML-KEM key, sign the transcript */
    rc = CWL_E_CRYPTO;
    if (cwp_x25519(ss, xsk, xT) != 0) goto done;
    m3[0] = CWL_T_M3;
    t = now_ms();
    if (cw_mlkem_enc(m3 + 1, ss + CWL_X25519, ekT) != 0) goto done;
    st->ms_encaps = now_ms() - t;
    memcpy(tbuf, h2, CWL_HASH);
    memcpy(tbuf + CWL_HASH, m2 + CWL_M2_UNSIGNED, CW_MLDSA_SIG);
    memcpy(tbuf + CWL_HASH + CW_MLDSA_SIG, m3, CWL_M3_UNSIGNED);
    cwp_sha3_256_2(tbuf, CWL_HASH + CW_MLDSA_SIG + CWL_M3_UNSIGNED, NULL, 0, h3);
    t = now_ms();
    if (cw_mldsa_signature(m3 + CWL_M3_UNSIGNED, h3, sizeof h3,
                           (const uint8_t *)CWL_CTX_BOARD, strlen(CWL_CTX_BOARD), board_sk) != 0)
        goto done;
    st->ms_sign = now_ms() - t;
    if ((rc = send_msg(io, m3, CWL_M3_LEN)) != CWL_OK) goto done;

    /* keys */
    cwp_sha3_256_2(h3, sizeof h3, m3 + CWL_M3_UNSIGNED, CW_MLDSA_SIG, salt);
    cwl_hkdf_sha3_256(salt, sizeof salt, ss, sizeof ss, CWL_INFO_B2T, out->k_b2t);
    cwl_hkdf_sha3_256(salt, sizeof salt, ss, sizeof ss, CWL_INFO_T2B, out->k_t2b);
    out->ctr = 0;
    out->rctr = 0;

    /* M4: Tessa proves she derived the same keys */
    uint8_t m4[CWL_M4_LEN], iv[12], ok[7];
    t = now_ms();
    if ((rc = recv_msg(io, m4, sizeof m4, CWL_T_M4, 10000)) != CWL_OK) goto done;
    st->ms_wait_m4 = now_ms() - t;
    cwl_nonce(0, iv);
    if (cwp_gcm_open(out->k_t2b, iv, m4, 1, m4 + 1, 7, m4 + 8, ok) != 0 ||
        memcmp(ok, CWL_OK_TEXT, 7) != 0) {
        rc = CWL_E_CONFIRM;
        goto done;
    }
    rc = CWL_OK;

done:
    st->ms_total = now_ms() - t0;
    if (rc != CWL_OK) cwp_wipe(out, sizeof *out);
    cwp_wipe(xsk, sizeof xsk);
    cwp_wipe(ss, sizeof ss);
    cwp_wipe(salt, sizeof salt);
    free(m2);
    free(m3);
    free(tbuf);
    return rc;
}

size_t cwl_seal_data(cwl_sess_t *s, const uint8_t *pt, size_t n, uint8_t *out)
{
    uint8_t iv[12];
    size_t body = CWL_DATA_OVERHEAD + n;
    s->ctr++;
    put_be32(out, (uint32_t)body);
    out[4] = CWL_T_DATA;
    put_be64(out + 5, s->ctr);
    cwl_nonce(s->ctr, iv);
    /* AAD = type || counter, so neither can be changed in flight */
    if (cwp_gcm_seal(s->k_b2t, iv, out + 4, 9, pt, n, out + 13, out + 13 + n) != 0) return 0;
    return 4 + body;
}

int cwl_open_cmd(cwl_sess_t *s, const uint8_t *body, size_t n, uint8_t *pt, size_t cap)
{
    if (n < CWL_DATA_OVERHEAD || n - CWL_DATA_OVERHEAD > cap || body[0] != CWL_T_CMD)
        return CWL_E_PROTO;
    uint64_t ctr = 0;
    for (int i = 0; i < 8; i++) ctr = (ctr << 8) | body[1 + i];
    if (ctr <= s->rctr) return CWL_E_CONFIRM;
    size_t m = n - CWL_DATA_OVERHEAD;
    uint8_t iv[12];
    cwl_nonce(ctr, iv);
    if (cwp_gcm_open(s->k_t2b, iv, body, 9, body + 9, m, body + 9 + m, pt) != 0) {
        cwp_wipe(pt, m);
        return CWL_E_CRYPTO;
    }
    s->rctr = ctr;
    return (int)m;
}
