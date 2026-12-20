#pragma once
/*
 * CWL1: ChaosWatcher -> Tessa encrypted CHVS link. Portable protocol core
 * (no ESP-IDF calls; the platform hooks in cwlink_platform.h supply SHA3,
 * X25519, AES-256-GCM and randomness). The same file is built for the host
 * interop test in tools/cwlink_test against Tessa's OpenSSL implementation.
 *
 * Every message on the TCP stream: u32 BE body length | body.
 *
 *   M1 board->Tessa  0x01 "CWL1" | xB[32] | nB[32] | fprB[32]          101 B
 *   M2 Tessa->board  0x02 | xT[32] | ekT[1568] | nT[32] | sigT[4627]  6260 B
 *   M3 board->Tessa  0x03 | ct[1568] | sigB[4627]                      6196 B
 *   M4 Tessa->board  0x04 | AES-GCM(k_t2b, ctr 0, "CWL1-OK")             24 B
 *   D  board->Tessa  0x10 | ctr[8] | AES-GCM(k_b2t, ctr, CHVS frame)   n+25 B
 *      (or a CHMD media chunk, same layout as on USB serial without SYNC/CRC)
 *   C  Tessa->board  0x11 | ctr[8] | AES-GCM(k_t2b, ctr, command)      n+25 B
 *      command: a CHRQ media request (12 bytes, as on USB serial without
 *      SYNC/CRC). k_t2b counters start at 1 (M4 used 0) and must strictly
 *      increase; AAD = type || ctr, as for D.
 *
 *   xB, xT   fresh X25519 public keys (one per connection, both sides)
 *   ekT      fresh ML-KEM-1024 encapsulation key from Tessa (one per connection)
 *   fprB     SHA3-256 of the board's ML-DSA-87 public key
 *   h2       SHA3-256(M1 || M2 without sigT)
 *   sigT     ML-DSA-87(Tessa identity key, h2, ctx "cwl1-tessa")   pinned on board
 *   h3       SHA3-256(h2 || sigT || M3 without sigB)
 *   sigB     ML-DSA-87(board identity key, h3, ctx "cwl1-board")   pinned on Tessa
 *   keys     HKDF-SHA3-256(salt = SHA3-256(h3 || sigB),
 *                          ikm = X25519(xB,xT) || ML-KEM-1024 shared secret,
 *                          info "cwl1 b2t" / "cwl1 t2b", L = 32)
 *   nonce    00 00 00 00 || ctr (u64 BE). k_b2t frames count from 1 and must
 *            strictly increase; M4 is ctr 0 under k_t2b.
 *
 * Nonces never repeat: every connection runs a fresh handshake with fresh
 * ephemeral keys on both sides, so every connection has new AES keys, and
 * within one connection the counter only goes up. Nothing about a key or a
 * counter survives a reboot or a reconnect. The board ends a session after
 * CWL_MAX_FRAMES frames or CWL_MAX_SECONDS and handshakes again.
 */
#include <stdint.h>
#include <stddef.h>
#include "cw_pq.h"

#define CWL_MAGIC          "CWL1"
#define CWL_T_M1           0x01
#define CWL_T_M2           0x02
#define CWL_T_M3           0x03
#define CWL_T_M4           0x04
#define CWL_T_DATA         0x10
#define CWL_T_CMD          0x11
#define CWL_MAX_CMD        1024   /* command plaintext bytes (CHRQ 12, CHAP up to 1010) */
#define CWL_X25519         32
#define CWL_NONCE          32
#define CWL_HASH           32
#define CWL_TAG            16
#define CWL_KEY            32
#define CWL_M1_LEN         (1 + 4 + CWL_X25519 + CWL_NONCE + CWL_HASH)
#define CWL_M2_UNSIGNED    (1 + CWL_X25519 + CW_MLKEM_PK + CWL_NONCE)
#define CWL_M2_LEN         (CWL_M2_UNSIGNED + CW_MLDSA_SIG)
#define CWL_M3_UNSIGNED    (1 + CW_MLKEM_CT)
#define CWL_M3_LEN         (CWL_M3_UNSIGNED + CW_MLDSA_SIG)
#define CWL_OK_TEXT        "CWL1-OK"
#define CWL_M4_LEN         (1 + 7 + CWL_TAG)
#define CWL_DATA_OVERHEAD  (1 + 8 + CWL_TAG)
#define CWL_MAX_BODY       8192
#define CWL_MAX_FRAMES     (1u << 20)
#define CWL_MAX_SECONDS    3600

#define CWL_CTX_TESSA      "cwl1-tessa"
#define CWL_CTX_BOARD      "cwl1-board"
#define CWL_INFO_B2T       "cwl1 b2t"
#define CWL_INFO_T2B       "cwl1 t2b"

/* error codes (negative) */
#define CWL_OK             0
#define CWL_E_IO          -1
#define CWL_E_PROTO       -2
#define CWL_E_SIG         -3   /* Tessa's signature did not verify: wrong or unpinned key */
#define CWL_E_CRYPTO      -4
#define CWL_E_CONFIRM     -5   /* key confirmation failed: Tessa derived different keys */
#define CWL_E_NOMEM       -6
#define CWL_E_FPR         -7   /* Tessa does not know this board */

typedef struct {
    /* send exactly n bytes / receive exactly n bytes within timeout_ms; 0 = ok */
    int (*send_all)(void *io, const uint8_t *buf, size_t n);
    int (*recv_all)(void *io, uint8_t *buf, size_t n, int timeout_ms);
    void *io;
} cwl_io_t;

typedef struct {
    uint8_t  k_b2t[CWL_KEY];
    uint8_t  k_t2b[CWL_KEY];
    uint64_t ctr;               /* last data counter sent */
    uint64_t rctr;              /* last command counter accepted (Tessa->board) */
} cwl_sess_t;

typedef struct {
    uint32_t ms_total, ms_wait_m2, ms_verify, ms_encaps, ms_sign, ms_wait_m4;
} cwl_hs_stats_t;

/* Board side. Allocates its working buffers (about 13 KB) with malloc. */
int cwl_client_handshake(const cwl_io_t *io,
                         const uint8_t board_sk[CW_MLDSA_SK],
                         const uint8_t board_pk[CW_MLDSA_PK],
                         const uint8_t tessa_pk[CW_MLDSA_PK],
                         cwl_sess_t *out, cwl_hs_stats_t *st,
                         uint32_t (*now_ms)(void));

/* Encrypt one CHVS frame into a complete wire message (length prefix
 * included). out must hold 4 + CWL_DATA_OVERHEAD + n. Returns its length,
 * or 0 on failure. */
size_t cwl_seal_data(cwl_sess_t *s, const uint8_t *pt, size_t n, uint8_t *out);

/* Open one command message from Tessa. body is the message body (after the
 * u32 length), n its length. Returns the plaintext length (<= cap), or a
 * negative CWL_E_* code: PROTO for a bad type/length, CRYPTO for a failed
 * tag, CONFIRM for a counter that did not increase (replay). */
int cwl_open_cmd(cwl_sess_t *s, const uint8_t *body, size_t n, uint8_t *pt, size_t cap);

/* Helpers shared with the platform layer and the tests. */
void cwl_hmac_sha3_256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen,
                       uint8_t out[CWL_HASH]);
void cwl_hkdf_sha3_256(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen,
                       const char *info, uint8_t out[CWL_KEY]);
void cwl_fpr(const uint8_t pk[CW_MLDSA_PK], uint8_t out[CWL_HASH]);
void cwl_nonce(uint64_t ctr, uint8_t iv[12]);
