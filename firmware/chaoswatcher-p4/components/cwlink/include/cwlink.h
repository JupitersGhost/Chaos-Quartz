#pragma once
/*
 * ChaosWatcher side of the CWL1 encrypted link to Tessa (protocol:
 * cwlink_proto.h). Owns the board's ML-DSA-87 identity, the pinned Tessa
 * key, and the session the CHVS delivery task uses.
 *
 * NVS namespace "cwlink":
 *   seed      32 B   ML-DSA-87 identity seed. Made once, from a conditioned
 *                    pool block that passed the entropy gate and was never
 *                    sent anywhere, hashed with the hardware RNG.
 *   tessa_pk  2592 B Tessa's pinned ML-DSA-87 public key (pairing).
 *   plain_fb  u8     1 = allow the old plaintext TCP route while paired
 *                    (fallback). Default 0: once paired, encrypted only.
 *
 * Nothing here enables flash or NVS encryption or touches eFuses.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "esp_err.h"


esp_err_t cw_link_init(void);

/* Entropy hand-off from the orchestrator. While this returns true, the next
 * conditioned block that passes the gate goes to cw_link_feed_entropy() and
 * is NOT emitted. True until the identity exists, then every 4096 blocks
 * (to refresh the link's random generator). */
bool cw_link_wants_entropy(void);
void cw_link_feed_entropy(const uint8_t *block, size_t len);
void cw_link_count_block(void);        /* every emitted block, for the refresh interval */

/* Delivery task API */
bool cw_link_required(void);          /* paired and fallback off: never send plaintext */
bool cw_link_ready(void);             /* identity exists (pairing and handshakes possible) */
esp_err_t cw_link_handshake(int sock);/* fresh session on a new connection */
void cw_link_drop_session(void);
bool cw_link_session_live(void);
bool cw_link_session_expired(void);   /* time or frame budget used: reconnect */
/* Encrypt one CHVS frame into out (cap >= n + 64). Returns wire length or 0. */
size_t cw_link_seal(const uint8_t *frame, size_t n, uint8_t *out, size_t cap);
/* Open one Tessa->board command message (CWL1 type 0x11; body = after the
 * u32 length). Returns the plaintext length, or < 0 if the session is not
 * live or the message is malformed, forged or replayed. */
int    cw_link_open_cmd(const uint8_t *body, size_t n, uint8_t *pt, size_t cap);

/* Pairing / admin (web). Unpaired: pair needs no signature (TOFU, checked
 * over USB serial by p4pair). Paired: pair, unpair and plaintext-fallback ON
 * need sig = ML-DSA-87 (ctx "cwl1-admin") by the current Tessa key over
 * admin_nonce(16) || op || SHA3-256(payload) || board_fpr(32).
 * payload: PAIR = new Tessa pk, UNPAIR and PLAIN_ON = empty.
 * Returns ESP_ERR_INVALID_STATE for a missing or bad signature. */
#define CW_LINK_OP_PAIR     1
#define CW_LINK_OP_UNPAIR   2
#define CW_LINK_OP_PLAIN_ON 3
esp_err_t cw_link_pair(const uint8_t *tessa_pk, size_t len, const uint8_t *sig, size_t siglen);
esp_err_t cw_link_unpair(const uint8_t *sig, size_t siglen);
esp_err_t cw_link_set_plain_fallback(bool on, const uint8_t *sig, size_t siglen);
/* Bumps whenever pairing or fallback changes: the sender reconnects. */
uint32_t cw_link_generation(void);
/* JSON status into buf; include the board public key as hex if with_pk. */
size_t cw_link_status_json(char *buf, size_t cap, bool with_pk);
