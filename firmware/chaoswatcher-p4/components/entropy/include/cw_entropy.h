/*
 * ChaosWatcher v2 — Entropy Orchestrator (public header)
 *
 * Each Tier-1 source fills its own CW_SCORE_RING (8192 B) PSRAM ring
 * continuously. Shannon and NIST SP 800-90B most-common-value
 * min-entropy are recomputed over the whole ring; RCT and APT run over
 * every byte in write order. Conditioning draws from the rings through
 * a separate read pointer into a CW_POOL_SIZE (4096 B) pool, which is
 * SHA3-512'd to 64 B and handed to the CHVS emitter.
 *
 * Why the ring is 8192 bytes: entropy estimators are bounded by their
 * own sample count. The 90B MCV estimator cannot report more than
 * log2(N) bits/symbol, and its 99% confidence bound costs more on top.
 * Scoring a 32-byte read caps the estimate near 2.5 bits/byte for a
 * perfect source; 256 bytes caps it near 4.6. At 8192 a true random
 * source measures ~6.93, so the number finally describes the noise
 * rather than the window.
 *
 * Conditioning ratio: 4096 B in, 64 B out is 64:1. SP 800-90B governs
 * the ratio (feed materially more min-entropy than you extract), not a
 * fixed output width, and this holds even if credited min-entropy per
 * source collapses to ~1 bit/byte.
 */

#pragma once

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Allocates the PSRAM scoring rings, arms the health tests against the
 * claimed min-entropy, starts the CHVS emitter, then starts the
 * orchestrator task. Returns ESP_ERR_NO_MEM if the rings do not fit. */
esp_err_t cw_entropy_init(void);

/* Run one pool -> condition -> validate -> emit cycle.
 *
 * Returns ESP_ERR_INVALID_STATE without consuming anything if the rings
 * cannot supply a full pool; ESP_OK if a pool was measured, whether or
 * not it passed the gates (a gated block is still recorded in
 * g_cw.entropy, with last_gate_reason set).
 *
 * NOT reentrant — it owns static pool/stir/contribution buffers and is
 * called only from the orchestrator task. Do not call it from an HTTP
 * handler without adding a lock. */
esp_err_t cw_entropy_harvest_once(void);

/* Per-source credit caps (b/B), NVS namespace "cwent". A source is credited
 * at most min(99% lower bound, cap); its health tests run at min(cap, claim).
 * Default: ADC 2.40, every other source the global claim. */
#include "chaoswatcher.h"
float     cw_entropy_get_cap(cw_entropy_src_t id);
float     cw_entropy_cap_default(cw_entropy_src_t id);
float     cw_entropy_health_h(cw_entropy_src_t id);
esp_err_t cw_entropy_set_cap(cw_entropy_src_t id, float h);   /* 0..8, saved to NVS */

#ifdef __cplusplus
}
#endif
