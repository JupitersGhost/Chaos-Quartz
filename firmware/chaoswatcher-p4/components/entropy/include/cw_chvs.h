/*
 * ChaosWatcher v2 — CHVS frame emitter (public header)
 *
 * Wire format per kagura-harvest-rs mesh.rs, which states it is verified
 * byte-for-byte against Akari's entropy.py. ALL INTEGERS BIG-ENDIAN.
 *
 *   ┌────────┬─────────────┬──────────────────────┬──────────────┐
 *   │ "CHVS" │ payload_len │       payload        │  trailer 8B  │
 *   │  4 B   │  u32 BE     │  payload_len bytes   │  (skipped)   │
 *   └────────┴─────────────┴──────────────────────┴──────────────┘
 *
 *   payload:
 *   ┌────────────┬────────────────┬────────────────────────┐
 *   │  meta_len  │   meta JSON    │  conditioned entropy   │
 *   │  u16 BE    │ meta_len bytes │   rest of payload      │
 *   └────────────┴────────────────┴────────────────────────┘
 *
 *   total frame = 4 + 4 + payload_len + 8;  payload_len cap 65536.
 *
 * The trailer is a u64 BE nanosecond timestamp. The receiver skips it
 * (Akari does too) but it is part of the frame and must be present or
 * the parser will mis-frame everything that follows.
 *
 * Receiver behaviour worth knowing:
 *   - It resyncs by scanning for the "CHVS" magic, so a malformed frame
 *     costs a resync rather than the connection. Kagura logs a loud
 *     warning when a peer sends bytes but yields zero valid frames.
 *   - A frame whose conditioned section is empty is REJECTED
 *     (empty_conditioned), so payload_len must exceed 2 + meta_len.
 *   - meta_len > payload_len - 2 is rejected (bad_meta_len).
 *
 * Meta JSON is flat. Kagura parses it with a hand-rolled scalar reader
 * (mesh.rs extract_f64/extract_str), not serde, and looks for exactly:
 *
 *   vial_id     string — becomes the peer note "chvs:<peer>:<vial_id>"
 *   raw_shannon | shannon      f64 — quality hint, Shannon
 *   minH        | min_entropy  f64 — quality hint, min-entropy. THIS IS
 *                                    WHAT KAGURA CREDITS THE BYTES AT.
 *   chiSq       | chi_square   f64 — quality hint, chi-square
 *
 * Any key it does not recognise is ignored, so extra fields are safe and
 * useful for humans. Its reader matches a quoted key exactly, so keys
 * like "raw_minH" cannot collide with the "minH" lookup.
 *
 * If a hint is absent Kagura measures the conditioned bytes itself, so
 * omitting a field is safe — but sending a WRONG one is not: the hint
 * replaces the measurement in credit accounting.
 */

#pragma once

#include "chaoswatcher.h"
#include "esp_err.h"
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CW_CHVS_MAGIC        "CHVS"
#define CW_CHVS_HDR_LEN      8      /* magic(4) + payload_len(4)      */
#define CW_CHVS_TRAILER_LEN  8      /* u64 BE ns timestamp, skipped   */
#define CW_CHVS_MAX_PAYLOAD  65536  /* receiver's MAX_PAYLOAD          */
/* Flat meta with full provenance runs ~420 B. The ratio to a 64-byte
 * payload looks lopsided, but the stream is only a few hundred bytes per
 * second and an unlabelled number is not auditable. Kagura ignores keys
 * it does not recognise, so the cost is bandwidth we have to spare. */
#define CW_CHVS_META_MAX     512
#define CW_CHVS_MAX_FRAME \
    (CW_CHVS_HDR_LEN + 2 + CW_CHVS_META_MAX + CW_COND_MAX + CW_CHVS_TRAILER_LEN)

/* Everything the encoder needs about one conditioned block. The caller
 * supplies vial_id explicitly so the encoder touches no globals. */
typedef struct {
    const uint8_t *payload;          /* conditioned bytes              */
    size_t         payload_len;
    const char    *vial_id;
    uint64_t       seq;
    int64_t        timestamp_us;     /* becomes the ns trailer         */
    cw_sha3_bits_t alg;
    uint32_t       pool_bytes;
    float          credited_bits;    /* h_in: credited input entropy   */

    /* ── The advertised claim ──
     * `minH` on the wire is cond_entropy_per_byte: the SP 800-90B
     * §3.1.5.1.2 DERIVED output entropy of a vetted conditioner, not a
     * histogram estimate. Estimating min-entropy from conditioned output
     * is a category error — it measures the sampling noise of the
     * histogram, and would under-claim SHA3-512 by 13%. */
    float          cond_entropy_bits;      /* h_out for this block     */
    float          cond_entropy_per_byte;  /* -> wire `minH`           */
    bool           full_entropy;           /* 90C h_in >= n + 64       */

    /* ── Measured telemetry, published under self-describing names ──
     * raw_* are MCV over the raw pool window (point estimate, plus the
     * 99% lower bound that credit actually uses). cond_* are measured
     * over a window of conditioned output and exist to catch a broken
     * conditioner; they are NOT an entropy claim. */
    float          pool_shannon;
    float          pool_min_entropy;     /* MCV point estimate         */
    float          pool_min_entropy_lb;  /* 99% lower bound            */
    float          cond_shannon;
    float          cond_min_entropy;     /* telemetry only             */
    float          cond_chi_square;      /* 0 => omitted (< 1280 B)    */

    uint8_t        src_mask;
    uint8_t        health_mask;
    bool           all_healthy;
} cw_chvs_meta_t;

/* Serialise one frame into `out`. Returns frame length, or 0 on invalid
 * input. Pure — no globals, no locks — so it is host-testable. */
size_t cw_chvs_encode(const cw_chvs_meta_t *m, uint8_t *out, size_t out_cap);

/* Validate a frame the way the receiver does: magic, declared lengths,
 * meta_len bound, non-empty conditioned section. Returns ESP_OK or an
 * ESP_ERR_INVALID_* matching the receiver's rejection categories. */
esp_err_t cw_chvs_verify(const uint8_t *frame, size_t len);

/* ── Emitter lifecycle ────────────────────────────────
 * Owns the frame queue and a dedicated delivery task. In CHVS_TCP mode
 * that task holds ONE persistent connection to the sink, because peer
 * identity on Kagura is the listening port and it serves one peer per
 * port at a time — a second concurrent connection would be refused or
 * would displace this node's slot. */
esp_err_t cw_chvs_init(void);

/* Enqueue one conditioned block. Non-blocking. Each block is queued
 * exactly once and delivered at most once. If the queue is full the
 * OLDEST frame is evicted. Returns ESP_OK if queued.
 *
 * LOCKING: takes g_cw.entropy_mutex internally. The caller must NOT
 * hold it — FreeRTOS mutexes are non-recursive and re-taking one from
 * the same task deadlocks. Snapshot, release, then submit. */
esp_err_t cw_chvs_submit(const cw_chvs_meta_t *m);

/* Current queue occupancy, for the dashboard. */
uint32_t cw_chvs_queue_depth(void);

/* Media over the encrypted Wi-Fi link (CWL1), the fallback to USB serial.
 * True while the TCP sink connection is up AND runs CWL1: media is never
 * sent on a plaintext connection. */
bool      cw_chvs_link_live(void);
/* Queue one CHMD frame (no SYNC/CRC) for the delivery task to seal and send.
 * Waits up to wait_ms for room. False if the link is down or full. */
bool      cw_chvs_submit_media(const uint8_t *frame, size_t len, uint32_t wait_ms);

#ifdef __cplusplus
}
#endif
