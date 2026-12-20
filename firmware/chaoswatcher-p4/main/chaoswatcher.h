/*
 * ChaosWatcher v2 — CHIRASU Watcher Node
 * ESP32-P4 + C6 WiFi 6 · Camera / Mic / Motion + Entropy Harvester
 *
 * Jupiter Labs — Part of the CHIRASU distributed infrastructure.
 *
 * Module layout (collapsed 5-module design):
 *   main/      boot, wifi-via-C6, global state, runtime config
 *   sources/   camera, mic, motion, ADC, thermal, timing, RNG, RF observe
 *   entropy/   orchestrator: pool, health tests, accounting, push-forward
 *   mixers/    SHA3-256/512 conditioning + NIST-style output validation
 *   web/       dashboard data API, MJPEG / mic WS, RF panel, config endpoint
 *
 * Core thesis: every networked sensor device is already generating the
 * entropy; ChaosWatcher just captures, measures, conditions, and ships it.
 */

#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"
#include "esp_event.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "esp_log.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ════════════════════════════════════════════════════
 *  Kconfig fallbacks
 * ════════════════════════════════════════════════════
 * Every CW_ENTROPY_* symbol `depends on CW_ENTROPY_ENABLE`, so all of
 * them disappear from sdkconfig.h when the harvester is switched off.
 * The entropy sources are still COMPILED though — the component always
 * lists them — so without these fallbacks a disabled build fails with
 * "CONFIG_... undeclared" rather than simply omitting the feature.
 *
 * Values mirror the Kconfig defaults so an enabled build is unaffected
 * (these are all no-ops when sdkconfig.h has already defined them). */
#ifndef CONFIG_CW_ENTROPY_H_CLAIM_X100
#define CONFIG_CW_ENTROPY_H_CLAIM_X100      400
#endif
#ifndef CONFIG_CW_ENTROPY_MIN_CREDIT_BITS
#define CONFIG_CW_ENTROPY_MIN_CREDIT_BITS   1024
#endif
#ifndef CONFIG_CW_ENTROPY_MIN_SHANNON_X100
#define CONFIG_CW_ENTROPY_MIN_SHANNON_X100  600
#endif
#ifndef CONFIG_CW_ENTROPY_SINK_HOST
#define CONFIG_CW_ENTROPY_SINK_HOST         "kagura"
#endif
#ifndef CONFIG_CW_ENTROPY_SINK_PORT
#define CONFIG_CW_ENTROPY_SINK_PORT         47001
#endif
#ifndef CONFIG_CW_ENTROPY_VIAL_ID
#define CONFIG_CW_ENTROPY_VIAL_ID           "chaoswatcher-1"
#endif
#ifndef CONFIG_CW_ENTROPY_FORWARD_URL
#define CONFIG_CW_ENTROPY_FORWARD_URL       ""
#endif
#ifndef CONFIG_CW_ENTROPY_PUSH_INTERVAL_MS
#define CONFIG_CW_ENTROPY_PUSH_INTERVAL_MS  0
#endif
#ifndef CONFIG_CW_ENTROPY_FRAME_TTL_MS
#define CONFIG_CW_ENTROPY_FRAME_TTL_MS      30000
#endif
/* SHA3_BITS and WIRE_FMT are hidden int symbols with no `depends on`,
 * so Kconfig still emits them (as 0) when the choices are gone. Guard
 * anyway in case that ever changes. */
#ifndef CONFIG_CW_ENTROPY_SHA3_BITS
#define CONFIG_CW_ENTROPY_SHA3_BITS         512
#endif
#ifndef CONFIG_CW_ENTROPY_WIRE_FMT
#define CONFIG_CW_ENTROPY_WIRE_FMT          0
#endif

/* ── Rate-limited logging ──────────────────────────────────────────
 * A log line on a hot path WILL eventually fire every iteration —
 * a state machine gets a sentinel wrong, hardware fails persistently,
 * a retry loop spins. When that happens at task cadence the console
 * becomes useless and you cannot see the failure you actually care
 * about. These macros bound any single site to one line per interval.
 *
 * Use CW_LOGW_EVERY / CW_LOGE_EVERY for anything inside a loop or a
 * periodic task. Reserve unrated ESP_LOGx for one-shot events.
 *
 * Uses the FreeRTOS tick rather than esp_timer deliberately: this header
 * is included by every component, and pulling in esp_timer here would
 * force that dependency on all of them (mixers, for one, has no other
 * reason to need it). NOT ISR-safe - xTaskGetTickCount() must not be
 * called from an interrupt. */
#define CW_LOG_EVERY(level, ms, tag, fmt, ...)                         \
    do {                                                               \
        static TickType_t _cw_last;                                    \
        static uint32_t _cw_skipped;                                   \
        TickType_t _cw_now = xTaskGetTickCount();                      \
        if (_cw_last == 0 || (_cw_now - _cw_last) >= pdMS_TO_TICKS(ms)) { \
            if (_cw_skipped)                                           \
                ESP_LOG##level(tag, fmt " [+%u suppressed]",           \
                               ##__VA_ARGS__, (unsigned)_cw_skipped);  \
            else                                                       \
                ESP_LOG##level(tag, fmt, ##__VA_ARGS__);               \
            _cw_last = _cw_now;                                        \
            _cw_skipped = 0;                                           \
        } else {                                                       \
            _cw_skipped++;                                             \
        }                                                              \
    } while (0)

#define CW_LOGW_EVERY(ms, tag, fmt, ...) CW_LOG_EVERY(W, ms, tag, fmt, ##__VA_ARGS__)
#define CW_LOGE_EVERY(ms, tag, fmt, ...) CW_LOG_EVERY(E, ms, tag, fmt, ##__VA_ARGS__)
#define CW_LOGI_EVERY(ms, tag, fmt, ...) CW_LOG_EVERY(I, ms, tag, fmt, ##__VA_ARGS__)

/* ── Version ──────────────────────────────────────── */
#define CW_VERSION_MAJOR  0
#define CW_VERSION_MINOR  3
#define CW_VERSION_PATCH  0
#define CW_VERSION_STRING "0.3.0"
#define CW_BUILD_NAME     "ChaosWatcher"
#define CW_NODE_NAME      "CHIRASU Watcher Node"

/* ── Event base declarations ─────────────────────── */
ESP_EVENT_DECLARE_BASE(CW_CAMERA_EVENTS);
ESP_EVENT_DECLARE_BASE(CW_MOTION_EVENTS);
ESP_EVENT_DECLARE_BASE(CW_MIC_EVENTS);
ESP_EVENT_DECLARE_BASE(CW_SYSTEM_EVENTS);
ESP_EVENT_DECLARE_BASE(CW_ENTROPY_EVENTS);

/* ── Event IDs ───────────────────────────────────── */
typedef enum {
    CW_CAMERA_EVT_FRAME_READY = 0,
    CW_CAMERA_EVT_STARTED,
    CW_CAMERA_EVT_STOPPED,
    CW_CAMERA_EVT_ERROR,
} cw_camera_event_t;

typedef enum {
    CW_MOTION_EVT_DETECTED = 0,
    CW_MOTION_EVT_CLEARED,
} cw_motion_event_t;

typedef enum {
    CW_MIC_EVT_DATA_READY = 0,
    CW_MIC_EVT_STARTED,
    CW_MIC_EVT_STOPPED,
} cw_mic_event_t;

typedef enum {
    CW_SYS_EVT_WIFI_CONNECTED = 0,
    CW_SYS_EVT_WIFI_DISCONNECTED,
} cw_system_event_t;

typedef enum {
    CW_ENTROPY_EVT_BLOCK_READY = 0,   /* a conditioned block was produced */
    CW_ENTROPY_EVT_PUSH_OK,           /* conditioned block forwarded ok    */
    CW_ENTROPY_EVT_PUSH_FAIL,         /* forward attempt failed             */
    CW_ENTROPY_EVT_HEALTH_FAIL,       /* a per-source health test tripped   */
} cw_entropy_event_t;

/* ── Frame buffer ────────────────────────────────── */
/* Floor size for a JPEG output buffer, allocated at boot before the sensor
 * mode is known. cw_camera.c grows it to roughly one byte per pixel once
 * the geometry is settled. Must stay a multiple of the 64-byte cache line. */
#define CW_FRAME_BUF_MIN  (256 * 1024)

typedef struct {
    uint8_t  *data;          /* JPEG-encoded frame data */
    size_t    len;           /* bytes actually used by the current frame */
    size_t    cap;           /* bytes ALLOCATED at .data - see note below */
    uint32_t  width;
    uint32_t  height;
    int64_t   timestamp_us;
    uint32_t  seq;
} cw_frame_t;
/* .cap exists because the encoder must be told the true capacity of the
 * output buffer. It used to be passed a hardcoded 200*1024 literal at the
 * call site, independent of what was actually allocated, so changing the
 * allocation silently did nothing. cw_camera.c grows these buffers to suit
 * the sensor mode and updates .cap; never pass a literal to the encoder. */

/* ── Motion event data ───────────────────────────── */
typedef struct {
    int64_t   timestamp_us;
    uint32_t  frame_seq;
    float     changed_pct;
    uint8_t   zone;           /* 0-3 = quadrant */
    uint8_t   severity;       /* 0-100 */
} cw_motion_data_t;

/* ── Audio buffer ────────────────────────────────── */
#define CW_MIC_BUFFER_SAMPLES  512
typedef struct {
    int16_t   samples[CW_MIC_BUFFER_SAMPLES];
    size_t    num_samples;
    int64_t   timestamp_us;
    float     rms_db;
    float     peak_db;
} cw_audio_buf_t;

/* ════════════════════════════════════════════════════
 *  ENTROPY SUBSYSTEM TYPES
 * ════════════════════════════════════════════════════ */

/* Entropy source identifiers. Tier 1 = raw physical noise (credited
 * toward the min-entropy budget). Tier 2 = derived/mixed (stir only,
 * zero credit) to avoid double-counting the hardware RNG seed. */
typedef enum {
    /* ── Tier 1: credited physical noise ── */
    CW_SRC_CAMERA = 0,   /* frame-delta LSBs (photon shot noise)    */
    CW_SRC_MIC,          /* ES8311 noise-floor LSBs (thermal)       */
    CW_SRC_ADC,          /* floating GPIO ADC channels              */
    CW_SRC_THERMAL,      /* internal temp sensor LSBs               */
    CW_SRC_TIMING,       /* cycle-counter jitter between async evts */
    /* ── Tier 2: stir only, zero entropy credit ── */
    CW_SRC_RNG_P4,       /* esp_random() — already mixes radio noise*/
    CW_SRC_RF_WIFI,      /* WiFi RSSI/scan observation (C6 die)     */
    CW_SRC_RF_BT,        /* BT advertiser scan observation (C6 die) */
    CW_SRC_COUNT
} cw_entropy_src_t;

#define CW_SRC_TIER1_COUNT  CW_SRC_RNG_P4   /* first N enum values are Tier 1 */

/* ── NIST SP 800-90B §4.4 continuous health-test state ──
 * Lives here rather than in cw_mixers.h because it is embedded in the
 * shared per-source stats below; mixers/ declares the operations on it.
 * Both tests run against a *claimed* per-symbol min-entropy (h_claim) —
 * the cutoffs are derived from that claim, so claiming more than the
 * source delivers produces false alarms, and claiming less makes the
 * tests toothless. Credit is capped at the claim. */
typedef struct {
    float     h_claim;      /* claimed min-entropy, bits/byte              */
    /* RCT (§4.4.1) */
    uint32_t  rct_cutoff;
    uint8_t   rct_last;
    bool      rct_primed;
    uint32_t  rct_run;
    /* APT (§4.4.2) */
    uint32_t  apt_window;
    uint32_t  apt_cutoff;
    uint8_t   apt_ref;
    uint32_t  apt_pos;
    uint32_t  apt_hits;
    /* Outcome */
    bool      ok;
    uint32_t  rct_fails;
    uint32_t  apt_fails;
} cw_health_t;

/* Per-source scoring ring size. Entropy estimators are biased by their
 * own sample count — the 90B most-common-value estimator cannot report
 * more than log2(N) bits/symbol, so scoring a 32-byte batch caps the
 * result near 2.5-5.0 bits/byte regardless of source quality. Every
 * source therefore accumulates a full window before it is scored.
 *
 * 8192 matches the fleet convention: kagura-harvest-rs scores raw
 * sources over window_score_bytes = 8192 for exactly this reason. */
#define CW_SCORE_RING   8192

/* Conditioned-output scoring window. 16384 matches Kagura's
 * OUTPUT_QUALITY_WINDOW_BYTES so the conditioned figures ChaosWatcher
 * publishes are directly comparable with every other node's. */
#define CW_COND_WINDOW  16384

/* Per-source runtime statistics + health state. */
typedef struct {
    bool         enabled;
    bool         credited;       /* contributes to min-entropy budget?  */
    uint64_t     bytes_in;       /* raw bytes pulled from this source   */
    uint64_t     bytes_pooled;   /* bytes this source fed into pools    */
    uint64_t     bytes_dropped;  /* ring overruns (feeder lapped reader)*/
    /* Scores over the full CW_SCORE_RING window — 0.0 until warm.
     *
     * Two min-entropy figures, deliberately. `min_entropy` is the plain
     * MCV point estimate, which is what peer dashboards display and the
     * only figure that is comparable across nodes. `min_entropy_lb` is
     * the 99% lower confidence bound, and is the ONLY one credited. */
    float        shannon;
    float        min_entropy;    /* 90B MCV point estimate, bits/byte   */
    float        min_entropy_lb; /* 99% lower bound — creditable        */
    float        chi_square;     /* 0 = window below 1280 samples       */
    bool         warm;           /* ring filled at least once           */
    /* Health */
    cw_health_t  health;
    bool         health_ok;      /* mirror of health.ok for the API     */
    uint32_t     health_fails;   /* rct_fails + apt_fails               */
} cw_src_stat_t;

/* SHA3 conditioning width — dashboard-switchable at runtime. */
typedef enum {
    CW_SHA3_256 = 256,
    CW_SHA3_512 = 512,
} cw_sha3_bits_t;

/* Aggregated entropy subsystem stats, surfaced to the dashboard. */
typedef struct {
    cw_src_stat_t  src[CW_SRC_COUNT];
    uint64_t       raw_blocks;        /* raw pools filled               */
    uint64_t       cond_blocks;       /* conditioned blocks emitted     */
    uint64_t       gated_blocks;      /* measured but refused by a gate */
    const char    *last_gate_reason;  /* why the last block was gated   */

    /* ── Measured: RAW pool. Point estimate + creditable lower bound. ── */
    float          pool_shannon;
    float          pool_min_entropy;     /* MCV point estimate         */
    float          pool_min_entropy_lb;  /* 99% lower bound            */
    float          pool_chi_square;

    /* ── Measured: CONDITIONED output. Operational telemetry ONLY.
     * These detect a broken conditioner; they are NOT an entropy claim.
     * A histogram of hash output measures its own sampling noise. ── */
    float          cond_shannon;
    float          cond_min_entropy;     /* MCV point estimate         */
    float          cond_chi_square;      /* 0 = below 1280 samples     */

    /* ── Derived: conditioned output entropy per SP 800-90B 3.1.5.1.2.
     * This is the entropy the output actually carries, and the figure
     * advertised to the sink. Derived from credited input entropy and
     * the conditioner geometry — never measured. ── */
    float          cond_entropy_bits;    /* h_out, bits per block      */
    float          cond_entropy_per_byte;
    bool           full_entropy;         /* 90C criterion h_in >= n+64 */

    float          credited_bits;     /* total min-entropy bits fed in  */
    uint32_t       pool_bytes;        /* raw bytes in the last pool     */
    cw_sha3_bits_t sha3_bits;
    /* output diagnostics (monobit + runs on conditioned output) */
    bool           monobit_ok;
    bool           runs_ok;
    float          monobit_p;      /* SP 800-22 erfc p-value, pass >= 0.01 */
    float          runs_p;

    /* CHVS frame telemetry */
    uint64_t       frames_queued;
    uint64_t       frames_sent;
    uint64_t       frames_dropped;    /* queue full, oldest evicted     */
    uint64_t       frames_expired;    /* exceeded TTL before delivery   */
    uint32_t       queue_depth;
    uint64_t       push_ok;
    uint64_t       push_fail;
    int64_t        last_push_us;
    int            last_push_status; /* HTTP status of last push        */
} cw_entropy_stats_t;

/* Snapshot of the last conditioned block (for dashboard "conditioned"
 * view + raw pool preview). Small fixed buffers — no heap churn. */
#define CW_COND_MAX      64    /* SHA3-512 output                       */
#define CW_RAW_PREVIEW   64    /* first N bytes of raw pool shown in UI */

/* Raw bytes conditioned into one output block. 4096 -> 64 is a 64:1
 * ratio: SP 800-90B wants materially more min-entropy in than bits out,
 * and this holds even if credited min-entropy per source collapses to
 * ~1 bit/byte (4096 bits in, 512 out). */
#define CW_POOL_SIZE     4096
typedef struct {
    uint8_t   cond[CW_COND_MAX];
    size_t    cond_len;
    uint8_t   raw_preview[CW_RAW_PREVIEW];
    int64_t   timestamp_us;
    uint32_t  seq;
} cw_entropy_snapshot_t;

/* ── RF environment observation (the "watch the room via radio" panel) ──
 * No MACs, no identity — purely ambient density + signal statistics. */
#define CW_RF_MAX_RSSI_BINS  8
typedef struct {
    bool      valid;
    int64_t   timestamp_us;
    uint16_t  ap_count;          /* visible WiFi APs / link             */
    uint16_t  bt_count;          /* active ambient BLE emitters (15s)   */
    uint16_t  bt_pkts_s;         /* passive BLE adv packets/sec         */
    float     wifi_move;         /* WiFi RSSI delta flux (dB / 15s)     */
    float     bt_move;           /* BLE RSSI delta flux (dB / 15s)      */
    float     rf_motion_pct;     /* 0-100% combined RF movement index   */
    int8_t    rssi_min;
    int8_t    rssi_max;
    int8_t    rssi_mean;
    uint16_t  rssi_hist[CW_RF_MAX_RSSI_BINS]; /* coarse RSSI distribution*/
    uint8_t   busiest_channel;
} cw_rf_obs_t;

/* ── Delivery transport ──
 * CHVS_TCP is how the fleet actually moves entropy: Kagura's mesh ingest
 * (kagura-harvest-rs mesh.rs) is a TCP listener, one peer per port, and
 * peer identity IS the listening port. So a node opens ONE persistent
 * connection and streams CHVS frames into it.
 *
 * RAW_HTTP reproduces the pre-v0.3 behaviour (HTTP POST of bare
 * conditioned bytes plus X-CHIRASU-* headers) so an existing HTTP sink
 * keeps working unchanged. */
typedef enum {
    CW_WIRE_CHVS_TCP = 0,   /* persistent TCP stream of CHVS frames */
    CW_WIRE_RAW_HTTP = 1,   /* legacy HTTP POST, bare octet-stream  */
} cw_wire_fmt_t;

/* ── Runtime configuration (persisted in NVS, editable from dashboard) ── */
#define CW_FORWARD_URL_MAX  160
#define CW_SINK_HOST_MAX    64
#define CW_VIAL_ID_MAX      32
typedef struct {
    /* CHVS_TCP target — Kagura mesh ingest host and its per-peer port. */
    char           sink_host[CW_SINK_HOST_MAX];
    uint16_t       sink_port;
    /* Free-form node/batch label carried in every frame's meta JSON.
     * Kagura surfaces it as the peer note (Akari uses e.g. "akari-1"). */
    char           vial_id[CW_VIAL_ID_MAX];
    /* Legacy RAW_HTTP target. */
    char           forward_url[CW_FORWARD_URL_MAX];

    bool           push_enabled;
    uint32_t       push_interval_ms;   /* min gap between sends; 0 = stream */
    uint32_t       frame_ttl_ms;       /* drop frames older than this       */
    cw_wire_fmt_t  wire_fmt;
    cw_sha3_bits_t sha3_bits;
    bool           entropy_enabled;
} cw_runtime_cfg_t;

/* ── System stats ────────────────────────────────── */
typedef struct {
    float     cpu_usage_pct;
    float     cpu0_pct;
    float     cpu1_pct;
    uint32_t  free_heap;
    uint32_t  free_psram;
    uint32_t  min_free_heap;
    float     chip_temp_c;

    float     cam_fps;
    uint32_t  cam_frames_total;
    bool      cam_running;
    volatile bool stream_active;

    float     mic_rms_db;
    float     mic_peak_db;
    bool      mic_running;

    uint32_t  motion_events_total;
    bool      motion_detect_enabled;
    int64_t   last_motion_us;

    int8_t    wifi_rssi;
    char      ip_addr[16];
    bool      wifi_connected;

    int64_t   uptime_us;
} cw_stats_t;

/* ── Global shared state ─────────────────────────── */
typedef struct {
    /* Frame double-buffer */
    cw_frame_t        frame_buf[2];
    uint8_t           frame_active;
    SemaphoreHandle_t frame_mutex;

    /* Latest audio buffer */
    cw_audio_buf_t    audio_buf;
    SemaphoreHandle_t audio_mutex;

    /* System stats */
    cw_stats_t        stats;
    SemaphoreHandle_t stats_mutex;

    /* Entropy subsystem */
    cw_entropy_stats_t    entropy;
    cw_entropy_snapshot_t entropy_snap;
    SemaphoreHandle_t     entropy_mutex;

    /* RF observation */
    cw_rf_obs_t       rf;
    SemaphoreHandle_t rf_mutex;

    /* Runtime config */
    cw_runtime_cfg_t  cfg;
    SemaphoreHandle_t cfg_mutex;

    /* Event loop */
    esp_event_loop_handle_t event_loop;

    /* Motion detection knobs */
    bool              motion_detect_on;
    uint8_t           motion_threshold;
    uint8_t           motion_min_pct;

    /* Camera quality mode (true = 1280x720, false = 640x480) */
    bool              cam_hd_mode;
} cw_state_t;

extern cw_state_t g_cw;

/* ── Init functions (called from main, in boot order) ── */
esp_err_t cw_wifi_init(void);
esp_err_t cw_sources_init(void);     /* camera + mic + motion + sensors */
esp_err_t cw_entropy_init(void);
esp_err_t cw_web_init(void);

/* ── Config helpers (main owns NVS load/save) ───── */
esp_err_t cw_cfg_load(void);
esp_err_t cw_cfg_save(void);

/* ── Utility ─────────────────────────────────────── */
const char *cw_get_version_string(void);

#ifdef __cplusplus
}
#endif
