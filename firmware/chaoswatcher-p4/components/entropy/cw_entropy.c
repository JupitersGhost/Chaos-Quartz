/*
 * ChaosWatcher v2 — Entropy Orchestrator
 *
 * ── Why this is shaped the way it is ─────────────────────────────────
 *
 * Entropy estimators are biased by their own sample count. The NIST
 * SP 800-90B most-common-value estimator can never report more than
 * log2(N) bits/symbol, and its 99% confidence bound pushes it lower
 * still. Scoring a 32-byte read therefore caps the estimate near 2.5
 * bits/byte no matter how good the source is — the number describes the
 * window, not the noise. Measured on true random data:
 *
 *     window     Shannon    MCV H_min
 *        32          -         2.52
 *       256        7.18        4.64
 *      4096        7.96        6.61
 *      8192        7.98        6.93
 *
 * So every source owns an 8192-byte PSRAM ring that it fills
 * continuously. Scores are recomputed over the whole ring; conditioning
 * draws from the ring independently through a separate read pointer, so
 * scoring never throttles harvest rate and no byte is conditioned twice.
 *
 * ── One harvest cycle ────────────────────────────────────────────────
 *   1. Feed: pull from every Tier-1 source into its ring. Health tests
 *      (RCT + APT) run over the bytes in write order as they arrive.
 *   2. Score: when a ring has taken a full window, recompute Shannon
 *      and 90B MCV min-entropy over it.
 *   3. Pool: round-robin CW_POOL_SIZE bytes out of the rings, recording
 *      exactly how many bytes each source contributed.
 *   4. Credit: sum bytes_contributed * min(measured H, claimed H) per
 *      source. Only healthy, warm, credited sources earn credit.
 *   5. Condition: SHA3(pool || stir) -> 64 B (SHA3-512 default).
 *   6. Score the conditioned output too, and run Monobit/Runs.
 *   7. Gate on the credit budget; snapshot; hand to the CHVS emitter.
 *
 * Buffers are static or PSRAM, allocated once at init. No heap on the
 * harvest path.
 */

#include "cwlink.h"
#include "cw_serial.h"
#include "cw_entropy.h"
#include "cw_chvs.h"
#include "cw_sources.h"
#include "cw_mixers.h"
#include "chaoswatcher.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "nvs.h"
#include <stdio.h>
#include <string.h>

static const char *TAG = "cw_entropy";

/* A tripped source is re-armed after this long to re-test itself, up to
 * CW_HEALTH_MAX_TRIPS times. After that it is retired permanently: a
 * source that fails its continuous tests over and over is broken
 * hardware, not a transient, and must stop earning credit. */
#define CW_HEALTH_REARM_MS   10000
#define CW_HEALTH_MAX_TRIPS  20

#define STIR_SIZE       64     /* Tier-2 stir buffer                     */
#define PULL_CHUNK      256    /* max bytes pulled per source per feed   */
#define FEED_PERIOD_MS  50     /* feeder cadence — must outpace the       */
                               /* camera/mic rings (512 B / 256 B)       */

/* Static work buffers. Pool lives in internal RAM: it is absorbed byte
 * by byte by the sponge, so keep it off the slower PSRAM bus. */
static uint8_t s_pool[CW_POOL_SIZE];
static uint8_t s_stir[STIR_SIZE];
static uint8_t s_cond[CW_COND_MAX];
static uint64_t s_seq = 0;

/* Bytes each source contributed to the pool currently being built. */
static uint32_t s_contrib[CW_SRC_COUNT];

/* ── Per-source scoring ring (PSRAM) ──────────────────
 * Single producer (feeder) and single consumer (pool builder), both on
 * the orchestrator task, so no locking is needed between them.
 *
 * `avail` counts bytes written but not yet consumed by the pool. If the
 * producer laps the consumer those bytes are simply lost — counted, not
 * silently reused. Shannon and MCV are histogram statistics and so are
 * order-independent, which lets scoring read the flat buffer directly
 * without unwrapping the ring. */
typedef struct {
    uint8_t  *buf;
    size_t    head;        /* next write index                          */
    size_t    avail;       /* unconsumed bytes, <= CW_SCORE_RING        */
    uint64_t  written;     /* lifetime bytes written                    */
    uint64_t  scored_at;   /* `written` when the ring was last scored   */
} src_ring_t;

static src_ring_t s_ring[CW_SRC_COUNT];

/* ── Aggregate scoring windows (raw pool + conditioned output) ────────
 * Neither a 4096-byte pool nor a 64-byte conditioned block is large
 * enough for a meaningful min-entropy estimate: the MCV estimator is
 * capped by log2(N), so 64 samples would report ~3 bits/byte even for a
 * perfect SHA3 digest, and 4096 samples cost ~0.3 bits against 8192.
 *
 * Both streams are therefore accumulated into their own 8192-byte
 * window and scored over the whole thing, exactly like a source. The
 * published raw and conditioned figures are then directly comparable to
 * each other and to the per-source numbers. */
typedef struct {
    uint8_t  *buf;
    size_t    size;         /* window length in bytes                  */
    size_t    head;
    uint64_t  written;
    uint64_t  scored_at;
    float     shannon;
    float     min_entropy;     /* MCV point estimate                   */
    float     min_entropy_lb;  /* 99% lower bound — creditable         */
    float     chi_square;      /* 0 until the window exceeds 1280      */
} score_win_t;

/* Window sizes follow the fleet: raw sources and the raw pool at 8192
 * (kagura-harvest-rs window_score_bytes), conditioned output at 16384
 * (OUTPUT_QUALITY_WINDOW_BYTES), so every node's published figures are
 * measured over the same spans and can be compared directly. */
static score_win_t s_win_raw;    /* raw pool bytes as conditioned      */
static score_win_t s_win_cond;   /* conditioned output bytes           */

static void win_write(score_win_t *w, const uint8_t *b, size_t n)
{
    if (!w->buf || n == 0) return;
    if (n > w->size) { b += (n - w->size); n = w->size; }
    size_t first = w->size - w->head;
    if (first > n) first = n;
    memcpy(w->buf + w->head, b, first);
    if (n > first) memcpy(w->buf, b + first, n - first);
    w->head = (w->head + n) % w->size;
    w->written += n;
}

/* Rescore once a fresh full window has accumulated. Scores persist
 * between refreshes so the dashboard always has the last real value. */
static void win_score(score_win_t *w)
{
    if (!w->buf) return;
    if (w->written < w->size) return;
    if (w->written - w->scored_at < w->size) return;
    w->shannon = cw_shannon_bytes(w->buf, w->size);
    cw_min_entropy_mcv_ex(w->buf, w->size, false,
                          &w->min_entropy, &w->min_entropy_lb);
    w->chi_square = cw_chi_square_bytes(w->buf, w->size);
    w->scored_at = w->written;
}

/* Ordered credited Tier-1 sources to round-robin over. */
static const cw_entropy_src_t TIER1[] = {
    CW_SRC_CAMERA, CW_SRC_MIC, CW_SRC_ADC, CW_SRC_THERMAL, CW_SRC_TIMING,
};
#define N_TIER1 (sizeof(TIER1) / sizeof(TIER1[0]))

static bool is_tier1(cw_entropy_src_t id)
{
    for (size_t i = 0; i < N_TIER1; i++) if (TIER1[i] == id) return true;
    return false;
}

/* Tier-2 stir sources (never credited). Passive RF movement sources come
 * first so they always stir every conditioned block, with P4 RNG topping off
 * the remainder of STIR_SIZE. */
static const cw_entropy_src_t TIER2[] = {
    CW_SRC_RF_BT, CW_SRC_RF_WIFI, CW_SRC_RNG_P4,
};
#define N_TIER2 (sizeof(TIER2) / sizeof(TIER2[0]))

/* Claimed per-source min-entropy the health tests are calibrated to. */
static float claimed_h(void)
{
    return (float)CONFIG_CW_ENTROPY_H_CLAIM_X100 / 100.0f;
}

/* ── Per-source credit caps ──
 * A source is credited at most min(its 99% lower bound, its cap). The cap
 * used to be the single global claim for every source, but the single
 * estimator running here (most-common-value) overrates some of them: the
 * full SP 800-90B suite on 1M raw ADC samples gave 2.43 b/B against an
 * on-board lower bound near 4. So each source gets its own cap, ADC 2.40,
 * everything else the global claim as before. Caps live in NVS namespace
 * "cwent" (key "cap<N>", u16 hundredths) so they can be tuned without a
 * reflash. A source's health-test cutoffs follow its cap, since the cap is
 * the min-entropy we are asserting for it. */
#define CAP_NVS_NS  "cwent"
static float s_cap[CW_SRC_COUNT];

float cw_entropy_cap_default(cw_entropy_src_t id)
{
    if (id == CW_SRC_ADC) return 2.40f;
    return claimed_h();
}

static void caps_load(void)
{
    for (int i = 0; i < CW_SRC_COUNT; i++) s_cap[i] = cw_entropy_cap_default((cw_entropy_src_t)i);
    nvs_handle_t h;
    if (nvs_open(CAP_NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    for (int i = 0; i < CW_SRC_COUNT; i++) {
        char key[8];
        snprintf(key, sizeof key, "cap%d", i);
        uint16_t v;
        if (nvs_get_u16(h, key, &v) == ESP_OK && v <= 800) s_cap[i] = (float)v / 100.0f;
    }
    nvs_close(h);
}

float cw_entropy_get_cap(cw_entropy_src_t id)
{
    return ((int)id >= 0 && id < CW_SRC_COUNT) ? s_cap[id] : 0.0f;
}

/* The min-entropy the health tests for this source are calibrated to. A
 * cap of 0 means "credit nothing", not "expect nothing", so it keeps the
 * global claim's cutoffs. */
static float health_h(cw_entropy_src_t id)
{
    float claim = claimed_h();
    float cap = s_cap[id];
    return (cap > 0.0f && cap < claim) ? cap : claim;
}

float cw_entropy_health_h(cw_entropy_src_t id)
{
    return ((int)id >= 0 && id < CW_SRC_COUNT) ? health_h(id) : 0.0f;
}

static bool is_tier1(cw_entropy_src_t id);

esp_err_t cw_entropy_set_cap(cw_entropy_src_t id, float h)
{
    if ((int)id < 0 || id >= CW_SRC_COUNT || !(h >= 0.0f && h <= 8.0f)) return ESP_ERR_INVALID_ARG;
    s_cap[id] = (float)(int)(h * 100.0f + 0.5f) / 100.0f;
    if (is_tier1(id) && xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        cw_src_stat_t *s = &g_cw.entropy.src[id];
        cw_health_init(&s->health, health_h(id), CW_APT_WINDOW);
        s->health_ok = true;
        xSemaphoreGive(g_cw.entropy_mutex);
    }
    ESP_LOGI(TAG, "credit cap for source %d set to %.2f b/B (health H=%.2f)",
             (int)id, (double)s_cap[id], (double)health_h(id));
    nvs_handle_t nh;
    esp_err_t err = nvs_open(CAP_NVS_NS, NVS_READWRITE, &nh);
    if (err != ESP_OK) return err;
    char key[8];
    snprintf(key, sizeof key, "cap%d", (int)id);
    err = nvs_set_u16(nh, key, (uint16_t)(s_cap[id] * 100.0f + 0.5f));
    if (err == ESP_OK) err = nvs_commit(nh);
    nvs_close(nh);
    return err;
}

/* ════════════════════════════════════════════════════
 *  Ring primitives
 * ════════════════════════════════════════════════════ */

static void ring_write(cw_entropy_src_t id, const uint8_t *src, size_t n)
{
    src_ring_t *r = &s_ring[id];
    if (!r->buf || n == 0) return;

    /* A single write larger than the ring can only leave the last
     * CW_SCORE_RING bytes; skip the part that would be overwritten. */
    if (n > CW_SCORE_RING) {
        src += (n - CW_SCORE_RING);
        n = CW_SCORE_RING;
    }

    size_t first = CW_SCORE_RING - r->head;
    if (first > n) first = n;
    memcpy(r->buf + r->head, src, first);
    if (n > first) memcpy(r->buf, src + first, n - first);

    r->head = (r->head + n) % CW_SCORE_RING;
    r->written += n;

    size_t na = r->avail + n;
    if (na > CW_SCORE_RING) {
        /* Producer lapped the consumer — the oldest unconsumed bytes are
         * gone. Record it; do not pretend they were used. */
        size_t lost = na - CW_SCORE_RING;
        na = CW_SCORE_RING;
        if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
            g_cw.entropy.src[id].bytes_dropped += lost;
            xSemaphoreGive(g_cw.entropy_mutex);
        }
    }
    r->avail = na;
}

static size_t ring_take(cw_entropy_src_t id, uint8_t *out, size_t want)
{
    src_ring_t *r = &s_ring[id];
    if (!r->buf || want == 0 || r->avail == 0) return 0;

    size_t n = (want < r->avail) ? want : r->avail;
    size_t tail = (r->head + CW_SCORE_RING - r->avail) % CW_SCORE_RING;

    size_t first = CW_SCORE_RING - tail;
    if (first > n) first = n;
    memcpy(out, r->buf + tail, first);
    if (n > first) memcpy(out + first, r->buf, n - first);

    r->avail -= n;
    return n;
}

/* ════════════════════════════════════════════════════
 *  Feed + score
 * ════════════════════════════════════════════════════ */

/* Pull from one source, run its health tests, park bytes in its ring. */
static void feed_source(cw_entropy_src_t id)
{
    static uint8_t tmp[PULL_CHUNK];   /* orchestrator task only */

    if (!cw_src_available(id)) return;

    ssize_t got = cw_src_read(id, tmp, sizeof(tmp));
    if (got <= 0) return;

    /* Health tests need write order, so feed before the ring copy. */
    bool ok;
    uint32_t fails;
    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        cw_src_stat_t *s = &g_cw.entropy.src[id];
        ok = cw_health_feed(&s->health, tmp, (size_t)got);
        s->bytes_in   += (uint64_t)got;
        s->health_ok   = ok;
        s->health_fails = s->health.rct_fails + s->health.apt_fails;
        fails = s->health_fails;
        xSemaphoreGive(g_cw.entropy_mutex);
    } else {
        ok = true; fails = 0;
    }

    /* ── Trip handling, with bounded recovery ──
     * cw_health_feed() is sticky: once a test trips, ok stays false until
     * cw_health_rearm(). Without a re-arm path a single transient — one
     * momentary stall on a sensor — retires that source until reboot, and
     * as sources drop off one by one the harvester silently starves.
     *
     * So: a tripped source is excluded, then re-armed after a cooldown to
     * prove itself again. A source that keeps failing is retired for good
     * and stops being credited, which is the correct end state for
     * hardware that has actually died. Log on transitions only — at the
     * 50 ms feed cadence, logging every failed feed is ~20 lines/sec. */
    static bool     s_reported[CW_SRC_COUNT];
    static int64_t  s_trip_us[CW_SRC_COUNT];
    static uint32_t s_trips[CW_SRC_COUNT];

    if (!ok) {
        int64_t now = esp_timer_get_time();
        if (!s_reported[id]) {
            s_trips[id]++;
            s_trip_us[id] = now;
            s_reported[id] = true;
            if (s_trips[id] >= CW_HEALTH_MAX_TRIPS) {
                ESP_LOGE(TAG, "source %d RETIRED after %u health trips "
                              "(fails=%u) — hardware is not delivering; it will "
                              "no longer be credited",
                         (int)id, (unsigned)s_trips[id], (unsigned)fails);
            } else {
                ESP_LOGW(TAG, "source %d health TRIPPED (fails=%u, trip %u/%u) — "
                              "excluded; re-test in %d s",
                         (int)id, (unsigned)fails, (unsigned)s_trips[id],
                         (unsigned)CW_HEALTH_MAX_TRIPS, CW_HEALTH_REARM_MS / 1000);
            }
            esp_event_post_to(g_cw.event_loop, CW_ENTROPY_EVENTS,
                              CW_ENTROPY_EVT_HEALTH_FAIL, NULL, 0, pdMS_TO_TICKS(20));
        } else if (s_trips[id] < CW_HEALTH_MAX_TRIPS &&
                   (now - s_trip_us[id]) > (int64_t)CW_HEALTH_REARM_MS * 1000) {
            if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                cw_health_rearm(&g_cw.entropy.src[id].health);
                g_cw.entropy.src[id].health_ok = true;
                xSemaphoreGive(g_cw.entropy_mutex);
            }
            ESP_LOGI(TAG, "source %d re-armed for re-test", (int)id);
            s_reported[id] = false;
        }
        /* Bytes from a tripped source still enter the ring so the next
         * scoring pass shows what went wrong, but the pool builder skips
         * the source while health_ok is false. */
    } else if (s_reported[id]) {
        ESP_LOGI(TAG, "source %d health recovered after %u trip(s)",
                 (int)id, (unsigned)s_trips[id]);
        s_reported[id] = false;
    }

    ring_write(id, tmp, (size_t)got);
}

/* Recompute Shannon + MCV over a full ring once enough new bytes have
 * arrived to justify it. Order-independent statistics, so the flat
 * buffer is scored directly. */
static void score_source(cw_entropy_src_t id)
{
    src_ring_t *r = &s_ring[id];
    if (!r->buf) return;
    if (r->written < CW_SCORE_RING) return;                   /* not warm yet */
    if (r->written - r->scored_at < CW_SCORE_RING) return;    /* nothing new  */

    float sh = cw_shannon_bytes(r->buf, CW_SCORE_RING);
    float pt = 0.0f, lb = 0.0f;
    cw_min_entropy_mcv_ex(r->buf, CW_SCORE_RING, false, &pt, &lb);
    float chi = cw_chi_square_bytes(r->buf, CW_SCORE_RING);
    r->scored_at = r->written;

    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        cw_src_stat_t *s = &g_cw.entropy.src[id];
        s->shannon        = sh;
        s->min_entropy    = pt;   /* comparable across the fleet     */
        s->min_entropy_lb = lb;   /* the only figure we credit       */
        s->chi_square     = chi;
        s->warm           = true;
        xSemaphoreGive(g_cw.entropy_mutex);
    }
    ESP_LOGD(TAG, "src %d over %u B: H=%.3f Hmin=%.3f (lb %.3f) chi=%.0f",
             (int)id, (unsigned)CW_SCORE_RING, sh, pt, lb, chi);
}

static size_t fill_stir(void)
{
    size_t filled = 0;
    for (size_t i = 0; i < N_TIER2 && filled < STIR_SIZE; i++) {
        cw_entropy_src_t id = TIER2[i];
        if (!cw_src_available(id)) continue;
        size_t want = STIR_SIZE - filled;
        if (id == CW_SRC_RF_BT || id == CW_SRC_RF_WIFI) {
            /* RF movement bytes are continuously drained into s_ring[id]
             * by the 50 ms feeder loop; pull up to 24 B each here so BLE
             * and WiFi movement always contribute directly into SHA3 stir. */
            if (want > 24) want = 24;
            size_t got = ring_take(id, s_stir + filled, want);
            if (got > 0) {
                if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
                    g_cw.entropy.src[id].bytes_pooled += (uint64_t)got;
                    xSemaphoreGive(g_cw.entropy_mutex);
                }
                filled += got;
            }
            continue;
        }
        ssize_t got = cw_src_read(id, s_stir + filled, want);
        if (got > 0) {
            ring_write(id, s_stir + filled, (size_t)got);
            score_source(id);
            if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
                g_cw.entropy.src[id].bytes_in     += (uint64_t)got;
                g_cw.entropy.src[id].bytes_pooled += (uint64_t)got;
                xSemaphoreGive(g_cw.entropy_mutex);
            }
            filled += (size_t)got;
        }
    }
    return filled;
}

/* ════════════════════════════════════════════════════
 *  Pool assembly
 * ════════════════════════════════════════════════════ */

/* Bytes available right now across sources eligible to feed the pool.
 * Checked before any ring is drained so a short cycle cannot consume
 * entropy and then throw away a partial pool.
 *
 * A source must be WARM to be eligible — it must have been scored over
 * a full CW_SCORE_RING window. Un-warm sources keep filling and scoring
 * their rings (warming does not depend on the pool consuming them),
 * they just do not feed the pool yet.
 *
 * This matters more than it looks. A slow source such as the die
 * thermal sensor yields ~1 byte per read, so it needs minutes to fill
 * its first window. Letting it contribute a byte to the pool while
 * un-warm, and then gating the pool because "a contributor is not warm",
 * stalls the whole harvester indefinitely — the same class of bug as
 * the unreachable Shannon floor this rewrite replaced. */
static size_t pool_ready_bytes(bool eligible[CW_SRC_COUNT])
{
    size_t total = 0;
    memset(eligible, 0, sizeof(bool) * CW_SRC_COUNT);

    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(50)) != pdTRUE)
        return 0;
    for (size_t i = 0; i < N_TIER1; i++) {
        cw_entropy_src_t id = TIER1[i];
        cw_src_stat_t *s = &g_cw.entropy.src[id];
        if (s->enabled && s->health_ok && s->warm) {
            eligible[id] = true;
            total += s_ring[id].avail;
        }
    }
    xSemaphoreGive(g_cw.entropy_mutex);
    return total;
}

/* Round-robin the eligible rings into the pool, recording per-source
 * contribution. Callers must have confirmed via pool_ready_bytes() that
 * a full pool is available; eligibility is snapshotted once rather than
 * re-locked on every chunk. */
static size_t build_pool(const bool eligible[CW_SRC_COUNT])
{
    memset(s_contrib, 0, sizeof(s_contrib));
    size_t filled = 0;

    bool progressed = true;
    while (filled < CW_POOL_SIZE && progressed) {
        progressed = false;
        for (size_t i = 0; i < N_TIER1 && filled < CW_POOL_SIZE; i++) {
            cw_entropy_src_t id = TIER1[i];
            if (!eligible[id]) continue;

            size_t want = CW_POOL_SIZE - filled;
            if (want > PULL_CHUNK) want = PULL_CHUNK;
            size_t got = ring_take(id, s_pool + filled, want);
            if (got > 0) {
                filled += got;
                s_contrib[id] += (uint32_t)got;
                progressed = true;
            }
        }
    }
    return filled;
}

/* Credited min-entropy for the pool just built: for each source, the
 * bytes it actually contributed times the lesser of its measured
 * min-entropy and the entropy we claim for it.
 *
 * The previous build divided POOL_SIZE evenly across every *enabled*
 * source regardless of whether it fed the pool at all, which over-
 * credited whenever a source was skipped for being unhealthy or dry. */
static float credit_pool(uint8_t *src_mask, uint8_t *health_mask,
                         bool *all_healthy, bool *all_warm)
{
    float bits = 0.0f;
    *src_mask = 0; *health_mask = 0;
    *all_healthy = true; *all_warm = true;

    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(100)) != pdTRUE)
        return 0.0f;

    for (size_t i = 0; i < N_TIER1; i++) {
        cw_entropy_src_t id = TIER1[i];
        cw_src_stat_t *s = &g_cw.entropy.src[id];
        if (s_contrib[id] == 0) continue;

        *src_mask |= (uint8_t)(1u << id);
        if (s->health_ok) *health_mask |= (uint8_t)(1u << id);
        else              *all_healthy = false;
        if (!s->warm)     *all_warm = false;

        s->bytes_pooled += s_contrib[id];

        /* Credit requires: explicitly credited, healthy, and scored over
         * a full window. Anything else contributes bytes but zero bits. */
        if (!s->credited || !s->health_ok || !s->warm) continue;

        /* Credit the 99% LOWER confidence bound, never the point
         * estimate — SP 800-90B credit must be defensible at a stated
         * confidence, not merely the most likely value. */
        float h = s->min_entropy_lb;
        float cap = s_cap[id];
        if (h > cap) h = cap;          /* never credit beyond this source's cap */
        if (h < 0.0f)  h = 0.0f;
        bits += (float)s_contrib[id] * h;
    }
    xSemaphoreGive(g_cw.entropy_mutex);
    return bits;
}

/* ════════════════════════════════════════════════════
 *  Harvest
 * ════════════════════════════════════════════════════ */

esp_err_t cw_entropy_harvest_once(void)
{
    /* Check first, drain second. Draining and then discarding a partial
     * pool would throw away real entropy on every short cycle. */
    bool eligible[CW_SRC_COUNT];
    if (pool_ready_bytes(eligible) < CW_POOL_SIZE)
        return ESP_ERR_INVALID_STATE;

    size_t pool_n = build_pool(eligible);
    if (pool_n < CW_POOL_SIZE) {
        /* Should not happen after the check above, but never condition a
         * partial pool. Return the bytes' worth of silence, not a block. */
        ESP_LOGW(TAG, "pool short after check (%u/%u B)",
                 (unsigned)pool_n, (unsigned)CW_POOL_SIZE);
        memset(s_pool, 0, sizeof(s_pool));
        return ESP_ERR_INVALID_STATE;
    }

    size_t stir_n = fill_stir();

    /* ── Score the RAW pool. This is the credited side. ──
     * Shannon is meaningful at 4096 samples (true random averages 7.955)
     * so it is reported per-pool. Min-entropy is not, so the pool bytes
     * feed the 8192-byte aggregate window instead. */
    float pool_shannon = cw_shannon_bytes(s_pool, pool_n);
    win_write(&s_win_raw, s_pool, pool_n);
    win_score(&s_win_raw);
    float pool_minent    = s_win_raw.min_entropy;      /* point est. */
    float pool_minent_lb = s_win_raw.min_entropy_lb;   /* creditable */

    uint8_t src_mask = 0, health_mask = 0;
    bool all_healthy = false, all_warm = false;
    float credited = credit_pool(&src_mask, &health_mask, &all_healthy, &all_warm);

    /* Conditioning width from runtime config. */
    cw_sha3_bits_t bits;
    if (xSemaphoreTake(g_cw.cfg_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        bits = g_cw.cfg.sha3_bits;
        xSemaphoreGive(g_cw.cfg_mutex);
    } else bits = CW_SHA3_512;

    size_t cond_n = cw_condition(bits, s_pool, pool_n,
                                 (stir_n ? s_stir : NULL), stir_n, s_cond);

    /* ── Score the CONDITIONED output. Diagnostic only — a hash of
     * anything looks uniform, so this can never justify credit. ──
     * Per-block Monobit/Runs run on the 64-byte block; Shannon and
     * min-entropy come from the accumulating 8192-byte window, because
     * 64 samples cannot support a meaningful min-entropy estimate. */
    cw_test_result_t res;
    cw_validate(s_cond, cond_n, &res);
    win_write(&s_win_cond, s_cond, cond_n);
    win_score(&s_win_cond);

    /* ── DERIVE the conditioned output entropy (SP 800-90B 3.1.5.1.2). ──
     * This is the number that gets advertised, and it is derived, not
     * measured. Running MCV over hash output measures the sampling noise
     * of the histogram: 16 KB of perfect SHA3-512 "measures" ~6.99
     * bits/byte, which under-claims the real 7.9252 by 13%. The standard
     * computes output entropy from the credited input entropy and the
     * conditioner's geometry instead.
     *
     * SHA3 is a vetted conditioning function (90B Table 1); for a hash
     * used as a conditioner the narrowest internal width is the digest
     * length. The measured cond_* figures stay published as operational
     * telemetry — they catch a broken conditioner — but they are not an
     * entropy claim and are never credited. */
    const uint32_t n_bits  = (uint32_t)bits;
    const uint32_t nw_bits = n_bits;
    float cond_h_bits = cw_cond_output_entropy(n_bits, nw_bits, credited);
    bool  full_ent    = cw_cond_is_full_entropy(n_bits, credited);
    float cond_h_per_byte = (cond_n > 0) ? cond_h_bits / (float)cond_n : 0.0f;
    if (cond_h_per_byte > 8.0f) cond_h_per_byte = 8.0f;

    int64_t now = esp_timer_get_time();

    /* ── Gates ──
     * The real gate is the credit budget: SP 800-90B wants materially
     * more min-entropy in than bits out. The Shannon floor is a coarse
     * secondary check and is deliberately set low, because the raw pool
     * is sensor LSBs and is NOT expected to look uniform. */
    const float min_credit  = (float)CONFIG_CW_ENTROPY_MIN_CREDIT_BITS;
    const float shannon_min = (float)CONFIG_CW_ENTROPY_MIN_SHANNON_X100 / 100.0f;

    const char *reason = NULL;
    if (!all_healthy)                 reason = "source health";
    else if (!all_warm)               reason = "warming up";
    else if (credited < min_credit)   reason = "credit budget";
    else if (pool_shannon < shannon_min) reason = "pool shannon floor";
    else if (!res.monobit_ok)         reason = "monobit";
    else if (!res.runs_ok)            reason = "runs";

    /* Publish measurements whether or not the block passes — a gated
     * block is still evidence, and the dashboard needs to show why. */
    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(200)) == pdTRUE) {
        g_cw.entropy.raw_blocks++;
        g_cw.entropy.pool_bytes        = (uint32_t)pool_n;
        g_cw.entropy.pool_shannon          = pool_shannon;
        g_cw.entropy.pool_min_entropy      = pool_minent;
        g_cw.entropy.pool_min_entropy_lb   = pool_minent_lb;
        g_cw.entropy.pool_chi_square       = s_win_raw.chi_square;
        /* Measured conditioned figures: telemetry only. */
        g_cw.entropy.cond_shannon          = s_win_cond.shannon;
        g_cw.entropy.cond_min_entropy      = s_win_cond.min_entropy;
        g_cw.entropy.cond_chi_square       = s_win_cond.chi_square;
        /* Derived conditioned entropy: the actual claim. */
        g_cw.entropy.cond_entropy_bits     = cond_h_bits;
        g_cw.entropy.cond_entropy_per_byte = cond_h_per_byte;
        g_cw.entropy.full_entropy          = full_ent;
        g_cw.entropy.credited_bits     = credited;
        g_cw.entropy.sha3_bits         = bits;
        g_cw.entropy.monobit_ok        = res.monobit_ok;
        g_cw.entropy.runs_ok           = res.runs_ok;
        g_cw.entropy.monobit_p         = res.monobit_p;
        g_cw.entropy.runs_p            = res.runs_p;
        g_cw.entropy.last_gate_reason  = reason;
        if (reason) g_cw.entropy.gated_blocks++;
        xSemaphoreGive(g_cw.entropy_mutex);
    }

    if (reason) {
        ESP_LOGW(TAG, "block gated (%s): credit=%.0f/%.0f bits poolH=%.3f "
                      "poolHmin=%.3f mono=%d runs=%d",
                 reason, credited, min_credit, pool_shannon, pool_minent,
                 res.monobit_ok, res.runs_ok);
        memset(s_pool, 0, sizeof(s_pool));
        memset(s_stir, 0, sizeof(s_stir));
        return ESP_OK;   /* measured, not emitted */
    }

    /* PQC link hand-off. Until the board has its link identity (and then
     * once every few thousand blocks, to refresh the link's generator) a
     * block that passed every gate above goes to the link instead of out.
     * It is never emitted, so nothing that seeds a key ever leaves. */
    if (full_ent && cw_link_wants_entropy()) {
        cw_link_feed_entropy(s_cond, cond_n);
        memset(s_cond, 0, cond_n);
        memset(s_pool, 0, sizeof(s_pool));
        memset(s_stir, 0, sizeof(s_stir));
        return ESP_OK;   /* consumed by the link, not emitted */
    }
    cw_link_count_block();

    s_seq++;

    /* Snapshot for the dashboard. */
    char vial_id[CW_VIAL_ID_MAX];
    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(200)) == pdTRUE) {
        g_cw.entropy.cond_blocks++;
        memcpy(g_cw.entropy_snap.cond, s_cond, cond_n);
        g_cw.entropy_snap.cond_len = cond_n;
        size_t pv = (pool_n < CW_RAW_PREVIEW) ? pool_n : CW_RAW_PREVIEW;
        memcpy(g_cw.entropy_snap.raw_preview, s_pool, pv);
        g_cw.entropy_snap.timestamp_us = now;
        g_cw.entropy_snap.seq = (uint32_t)s_seq;
        xSemaphoreGive(g_cw.entropy_mutex);
    }
    if (xSemaphoreTake(g_cw.cfg_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        strlcpy(vial_id, g_cw.cfg.vial_id, sizeof(vial_id));
        xSemaphoreGive(g_cw.cfg_mutex);
    } else {
        strlcpy(vial_id, "chaoswatcher", sizeof(vial_id));
    }

    /* Hand off to the CHVS emitter. Submitted exactly once per block,
     * with NO lock held — cw_chvs_submit takes entropy_mutex itself and
     * these mutexes are non-recursive.
     *
     * Kagura credits the conditioned bytes at the `minH` we advertise,
     * so that field carries the DERIVED 90B output entropy, not a
     * histogram estimate. Everything measured rides along under names
     * that say what it is. */
    cw_chvs_meta_t meta = {
        .payload          = s_cond,
        .payload_len      = cond_n,
        .vial_id          = vial_id,
        .seq              = s_seq,
        .timestamp_us     = now,
        .alg              = bits,
        .pool_bytes       = (uint32_t)pool_n,
        .credited_bits    = credited,
        .pool_shannon        = pool_shannon,
        .pool_min_entropy    = pool_minent,      /* point estimate     */
        .pool_min_entropy_lb = pool_minent_lb,   /* creditable bound   */
        .cond_shannon        = s_win_cond.shannon,
        .cond_min_entropy    = s_win_cond.min_entropy,  /* telemetry   */
        .cond_chi_square     = s_win_cond.chi_square,
        /* The advertised claim: derived, not measured. */
        .cond_entropy_bits   = cond_h_bits,
        .cond_entropy_per_byte = cond_h_per_byte,
        .full_entropy        = full_ent,
        .src_mask         = src_mask,
        .health_mask      = health_mask,
        .all_healthy      = all_healthy,
    };
    cw_chvs_submit(&meta);

    esp_event_post_to(g_cw.event_loop, CW_ENTROPY_EVENTS,
                      CW_ENTROPY_EVT_BLOCK_READY, NULL, 0, pdMS_TO_TICKS(50));

    /* Wipe credited material on every exit path. */
    memset(s_pool, 0, sizeof(s_pool));
    memset(s_stir, 0, sizeof(s_stir));
    return ESP_OK;
}

/* ── Orchestrator task: feed continuously, condition when the rings
 * have enough material. Delivery is somebody else's problem. ── */
static void entropy_task(void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "Entropy task started (ring=%u B/src, pool=%u B, claim=%.2f b/B)",
             (unsigned)CW_SCORE_RING, (unsigned)CW_POOL_SIZE, claimed_h());

    while (1) {
        for (size_t i = 0; i < N_TIER1; i++) {
            /* A lab dump (cw_serial.c) owns the source while it runs. */
            if (!cw_serial_dump_owns(TIER1[i]))
                feed_source(TIER1[i]);
            score_source(TIER1[i]);
        }

        /* Tier-2 telemetry.
         *
         * fill_stir() only moves STIR_SIZE (64 B) per conditioning cycle,
         * so on its own an 8192-byte ring would take well over an hour to
         * warm - long enough to look like a hang. Top the rings up at the
         * feeder cadence instead: 256 B every 50 ms warms in ~1.6 s.
         *
         * These bytes are for MEASUREMENT ONLY. They are scored and shown,
         * never mixed into the pool and never credited; credit_pool() walks
         * TIER1 alone. Reading extra from esp_random() costs nothing.
         *
         * Note for RF sources: their read returns a digest of the last
         * observation, so it only changes when a scan completes. A low
         * score there reflects the observation cadence, not a fault - which
         * is one more reason they are stir and not credited. */
        for (size_t i = 0; i < N_TIER2; i++) {
            cw_entropy_src_t id = TIER2[i];
            if (cw_src_available(id)) {
                uint8_t tmp[256];
                ssize_t got = cw_src_read(id, tmp, sizeof(tmp));
                if (got > 0) {
                    ring_write(id, tmp, (size_t)got);
                    if (id == CW_SRC_RF_BT || id == CW_SRC_RF_WIFI) {
                        if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
                            g_cw.entropy.src[id].bytes_in += (uint64_t)got;
                            xSemaphoreGive(g_cw.entropy_mutex);
                        }
                    }
                }
            }
            score_source(id);
        }

        /* Condition as often as the rings can supply a full pool.
         * harvest_once() re-checks and returns without draining if the
         * rings are short, so calling it unconditionally is safe. */
        cw_entropy_harvest_once();

        vTaskDelay(pdMS_TO_TICKS(FEED_PERIOD_MS));
    }
}

esp_err_t cw_entropy_init(void)
{
    float claim = claimed_h();
    caps_load();

    /* Allocate one scoring ring per source - Tier-2 included.
     *
     * Tier-2 sources used to get no ring at all, which meant score_source()
     * bailed on the NULL buffer and their .warm flag could never be set.
     * The dashboard renders !warm as "warming", so the P4 hardware RNG sat
     * at "warming" forever and looked broken while working perfectly.
     *
     * Scoring is not crediting. These still contribute nothing to the
     * min-entropy budget - credit_pool() walks TIER1 only, deliberately, so
     * esp_random()'s radio noise is not double-counted. But a stir source
     * silently going constant is exactly the kind of failure worth seeing,
     * and measuring it costs one ring and a Shannon pass. */
    for (size_t i = 0; i < N_TIER1 + N_TIER2; i++) {
        cw_entropy_src_t id = (i < N_TIER1) ? TIER1[i] : TIER2[i - N_TIER1];
        s_ring[id].buf = heap_caps_calloc(1, CW_SCORE_RING, MALLOC_CAP_SPIRAM);
        if (!s_ring[id].buf) {
            ESP_LOGE(TAG, "scoring ring alloc failed for source %d (%u B PSRAM)",
                     (int)id, (unsigned)CW_SCORE_RING);
            return ESP_ERR_NO_MEM;
        }
        s_ring[id].head = s_ring[id].avail = 0;
        s_ring[id].written = s_ring[id].scored_at = 0;
    }

    /* Aggregate scoring windows for the raw pool and conditioned output. */
    memset(&s_win_raw,  0, sizeof(s_win_raw));
    memset(&s_win_cond, 0, sizeof(s_win_cond));
    s_win_raw.size  = CW_SCORE_RING;    /* fleet window_score_bytes        */
    s_win_cond.size = CW_COND_WINDOW;   /* fleet OUTPUT_QUALITY_WINDOW     */
    s_win_raw.buf  = heap_caps_calloc(1, s_win_raw.size,  MALLOC_CAP_SPIRAM);
    s_win_cond.buf = heap_caps_calloc(1, s_win_cond.size, MALLOC_CAP_SPIRAM);
    if (!s_win_raw.buf || !s_win_cond.buf) {
        ESP_LOGE(TAG, "aggregate scoring window alloc failed (%u + %u B PSRAM)",
                 (unsigned)CW_SCORE_RING, (unsigned)CW_COND_WINDOW);
        return ESP_ERR_NO_MEM;
    }

    /* Arm health tests against the claimed min-entropy. Cutoffs are
     * derived from the claim, so this must happen before any feed. */
    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        for (size_t i = 0; i < N_TIER1; i++) {
            cw_src_stat_t *s = &g_cw.entropy.src[TIER1[i]];
            cw_health_init(&s->health, health_h(TIER1[i]), CW_APT_WINDOW);
            s->health_ok = true;
            s->warm = false;
        }
        xSemaphoreGive(g_cw.entropy_mutex);
    }
    ESP_LOGI(TAG, "health tests armed at H=%.2f b/B: RCT cutoff=%u APT cutoff=%u/%u",
             claim, (unsigned)cw_rct_cutoff(claim),
             (unsigned)cw_apt_cutoff(claim, CW_APT_WINDOW), (unsigned)CW_APT_WINDOW);
    for (size_t i = 0; i < N_TIER1; i++)
        if (s_cap[TIER1[i]] != claim)
            ESP_LOGI(TAG, "source %d credit cap %.2f b/B (health tests at H=%.2f)",
                     (int)TIER1[i], (double)s_cap[TIER1[i]], (double)health_h(TIER1[i]));

    esp_err_t err = cw_chvs_init();
    if (err != ESP_OK) return err;

    /* Core 0 — camera capture owns core 1. */
    if (xTaskCreatePinnedToCore(entropy_task, "cw_entropy", 8192, NULL, 4, NULL, 0)
        != pdPASS) {
        ESP_LOGE(TAG, "entropy task create failed");
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
