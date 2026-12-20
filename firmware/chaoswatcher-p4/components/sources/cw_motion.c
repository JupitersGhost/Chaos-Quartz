/*
 * ChaosWatcher â€” Motion Detection
 *
 * Strategy: JPEG decode to grayscale â†’ downsample â†’ diff against
 * previous frame â†’ threshold â†’ count changed pixels per zone.
 *
 * We work on a downsampled version (160x120 or 80x60) to keep
 * CPU usage reasonable on the P4. The full frame stays JPEG for
 * streaming; we only decode for motion analysis.
 *
 * Zones: frame is divided into 4 quadrants (alpha/beta/gamma/delta)
 * for spatial motion reporting.
 *
 * Future: this same frame-diff data feeds entropy harvesting â€”
 * scene changes are a source of visual entropy.
 */

#include "cw_sources.h"
#include "chaoswatcher.h"
#include "esp_timer.h"
#include "driver/jpeg_decode.h"
#include <string.h>
#include <math.h>

static const char *TAG = "cw_motion";

/* â”€â”€ Downsampled analysis resolution â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
#define MOTION_WIDTH   80
#define MOTION_HEIGHT  60
#define MOTION_PIXELS  (MOTION_WIDTH * MOTION_HEIGHT)

/* ── State ──────────────────────────────────────── */
#define MOTION_DECODE_CAP  (((1280 * 960 * 3) + 63) & ~(size_t)63)
static uint8_t *s_prev_frame  = NULL;   /* Previous grayscale frame */
static uint8_t *s_curr_frame  = NULL;   /* Current grayscale frame */
static uint8_t *s_decode_buf  = NULL;   /* 64B-aligned JPEG decode output (RGB) */
static uint8_t *s_jpeg_copy   = NULL;   /* PSRAM staging copy of compressed JPEG */
static size_t   s_jpeg_cap    = 0;
static bool     s_has_prev    = false;
static uint32_t s_event_count = 0;
static int64_t  s_last_event_us = 0;
static int64_t  s_last_analysis_us = 0;

#define MOTION_COOLDOWN_US     (2 * 1000000)  /* 2 second event cooldown */
#define MOTION_MIN_INTERVAL_US 250000         /* analyze at <=4 Hz to keep cw_events light */

/* JPEG decoder handle */
static jpeg_decoder_handle_t s_jpeg_dec = NULL;

/* Zone names for logging */
static const char *zone_names[] = {"alpha", "beta", "gamma", "delta"};

/* â”€â”€ RGB to grayscale conversion + downsample â”€â”€â”€â”€â”€ */
static void rgb_to_gray_downsample(const uint8_t *rgb, uint32_t src_w,
                                    uint32_t src_h, uint8_t *gray,
                                    uint32_t dst_w, uint32_t dst_h)
{
    float x_ratio = (float)src_w / (float)dst_w;
    float y_ratio = (float)src_h / (float)dst_h;

    for (uint32_t y = 0; y < dst_h; y++) {
        uint32_t src_y = (uint32_t)(y * y_ratio);
        if (src_y >= src_h) src_y = src_h - 1;

        for (uint32_t x = 0; x < dst_w; x++) {
            uint32_t src_x = (uint32_t)(x * x_ratio);
            if (src_x >= src_w) src_x = src_w - 1;

            uint32_t src_idx = (src_y * src_w + src_x) * 3;
            uint8_t r = rgb[src_idx];
            uint8_t g = rgb[src_idx + 1];
            uint8_t b = rgb[src_idx + 2];

            /* ITU-R BT.601 luma */
            gray[y * dst_w + x] = (uint8_t)(0.299f * r + 0.587f * g + 0.114f * b);
        }
    }
}

/* â”€â”€ Frame difference analysis â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
static void analyze_diff(const uint8_t *prev, const uint8_t *curr,
                          uint8_t threshold, cw_motion_data_t *result)
{
    uint32_t zone_changed[4] = {0};
    uint32_t zone_total[4]   = {0};
    uint32_t total_changed   = 0;
    uint32_t half_w = MOTION_WIDTH / 2;
    uint32_t half_h = MOTION_HEIGHT / 2;

    for (uint32_t y = 0; y < MOTION_HEIGHT; y++) {
        for (uint32_t x = 0; x < MOTION_WIDTH; x++) {
            uint32_t idx = y * MOTION_WIDTH + x;

            /* Determine zone: 0=TL(alpha) 1=TR(beta) 2=BL(gamma) 3=BR(delta) */
            uint8_t zone = (y >= half_h ? 2 : 0) + (x >= half_w ? 1 : 0);
            zone_total[zone]++;

            int diff = (int)curr[idx] - (int)prev[idx];
            if (diff < 0) diff = -diff;

            if ((uint8_t)diff > threshold) {
                zone_changed[zone]++;
                total_changed++;
            }
        }
    }

    result->changed_pct = (float)total_changed * 100.0f / (float)MOTION_PIXELS;

    /* Find the zone with most activity */
    uint32_t max_zone_changed = 0;
    uint8_t  max_zone = 0;
    for (int z = 0; z < 4; z++) {
        if (zone_changed[z] > max_zone_changed) {
            max_zone_changed = zone_changed[z];
            max_zone = z;
        }
    }
    result->zone = max_zone;

    /* Severity: 0-100 based on how much changed relative to threshold */
    float severity_raw = result->changed_pct * 2.0f;  /* 50% changed = 100 severity */
    if (severity_raw > 100.0f) severity_raw = 100.0f;
    result->severity = (uint8_t)severity_raw;
}

/* â”€â”€ Frame event handler â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
static void on_frame_ready(void *handler_arg, esp_event_base_t base,
                            int32_t id, void *event_data)
{
    if (!g_cw.motion_detect_on || !s_prev_frame || !s_curr_frame) {
        return;
    }

    int64_t now_us = esp_timer_get_time();
    if ((now_us - s_last_analysis_us) < MOTION_MIN_INTERVAL_US) {
        return;
    }
    s_last_analysis_us = now_us;

    /* Copy compressed JPEG out quickly so we NEVER hold frame_mutex across
     * the hardware JPEG decode (which would stall live streaming). */
    xSemaphoreTake(g_cw.frame_mutex, portMAX_DELAY);
    uint8_t active = g_cw.frame_active;
    cw_frame_t *frame = &g_cw.frame_buf[active];

    size_t   jlen  = frame->len;
    uint32_t src_w = frame->width;
    uint32_t src_h = frame->height;
    uint32_t seq   = frame->seq;
    int64_t  ts    = frame->timestamp_us;

    if (jlen == 0 || src_w == 0 || src_h == 0 ||
        ((size_t)src_w * src_h * 3) > MOTION_DECODE_CAP) {
        xSemaphoreGive(g_cw.frame_mutex);
        return;
    }
    if (jlen > s_jpeg_cap) {
        size_t need = (jlen + 63) & ~(size_t)63;
        uint8_t *nb = heap_caps_aligned_alloc(64, need, MALLOC_CAP_SPIRAM);
        if (!nb) {
            xSemaphoreGive(g_cw.frame_mutex);
            return;
        }
        if (s_jpeg_copy) heap_caps_free(s_jpeg_copy);
        s_jpeg_copy = nb;
        s_jpeg_cap  = need;
    }
    memcpy(s_jpeg_copy, frame->data, jlen);
    xSemaphoreGive(g_cw.frame_mutex);

    /* JPEG decode to RGB outside frame_mutex */
    jpeg_decode_cfg_t dec_cfg = {
        .output_format = JPEG_DECODE_OUT_FORMAT_RGB888,
    };

    uint32_t out_size = 0;
    esp_err_t ret = jpeg_decoder_process(s_jpeg_dec, &dec_cfg,
                                          s_jpeg_copy, jlen,
                                          s_decode_buf,
                                          MOTION_DECODE_CAP,
                                          &out_size);

    if (ret != ESP_OK) {
        ESP_LOGD(TAG, "JPEG decode failed for motion analysis");
        return;
    }

    /* Downsample to grayscale */
    rgb_to_gray_downsample(s_decode_buf, src_w, src_h,
                           s_curr_frame, MOTION_WIDTH, MOTION_HEIGHT);

    /* Compare with previous frame */
    if (s_has_prev) {
        cw_motion_data_t motion = {0};
        analyze_diff(s_prev_frame, s_curr_frame,
                     g_cw.motion_threshold, &motion);

        if (motion.changed_pct >= (float)g_cw.motion_min_pct) {
            int64_t now = esp_timer_get_time();
            if (now - s_last_event_us > MOTION_COOLDOWN_US) {
                s_last_event_us = now;
                s_event_count++;

                motion.timestamp_us = ts;
                motion.frame_seq    = seq;

                ESP_LOGI(TAG, "MOTION: zone %s, %.1f%% changed, severity %d",
                         zone_names[motion.zone], motion.changed_pct,
                         motion.severity);

                /* Post motion event */
                esp_event_post_to(g_cw.event_loop, CW_MOTION_EVENTS,
                                  CW_MOTION_EVT_DETECTED,
                                  &motion, sizeof(motion),
                                  pdMS_TO_TICKS(50));
            }
        }
    }

    /* Swap: current becomes previous */
    uint8_t *tmp = s_prev_frame;
    s_prev_frame = s_curr_frame;
    s_curr_frame = tmp;
    s_has_prev = true;
}

/* â”€â”€ Public API â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */

esp_err_t cw_motion_init(void)
{
    ESP_LOGI(TAG, "Initializing motion detection (%dx%d analysis grid)",
             MOTION_WIDTH, MOTION_HEIGHT);

    /* Allocate analysis buffers in PSRAM */
    s_prev_frame = heap_caps_calloc(MOTION_PIXELS, 1, MALLOC_CAP_SPIRAM);
    s_curr_frame = heap_caps_calloc(MOTION_PIXELS, 1, MALLOC_CAP_SPIRAM);

    /* Decode buffer: 64-byte aligned in PSRAM for hardware JPEG decoder DMA,
     * sized for up to 1280x960 HD RGB888 (~3.68 MB). */
    s_decode_buf = heap_caps_aligned_alloc(64, MOTION_DECODE_CAP, MALLOC_CAP_SPIRAM);

    if (!s_prev_frame || !s_curr_frame || !s_decode_buf) {
        ESP_LOGE(TAG, "Failed to allocate motion buffers in PSRAM");
        return ESP_ERR_NO_MEM;
    }

    /* Create JPEG decoder */
    jpeg_decode_engine_cfg_t dec_cfg = {
        .timeout_ms = 100,
    };
    esp_err_t ret = jpeg_new_decoder_engine(&dec_cfg, &s_jpeg_dec);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to create JPEG decoder: %s",
                 esp_err_to_name(ret));
        return ret;
    }

    /* Register for frame events */
    ret = esp_event_handler_instance_register_with(
        g_cw.event_loop, CW_CAMERA_EVENTS, CW_CAMERA_EVT_FRAME_READY,
        on_frame_ready, NULL, NULL);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to register frame handler: %s",
                 esp_err_to_name(ret));
        return ret;
    }

    ESP_LOGI(TAG, "Motion detection ready (threshold=%d, min_pct=%d%%)",
             g_cw.motion_threshold, g_cw.motion_min_pct);
    ESP_LOGI(TAG, "Zones: alpha(TL) beta(TR) gamma(BL) delta(BR)");

    return ESP_OK;
}

esp_err_t cw_motion_enable(bool enable)
{
    g_cw.motion_detect_on = enable;
    s_has_prev = false;  /* Reset on toggle */
    ESP_LOGI(TAG, "Motion detection %s", enable ? "ENABLED" : "DISABLED");
    return ESP_OK;
}

bool cw_motion_is_enabled(void)
{
    return g_cw.motion_detect_on;
}

uint32_t cw_motion_get_event_count(void)
{
    return s_event_count;
}

esp_err_t cw_motion_set_params(uint8_t threshold, uint8_t min_pct)
{
    g_cw.motion_threshold = threshold;
    g_cw.motion_min_pct   = min_pct;
    ESP_LOGI(TAG, "Motion params updated: threshold=%d, min_pct=%d%%",
             threshold, min_pct);
    return ESP_OK;
}

