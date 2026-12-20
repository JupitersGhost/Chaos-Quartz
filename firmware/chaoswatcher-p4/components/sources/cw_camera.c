/*
 * ChaosWatcher v2 â€” Camera (MIPI-CSI / ISP / JPEG) â€” proven carry-over
 *
 * Unchanged pipeline from v1 (CSI -> ISP -> hardware JPEG -> double buffer)
 * with one addition: an entropy tap. After each raw frame is received and
 * BEFORE JPEG encoding, we sample the least-significant bits of scattered
 * pixels in the raw YUV buffer. The sensor's lowest bits carry photon shot
 * noise + read noise â€” a high-rate Tier-1 credited source.
 *
 * The orchestrator drains the tap via cw_src_read(CW_SRC_CAMERA,...).
 */

#include "cw_sources.h"
#include "chaoswatcher.h"
#include "esp_cam_ctlr.h"
#include "esp_cam_ctlr_csi.h"
#include "esp_cam_ctlr_types.h"
#include "driver/isp.h"
#include "driver/isp_types.h"
#include "driver/jpeg_encode.h"
#include "esp_cam_sensor.h"
#include "esp_cam_sensor_detect.h"
#include "esp_sccb_i2c.h"
#include "esp_timer.h"
#include "esp_attr.h"
#include "esp_cache.h"
#include "esp_heap_caps.h"
#include "esp_ldo_regulator.h"
#include "driver/isp_color.h"
#include "nvs.h"
#include <string.h>
#include <math.h>

static const char *TAG = "cw_cam";

static TaskHandle_t s_capture_task = NULL;
static bool         s_running = false;
static uint32_t     s_frame_count = 0;
static float        s_fps = 0.0f;

static esp_cam_ctlr_handle_t s_cam_handle = NULL;
static isp_proc_handle_t     s_isp_handle = NULL;
static jpeg_encoder_handle_t s_jpeg_handle = NULL;

/* Ping-pong raw RGB565 frame buffers (64-byte aligned in PSRAM).
 * CSI DMA writes into one buffer while capture_task reads/encodes the other.
 * If both are occupied (one in capture_task, one waiting as latest ready),
 * the CSI driver falls back cleanly to its internal backup buffer. */
#define CAM_RAW_BUF_COUNT 2
typedef enum {
    FB_FREE = 0,
    FB_DMA,
    FB_READY,
    FB_IN_USE,
} fb_state_t;

static uint8_t          *s_raw_buf[CAM_RAW_BUF_COUNT] = { NULL, NULL };
static size_t            s_raw_buf_size = 0;
static fb_state_t        s_fb_state[CAM_RAW_BUF_COUNT] = { FB_FREE, FB_FREE };
static int               s_ready_idx = -1;
static size_t            s_ready_len = 0;
static SemaphoreHandle_t s_frame_sem = NULL;
static portMUX_TYPE      s_fb_lock = portMUX_INITIALIZER_UNLOCKED;

/* Lifetime counters, kept separate from the 10 s heartbeat window so a
 * restart's effect is visible against the whole run, not just one bucket. */
static volatile uint32_t s_isr_frames = 0; /* frames completed in CSI DMA ISR */
static uint32_t          s_rx_total   = 0; /* frames picked up by capture_task */
static uint32_t          s_recoveries = 0; /* pipeline restarts attempted      */
static uint32_t          s_consec_to  = 0; /* current consecutive CSI timeouts */
static uint32_t          s_init_tries = 0; /* camera init attempts             */
static esp_err_t         s_init_err   = ESP_ERR_INVALID_STATE;
static char              s_cam_stage[24] = "uninit";
static bool              s_sensor_i2c_ok = false;

static void cam_set_stage(const char *stage, esp_err_t err)
{
    strlcpy(s_cam_stage, stage, sizeof(s_cam_stage));
    s_init_err = err;
}

/* ════════════════════════════════════════════════════
 *  Image controls (orientation, exposure target, ISP colour)
 * ════════════════════════════════════════════════════
 * s_ctrl is what the user asked for (written by the web task, saved in
 * NVS). s_ctrl_live is what the running pipeline was built with; only the
 * capture task changes it, between frames, so the CSI/ISP rebuild that a
 * flip needs can never race a frame in flight. */
#define CAM_NVS_NS "cwcam"

static cw_cam_ctrl_t     s_ctrl;
static cw_cam_ctrl_t     s_ctrl_live;
static bool              s_ctrl_loaded = false;
static volatile bool     s_ctrl_req = false;
static volatile bool     s_restart_req = false;     /* restart test: rebuild pipeline */
static volatile uint32_t s_restart_done = 0;
static volatile esp_err_t s_restart_err = ESP_OK;
static portMUX_TYPE      s_ctrl_lock = portMUX_INITIALIZER_UNLOCKED;
static int               s_bayer_used = -1;   /* esp_cam_sensor enum actually given to the ISP */

void cw_camera_ctrl_defaults(cw_cam_ctrl_t *out)
{
    if (!out) return;
    /* The unit is mounted upside down, so the default is a 180 degree
     * turn: flip AND mirror. Either can be switched off from the page. */
    out->vflip      = true;
    out->hmirror    = true;
    out->ae_target  = CW_CAM_AE_DEFAULT;
    out->contrast   = CW_CAM_COLOR_UNITY;
    out->saturation = CW_CAM_COLOR_UNITY;
    out->brightness = 0;
    out->hue        = 0;
    out->bayer      = -1;
    out->flicker    = CW_CAM_FLICKER_DEFAULT;
    out->max_gain   = 0;
    out->max_exp_bands = CW_CAM_MAX_EXP_DEFAULT;
}

static bool cam_ctrl_valid(const cw_cam_ctrl_t *c)
{
    return c->ae_target >= 2 && c->ae_target <= 235 &&
           c->hue <= 359 &&
           c->bayer >= -1 && c->bayer <= 3 &&
           (c->flicker == 0 || c->flicker == 50 || c->flicker == 60) &&
           c->max_gain <= 63 && c->max_exp_bands <= 12;
}

static void cam_ctrl_load(void)
{
    cw_cam_ctrl_t c;
    cw_camera_ctrl_defaults(&c);
    nvs_handle_t h;
    if (nvs_open(CAM_NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        uint8_t u8; int8_t i8; uint16_t u16;
        if (nvs_get_u8 (h, "vflip",   &u8)  == ESP_OK) c.vflip      = u8 != 0;
        if (nvs_get_u8 (h, "hmirror", &u8)  == ESP_OK) c.hmirror    = u8 != 0;
        if (nvs_get_u8 (h, "ae",      &u8)  == ESP_OK) c.ae_target  = u8;
        if (nvs_get_u8 (h, "contrast",&u8)  == ESP_OK) c.contrast   = u8;
        if (nvs_get_u8 (h, "sat",     &u8)  == ESP_OK) c.saturation = u8;
        if (nvs_get_i8 (h, "bright",  &i8)  == ESP_OK) c.brightness = i8;
        if (nvs_get_u16(h, "hue",     &u16) == ESP_OK) c.hue        = u16;
        if (nvs_get_i8 (h, "bayer",   &i8)  == ESP_OK) c.bayer      = i8;
        if (nvs_get_u8 (h, "flicker", &u8)  == ESP_OK) c.flicker    = u8;
        if (nvs_get_u8 (h, "maxgain", &u8)  == ESP_OK) c.max_gain   = u8;
        if (nvs_get_u8 (h, "maxexp",  &u8)  == ESP_OK) c.max_exp_bands = u8;
        /* HD/SD survives a reboot (it used to come back as SD) */
        if (nvs_get_u8 (h, "hd",      &u8)  == ESP_OK) g_cw.cam_hd_mode = u8 != 0;
        nvs_close(h);
        ESP_LOGI(TAG, "camera controls loaded from NVS");
    }
    if (!cam_ctrl_valid(&c)) {
        ESP_LOGW(TAG, "saved camera controls out of range - using defaults");
        cw_camera_ctrl_defaults(&c);
    }
    portENTER_CRITICAL(&s_ctrl_lock);
    s_ctrl = c;
    s_ctrl_live = c;
    portEXIT_CRITICAL(&s_ctrl_lock);
    s_ctrl_loaded = true;
    ESP_LOGI(TAG, "camera controls: vflip=%d hmirror=%d ae=%u contrast=%u sat=%u "
                  "bright=%d hue=%u bayer=%d flicker=%u maxgain=%u",
             c.vflip, c.hmirror, c.ae_target, c.contrast, c.saturation,
             c.brightness, c.hue, c.bayer, c.flicker, c.max_gain);
}

static esp_err_t cam_ctrl_save(const cw_cam_ctrl_t *c)
{
    nvs_handle_t h;
    esp_err_t ret = nvs_open(CAM_NVS_NS, NVS_READWRITE, &h);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open(camera) failed: %s", esp_err_to_name(ret));
        return ret;
    }
    ret  = nvs_set_u8 (h, "vflip",    c->vflip ? 1 : 0);
    ret |= nvs_set_u8 (h, "hmirror",  c->hmirror ? 1 : 0);
    ret |= nvs_set_u8 (h, "ae",       c->ae_target);
    ret |= nvs_set_u8 (h, "contrast", c->contrast);
    ret |= nvs_set_u8 (h, "sat",      c->saturation);
    ret |= nvs_set_i8 (h, "bright",   c->brightness);
    ret |= nvs_set_u16(h, "hue",      c->hue);
    ret |= nvs_set_i8 (h, "bayer",    c->bayer);
    ret |= nvs_set_u8 (h, "flicker",  c->flicker);
    ret |= nvs_set_u8 (h, "maxgain",  c->max_gain);
    ret |= nvs_set_u8 (h, "maxexp",   c->max_exp_bands);
    if (ret == ESP_OK) ret = nvs_commit(h);
    nvs_close(h);
    if (ret != ESP_OK) ESP_LOGE(TAG, "saving camera controls failed: %s", esp_err_to_name(ret));
    return ret;
}

void cw_camera_get_ctrl(cw_cam_ctrl_t *out)
{
    if (!out) return;
    if (!s_ctrl_loaded) { cw_camera_ctrl_defaults(out); return; }
    portENTER_CRITICAL(&s_ctrl_lock);
    *out = s_ctrl;
    portEXIT_CRITICAL(&s_ctrl_lock);
}

esp_err_t cw_camera_set_ctrl(const cw_cam_ctrl_t *in)
{
    if (!in || !cam_ctrl_valid(in)) return ESP_ERR_INVALID_ARG;
    portENTER_CRITICAL(&s_ctrl_lock);
    s_ctrl = *in;
    if (!s_running) s_ctrl_live = *in;   /* no pipeline yet: used at bring-up */
    portEXIT_CRITICAL(&s_ctrl_lock);
    s_ctrl_loaded = true;
    s_ctrl_req = true;                   /* capture task applies it between frames */
    return cam_ctrl_save(in);
}

const char *cw_camera_bayer_name(void)
{
    static const char *names[] = { "RGGB", "GRBG", "GBRG", "BGGR" };
    return (s_bayer_used >= 0 && s_bayer_used <= 3) ? names[s_bayer_used] : "unknown";
}

/* â”€â”€ Entropy LSB ring (internal RAM) â€” SPSC â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
#define CAM_ENT_RING  512
static uint8_t         s_ent[CAM_ENT_RING];
static volatile size_t s_ent_head = 0;
static volatile size_t s_ent_tail = 0;

static inline void cam_ent_push(uint8_t b)
{
    size_t nh = (s_ent_head + 1) % CAM_ENT_RING;
    if (nh != s_ent_tail) { s_ent[s_ent_head] = b; s_ent_head = nh; }
}

size_t cw_cam_entropy_drain(uint8_t *out, size_t want)
{
    size_t got = 0;
    while (got < want && s_ent_tail != s_ent_head) {
        out[got++] = s_ent[s_ent_tail];
        s_ent_tail = (s_ent_tail + 1) % CAM_ENT_RING;
    }
    return got;
}

esp_err_t cw_camera_restart_entropy(uint32_t timeout_ms)
{
    if (!s_running) return ESP_ERR_INVALID_STATE;
    uint32_t before = s_restart_done;
    s_restart_req = true;
    for (uint32_t t = 0; t < timeout_ms; t += 10) {
        if (s_restart_done != before) {
            if (s_restart_err != ESP_OK) return s_restart_err;
            /* back once the first post-restart entropy byte exists */
            for (uint32_t u = t; u < timeout_ms; u += 10) {
                if (s_ent_head != s_ent_tail) return ESP_OK;
                vTaskDelay(pdMS_TO_TICKS(10));
            }
            return ESP_ERR_TIMEOUT;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    return ESP_ERR_TIMEOUT;
}


/* Sample LSBs from scattered raw RGB565 pixel pairs into entropy bytes.
 * Rotating the start offset per frame and XOR-mixing two distant pixels per
 * bit avoids dark/saturated-region clamping streaks while preserving pure
 * physical sensor shot/read noise. */
/* Frames to skip after any (re)start of the pipeline before the entropy tap
 * reads them. The restart test (1000 restarts) showed the first frames after
 * a sensor/CSI/ISP rebuild are blank: exactly 316 zero bytes at the start of
 * every row, identical across all 1000 restarts. Those zeros used to reach
 * the pool and trip the camera's health test once at every boot. */
#define CAM_ENT_WARMUP_FRAMES  4
static volatile int s_ent_skip = CAM_ENT_WARMUP_FRAMES;

static void cam_entropy_sample(const uint8_t *raw, size_t len)
{
    if (!raw || len < 128) return;
    if (s_ent_skip > 0) { s_ent_skip--; return; }
    const size_t stride = 1009;   /* prime stride */
    const size_t half   = (len / 2) & ~(size_t)1;
    const size_t start  = (((size_t)s_frame_count * 131u) % stride) & ~(size_t)1;
    uint8_t acc = 0; int bit = 0;
    /* Cap work so we never stall the capture loop: ~256 bytes max. */
    int budget = 256 * 8;
    for (size_t i = start; i + 1 < len && budget > 0; i += stride, budget--) {
        size_t j = i + half;
        if (j + 1 >= len) j -= len & ~(size_t)1;
        uint8_t b = (uint8_t)((raw[i] ^ raw[i + 1] ^ raw[j] ^ raw[j + 1]) & 0x1);
        acc = (uint8_t)((acc << 1) | b);
        if (++bit == 8) { cam_ent_push(acc); acc = 0; bit = 0; }
    }
}

/* â”€â”€ FPS tracking â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
#define FPS_WINDOW 30
static int64_t s_frame_times[FPS_WINDOW];
static int     s_fps_idx = 0;
static int64_t s_last_frame_us = 0;

static void update_fps(void)
{
    int64_t now = esp_timer_get_time();
    s_last_frame_us = now;
    s_frame_times[s_fps_idx] = now;
    int prev = (s_fps_idx + 1) % FPS_WINDOW;
    if (s_frame_count >= FPS_WINDOW && s_frame_times[prev] != 0) {
        int64_t el = now - s_frame_times[prev];
        if (el > 0) s_fps = (float)(FPS_WINDOW - 1) * 1000000.0f / (float)el;
    }
    s_fps_idx = (s_fps_idx + 1) % FPS_WINDOW;
}

/* â”€â”€ Pipeline configuration â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
/* ── CSI DMA callbacks (callback model with ping-pong raw buffers) ──
 *
 * In ESP-IDF v5.5.3 esp_cam_ctlr_csi.c:
 *   - esp_cam_ctlr_receive() only enqueues a transaction into trans_que and
 *     returns immediately (it does NOT block for a frame and never updates
 *     the caller's trans.received_size).
 *   - Frame delivery and trans->received_size happen ONLY in on_trans_finished.
 *   - Leaving bk_buffer_dis = false ensures that if capture_task is busy
 *     JPEG-encoding when the 50 fps sensor finishes another frame, the CSI
 *     driver falls back to its internal backup buffer instead of asserting
 *     in the DMA ISR.
 *
 * Both callbacks run in ISR context (on_get_new_trans is also called once
 * from task context inside esp_cam_ctlr_start), so use *_SAFE critical
 * sections, no blocking, and no logging. */
static bool IRAM_ATTR cam_on_get_new_trans(esp_cam_ctlr_handle_t handle,
                                           esp_cam_ctlr_trans_t *trans,
                                           void *user_data)
{
    (void)handle; (void)user_data;
    void *chosen = NULL;
    size_t len = 0;

    portENTER_CRITICAL_SAFE(&s_fb_lock);
    for (int i = 0; i < CAM_RAW_BUF_COUNT; i++) {
        if (s_fb_state[i] == FB_FREE && s_raw_buf[i] != NULL) {
            s_fb_state[i] = FB_DMA;
            chosen = s_raw_buf[i];
            len = s_raw_buf_size;
            break;
        }
    }
    portEXIT_CRITICAL_SAFE(&s_fb_lock);

    trans->buffer = chosen;
    trans->buflen = len;
    return false;
}

static bool IRAM_ATTR cam_on_trans_finished(esp_cam_ctlr_handle_t handle,
                                            esp_cam_ctlr_trans_t *trans,
                                            void *user_data)
{
    (void)handle; (void)user_data;
    BaseType_t high_task_woken = pdFALSE;
    bool notify = false;

    portENTER_CRITICAL_SAFE(&s_fb_lock);
    for (int i = 0; i < CAM_RAW_BUF_COUNT; i++) {
        if (trans->buffer == s_raw_buf[i]) {
            /* If an older unread frame is still waiting, recycle it so we
             * always hand capture_task the freshest completed frame. */
            if (s_ready_idx >= 0 && s_ready_idx != i &&
                s_fb_state[s_ready_idx] == FB_READY) {
                s_fb_state[s_ready_idx] = FB_FREE;
            }
            s_fb_state[i] = FB_READY;
            s_ready_idx = i;
            s_ready_len = trans->received_size;
            s_isr_frames++;
            notify = true;
            break;
        }
    }
    portEXIT_CRITICAL_SAFE(&s_fb_lock);

    if (notify && s_frame_sem) {
        xSemaphoreGiveFromISR(s_frame_sem, &high_task_woken);
    }
    return high_task_woken == pdTRUE;
}

/* Map esp_cam_sensor's Bayer enum (RGGB=0, GRBG=1, GBRG=2, BGGR=3) to
 * ESP-IDF's color_raw_element_order_t (BGGR=0, GBRG=1, GRBG=2, RGGB=3). */
static color_raw_element_order_t map_bayer_order(const esp_cam_sensor_format_t *fmt)
{
    if (!fmt || !fmt->isp_info) { s_bayer_used = ESP_CAM_SENSOR_BAYER_GBRG; return COLOR_RAW_ELEMENT_ORDER_GBRG; }
    /* The driver's bayer_type is for the unflipped sensor (GBRG for every
     * OV5647 mode). Mirroring swaps the two columns of the 2x2 colour
     * cell and flipping swaps the two rows, so in esp_cam_sensor's enum
     * (RGGB=0, GRBG=1, GBRG=2, BGGR=3) mirror is XOR 1 and flip is XOR 2.
     * For GBRG: mirror -> BGGR, flip -> RGGB, both -> GRBG. This is the
     * same table the Linux ov5647 driver uses for its media-bus code.
     * A forced order from the controls overrides it, in case a sensor
     * revision compensates the phase itself. */
    int b = (int)fmt->isp_info->isp_v1_info.bayer_type;
    portENTER_CRITICAL(&s_ctrl_lock);
    cw_cam_ctrl_t c = s_ctrl_live;
    portEXIT_CRITICAL(&s_ctrl_lock);
    if (c.bayer >= 0 && c.bayer <= 3) {
        b = c.bayer;
    } else if (b >= 0 && b <= 3) {
        if (c.hmirror) b ^= 1;
        if (c.vflip)   b ^= 2;
    }
    s_bayer_used = b;
    switch ((esp_cam_sensor_bayer_pattern_t)b) {
    case ESP_CAM_SENSOR_BAYER_RGGB: return COLOR_RAW_ELEMENT_ORDER_RGGB;
    case ESP_CAM_SENSOR_BAYER_GRBG: return COLOR_RAW_ELEMENT_ORDER_GRBG;
    case ESP_CAM_SENSOR_BAYER_GBRG: return COLOR_RAW_ELEMENT_ORDER_GBRG;
    case ESP_CAM_SENSOR_BAYER_BGGR: return COLOR_RAW_ELEMENT_ORDER_BGGR;
    default:                        return COLOR_RAW_ELEMENT_ORDER_GBRG;
    }
}

/* ════════════════════════════════════════════════════
 *  Image sensor bring-up (SCCB)
 * ════════════════════════════════════════════════════
 * This was entirely absent before: the CSI receiver, ISP and JPEG
 * encoder were configured and started, but nothing ever told the
 * sensor to power up, pick a mode, or stream. The controller then
 * waited forever for MIPI data that was never sent, its transaction
 * queue filled, and every esp_cam_ctlr_receive() timed out.
 *
 * esp_cam_sensor has no detect() helper - drivers register themselves
 * into a linker section via ESP_CAM_SENSOR_DETECT_FN and the
 * application walks that array itself.
 *
 * XCLK: the Arducam OV5647 module carries its own oscillator, so no
 * clock is driven from the P4 (xclk_pin = -1). If detection fails on a
 * module WITHOUT an oscillator, a 24 MHz LEDC clock has to be supplied
 * here instead - every OV5647 MIPI mode in this driver is '24Minput'.
 *
 * reset/pwdn are -1: on the RPi-style 15-pin CSI connector those lines
 * (CAM_IO0/CAM_IO1) are not wired to a P4 GPIO on this board. */
/* MIPI D-PHY power. The P4's CSI physical layer runs from VDD_MIPI_DPHY,
 * which on this board is fed by on-chip LDO channel 3 (LDO_VO3) at 2.5 V.
 * That channel is OFF until software acquires it. Without it the sensor
 * still answers on I2C and accepts stream-on, but the receiver's PHY is
 * unpowered and no MIPI frame can ever arrive. */
static esp_ldo_channel_handle_t s_ldo_mipi = NULL;

static esp_err_t camera_mipi_phy_power_on(void)
{
    if (s_ldo_mipi) return ESP_OK;
    esp_ldo_channel_config_t cfg = {
        .chan_id    = 3,
        .voltage_mv = 2500,
    };
    esp_err_t ret = esp_ldo_acquire_channel(&cfg, &s_ldo_mipi);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "MIPI PHY LDO (chan 3, 2500 mV): %s", esp_err_to_name(ret));
        return ret;
    }
    ESP_LOGI(TAG, "MIPI PHY powered (LDO chan 3, 2500 mV)");
    return ESP_OK;
}

static esp_cam_sensor_device_t *s_sensor = NULL;
/* The mode the sensor actually accepted. The CSI receiver must be
 * configured from THIS, not from constants. */
static const esp_cam_sensor_format_t *s_fmt = NULL;
static esp_sccb_io_handle_t     s_sccb   = NULL;
static bool                     s_sensor_paced = false;
static uint32_t                 s_line_rate = 0;          /* sensor lines per second */
static bool                     s_line_rate_measured = false;

static esp_err_t sensor_reg8(uint16_t reg, uint8_t *out)
{
    esp_cam_sensor_reg_val_t r = { .regaddr = reg, .value = 0 };
    esp_err_t e = esp_cam_sensor_ioctl(s_sensor, ESP_CAM_SENSOR_IOC_G_REG, &r);
    if (e == ESP_OK && out) *out = (uint8_t)r.value;
    return e;
}

static uint16_t sensor_reg16(uint16_t reg)   /* big-endian pair reg, reg+1 */
{
    uint8_t hi = 0, lo = 0;
    if (!s_sensor || sensor_reg8(reg, &hi) != ESP_OK || sensor_reg8(reg + 1, &lo) != ESP_OK) return 0;
    return (uint16_t)((hi << 8) | lo);
}

static esp_err_t sensor_wr(uint16_t reg, uint8_t val)
{
    esp_cam_sensor_reg_val_t r = { .regaddr = reg, .value = val };
    return esp_cam_sensor_ioctl(s_sensor, ESP_CAM_SENSOR_IOC_S_REG, &r);
}
static volatile bool            s_mode_switch_req = false;
static volatile bool            s_pending_hd = false;

static const esp_cam_sensor_format_t *pick_sensor_format(bool hd)
{
    if (!s_sensor) return NULL;
    esp_cam_sensor_format_array_t fmts = {0};
    if (esp_cam_sensor_query_format(s_sensor, &fmts) != ESP_OK || fmts.count == 0) {
        return NULL;
    }
    const esp_cam_sensor_format_t *best = &fmts.format_array[0];
    for (uint32_t i = 0; i < fmts.count; i++) {
        const esp_cam_sensor_format_t *f = &fmts.format_array[i];
        if (hd) {
            if (f->width > best->width ||
                (f->width == best->width && f->height > best->height)) {
                best = f;
            }
        } else {
            if (f->width == 800 && f->height == 800) {
                return f;
            }
            if (f->width < best->width) {
                best = f;
            }
        }
    }
    return best;
}

static void apply_sensor_vts_pacing(const esp_cam_sensor_format_t *fmt)
{
    /* Throttle high-fps OV5647 modes down to ~15 fps in hardware by extending
     * vertical blanking (VTS). Cuts CSI DMA PSRAM traffic and sensor power/EMI,
     * and paces capture directly in hardware with zero beat-frequency skips. */
    s_sensor_paced = false;
    if (s_sensor && fmt && fmt->fps > 0) {
        /* Line rate does not change with VTS (it is PCLK/HTS), so the
         * mode's nominal fps x nominal VTS is a first estimate for the
         * anti-flicker band steps; the capture task then replaces it
         * with measured fps x actual VTS. */
        uint16_t v = sensor_reg16(0x380e);
        if (v > 0) {
            s_line_rate = (uint32_t)fmt->fps * v;
            s_line_rate_measured = false;
        }
    }
    if (!s_sensor || !fmt || fmt->fps <= 25) return;

    uint16_t vts = 2540; /* 800x800 RAW8 (984 -> 2540 = ~14.95 fps) */
    if (fmt->width >= 1280) {
        vts = 4918;      /* 1280x960 RAW10 @ 45fps (1093 * 4.5 = ~10 fps, keeps WiFi & PSRAM smooth) */
    }
    esp_cam_sensor_reg_val_t hi = { .regaddr = 0x380e, .value = (vts >> 8) & 0xFF };
    esp_cam_sensor_reg_val_t lo = { .regaddr = 0x380f, .value = vts & 0xFF };
    if (esp_cam_sensor_ioctl(s_sensor, ESP_CAM_SENSOR_IOC_S_REG, &hi) == ESP_OK &&
        esp_cam_sensor_ioctl(s_sensor, ESP_CAM_SENSOR_IOC_S_REG, &lo) == ESP_OK) {
        s_sensor_paced = true;
        /* The AEC keeps its own copy of the frame length (0x350c/0x350d,
         * "AEC VTS") and caps exposure from it, not from 0x380e/f. The
         * mode table leaves it at the 50 fps value (984), which is why
         * exposure never went past ~488 lines (12.8 ms) and the sensor
         * made up the rest with gain: grain. Give it the paced VTS. */
        uint16_t was = sensor_reg16(0x350c);
        sensor_wr(0x350c, (vts >> 8) & 0xff);
        sensor_wr(0x350d, vts & 0xff);
        ESP_LOGI(TAG, "sensor VTS extended to %u (~%s fps hardware-paced), AEC VTS %u -> %u",
                 (unsigned)vts, fmt->width >= 1280 ? "10" : "15",
                 (unsigned)was, (unsigned)sensor_reg16(0x350c));
    }
}

/* ── Anti-flicker (OV5647 AEC banding filter) ──
 * Mains lights flicker at 2x mains (120 Hz in the US). The AEC only
 * avoids it if exposure is a whole number of light periods, which the
 * sensor does when the banding filter is on and the band step (lines per
 * light period) is right. The esp_cam_sensor tables hard-code steps for
 * a different line rate (HD: 246 lines for 60 Hz where ~440 are needed),
 * so exposure was quantised to ~4.6 ms steps that never line up with
 * 8.33 ms: visible flicker and AE hunting between two levels. Here the
 * steps are computed from the real line rate and the mains choice. */
static void apply_sensor_banding(void)
{
    if (!s_sensor || s_line_rate == 0) return;
    portENTER_CRITICAL(&s_ctrl_lock);
    uint8_t fl = s_ctrl_live.flicker;
    uint8_t nb = s_ctrl_live.max_exp_bands;
    portEXIT_CRITICAL(&s_ctrl_lock);
    uint16_t vts = sensor_reg16(0x380e);
    uint8_t a00 = 0;
    if (sensor_reg8(0x3a00, &a00) != ESP_OK) return;
    if (fl == 0) {
        sensor_wr(0x3a00, a00 & ~0x20);             /* banding filter off */
        ESP_LOGI(TAG, "anti-flicker off");
        return;
    }
    uint32_t b50 = (s_line_rate + 50) / 100, b60 = (s_line_rate + 60) / 120;
    if (b50 > 0x3ff) b50 = 0x3ff;
    if (b60 > 0x3ff) b60 = 0x3ff;
    uint32_t lim = vts > 8 ? vts - 4 : 0;
    uint32_t m50 = b50 ? lim / b50 : 0, m60 = b60 ? lim / b60 : 0;
    if (m50 > 0x3f) m50 = 0x3f;
    if (m60 > 0x3f) m60 = 0x3f;
    if (m50 < 1) m50 = 1;
    if (m60 < 1) m60 = 1;
    sensor_wr(0x3a08, (b50 >> 8) & 0x03); sensor_wr(0x3a09, b50 & 0xff);
    sensor_wr(0x3a0a, (b60 >> 8) & 0x03); sensor_wr(0x3a0b, b60 & 0xff);
    sensor_wr(0x3a0e, m50);               sensor_wr(0x3a0d, m60);
    uint8_t c00 = 0;
    sensor_reg8(0x3c00, &c00);
    /* manual band select: 0x3c01 bit7, 0x3c00 bit2 = 1 for 50 Hz */
    sensor_wr(0x3c00, fl == 50 ? (c00 | 0x04) : (c00 & ~0x04));
    sensor_wr(0x3c01, 0x80);
    sensor_wr(0x3a00, a00 | 0x20);              /* banding filter on */
    /* Longest exposure, in whole light periods and inside the frame (so the
     * frame rate stays put). The sensor default is 488 lines (~12.8 ms at
     * SD), which in dim light leaves it at full gain: grain. */
    if (nb > 0) {
        uint32_t e60 = (uint32_t)(nb < m60 ? nb : m60) * b60;
        uint32_t e50 = (uint32_t)(nb < m50 ? nb : m50) * b50;
        sensor_wr(0x3a02, (e60 >> 8) & 0xff); sensor_wr(0x3a03, e60 & 0xff);
        sensor_wr(0x3a14, (e50 >> 8) & 0xff); sensor_wr(0x3a15, e50 & 0xff);
        ESP_LOGI(TAG, "max exposure %u lines (60 Hz) / %u lines (50 Hz)", (unsigned)e60, (unsigned)e50);
    }
    ESP_LOGI(TAG, "anti-flicker %u Hz: line rate %u/s (%s), band50=%u band60=%u max=%u/%u vts=%u",
             fl, (unsigned)s_line_rate, s_line_rate_measured ? "measured" : "nominal",
             (unsigned)b50, (unsigned)b60, (unsigned)m50, (unsigned)m60, (unsigned)vts);
}

/* Gain ceiling (0x3a18-19, 16 = 1x). 0 keeps the mode's table value. */
static void apply_sensor_gain_ceiling(void)
{
    if (!s_sensor) return;
    portENTER_CRITICAL(&s_ctrl_lock);
    uint8_t g = s_ctrl_live.max_gain;
    portEXIT_CRITICAL(&s_ctrl_lock);
    if (g == 0) return;
    uint32_t v = (uint32_t)g * 16;
    if (v > 0x3ff) v = 0x3ff;
    sensor_wr(0x3a18, (v >> 8) & 0x03);
    sensor_wr(0x3a19, v & 0xff);
    ESP_LOGI(TAG, "gain ceiling %ux", (unsigned)g);
}

/* ── Firmware auto-exposure ──
 * The sensor's own AEC would not hold a long exposure: with the frame at
 * ~93 ms (HD) and every limit register opened up, it still parked at
 * 8-14 ms and made the rest up with gain 63x, which is the grain. So the
 * sensor runs in manual exposure/gain (0x3503 = 0x03) and this loop does
 * the job instead, from the frames themselves:
 *   - brightness is measured on a 64x48 grid of the RGB565 frame (centre
 *     weighted 2x), with the ISP colour stage's brightness/contrast undone
 *     so those sliders still change the picture instead of being chased;
 *   - exposure goes first, in whole light periods (8.33 ms at 60 Hz) so
 *     mains lighting does not flicker, up to Max exposure and never past
 *     the frame (frame rate stays put);
 *   - gain only rises once exposure is at its ceiling, up to Max gain;
 *   - steps are damped, rate-limited and have a deadband with hysteresis,
 *     so it settles instead of hunting. */
#define AE_EVERY_FRAMES   2     /* measure every 2nd frame               */
#define AE_SETTLE_FRAMES  2     /* frames before a write shows up        */
#define AE_TARGET_MIN     16
#define AE_TARGET_MAX     160   /* linear (no gamma): above this blows out */
static volatile bool     s_ae_on = false;
static uint32_t          s_ae_exp = 0;        /* lines                    */
static uint32_t          s_ae_gain = 16;      /* x16, 16 = 1.0x           */
static volatile uint32_t s_ae_k = 0;          /* light periods in s_ae_exp */
static int               s_ae_wait = 0;
static uint32_t          s_ae_tick = 0;
static volatile uint16_t s_ae_luma = 0;       /* last measurement 0..255  */
static volatile uint16_t s_ae_tgt = 0;
static volatile bool     s_ae_hold = false;   /* inside the deadband      */
static uint32_t          s_ae_band = 0, s_ae_maxexp = 0, s_ae_gmax = 16;

/* Limits from the controls, the line rate and the frame length. */
static void ae_limits(void)
{
    if (!s_sensor) return;
    portENTER_CRITICAL(&s_ctrl_lock);
    uint8_t fl = s_ctrl_live.flicker, nb = s_ctrl_live.max_exp_bands, mg = s_ctrl_live.max_gain;
    portEXIT_CRITICAL(&s_ctrl_lock);
    uint16_t vts = sensor_reg16(0x380e);
    uint32_t lim = vts > 8 ? vts - 4u : 0;
    uint32_t lr = s_line_rate;
    uint32_t band = (fl && lr) ? (lr + fl) / (2u * fl) : 0;
    uint32_t maxe;
    if (band && band <= lim) {
        uint32_t mk = lim / band;
        if (nb && nb < mk) mk = nb;
        maxe = mk * band;
    } else {
        band = 0;
        maxe = lim;
        if (nb && lr) { uint32_t e = (uint32_t)nb * lr / 120u; if (e < maxe) maxe = e; }
    }
    if (maxe < 2) maxe = 2;
    uint32_t gmax = mg ? (uint32_t)mg * 16u : (sensor_reg16(0x3a18) & 0x3ffu);
    if (gmax < 16) gmax = 0xf8;
    if (gmax > 0x3ff) gmax = 0x3ff;
    s_ae_band = band; s_ae_maxexp = maxe; s_ae_gmax = gmax;
}

static void ae_write(uint32_t exp, uint32_t gain)
{
    uint32_t e = exp << 4;
    sensor_wr(0x3500, (e >> 16) & 0x0f);
    sensor_wr(0x3501, (e >> 8) & 0xff);
    sensor_wr(0x3502, e & 0xff);
    sensor_wr(0x350a, (gain >> 8) & 0x03);
    sensor_wr(0x350b, gain & 0xff);
    s_ae_exp = exp; s_ae_gain = gain;
}

/* Exposure value (lines x gain_x16) -> exposure lines + gain. */
static void ae_split(uint64_t ev, uint32_t *pe, uint32_t *pg)
{
    uint32_t band = s_ae_band, maxe = s_ae_maxexp;
    uint64_t at1x = ev / 16u;                   /* lines needed at 1.0x */
    uint32_t e;
    if (band && at1x >= band) {
        uint32_t maxk = maxe / band; if (maxk < 1) maxk = 1;
        uint32_t kfit = (uint32_t)(at1x / band);   /* most periods with gain >= 1x */
        uint32_t k = s_ae_k;
        if (k == 0 || k > kfit) k = kfit;         /* must shorten          */
        /* lengthen only with 6% to spare, so it does not toggle between
         * k and k+1 periods at a boundary */
        while (k < kfit && ev * 100u >= (uint64_t)(k + 1) * band * 16u * 106u) k++;
        if (k > maxk) k = maxk;
        if (k < 1) k = 1;
        s_ae_k = k;
        e = k * band;
    } else {
        s_ae_k = 0;
        e = at1x > maxe ? maxe : (uint32_t)at1x;
        if (e < 2) e = 2;
    }
    uint64_t g = (ev + e / 2) / e;
    if (g < 16) g = 16;
    if (g > s_ae_gmax) g = s_ae_gmax;
    *pe = e; *pg = (uint32_t)g;
}

/* After every set_format (and control change): manual mode, limits,
 * and the last good exposure so a mode switch does not flash. */
static void ae_enter(void)
{
    if (!s_sensor) return;
    ae_limits();
    uint8_t m = 0;
    if (sensor_reg8(0x3503, &m) != ESP_OK) { s_ae_on = false; return; }
    if (s_ae_exp == 0) {                        /* first time: start from the sensor's */
        uint8_t e0 = 0, e1 = 0, e2 = 0, g0 = 0, g1 = 0;
        sensor_reg8(0x3500, &e0); sensor_reg8(0x3501, &e1); sensor_reg8(0x3502, &e2);
        sensor_reg8(0x350a, &g0); sensor_reg8(0x350b, &g1);
        s_ae_exp  = ((((uint32_t)(e0 & 0x0f)) << 16) | ((uint32_t)e1 << 8) | e2) >> 4;
        s_ae_gain = ((uint32_t)(g0 & 0x03) << 8) | g1;
        if (s_ae_exp < 2) s_ae_exp = 2;
        if (s_ae_gain < 16) s_ae_gain = 16;
    }
    sensor_wr(0x3503, m | 0x03);
    uint32_t e, g;
    s_ae_k = 0;
    ae_split((uint64_t)s_ae_exp * s_ae_gain, &e, &g);
    ae_write(e, g);
    s_ae_hold = false;
    s_ae_wait = AE_SETTLE_FRAMES + 2;
    s_ae_on = true;
    ESP_LOGI(TAG, "firmware AE on: exp %u lines gain %.2fx (max %u lines, band %u, max gain %.1fx)",
             (unsigned)e, g / 16.0, (unsigned)s_ae_maxexp, (unsigned)s_ae_band, s_ae_gmax / 16.0);
}

static uint16_t ae_measure(const uint8_t *raw, size_t len, uint32_t w, uint32_t h)
{
    if (w < 128 || h < 96 || len < (size_t)w * h * 2) return 0xffff;
    uint64_t sum = 0; uint32_t wt = 0;
    for (uint32_t gy = 0; gy < 48; gy++) {
        const uint8_t *row = raw + (size_t)((2 * gy + 1) * h / 96) * w * 2;
        bool cy = gy >= 12 && gy < 36;
        for (uint32_t gx = 0; gx < 64; gx++) {
            uint32_t x = (2 * gx + 1) * w / 128;
            uint32_t p = row[2 * x] | ((uint32_t)row[2 * x + 1] << 8);
            uint32_t r = (p >> 11) & 31, g = (p >> 5) & 63, b = p & 31;
            uint32_t y = (r * 8 * 77 + g * 4 * 150 + b * 8 * 29) >> 8;
            uint32_t k = (cy && gx >= 16 && gx < 48) ? 2 : 1;
            sum += y * k; wt += k;
        }
    }
    int32_t y = (int32_t)(sum / wt);
    /* undo the ISP colour stage (Y' ~ Y * contrast/128 + brightness) */
    portENTER_CRITICAL(&s_ctrl_lock);
    int32_t br = s_ctrl_live.brightness, ct = s_ctrl_live.contrast;
    portEXIT_CRITICAL(&s_ctrl_lock);
    if (ct >= 16) y = (y - br) * 128 / ct;
    if (y < 0) y = 0;
    if (y > 255) y = 255;
    return (uint16_t)y;
}

/* Called by the capture task for every received frame. */
static void ae_frame(const uint8_t *raw, size_t len)
{
    if (!s_ae_on || !s_fmt) return;
    if (s_ae_wait > 0) { s_ae_wait--; return; }
    if (++s_ae_tick % AE_EVERY_FRAMES) return;
    uint16_t luma = ae_measure(raw, len, s_fmt->width, s_fmt->height);
    if (luma == 0xffff) return;
    s_ae_luma = luma;
    portENTER_CRITICAL(&s_ctrl_lock);
    int32_t tgt = s_ctrl_live.ae_target;
    portEXIT_CRITICAL(&s_ctrl_lock);
    if (tgt < AE_TARGET_MIN) tgt = AE_TARGET_MIN;
    if (tgt > AE_TARGET_MAX) tgt = AE_TARGET_MAX;
    s_ae_tgt = (uint16_t)tgt;
    int32_t err = (int32_t)luma - tgt;
    int32_t dead = s_ae_hold ? tgt / 8 : tgt / 16;    /* 12.5% to wake, 6% to settle */
    if (dead < 3) dead = 3;
    if (err <= dead && err >= -dead) { s_ae_hold = true; return; }
    s_ae_hold = false;
    float ratio = luma < 2 ? 4.0f : (float)tgt / (float)luma;
    if (luma >= 245 && ratio > 0.25f) ratio = 0.25f;   /* clipped: real level unknown, halve */
    if (ratio > 0.5f && ratio < 2.0f) {
        /* near the target: damped, small steps (no visible pumping) */
        ratio = 1.0f + (ratio - 1.0f) * 0.5f;
        if (ratio > 1.33f) ratio = 1.33f;
        if (ratio < 0.75f) ratio = 0.75f;
    } else {
        /* far off (lights switched): catch up quickly, up to 4x a step */
        ratio = sqrtf(ratio);
        if (ratio > 4.0f) ratio = 4.0f;
        if (ratio < 0.25f) ratio = 0.25f;
    }
    uint64_t ev = (uint64_t)s_ae_exp * s_ae_gain;
    uint64_t nev = (uint64_t)((float)ev * ratio);
    if (nev == ev) nev = ratio > 1.0f ? ev + 1 : ev - 1;
    uint64_t lo = 2u * 16u, hi = (uint64_t)s_ae_maxexp * s_ae_gmax;
    if (nev < lo) nev = lo;
    if (nev > hi) nev = hi;
    uint32_t e, g;
    ae_split(nev, &e, &g);
    if (e == s_ae_exp && g == s_ae_gain) return;       /* at a limit */
    ae_write(e, g);
    s_ae_wait = AE_SETTLE_FRAMES;
}

void cw_camera_sensor_diag(cw_cam_sensor_t *o)
{
    if (!o) return;
    memset(o, 0, sizeof(*o));
    if (!s_sensor || !s_running) return;
    uint8_t e0 = 0, e1 = 0, e2 = 0, g0 = 0, g1 = 0;
    if (sensor_reg8(0x3500, &e0) != ESP_OK) return;
    sensor_reg8(0x3501, &e1); sensor_reg8(0x3502, &e2);
    sensor_reg8(0x350a, &g0); sensor_reg8(0x350b, &g1);
    o->exposure_lines_x16 = ((uint32_t)(e0 & 0x0f) << 16) | ((uint32_t)e1 << 8) | e2;
    o->gain_x16 = (uint16_t)(((g0 & 0x03) << 8) | g1);
    sensor_reg8(0x3503, &o->aec_manual);
    sensor_reg8(0x3a00, &o->aec_ctrl);
    o->band50 = sensor_reg16(0x3a08) & 0x3ff;
    o->band60 = sensor_reg16(0x3a0a) & 0x3ff;
    sensor_reg8(0x3a0e, &o->max50);
    sensor_reg8(0x3a0d, &o->max60);
    sensor_reg8(0x3c00, &o->band_sel);
    sensor_reg8(0x3c01, &o->band_man);
    o->gain_ceiling_x16 = sensor_reg16(0x3a18) & 0x3ff;
    o->max_exp60 = sensor_reg16(0x3a02);
    o->max_exp50 = sensor_reg16(0x3a14);
    o->hts = sensor_reg16(0x380c);
    o->vts = sensor_reg16(0x380e);
    o->line_rate = s_line_rate;
    o->line_rate_measured = s_line_rate_measured;
    o->fw_ae = s_ae_on;
    o->ae_luma = s_ae_luma;
    o->ae_target = s_ae_tgt;
    o->ae_periods = (uint8_t)s_ae_k;
    o->ae_settled = s_ae_hold;
    o->ok = true;
}

/* Register dump for diagnosis (exposure cap): AEC/AGC, limits, timing and
 * binning. Goes to the log (USB serial CHLG -> Tessa's data/p4-log.txt);
 * no HTTP surface. Called at camera start and every 60 s. */
static void log_sensor_regs(const char *why)
{
    if (!s_sensor) return;
    static const uint16_t singles[] = { 0x3500, 0x3501, 0x3502, 0x3503, 0x350a, 0x350b, 0x350c, 0x350d,
                                        0x380c, 0x380d, 0x380e, 0x380f, 0x3814, 0x3815,
                                        0x3820, 0x3821, 0x3c00, 0x3c01, 0x3c0c, 0x5000, 0x5001 };
    char line[256];
    int n = snprintf(line, sizeof(line), "regs %s:", why);
    for (size_t i = 0; i < sizeof(singles) / sizeof(singles[0]) && n < (int)sizeof(line) - 10; i++) {
        uint8_t v = 0;
        if (sensor_reg8(singles[i], &v) == ESP_OK) n += snprintf(line + n, sizeof(line) - n, " %04x=%02x", singles[i], v);
    }
    ESP_LOGI(TAG, "%s", line);
    n = snprintf(line, sizeof(line), "regs %s 3a00..3a1f:", why);
    for (uint16_t r = 0x3a00; r <= 0x3a1f && n < (int)sizeof(line) - 4; r++) {
        uint8_t v = 0;
        sensor_reg8(r, &v);
        n += snprintf(line + n, sizeof(line) - n, " %02x", v);
    }
    ESP_LOGI(TAG, "%s", line);
}

/* Sensor-side controls. esp_cam_sensor_set_format() reloads the whole
 * register set (flip off, AE target back to default), so this must run
 * after EVERY set_format: first bring-up, HD/SD switch and recovery. */
static void apply_sensor_controls(void)
{
    if (!s_sensor) return;
    portENTER_CRITICAL(&s_ctrl_lock);
    cw_cam_ctrl_t c = s_ctrl_live;
    portEXIT_CRITICAL(&s_ctrl_lock);
    int v = c.vflip ? 1 : 0, m = c.hmirror ? 1 : 0, ae = c.ae_target;
    esp_err_t r1 = esp_cam_sensor_set_para_value(s_sensor, ESP_CAM_SENSOR_VFLIP, &v, sizeof(v));
    esp_err_t r2 = esp_cam_sensor_set_para_value(s_sensor, ESP_CAM_SENSOR_HMIRROR, &m, sizeof(m));
    esp_err_t r3 = esp_cam_sensor_set_para_value(s_sensor, ESP_CAM_SENSOR_EXPOSURE_VAL, &ae, sizeof(ae));
    if (r1 != ESP_OK || r2 != ESP_OK || r3 != ESP_OK)
        ESP_LOGW(TAG, "sensor controls: vflip=%s hmirror=%s ae=%s",
                 esp_err_to_name(r1), esp_err_to_name(r2), esp_err_to_name(r3));
    else
        ESP_LOGI(TAG, "sensor controls applied (vflip=%d hmirror=%d ae=%d)", v, m, ae);
    apply_sensor_banding();
    apply_sensor_gain_ceiling();
    ae_enter();
}

/* ISP colour stage (contrast / saturation / hue / brightness). It sits
 * after demosaic, so it changes the RGB565 frames - including the pixels
 * the entropy tap samples. The orchestrator scores that source
 * continuously, so its credit follows whatever these settings do. */
static bool s_isp_color_on = false;

static void apply_isp_color(void)
{
    if (!s_isp_handle) return;
    portENTER_CRITICAL(&s_ctrl_lock);
    cw_cam_ctrl_t c = s_ctrl_live;
    portEXIT_CRITICAL(&s_ctrl_lock);
    esp_isp_color_config_t cc = {
        .color_contrast   = { .val = c.contrast },
        .color_saturation = { .val = c.saturation },
        .color_hue        = c.hue,
        .color_brightness = c.brightness,
        .flags = { .update_once_configured = 1 },
    };
    esp_err_t ret = esp_isp_color_configure(s_isp_handle, &cc);
    if (ret == ESP_OK && !s_isp_color_on) {
        ret = esp_isp_color_enable(s_isp_handle);
        if (ret == ESP_OK) s_isp_color_on = true;
    }
    if (ret != ESP_OK)
        ESP_LOGW(TAG, "ISP colour controls: %s", esp_err_to_name(ret));
}

static esp_err_t camera_sensor_bringup(uint16_t *out_w, uint16_t *out_h)
{
    i2c_master_bus_handle_t bus = cw_i2c_bus();
    if (!bus) {
        ESP_LOGE(TAG, "shared I2C bus not up - cannot reach the sensor");
        return ESP_ERR_INVALID_STATE;
    }

    for (int attempt = 1; attempt <= 4 && !s_sensor; attempt++) {
        if (attempt > 1) {
            i2c_master_bus_reset(bus);
            vTaskDelay(pdMS_TO_TICKS(50));
        }
        esp_cam_sensor_detect_fn_t *p;
        for (p = &__esp_cam_sensor_detect_fn_array_start;
             p < &__esp_cam_sensor_detect_fn_array_end; p++) {
            if (p->port != ESP_CAM_SENSOR_MIPI_CSI) continue;

            sccb_i2c_config_t sccb_cfg = {
                .dev_addr_length = I2C_ADDR_BIT_LEN_7,
                .device_address  = p->sccb_addr,
                .scl_speed_hz    = 100000,
                .addr_bits_width = 16,   /* OV5647 uses 16-bit register addrs */
                .val_bits_width  = 8,
            };
            if (s_sccb) { esp_sccb_del_i2c_io(s_sccb); s_sccb = NULL; }
            if (sccb_new_i2c_io(bus, &sccb_cfg, &s_sccb) != ESP_OK) continue;

            /* On retry, issue an OV5647 software reset (0x0103=0x01) in case a
             * fast-charger cold-boot ramp left the sensor state machine wedged. */
            if (attempt > 1) {
                esp_sccb_transmit_reg_a16v8(s_sccb, 0x0103, 0x01);
                vTaskDelay(pdMS_TO_TICKS(20));
            }

            esp_cam_sensor_config_t scfg = {
                .sccb_handle  = s_sccb,
                .reset_pin    = -1,
                .pwdn_pin     = -1,
                .xclk_pin     = -1,
                .xclk_freq_hz = 24000000,
                .sensor_port  = ESP_CAM_SENSOR_MIPI_CSI,
            };
            s_sensor = (*(p->detect))(&scfg);
            if (s_sensor) {
                s_sensor_i2c_ok = true;
                ESP_LOGI(TAG, "sensor detected at SCCB 0x%02X (attempt %d)",
                         p->sccb_addr, attempt);
                break;
            }
            esp_sccb_del_i2c_io(s_sccb);
            s_sccb = NULL;
        }
        if (!s_sensor && attempt < 4) {
            ESP_LOGW(TAG, "sensor detect attempt %d/4 failed — retrying", attempt);
            vTaskDelay(pdMS_TO_TICKS(250));
        }
    }
    if (!s_sensor) {
        s_sensor_i2c_ok = cw_i2c_probe_addr(0x36);
        ESP_LOGE(TAG, "no MIPI-CSI sensor detected (0x36 probe=%d).",
                 (int)s_sensor_i2c_ok);
        return ESP_ERR_NOT_FOUND;
    }

    /* Pick a supported mode. The CSI receiver must then be configured to
     * match it - the old hardcoded 1280x720 is NOT an OV5647 mode. */
    esp_cam_sensor_format_array_t fmts = {0};
    if (esp_cam_sensor_query_format(s_sensor, &fmts) != ESP_OK || fmts.count == 0) {
        ESP_LOGE(TAG, "sensor exposed no formats");
        return ESP_FAIL;
    }
    for (uint32_t i = 0; i < fmts.count; i++) {
        ESP_LOGI(TAG, "  format[%u]: %s (%ux%u @%ufps)", (unsigned)i,
                 fmts.format_array[i].name,
                 fmts.format_array[i].width, fmts.format_array[i].height,
                 fmts.format_array[i].fps);
    }
    const esp_cam_sensor_format_t *chosen = pick_sensor_format(g_cw.cam_hd_mode);
    if (!chosen) chosen = &fmts.format_array[0];
    if (esp_cam_sensor_set_format(s_sensor, chosen) != ESP_OK) {
        ESP_LOGE(TAG, "set_format(%s) failed", chosen->name);
        return ESP_FAIL;
    }
    s_fmt = chosen;
    ESP_LOGI(TAG, "sensor mode: %s", chosen->name);

    apply_sensor_vts_pacing(chosen);
    apply_sensor_controls();

    *out_w = chosen->width;
    *out_h = chosen->height;
    ESP_LOGI(TAG, "sensor configured %ux%u (not streaming yet)", *out_w, *out_h);
    return ESP_OK;
}

/* Streaming is started SEPARATELY, after the CSI receiver is enabled and
 * started. Turning the sensor on first pushes MIPI frames at a receiver
 * that is not listening yet: those frames are lost and the link can fail
 * to sync at all. Sensor last, receiver first. */
static esp_err_t camera_sensor_stream_on(void)
{
    if (!s_sensor) return ESP_ERR_INVALID_STATE;
    int en = 1;
    esp_err_t ret = esp_cam_sensor_ioctl(s_sensor, ESP_CAM_SENSOR_IOC_S_STREAM, &en);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "failed to start sensor stream: %s", esp_err_to_name(ret));
        return ret;
    }
    ESP_LOGI(TAG, "sensor streaming");
    return ESP_OK;
}

static esp_err_t configure_csi(uint32_t width, uint32_t height,
                               uint64_t mipi_clk_hz, uint8_t lane_num,
                               bool is_raw10)
{
    ESP_LOGI(TAG, "Config MIPI-CSI %lux%lu (%s), %u lanes @ %u Mbps/lane",
             (unsigned long)width, (unsigned long)height,
             is_raw10 ? "RAW10" : "RAW8",
             (unsigned)lane_num, (unsigned)(mipi_clk_hz / 1000000ULL));

    if (!s_frame_sem) {
        s_frame_sem = xSemaphoreCreateBinary();
        if (!s_frame_sem) {
            ESP_LOGE(TAG, "failed to create frame semaphore");
            return ESP_ERR_NO_MEM;
        }
    }

    /* Allocate ping-pong raw RGB565 buffers (64-byte aligned in PSRAM) BEFORE
     * CSI starts, since esp_cam_ctlr_start() immediately asks on_get_new_trans
     * for the first DMA target buffer. */
    size_t needed = (size_t)width * height * 2;  /* RGB565: 2 bytes/pixel */
    needed = (needed + 63) & ~(size_t)63;
    if (!s_raw_buf[0] || !s_raw_buf[1] || s_raw_buf_size < needed) {
        for (int i = 0; i < CAM_RAW_BUF_COUNT; i++) {
            if (s_raw_buf[i]) { heap_caps_free(s_raw_buf[i]); s_raw_buf[i] = NULL; }
            s_raw_buf[i] = heap_caps_aligned_alloc(64, needed, MALLOC_CAP_SPIRAM);
            if (!s_raw_buf[i]) {
                ESP_LOGE(TAG, "raw buf[%d] alloc %u failed", i, (unsigned)needed);
                return ESP_ERR_NO_MEM;
            }
        }
        s_raw_buf_size = needed;
        ESP_LOGI(TAG, "Raw bufs %dx%u B PSRAM", CAM_RAW_BUF_COUNT, (unsigned)needed);
    }

    portENTER_CRITICAL(&s_fb_lock);
    for (int i = 0; i < CAM_RAW_BUF_COUNT; i++) s_fb_state[i] = FB_FREE;
    s_ready_idx = -1;
    s_ready_len = 0;
    portEXIT_CRITICAL(&s_fb_lock);
    xSemaphoreTake(s_frame_sem, 0);

    esp_cam_ctlr_csi_config_t csi = {
        .ctlr_id = 0,
        .h_res = width,
        .v_res = height,
        .lane_bit_rate_mbps = (uint32_t)(mipi_clk_hz / 1000000ULL),
        .input_data_color_type  = is_raw10 ? CAM_CTLR_COLOR_RAW10 : CAM_CTLR_COLOR_RAW8,
        .output_data_color_type = CAM_CTLR_COLOR_RGB565,
        .data_lane_num = lane_num,
        .byte_swap_en = false,
        .queue_items = 2,
        /* Keep internal backup buffer enabled so frames arriving while
         * capture_task is busy JPEG-encoding drop cleanly instead of tripping
         * the CSI ISR assert. */
        .bk_buffer_dis = false,
    };
    if (s_cam_handle) { esp_cam_ctlr_del(s_cam_handle); s_cam_handle = NULL; }
    esp_err_t ret = esp_cam_new_csi_ctlr(&csi, &s_cam_handle);
    if (ret != ESP_OK) { ESP_LOGE(TAG, "CSI ctlr: %s", esp_err_to_name(ret)); return ret; }

    esp_cam_ctlr_evt_cbs_t cbs = {
        .on_get_new_trans  = cam_on_get_new_trans,
        .on_trans_finished = cam_on_trans_finished,
    };
    ret = esp_cam_ctlr_register_event_callbacks(s_cam_handle, &cbs, NULL);
    if (ret != ESP_OK) { ESP_LOGE(TAG, "CSI cbs: %s", esp_err_to_name(ret)); return ret; }

    esp_isp_processor_cfg_t isp = {
        .clk_hz = 80000000,
        .input_data_source = ISP_INPUT_DATA_SOURCE_CSI,
        .input_data_color_type = is_raw10 ? ISP_COLOR_RAW10 : ISP_COLOR_RAW8,
        .output_data_color_type = ISP_COLOR_RGB565,
        .bayer_order = map_bayer_order(s_fmt),
        /* The OV5647 driver is built with CSI_LINESYNC_ENABLE, so the sensor
         * sends a line-start and line-end short packet on every line
         * (register 0x4800 = 0x14). The ISP must be told to expect them or
         * it cannot frame a single line. Taken from the sensor's accepted
         * mode so the two can never disagree. */
        .has_line_start_packet = s_fmt ? s_fmt->mipi_info.line_sync_en : false,
        .has_line_end_packet   = s_fmt ? s_fmt->mipi_info.line_sync_en : false,
        .h_res = width, .v_res = height,
    };
    if (s_isp_handle) {
        if (s_isp_color_on) { esp_isp_color_disable(s_isp_handle); s_isp_color_on = false; }
        esp_isp_demosaic_disable(s_isp_handle);
        esp_isp_del_processor(s_isp_handle);
        s_isp_handle = NULL;
    }
    ret = esp_isp_new_processor(&isp, &s_isp_handle);
    if (ret != ESP_OK) { ESP_LOGE(TAG, "ISP: %s", esp_err_to_name(ret)); return ret; }

    /* ── Demosaic: turns RAW8/RAW10 Bayer into RGB565 ── */
    esp_isp_demosaic_config_t dm = {
        .grad_ratio = { .integer = 2, .decimal = 5 },
    };
    ret = esp_isp_demosaic_configure(s_isp_handle, &dm);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "ISP demosaic configure: %s - video will be a Bayer "
                      "mosaic, not an image", esp_err_to_name(ret));
    } else if ((ret = esp_isp_demosaic_enable(s_isp_handle)) != ESP_OK) {
        ESP_LOGE(TAG, "ISP demosaic enable: %s - video will be a Bayer "
                      "mosaic, not an image", esp_err_to_name(ret));
    } else {
        ESP_LOGI(TAG, "ISP demosaic enabled (%s -> RGB565, bayer=%d, linesync=%d)",
                 is_raw10 ? "RAW10" : "RAW8",
                 (int)isp.bayer_order, (int)isp.has_line_start_packet);
    }
    ESP_LOGI(TAG, "ISP bayer order %s", cw_camera_bayer_name());

    /* Colour controls live in the ISP, which was just recreated. */
    apply_isp_color();

    /* ── Size the JPEG OUTPUT buffers from the sensor geometry ──
     *
     * These were a fixed 200 KB, and the encode call passed that same
     * 200*1024 as a literal. At 800x800 a quality-80 JPEG of a noisy
     * sensor image does not fit: the encoder rejected every single frame
     * with "the generated image is larger than the buffer provided by
     * the user", so g_cw.frame_buf was never published and the dashboard
     * had nothing to show - while the CSI link itself was perfectly fine.
     *
     * One byte per pixel is a deliberately generous ceiling. Real output
     * at q60-80 lands around an eighth of that; the headroom means an
     * unusually incompressible frame (which is exactly what a high-noise
     * low-light frame is) still encodes instead of being dropped. */
    size_t jpeg_cap = (size_t)width * height;
    if (jpeg_cap < CW_FRAME_BUF_MIN) jpeg_cap = CW_FRAME_BUF_MIN;
    jpeg_cap = (jpeg_cap + 63) & ~(size_t)63;

    xSemaphoreTake(g_cw.frame_mutex, portMAX_DELAY);
    for (int i = 0; i < 2; i++) {
        if (g_cw.frame_buf[i].cap >= jpeg_cap) continue;
        uint8_t *nb = heap_caps_aligned_alloc(64, jpeg_cap, MALLOC_CAP_SPIRAM);
        if (!nb) {
            xSemaphoreGive(g_cw.frame_mutex);
            ESP_LOGE(TAG, "frame buf %d: cannot grow to %u B", i, (unsigned)jpeg_cap);
            return ESP_ERR_NO_MEM;
        }
        if (g_cw.frame_buf[i].data) heap_caps_free(g_cw.frame_buf[i].data);
        g_cw.frame_buf[i].data = nb;
        g_cw.frame_buf[i].cap  = jpeg_cap;
        g_cw.frame_buf[i].len  = 0;
    }
    xSemaphoreGive(g_cw.frame_mutex);
    ESP_LOGI(TAG, "JPEG out buffers 2x%u B PSRAM", (unsigned)jpeg_cap);

    jpeg_encode_engine_cfg_t jc = { .timeout_ms = 100 };
    if (s_jpeg_handle) { jpeg_del_encoder_engine(s_jpeg_handle); s_jpeg_handle = NULL; }
    ret = jpeg_new_encoder_engine(&jc, &s_jpeg_handle);
    if (ret != ESP_OK) { ESP_LOGE(TAG, "JPEG enc: %s", esp_err_to_name(ret)); return ret; }

    ESP_LOGI(TAG, "CSI+ISP+JPEG ready");
    return ESP_OK;
}

/* ════════════════════════════════════════════════════
 *  Pipeline recovery
 * ════════════════════════════════════════════════════
 * An unattended IP camera must not need a power cycle to come back, so
 * this exists on its own merits. But it is also the experiment that tells
 * us what "4 frames then silence" actually is, which three configuration
 * changes in a row have failed to explain.
 *
 * Restart order is the same as first bring-up and matters for the same
 * reason: sensor OFF first, then rebuild the receiver, then sensor ON
 * last. Turning the sensor on before the receiver is listening pushes
 * MIPI at a link that cannot sync.
 *
 * Buffers are NOT reallocated - geometry has not changed, and churning
 * 2 MB of PSRAM on every retry would be its own failure mode.
 *
 * Read the result like this:
 *   another short burst of frames  -> something stalls the link cyclically
 *                                     and we can now measure the period
 *   nothing at all                 -> the sensor or the link died for good
 *                                     at first stream-on; software is done
 *                                     and it is time to suspect the ribbon
 */
static esp_err_t camera_pipeline_recover(void)
{
    s_ent_skip = CAM_ENT_WARMUP_FRAMES;
    esp_err_t ret;
    int en = 0;

    if (!s_sensor || !s_fmt) return ESP_ERR_INVALID_STATE;

    /* Full hardware recovery: toggling 0x0100=0/1 alone does NOT reset a
     * wedged OV5647 MIPI TX / PLL or P4 CSI D-PHY. Perform a full sensor
     * soft-reset + register reload (esp_cam_sensor_set_format) and rebuild
     * CSI/ISP cleanly in the same proven order as mode switching. */
    esp_cam_sensor_ioctl(s_sensor, ESP_CAM_SENSOR_IOC_S_STREAM, &en);

    if (s_cam_handle) {
        esp_cam_ctlr_stop(s_cam_handle);
        esp_cam_ctlr_disable(s_cam_handle);
    }
    if (s_isp_handle) {
        esp_isp_disable(s_isp_handle);
    }

    /* CSI DMA is stopped; reclaim both raw buffers cleanly before restart. */
    portENTER_CRITICAL(&s_fb_lock);
    for (int i = 0; i < CAM_RAW_BUF_COUNT; i++) s_fb_state[i] = FB_FREE;
    s_ready_idx = -1;
    s_ready_len = 0;
    portEXIT_CRITICAL(&s_fb_lock);
    if (s_frame_sem) xSemaphoreTake(s_frame_sem, 0);

    vTaskDelay(pdMS_TO_TICKS(50));

    /* Full OV5647 software reset (0x0103=1) + mode register reload + VTS pace */
    if ((ret = esp_cam_sensor_set_format(s_sensor, s_fmt)) != ESP_OK) {
        ESP_LOGE(TAG, "recover: sensor set_format %s", esp_err_to_name(ret));
        return ret;
    }
    apply_sensor_vts_pacing(s_fmt);
    apply_sensor_controls();

    bool is_raw10 = (s_fmt->format == ESP_CAM_SENSOR_PIXFORMAT_RAW10);
    if ((ret = configure_csi(s_fmt->width, s_fmt->height,
                             s_fmt->mipi_info.mipi_clk,
                             s_fmt->mipi_info.lane_num,
                             is_raw10)) != ESP_OK) {
        ESP_LOGE(TAG, "recover: configure_csi %s", esp_err_to_name(ret));
        return ret;
    }
    if ((ret = esp_cam_ctlr_enable(s_cam_handle)) != ESP_OK) {
        ESP_LOGE(TAG, "recover: ctlr_enable %s", esp_err_to_name(ret)); return ret;
    }
    if ((ret = esp_isp_enable(s_isp_handle)) != ESP_OK) {
        ESP_LOGE(TAG, "recover: isp_enable %s", esp_err_to_name(ret)); return ret;
    }
    if ((ret = esp_cam_ctlr_start(s_cam_handle)) != ESP_OK) {
        ESP_LOGE(TAG, "recover: ctlr_start %s", esp_err_to_name(ret)); return ret;
    }

    en = 1;
    if ((ret = esp_cam_sensor_ioctl(s_sensor, ESP_CAM_SENSOR_IOC_S_STREAM, &en)) != ESP_OK) {
        ESP_LOGE(TAG, "recover: sensor stream-on %s", esp_err_to_name(ret)); return ret;
    }
    return ESP_OK;
}

static esp_err_t camera_switch_mode(bool hd)
{
    s_ent_skip = CAM_ENT_WARMUP_FRAMES;
    if (!s_sensor || !s_cam_handle || !s_isp_handle) return ESP_ERR_INVALID_STATE;

    const esp_cam_sensor_format_t *target = pick_sensor_format(hd);
    if (!target) return ESP_ERR_NOT_FOUND;

    g_cw.cam_hd_mode = hd;
    if (s_fmt && target->width == s_fmt->width && target->height == s_fmt->height &&
        target->format == s_fmt->format) {
        ESP_LOGI(TAG, "Mode %s: same geometry (%ux%u), quality=%d",
                 hd ? "HD" : "SD", target->width, target->height, hd ? 52 : 48);
        return ESP_OK;
    }

    ESP_LOGI(TAG, "Switching sensor mode -> %s (%ux%u, %s)",
             hd ? "HD" : "SD", target->width, target->height, target->name);
    cam_set_stage("switching", ESP_OK);

    int en = 0;
    esp_cam_sensor_ioctl(s_sensor, ESP_CAM_SENSOR_IOC_S_STREAM, &en);
    esp_cam_ctlr_stop(s_cam_handle);
    esp_cam_ctlr_disable(s_cam_handle);
    esp_isp_disable(s_isp_handle);

    portENTER_CRITICAL(&s_fb_lock);
    for (int i = 0; i < CAM_RAW_BUF_COUNT; i++) s_fb_state[i] = FB_FREE;
    s_ready_idx = -1;
    s_ready_len = 0;
    portEXIT_CRITICAL(&s_fb_lock);
    if (s_frame_sem) xSemaphoreTake(s_frame_sem, 0);

    vTaskDelay(pdMS_TO_TICKS(30));

    esp_err_t ret = esp_cam_sensor_set_format(s_sensor, target);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "mode switch set_format(%s) failed: %s",
                 target->name, esp_err_to_name(ret));
        cam_set_stage("switch_fail", ret);
        return ret;
    }
    s_fmt = target;
    apply_sensor_vts_pacing(target);
    apply_sensor_controls();

    bool is_raw10 = (target->format == ESP_CAM_SENSOR_PIXFORMAT_RAW10);
    ret = configure_csi(target->width, target->height,
                        target->mipi_info.mipi_clk, target->mipi_info.lane_num,
                        is_raw10);
    if (ret != ESP_OK) { cam_set_stage("switch_csi", ret); return ret; }
    if ((ret = esp_cam_ctlr_enable(s_cam_handle)) != ESP_OK) { cam_set_stage("switch_en", ret); return ret; }
    if ((ret = esp_isp_enable(s_isp_handle)) != ESP_OK)      { cam_set_stage("switch_isp", ret); return ret; }
    if ((ret = esp_cam_ctlr_start(s_cam_handle)) != ESP_OK)  { cam_set_stage("switch_start", ret); return ret; }
    if ((ret = camera_sensor_stream_on()) != ESP_OK)         { cam_set_stage("switch_stream", ret); return ret; }

    memset(s_frame_times, 0, sizeof(s_frame_times));
    s_fps_idx = 0;
    cam_set_stage("running", ESP_OK);
    ESP_LOGI(TAG, "Mode switched cleanly to %ux%u (%s)",
             target->width, target->height, hd ? "HD" : "SD");
    return ESP_OK;
}

/* ── Capture task ───────────────────────────────── */
static void capture_task(void *arg)
{
    ESP_LOGI(TAG, "Capture task started");
    s_running = true;
    int64_t target_us = 1000000 / CONFIG_CW_CAMERA_FPS;

    int consec_fail = 0;
    int64_t next_encode_us = 0;

    uint32_t hb_rx = 0, hb_fail = 0, hb_enc = 0, hb_encfail = 0;
    uint32_t hb_isr_prev = s_isr_frames;
    int64_t  hb_prev_us = esp_timer_get_time();
    uint32_t hb_count = 0;
    int64_t  hb_next = hb_prev_us + 10000000;

    while (s_running) {
        if (s_mode_switch_req) {
            bool want_hd = s_pending_hd;
            s_mode_switch_req = false;
            camera_switch_mode(want_hd);
            consec_fail = 0;
            s_consec_to = 0;
            next_encode_us = 0;
            continue;
        }
        if (s_restart_req) {
            /* SP 800-90B restart test: the same full rebuild a recovery
             * does (sensor soft reset + register reload, CSI, ISP), then
             * drop any entropy bytes from before it. */
            s_restart_req = false;
            cam_set_stage("restart_test", ESP_OK);
            esp_err_t rr = camera_pipeline_recover();
            s_ent_tail = s_ent_head;
            cam_set_stage(rr == ESP_OK ? "running" : "restart_fail", rr);
            consec_fail = 0;
            s_consec_to = 0;
            next_encode_us = 0;
            s_restart_err = rr;
            s_restart_done++;
            continue;
        }
        if (s_ctrl_req) {
            s_ctrl_req = false;
            portENTER_CRITICAL(&s_ctrl_lock);
            bool reorient = s_ctrl.vflip != s_ctrl_live.vflip ||
                            s_ctrl.hmirror != s_ctrl_live.hmirror ||
                            s_ctrl.bayer != s_ctrl_live.bayer;
            s_ctrl_live = s_ctrl;
            portEXIT_CRITICAL(&s_ctrl_lock);
            if (reorient) {
                /* Flip changes the Bayer phase, so rebuild sensor + CSI +
                 * ISP through the proven recovery path (which re-applies
                 * every control and the matching Bayer order). */
                ESP_LOGI(TAG, "orientation changed - rebuilding pipeline");
                cam_set_stage("reorient", ESP_OK);
                esp_err_t rr = camera_pipeline_recover();
                cam_set_stage(rr == ESP_OK ? "running" : "reorient_fail", rr);
                consec_fail = 0;
                s_consec_to = 0;
                next_encode_us = 0;
            } else {
                apply_sensor_controls();
                apply_isp_color();
            }
            continue;
        }
        int64_t hb_now = esp_timer_get_time();
        if (hb_now >= hb_next) {
            int64_t hb_isr_dt_us = hb_prev_us ? hb_now - hb_prev_us : 0;
            hb_prev_us = hb_now;
            hb_next = hb_now + 10000000;
            uint32_t isr_now = s_isr_frames;
            uint32_t hb_isr = isr_now - hb_isr_prev;
            hb_isr_prev = isr_now;
            ESP_LOGI(TAG, "cam 10s: isr=%u rx=%u timeouts=%u encoded=%u enc_fail=%u "
                          "fps=%.1f | life: isr=%u rx=%u pub=%u restarts=%u",
                     (unsigned)hb_isr, (unsigned)hb_rx, (unsigned)hb_fail,
                     (unsigned)hb_enc, (unsigned)hb_encfail, (double)s_fps,
                     (unsigned)isr_now, (unsigned)s_rx_total,
                     (unsigned)s_frame_count, (unsigned)s_recoveries);
            hb_rx = hb_fail = hb_enc = hb_encfail = 0;
            if (++hb_count % 6 == 1) {
                log_sensor_regs(hb_count == 1 ? "start" : "60s");
                ESP_LOGI(TAG, "ae: %s luma %u target %u exp %u lines (%.1f ms, %u periods) gain %.2fx%s",
                         s_ae_on ? "fw" : "off", (unsigned)s_ae_luma, (unsigned)s_ae_tgt,
                         (unsigned)s_ae_exp, s_line_rate ? s_ae_exp * 1000.0 / s_line_rate : 0.0,
                         (unsigned)s_ae_k, s_ae_gain / 16.0, s_ae_hold ? " settled" : "");
            }
            /* Re-measure the line rate (fps x VTS) and fix the band steps
             * if they are more than 3% off (first run, HD/SD switch). */
            /* fps from CSI frame-done interrupts over the 10 s window: the
             * sensor's own rate, even if the encoder skips frames. */
            if (s_sensor && hb_isr >= 20 && hb_isr_dt_us > 0) {
                uint16_t vts = sensor_reg16(0x380e);
                float sfps = (float)hb_isr * 1e6f / (float)hb_isr_dt_us;
                uint32_t lr = (uint32_t)(sfps * (float)vts + 0.5f);
                uint32_t diff = lr > s_line_rate ? lr - s_line_rate : s_line_rate - lr;
                if (vts > 0 && lr > 1000 && (!s_line_rate_measured || diff * 33 > lr)) {
                    s_line_rate = lr;
                    s_line_rate_measured = true;
                    apply_sensor_banding();
                    /* The band length moved with the measured line rate:
                     * re-quantise the held exposure to whole periods now
                     * (a settled loop would otherwise keep the old length,
                     * e.g. 11 x 410 lines = 10.2 real periods: flicker). */
                    if (s_ae_on) ae_enter(); else ae_limits();
                }
            }
        }

        /* Block up to 200 ms waiting for on_trans_finished to deliver a frame. */
        if (xSemaphoreTake(s_frame_sem, pdMS_TO_TICKS(200)) != pdTRUE) {
            consec_fail++;
            s_consec_to = (uint32_t)consec_fail;
            hb_fail++;
            if (consec_fail == 1) {
                CW_LOGW_EVERY(10000, TAG, "no CSI frame received - is the sensor streaming?");
            } else if (consec_fail == 10) {
                cam_set_stage("csi_silent", ESP_ERR_TIMEOUT);
                ESP_LOGW(TAG, "CSI still silent after %d timeouts (~%d s)",
                         consec_fail, consec_fail / 5);
            } else if ((consec_fail % 300) == 0) {
                ESP_LOGW(TAG, "CSI silent for %d timeouts (~%d min)",
                         consec_fail, consec_fail / 300);
            }
            /* Rebuild the pipeline after ~5 s of silence (25 x 200 ms),
             * then every ~15 s (75 x 200 ms) so MIPI glitches self-heal
             * before the browser MJPEG stream times out. */
            if (consec_fail >= 25 && ((consec_fail - 25) % 75) == 0) {
                s_recoveries++;
                s_sensor_i2c_ok = cw_i2c_probe_addr(0x36);
                ESP_LOGW(TAG, "CSI silent - restarting pipeline (attempt %u, "
                              "%u frames received since boot, 0x36=%d)",
                         (unsigned)s_recoveries, (unsigned)s_rx_total,
                         (int)s_sensor_i2c_ok);
                esp_err_t rr = camera_pipeline_recover();
                ESP_LOGW(TAG, "pipeline restart: %s", esp_err_to_name(rr));
                if (rr != ESP_OK) {
                    cam_set_stage("recover_fail", rr);
                    if (s_recoveries >= 2) {
                        xSemaphoreTake(g_cw.frame_mutex, portMAX_DELAY);
                        g_cw.frame_buf[0].len = 0;
                        g_cw.frame_buf[1].len = 0;
                        xSemaphoreGive(g_cw.frame_mutex);
                    }
                } else {
                    cam_set_stage("recovered", ESP_OK);
                }
            }
            continue;
        }

        int idx = -1;
        size_t rx_len = 0;
        portENTER_CRITICAL(&s_fb_lock);
        if (s_ready_idx >= 0 && s_fb_state[s_ready_idx] == FB_READY) {
            idx = s_ready_idx;
            rx_len = s_ready_len;
            s_ready_idx = -1;
            s_fb_state[idx] = FB_IN_USE;
        }
        portEXIT_CRITICAL(&s_fb_lock);

        if (idx < 0) continue;
        if (rx_len == 0) {
            portENTER_CRITICAL(&s_fb_lock);
            s_fb_state[idx] = FB_FREE;
            portEXIT_CRITICAL(&s_fb_lock);
            continue;
        }

        cw_timing_tap();
        uint8_t *raw = s_raw_buf[idx];

        hb_rx++;
        s_rx_total++;

        if (consec_fail) {
            ESP_LOGI(TAG, "CSI frames flowing again after %d timeouts "
                          "(received_size=%u B)", consec_fail,
                     (unsigned)rx_len);
            consec_fail = 0;
            s_consec_to = 0;
            cam_set_stage("running", ESP_OK);
        }

        /* Ensure CPU cache sees the freshly DMA'd frame in PSRAM. */
        size_t sync_len = (rx_len + 63) & ~(size_t)63;
        if (sync_len > s_raw_buf_size) sync_len = s_raw_buf_size;
        esp_cache_msync((void *)raw, sync_len, ESP_CACHE_MSYNC_FLAG_DIR_M2C);

        /* ── ENTROPY TAP: sample raw sensor LSBs before encoding ── */
        cam_entropy_sample(raw, rx_len);
        ae_frame(raw, rx_len);

        /* Frame-rate throttle (only needed when sensor isn't hardware-paced
         * via VTS): release buffer immediately when skipping JPEG encode. */
        if (!s_sensor_paced) {
            int64_t t0 = esp_timer_get_time();
            if (t0 < next_encode_us) {
                portENTER_CRITICAL(&s_fb_lock);
                s_fb_state[idx] = FB_FREE;
                portEXIT_CRITICAL(&s_fb_lock);
                continue;
            }
            next_encode_us = t0 + target_us;
        }

        uint32_t w = s_fmt ? s_fmt->width  : 0;
        uint32_t h = s_fmt ? s_fmt->height : 0;
        if (w == 0 || h == 0) {
            portENTER_CRITICAL(&s_fb_lock);
            s_fb_state[idx] = FB_FREE;
            portEXIT_CRITICAL(&s_fb_lock);
            CW_LOGW_EVERY(10000, TAG, "no sensor format - cannot encode");
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        jpeg_encode_cfg_t enc = {
            .src_type = JPEG_ENCODE_IN_FORMAT_RGB565,
            .sub_sample = JPEG_DOWN_SAMPLING_YUV422,
            .image_quality = g_cw.cam_hd_mode ? 52 : 48,
            .width = w, .height = h,
        };

        uint8_t wi = 1 - g_cw.frame_active;
        uint32_t out_size = 0;
        esp_err_t jret = jpeg_encoder_process(s_jpeg_handle, &enc,
                                              raw, rx_len,
                                              g_cw.frame_buf[wi].data,
                                              g_cw.frame_buf[wi].cap, &out_size);

        /* Done reading raw buffer — return it to CSI DMA immediately. */
        portENTER_CRITICAL(&s_fb_lock);
        s_fb_state[idx] = FB_FREE;
        portEXIT_CRITICAL(&s_fb_lock);

        if (jret != ESP_OK) {
            hb_encfail++;
            CW_LOGW_EVERY(5000, TAG, "JPEG encode failed: %s (%lux%lu, in %u B, "
                          "out cap %u B) - frame dropped",
                          esp_err_to_name(jret),
                          (unsigned long)w, (unsigned long)h,
                          (unsigned)rx_len,
                          (unsigned)g_cw.frame_buf[wi].cap);
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }

        xSemaphoreTake(g_cw.frame_mutex, portMAX_DELAY);
        g_cw.frame_buf[wi].len = out_size;
        g_cw.frame_buf[wi].width = w;
        g_cw.frame_buf[wi].height = h;
        g_cw.frame_buf[wi].timestamp_us = esp_timer_get_time();
        g_cw.frame_buf[wi].seq = s_frame_count;
        g_cw.frame_active = wi;
        xSemaphoreGive(g_cw.frame_mutex);

        hb_enc++;
        s_frame_count++;
        update_fps();

        esp_event_post_to(g_cw.event_loop, CW_CAMERA_EVENTS,
                          CW_CAMERA_EVT_FRAME_READY, &wi, sizeof(wi), pdMS_TO_TICKS(10));
    }
    ESP_LOGI(TAG, "Capture task stopped");
    vTaskDelete(NULL);
}

/* ── Public API ─────────────────────────────────── */
static esp_err_t cw_camera_init_once(void)
{
    s_init_tries++;
    ESP_LOGI(TAG, "Init camera (MIPI-CSI, OV5647, try %u)", (unsigned)s_init_tries);
    cam_set_stage("ldo", ESP_ERR_INVALID_STATE);

    /* Saved orientation / image controls, before the sensor is configured. */
    if (!s_ctrl_loaded) cam_ctrl_load();

    /* PHY power before anything touches the CSI receiver. */
    esp_err_t ret = camera_mipi_phy_power_on();
    if (ret != ESP_OK) { cam_set_stage("ldo", ret); return ret; }

    cam_set_stage("detect", ESP_ERR_NOT_FOUND);
    uint16_t sw = 0, sh = 0;
    ret = camera_sensor_bringup(&sw, &sh);
    if (ret != ESP_OK) {
        cam_set_stage("detect", ret);
        ESP_LOGE(TAG, "sensor bring-up failed: %s - no video.", esp_err_to_name(ret));
        return ret;
    }

    cam_set_stage("csi", ESP_FAIL);
    uint32_t w = sw, h = sh;
    uint64_t mipi_clk = s_fmt ? s_fmt->mipi_info.mipi_clk : 400000000ULL;
    uint8_t  lanes    = s_fmt ? s_fmt->mipi_info.lane_num : 2;
    bool     is_raw10 = (s_fmt && s_fmt->format == ESP_CAM_SENSOR_PIXFORMAT_RAW10);
    if ((ret = configure_csi(w, h, mipi_clk, lanes, is_raw10)) != ESP_OK) { cam_set_stage("csi", ret); return ret; }
    if ((ret = esp_cam_ctlr_enable(s_cam_handle)) != ESP_OK) { ESP_LOGE(TAG, "enable CSI: %s", esp_err_to_name(ret)); cam_set_stage("csi_en", ret); return ret; }
    if ((ret = esp_isp_enable(s_isp_handle)) != ESP_OK)      { ESP_LOGE(TAG, "enable ISP: %s", esp_err_to_name(ret)); cam_set_stage("isp_en", ret); return ret; }
    if ((ret = esp_cam_ctlr_start(s_cam_handle)) != ESP_OK)  { ESP_LOGE(TAG, "start CSI: %s", esp_err_to_name(ret));  cam_set_stage("csi_start", ret); return ret; }

    /* Receiver is live — now let the sensor push pixels. */
    cam_set_stage("stream_on", ESP_FAIL);
    if ((ret = camera_sensor_stream_on()) != ESP_OK) { cam_set_stage("stream_on", ret); return ret; }

    /* Register as Tier-1 credited entropy source. */
    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        cw_src_stat_t *s = &g_cw.entropy.src[CW_SRC_CAMERA];
        s->enabled = true; s->credited = true; s->health_ok = true;
        s->warm = false;
        xSemaphoreGive(g_cw.entropy_mutex);
    }

    cam_set_stage("running", ESP_OK);

    /* Keep priority below tcpip_thread (18) and esp_hosted SDIO (23) so
     * CSI wakeups and JPEG encodes never starve WiFi transport. */
    xTaskCreatePinnedToCore(capture_task, "cw_capture", 8192, NULL,
                            8, &s_capture_task, 1);
    ESP_LOGI(TAG, "Camera %lux%lu @ %d fps (entropy tap active)",
             (unsigned long)w, (unsigned long)h, CONFIG_CW_CAMERA_FPS);
    esp_event_post_to(g_cw.event_loop, CW_CAMERA_EVENTS, CW_CAMERA_EVT_STARTED, NULL, 0, pdMS_TO_TICKS(100));
    return ESP_OK;
}

static void cam_retry_task(void *arg)
{
    (void)arg;
    for (int i = 0; i < 12 && !s_running; i++) {
        vTaskDelay(pdMS_TO_TICKS(5000));
        if (s_running) break;
        ESP_LOGW(TAG, "camera background retry %d/12 ...", i + 1);
        if (cw_camera_init_once() == ESP_OK) {
            ESP_LOGI(TAG, "camera came up on background retry %d!", i + 1);
            break;
        }
    }
    vTaskDelete(NULL);
}

esp_err_t cw_camera_init(void)
{
    esp_err_t ret = cw_camera_init_once();
    if (ret != ESP_OK) {
        ESP_LOGW(TAG, "camera cold-boot init failed (%s) — scheduling background retries",
                 esp_err_to_name(ret));
        xTaskCreate(cam_retry_task, "cw_cam_retry", 4096, NULL, 3, NULL);
    }
    return ret;
}

esp_err_t cw_camera_start(void)
{
    if (s_running) return ESP_OK;
    xTaskCreatePinnedToCore(capture_task, "cw_capture", 8192, NULL,
                            8, &s_capture_task, 1);
    return ESP_OK;
}

esp_err_t cw_camera_stop(void)
{
    s_running = false;
    if (s_capture_task) s_capture_task = NULL;  /* self-deletes */
    esp_event_post_to(g_cw.event_loop, CW_CAMERA_EVENTS, CW_CAMERA_EVT_STOPPED, NULL, 0, pdMS_TO_TICKS(100));
    return ESP_OK;
}

/* Queue a race-free sensor resolution + pipeline switch (800x800 RAW8 SD <->
 * 1280x960 RAW10 HD) executed between frames on capture_task. */
static void cam_hd_save(bool hd)
{
    nvs_handle_t h;
    if (nvs_open(CAM_NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_set_u8(h, "hd", hd ? 1 : 0) == ESP_OK) nvs_commit(h);
    nvs_close(h);
}

esp_err_t cw_camera_set_hd(bool hd)
{
    cam_hd_save(hd);
    if (!s_running) {
        g_cw.cam_hd_mode = hd;
        return ESP_OK;
    }
    s_pending_hd = hd;
    s_mode_switch_req = true;
    ESP_LOGI(TAG, "Queued camera mode switch -> %s", hd ? "HD (1280x960)" : "SD (800x800)");
    return ESP_OK;
}

float cw_camera_get_fps(void)
{
    if (s_last_frame_us == 0 || (esp_timer_get_time() - s_last_frame_us) > 2000000) {
        return 0.0f;
    }
    return s_fps;
}
uint32_t cw_camera_get_frame_count(void) { return s_frame_count; }
uint32_t cw_camera_get_width(void)       { return s_fmt ? s_fmt->width  : 0; }
uint32_t cw_camera_get_height(void)      { return s_fmt ? s_fmt->height : 0; }

void cw_camera_get_diag(cw_cam_diag_t *out)
{
    if (!out) return;
    strlcpy(out->stage, s_cam_stage, sizeof(out->stage));
    out->init_err        = s_init_err;
    out->init_attempts   = s_init_tries;
    out->isr_frames      = s_isr_frames;
    out->rx_total        = s_rx_total;
    out->restarts        = s_recoveries;
    out->consec_timeouts = s_consec_to;
    out->sensor_i2c_ok   = s_sensor_i2c_ok;
}


