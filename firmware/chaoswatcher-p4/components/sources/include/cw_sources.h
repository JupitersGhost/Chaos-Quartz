/*
 * ChaosWatcher v2 — Sources Component (public header)
 *
 * One component, several signal acquisition units:
 *   cw_camera.c   MIPI-CSI -> ISP -> JPEG pipeline (proven)
 *   cw_mic.c      ES8311 codec capture (proven)
 *   cw_motion.c   frame-diff motion detection (proven, camera consumer)
 *   cw_sensors.c  NEW raw-noise taps: ADC, thermal, timing, P4 RNG, RF observe
 *
 * For the entropy orchestrator, every source exposes a uniform pull:
 *   ssize_t cw_src_read(cw_entropy_src_t id, uint8_t *out, size_t want);
 * which returns up to `want` raw entropy bytes.
 *
 * Sources do NOT run health tests or entropy estimation. The
 * orchestrator owns both: it feeds every byte through cw_health_feed()
 * in write order, and scores over a full 8192-byte window. Estimating
 * from a single 32-byte read caps the 90B estimator near 2.5 bits/byte
 * no matter how good the source is.
 */

#pragma once

#include "esp_err.h"
#include "chaoswatcher.h"   /* for cw_entropy_src_t, cw_rf_obs_t */
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>      /* ssize_t */
#include "driver/i2c_master.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Shared I2C / SCCB bus ─────────────────────────────────────────
 * On this board (Waveshare ESP32-P4-WIFI6) the audio codec AND the
 * camera's SCCB control lines hang off the SAME I2C bus, SDA=GPIO7
 * SCL=GPIO8. It therefore has to be created once, before any
 * peripheral that needs it, and shared - not owned by whichever
 * driver happened to initialise first.
 *
 * cw_i2c_init() creates the bus and scans it. Call it before
 * cw_camera_init() and cw_mic_init(). */
esp_err_t cw_i2c_init(void);
i2c_master_bus_handle_t cw_i2c_bus(void);
void cw_i2c_get_diag(int *count, bool *has_0c, bool *has_18, bool *has_36);
bool cw_i2c_probe_addr(uint8_t addr);

/* ── Component init (called once from app_main via cw_sources_init) ── */
esp_err_t cw_sources_init(void);

/* ── Camera (proven) ──────────────────────────────── */
typedef struct {
    char      stage[24];
    esp_err_t init_err;
    uint32_t  init_attempts;
    uint32_t  isr_frames;
    uint32_t  rx_total;
    uint32_t  restarts;
    uint32_t  consec_timeouts;
    bool      sensor_i2c_ok;
} cw_cam_diag_t;

esp_err_t cw_camera_init(void);
esp_err_t cw_camera_start(void);
esp_err_t cw_camera_stop(void);
esp_err_t cw_camera_set_hd(bool hd);
float     cw_camera_get_fps(void);
uint32_t  cw_camera_get_frame_count(void);
uint32_t  cw_camera_get_width(void);
uint32_t  cw_camera_get_height(void);
void      cw_camera_get_diag(cw_cam_diag_t *out);

/* ── Camera image controls (persisted in NVS namespace "cwcam") ──
 * Orientation is done by the sensor (OV5647 0x3820/0x3821), so it costs
 * nothing per frame. Flipping changes the Bayer phase the sensor sends,
 * so the ISP is rebuilt with the matching order; that happens between
 * frames on the capture task, exactly like an HD/SD switch.
 * Contrast/saturation/hue/brightness are the P4 ISP colour stage and
 * apply live. ae_target is the auto-exposure target (firmware AE,
 * mean brightness 0..255 of the linear image, used up to 160). */
#define CW_CAM_AE_DEFAULT      0x50   /* OV5647 driver default */
#define CW_CAM_COLOR_UNITY     128    /* contrast/saturation 128 = 1.0x */
typedef struct {
    bool     vflip;        /* flip top-to-bottom                       */
    bool     hmirror;      /* mirror left-to-right                     */
    uint8_t  ae_target;    /* 2..235, sensor auto-exposure target      */
    uint8_t  contrast;     /* 0..255, 128 = unchanged                  */
    uint8_t  saturation;   /* 0..255, 128 = unchanged, 0 = greyscale   */
    int8_t   brightness;   /* -128..127, 0 = unchanged                 */
    uint16_t hue;          /* 0..359 degrees, 0 = unchanged            */
    int8_t   bayer;        /* -1 = auto from flips, else 0..3 forced
                            * (RGGB, GRBG, GBRG, BGGR) if colours look
                            * wrong after a flip                       */
    uint8_t  flicker;      /* anti-flicker: 0 off, 50 or 60 (Hz mains) */
    uint8_t  max_gain;     /* sensor gain ceiling in x (1..63), 0 =
                            * the mode's driver default                */
    uint8_t  max_exp_bands;/* longest exposure in light periods (8.33 ms
                            * at 60 Hz), 1..12, clipped to the frame so
                            * the frame rate never drops; 0 = up to
                            * the full frame                           */
} cw_cam_ctrl_t;

#define CW_CAM_MAX_EXP_DEFAULT 4      /* 33 ms at 60 Hz: less gain/grain in dim light */

#define CW_CAM_FLICKER_DEFAULT 60     /* US mains */

/* Live sensor readout for diagnosis (I2C reads, call from a web task). */
typedef struct {
    bool     ok;
    uint32_t exposure_lines_x16;  /* 0x3500-0x3502, 1/16 line units  */
    uint16_t gain_x16;            /* 0x350a-0x350b, 16 = 1.0x         */
    uint8_t  aec_manual;          /* 0x3503                           */
    uint8_t  aec_ctrl;            /* 0x3a00 (bit5 = banding filter)   */
    uint16_t band50, band60;      /* 0x3a08-09, 0x3a0a-0b (lines)     */
    uint8_t  max50, max60;        /* 0x3a0e, 0x3a0d                   */
    uint8_t  band_sel, band_man;  /* 0x3c00, 0x3c01                   */
    uint16_t gain_ceiling_x16;    /* 0x3a18-0x3a19                    */
    uint16_t max_exp60, max_exp50;/* 0x3a02-03, 0x3a14-15 (lines)     */
    uint16_t hts, vts;            /* 0x380c-0d, 0x380e-0f             */
    uint32_t line_rate;           /* lines/s used for the band steps  */
    bool     line_rate_measured;  /* from measured fps, not nominal   */
    bool     fw_ae;               /* firmware auto-exposure running   */
    uint16_t ae_luma, ae_target;  /* measured / wanted brightness     */
    uint8_t  ae_periods;          /* exposure in whole light periods  */
    bool     ae_settled;          /* inside the deadband              */
} cw_cam_sensor_t;
void cw_camera_sensor_diag(cw_cam_sensor_t *out);

void        cw_camera_get_ctrl(cw_cam_ctrl_t *out);
/* Validates, saves to NVS and queues the change for the capture task.
 * Returns ESP_ERR_INVALID_ARG if a value is out of range (nothing
 * changed). */
esp_err_t   cw_camera_set_ctrl(const cw_cam_ctrl_t *in);
void        cw_camera_ctrl_defaults(cw_cam_ctrl_t *out);
const char *cw_camera_bayer_name(void);   /* Bayer order the ISP is using */

/* ── Mic (proven) ─────────────────────────────────── */
esp_err_t cw_mic_init(void);
esp_err_t cw_mic_start(void);
esp_err_t cw_mic_stop(void);
float     cw_mic_get_rms_db(void);
float     cw_mic_get_peak_db(void);
/* Live listeners on /ws/mic. While any are connected the entropy tap
 * skips every sample, because streamed audio is readable on the LAN. */
void      cw_mic_set_listeners(int n);
int       cw_mic_listeners(void);
uint32_t  cw_mic_tap_skipped(void);
/* Hold the tap off while a serial capture takes the mic (counted, so
 * nested holds are fine). Take the hold BEFORE reading the start cursor
 * and release it a little after the last sample is read: the capture task
 * writes the ring first and checks the tap afterwards. */
void      cw_mic_hold(bool on);
/* Absolute sample count written so far: a cursor for cw_mic_stream_read
 * that starts at "now" instead of the oldest sample in the ring. */
uint64_t  cw_mic_stream_now(void);

/* Continuous drain of the 1-second capture ring, for the /ws/mic stream.
 *
 * The caller owns *cursor (an absolute sample count) and must zero it
 * once before the first call. Every sample is returned exactly once, in
 * order, so the consumer can reconstruct a gapless stream. If the reader
 * falls more than one ring behind, the cursor resynchronises to the
 * oldest sample still held rather than replaying stale audio.
 *
 * Do NOT stream from g_cw.audio_buf: that is a snapshot the capture task
 * overwrites 31.25 times a second, so polling it on any other clock
 * duplicates and drops whole blocks. Returns the number of samples written. */
size_t    cw_mic_stream_read(int16_t *out, size_t max, uint64_t *cursor);

/* ── CSI illuminator (cw_illum.c): steady tiny UDP to the gateway ── */
esp_err_t cw_illum_init(void);
esp_err_t cw_illum_set_hz(int hz, bool save);   /* 0 = off, max 50 */
int       cw_illum_get_hz(void);
uint32_t  cw_illum_sent(void);
uint32_t  cw_illum_failed(void);

/* ── Motion (proven) ──────────────────────────────── */
esp_err_t cw_motion_init(void);
esp_err_t cw_motion_enable(bool enable);
bool      cw_motion_is_enabled(void);
uint32_t  cw_motion_get_event_count(void);
esp_err_t cw_motion_set_params(uint8_t threshold, uint8_t min_pct);

/* ── New raw-noise sensor taps (cw_sensors.c) ─────── */
esp_err_t cw_sensors_init(void);
float     cw_sensors_chip_temp_c(void);   /* also used by stats panel */
void      cw_timing_tap(void);            /* async IRQ/DMA phase-jitter sample */

/* ── Entropy byte-feed: uniform pull interface ────────
 * Returns number of raw entropy bytes written to `out` (0..want), or -1
 * on a hard error. Returning fewer bytes than requested is normal and
 * expected — a slow sensor with no new measurement returns short rather
 * than repeating its last value, since duplicated samples are not
 * entropy and would (correctly) trip the source's repetition test.
 * Camera and mic taps are fed asynchronously by their capture tasks into
 * small internal ring buffers; this read drains them. The synchronous
 * taps (ADC, thermal, timing, RNG, RF) sample on demand. */
ssize_t cw_src_read(cw_entropy_src_t id, uint8_t *out, size_t want);

/* True if the source is wired/available on this build/board. */
bool cw_src_available(cw_entropy_src_t id);

/* SP 800-90B restart test support. cw_src_restart() takes a source down
 * and brings it back up as boot does, then returns once it produces again.
 * Camera, mic, adc, thermal and timing; others return ESP_ERR_NOT_SUPPORTED.
 * Caller must own the source (cw_serial_dump_owns) so nothing else reads it. */
esp_err_t cw_src_restart(cw_entropy_src_t id);
esp_err_t cw_mic_restart_entropy(void);                 /* stop, flush, re-probe, start */
esp_err_t cw_camera_restart_entropy(uint32_t timeout_ms); /* full pipeline rebuild */

#ifdef __cplusplus
}
#endif
