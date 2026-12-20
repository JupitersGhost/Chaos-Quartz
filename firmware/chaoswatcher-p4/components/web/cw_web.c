/*
 * ChaosWatcher v2 — HTTP / WebSocket Server (web module)
 *
 * Endpoints:
 *   GET  /              embedded lean dashboard (index.html)
 *   GET  /stream        MJPEG (multipart/x-mixed-replace)
 *   GET  /capture       single JPEG snapshot
 *   GET  /api/stats     JSON system stats (inlined from g_cw)
 *   GET  /api/entropy   JSON entropy metrics + conditioned/raw hex preview
 *   GET  /api/rf        JSON RF-environment observation
 *   GET  /api/config    JSON runtime config (forward URL, SHA3, push)
 *   POST /api/config    update + persist runtime config
 *   POST /api/motion    enable/disable + params
 *   POST /api/quality   HD/SD switch
 *   GET  /api/camera    camera image controls + ranges
 *   GET  /api/serial    USB serial route settings
 *   POST /api/serial    change them (saved in NVS "cwser", applied live)
 *   POST /api/rawdump   {source, samples}: raw lab dump to serial only
 *   POST /api/camera    change image controls (applied live, saved in NVS)
 *   WS   /ws/mic        PCM audio (int16 LE mono) for listen mode + graph
 *
 * CORS is open (*) so the rich dashboard hosted on another host can
 * reach these endpoints across the Headscale tailnet.
 */

#include "cw_web.h"
#include "chaoswatcher.h"
#include "cw_sources.h"
#include "cw_entropy.h"
#include "cw_serial.h"
#include "esp_http_server.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_system.h"
#include "cwlink.h"
#include "cw_pq.h"
#include "cJSON.h"
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

/* Kconfig fallbacks for a harvester-disabled build live in
 * chaoswatcher.h, so there is one source of truth for them. */

static const char *TAG = "cw_web";

extern const uint8_t index_html_start[] asm("_binary_index_html_start");
extern const uint8_t index_html_end[]   asm("_binary_index_html_end");

static httpd_handle_t s_server = NULL;

/* The MJPEG stream gets its OWN server instance on its own port.
 *
 * esp_http_server processes every request from a single task, so a
 * handler that does not return — which is exactly what an MJPEG stream
 * is — occupies that task forever and starves every other endpoint.
 * With the camera dead the symptom is stark: the dashboard HTML loads,
 * then /api/stats and /api/entropy queue behind the stream handler and
 * never resolve, so the page sits at "loading" with no metrics.
 *
 * A second instance gets its own task, so streaming can block all it
 * likes without taking the API down with it. */
#define CW_STREAM_PORT  81
static httpd_handle_t s_stream_server = NULL;

/* Close an MJPEG connection that has gone this long with no new frame.
 * Kept slightly above camera's 5 s self-recovery window so a brief MIPI
 * reset heals seamlessly without disconnecting the viewer. */
#define CW_STREAM_IDLE_TIMEOUT_US  (8 * 1000000)

#define MJPEG_BOUNDARY  "chaoswatcher_frame"
#define MJPEG_PART_HDR  "\r\n--" MJPEG_BOUNDARY "\r\n" \
                        "Content-Type: image/jpeg\r\nContent-Length: %u\r\n\r\n"

/* Monotonic generation counter + active fd for the single-threaded :81 MJPEG
 * server. POST /api/stream/stop on :80 bumps s_stream_gen and triggers an
 * immediate socket close on :81 so stopping/restarting video from the browser
 * NEVER waits on a zombie socket or falls into a reconnect loop. */
static volatile uint32_t s_stream_gen = 0;
static volatile int      s_active_stream_fd = -1;

#define MAX_WS_CLIENTS 8
typedef struct { int fd; bool mic; } ws_client_t;
static ws_client_t s_ws_clients[MAX_WS_CLIENTS];
static SemaphoreHandle_t s_ws_mutex = NULL;

static const char *SRC_NAMES[CW_SRC_COUNT] = {
    "camera", "mic", "adc", "thermal", "timing", "rng_p4", "rf_wifi", "rf_bt"
};

static void set_cors(httpd_req_t *req)
{
    httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
}

/* ── Hex helper for entropy previews ──────────────── */
static void to_hex(const uint8_t *in, size_t n, char *out, size_t out_sz)
{
    static const char H[] = "0123456789abcdef";
    size_t k = 0;
    for (size_t i = 0; i < n && k + 2 < out_sz; i++) {
        out[k++] = H[in[i] >> 4];
        out[k++] = H[in[i] & 0xF];
    }
    out[k] = '\0';
}

/* ════════════════════════════════════════════════════
 *  JSON builders
 * ════════════════════════════════════════════════════ */
static const char *reset_reason_str(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_POWERON:   return "POWERON";
    case ESP_RST_EXT:       return "EXT";
    case ESP_RST_SW:        return "SW";
    case ESP_RST_PANIC:     return "PANIC";
    case ESP_RST_INT_WDT:   return "INT_WDT";
    case ESP_RST_TASK_WDT:  return "TASK_WDT";
    case ESP_RST_WDT:       return "WDT";
    case ESP_RST_DEEPSLEEP: return "DEEPSLEEP";
    case ESP_RST_BROWNOUT:  return "BROWNOUT";
    case ESP_RST_SDIO:      return "SDIO";
    case ESP_RST_USB:       return "USB";
    case ESP_RST_JTAG:      return "JTAG";
    default:                return "OTHER";
    }
}

static char *build_stats_json(void)
{
    cw_stats_t st;
    xSemaphoreTake(g_cw.stats_mutex, portMAX_DELAY);
    st = g_cw.stats;
    xSemaphoreGive(g_cw.stats_mutex);

    cJSON *root = cJSON_CreateObject();
    cJSON *sys = cJSON_AddObjectToObject(root, "system");
    size_t int_free  = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    size_t int_total = heap_caps_get_total_size(MALLOC_CAP_INTERNAL);
    size_t int_min   = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL);
    size_t ps_free   = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    size_t ps_total  = heap_caps_get_total_size(MALLOC_CAP_SPIRAM);
    cJSON_AddNumberToObject(sys, "cpu_pct", st.cpu_usage_pct);
    cJSON_AddNumberToObject(sys, "cpu0_pct", st.cpu0_pct);
    cJSON_AddNumberToObject(sys, "cpu1_pct", st.cpu1_pct);
    cJSON_AddNumberToObject(sys, "int_free", (double)int_free);
    cJSON_AddNumberToObject(sys, "int_total", (double)int_total);
    cJSON_AddNumberToObject(sys, "int_min_free", (double)int_min);
    cJSON_AddNumberToObject(sys, "psram_free", (double)ps_free);
    cJSON_AddNumberToObject(sys, "psram_total", (double)ps_total);
    cJSON_AddNumberToObject(sys, "free_heap", esp_get_free_heap_size());
    cJSON_AddNumberToObject(sys, "free_psram", (double)ps_free);
    cJSON_AddNumberToObject(sys, "chip_temp_c", cw_sensors_chip_temp_c());
    cJSON_AddNumberToObject(sys, "uptime_s", (double)(esp_timer_get_time() / 1000000));
    cJSON_AddStringToObject(sys, "version", CW_VERSION_STRING);
    cJSON_AddStringToObject(sys, "reset_reason", reset_reason_str(esp_reset_reason()));

    cw_cam_diag_t cdiag;
    cw_camera_get_diag(&cdiag);
    cJSON *cam = cJSON_AddObjectToObject(root, "camera");
    cJSON_AddNumberToObject(cam, "fps", cw_camera_get_fps());
    cJSON_AddNumberToObject(cam, "frames_total", cw_camera_get_frame_count());
    cJSON_AddNumberToObject(cam, "width", cw_camera_get_width());
    cJSON_AddNumberToObject(cam, "height", cw_camera_get_height());
    cJSON_AddBoolToObject(cam, "hd_mode", g_cw.cam_hd_mode);
    cJSON_AddStringToObject(cam, "stage", cdiag.stage);
    cJSON_AddStringToObject(cam, "init_err", esp_err_to_name(cdiag.init_err));
    cJSON_AddNumberToObject(cam, "init_attempts", cdiag.init_attempts);
    cJSON_AddNumberToObject(cam, "isr_frames", cdiag.isr_frames);
    cJSON_AddNumberToObject(cam, "restarts", cdiag.restarts);
    cJSON_AddNumberToObject(cam, "consec_timeouts", cdiag.consec_timeouts);
    cJSON_AddBoolToObject(cam, "sensor_i2c_ok", cdiag.sensor_i2c_ok);

    int i2c_n = 0; bool has_0c = false, has_18 = false, has_36 = false;
    cw_i2c_get_diag(&i2c_n, &has_0c, &has_18, &has_36);
    cJSON *i2c = cJSON_AddObjectToObject(root, "i2c");
    cJSON_AddNumberToObject(i2c, "devices", i2c_n);
    cJSON_AddBoolToObject(i2c, "has_0c", has_0c);
    cJSON_AddBoolToObject(i2c, "has_18", has_18);
    cJSON_AddBoolToObject(i2c, "has_36", has_36);

    cJSON *mic = cJSON_AddObjectToObject(root, "mic");
    cJSON_AddNumberToObject(mic, "rms_db", cw_mic_get_rms_db());
    cJSON_AddNumberToObject(mic, "peak_db", cw_mic_get_peak_db());
    cJSON_AddNumberToObject(mic, "listeners", cw_mic_listeners());
    cJSON_AddNumberToObject(mic, "tap_skipped_samples", cw_mic_tap_skipped());

    cJSON *ill = cJSON_AddObjectToObject(root, "illum");
    cJSON_AddNumberToObject(ill, "hz", cw_illum_get_hz());
    cJSON_AddNumberToObject(ill, "sent", cw_illum_sent());
    cJSON_AddNumberToObject(ill, "failed", cw_illum_failed());

    cJSON *mot = cJSON_AddObjectToObject(root, "motion");
    cJSON_AddNumberToObject(mot, "events_total", cw_motion_get_event_count());
    cJSON_AddBoolToObject(mot, "enabled", cw_motion_is_enabled());

    cw_serial_cfg_t scfg;
    cw_serial_stats_t sst;
    cw_serial_get_cfg(&scfg);
    cw_serial_get_stats(&sst);
    cJSON *ser = cJSON_AddObjectToObject(root, "serial");
    cJSON_AddBoolToObject(ser, "enabled", scfg.enabled);
    cJSON_AddNumberToObject(ser, "baud", scfg.baud);
    cJSON_AddBoolToObject(ser, "split", scfg.split);
    cJSON_AddBoolToObject(ser, "logs", scfg.logs);
    cJSON_AddBoolToObject(ser, "driver_ok", sst.driver_ok);
    cJSON_AddNumberToObject(ser, "chvs_frames", (double)sst.chvs_frames);
    cJSON_AddNumberToObject(ser, "log_frames", (double)sst.log_frames);
    cJSON_AddNumberToObject(ser, "raw_frames", (double)sst.raw_frames);
    cJSON_AddNumberToObject(ser, "dropped", (double)sst.dropped);
    cJSON_AddNumberToObject(ser, "log_dropped", (double)sst.log_dropped);
    cJSON_AddNumberToObject(ser, "to_tcp_fallback", (double)sst.to_tcp_fallback);
    cJSON_AddNumberToObject(ser, "bytes", (double)sst.bytes);
    cJSON *med = cJSON_AddObjectToObject(ser, "media");
    cJSON_AddNumberToObject(med, "requests", sst.media_reqs);
    cJSON_AddNumberToObject(med, "link_requests", sst.media_link_reqs);
    cJSON_AddNumberToObject(med, "api_requests", sst.api_reqs);
    cJSON_AddNumberToObject(med, "done", sst.media_done);
    cJSON_AddNumberToObject(med, "errors", sst.media_errors);
    cJSON_AddNumberToObject(med, "bytes", (double)sst.media_bytes);
    cJSON_AddNumberToObject(med, "rx_crc_bad", sst.rx_crc_bad);
    cJSON_AddBoolToObject(med, "busy", sst.media_busy);
    cJSON *dmp = cJSON_AddObjectToObject(ser, "dump");
    cJSON_AddBoolToObject(dmp, "active", sst.dump_active);
    cJSON_AddStringToObject(dmp, "source",
        (sst.dump_src >= 0 && sst.dump_src < CW_SRC_COUNT) ? SRC_NAMES[sst.dump_src] : "");
    cJSON_AddNumberToObject(dmp, "id", sst.dump_id);
    cJSON_AddNumberToObject(dmp, "done", sst.dump_done);
    cJSON_AddNumberToObject(dmp, "total", sst.dump_total);
    cJSON_AddNumberToObject(dmp, "restart_rows", sst.dump_rows);
    cJSON_AddNumberToObject(dmp, "restart_cols", sst.dump_cols);

    cJSON *net = cJSON_AddObjectToObject(root, "wifi");
    cJSON_AddNumberToObject(net, "rssi", st.wifi_rssi);
    cJSON_AddStringToObject(net, "ip", st.ip_addr);
    cJSON_AddBoolToObject(net, "connected", st.wifi_connected);

    char *s = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return s;
}

static char *build_entropy_json(void)
{
    cw_entropy_stats_t e;
    cw_entropy_snapshot_t snap;
    xSemaphoreTake(g_cw.entropy_mutex, portMAX_DELAY);
    e = g_cw.entropy;
    snap = g_cw.entropy_snap;
    xSemaphoreGive(g_cw.entropy_mutex);

    cJSON *root = cJSON_CreateObject();
    /* ── MEASURED: raw pool. Point estimate is the cross-node
     * comparable figure; the lower bound is what credit uses. ── */
    cJSON_AddNumberToObject(root, "pool_shannon", e.pool_shannon);
    cJSON_AddNumberToObject(root, "pool_min_entropy", e.pool_min_entropy);
    cJSON_AddNumberToObject(root, "pool_min_entropy_lb", e.pool_min_entropy_lb);
    cJSON_AddNumberToObject(root, "pool_chi_square", e.pool_chi_square);
    cJSON_AddNumberToObject(root, "pool_bytes", e.pool_bytes);

    /* ── MEASURED: conditioned output. Telemetry that catches a broken
     * conditioner. NOT an entropy claim — a histogram of hash output
     * measures its own sampling noise. ── */
    cJSON_AddNumberToObject(root, "cond_shannon", e.cond_shannon);
    cJSON_AddNumberToObject(root, "cond_min_entropy", e.cond_min_entropy);

    /* ── DERIVED: the actual output entropy claim, SP 800-90B
     * 3.1.5.1.2 vetted conditioning function. This is what goes on the
     * wire as minH. ── */
    cJSON_AddNumberToObject(root, "cond_entropy_bits", e.cond_entropy_bits);
    cJSON_AddNumberToObject(root, "cond_entropy_per_byte", e.cond_entropy_per_byte);
    cJSON_AddBoolToObject(root, "full_entropy", e.full_entropy);
    cJSON_AddStringToObject(root, "minH_basis", "sp800-90b-3.1.5.1.2");
    cJSON_AddStringToObject(root, "estimator", "mcv-90b-6.3.1");
    cJSON_AddNumberToObject(root, "ci", 0.99);

    cJSON_AddNumberToObject(root, "credited_bits", e.credited_bits);
    cJSON_AddNumberToObject(root, "min_credit_bits", CONFIG_CW_ENTROPY_MIN_CREDIT_BITS);
    cJSON_AddNumberToObject(root, "h_claim",
                            (double)CONFIG_CW_ENTROPY_H_CLAIM_X100 / 100.0);
    cJSON_AddNumberToObject(root, "score_window", CW_SCORE_RING);
    cJSON_AddNumberToObject(root, "cond_window", CW_COND_WINDOW);
    cJSON_AddNumberToObject(root, "cond_chi_square", e.cond_chi_square);
    cJSON_AddBoolToObject(root, "chiSq_sufficient",
                          e.cond_chi_square > 0.0f);
    cJSON_AddNumberToObject(root, "sha3_bits", (int)e.sha3_bits);
    cJSON_AddNumberToObject(root, "raw_blocks", (double)e.raw_blocks);
    cJSON_AddNumberToObject(root, "cond_blocks", (double)e.cond_blocks);
    cJSON_AddNumberToObject(root, "gated_blocks", (double)e.gated_blocks);
    cJSON_AddStringToObject(root, "last_gate_reason",
                            e.last_gate_reason ? e.last_gate_reason : "");
    /* NIST SP 800-22 on the conditioned block, with p-values so the
     * dashboard can show WHY a test passed or failed rather than a bare
     * boolean. Convention: pass if p >= 0.01. */
    cJSON_AddBoolToObject(root, "monobit_ok", e.monobit_ok);
    cJSON_AddBoolToObject(root, "runs_ok", e.runs_ok);
    cJSON_AddNumberToObject(root, "monobit_p", e.monobit_p);
    cJSON_AddNumberToObject(root, "runs_p", e.runs_p);
    cJSON_AddNumberToObject(root, "alpha", 0.01);

    /* CHVS delivery telemetry */
    cJSON_AddNumberToObject(root, "frames_queued",  (double)e.frames_queued);
    cJSON_AddNumberToObject(root, "frames_sent",    (double)e.frames_sent);
    cJSON_AddNumberToObject(root, "frames_dropped", (double)e.frames_dropped);
    cJSON_AddNumberToObject(root, "frames_expired", (double)e.frames_expired);
    cJSON_AddNumberToObject(root, "queue_depth",    e.queue_depth);
    cJSON_AddNumberToObject(root, "push_ok", (double)e.push_ok);
    cJSON_AddNumberToObject(root, "push_fail", (double)e.push_fail);
    cJSON_AddNumberToObject(root, "last_push_status", e.last_push_status);

    /* per-source table */
    cJSON *srcs = cJSON_AddArrayToObject(root, "sources");
    for (int i = 0; i < CW_SRC_COUNT; i++) {
        cJSON *s = cJSON_CreateObject();
        cJSON_AddStringToObject(s, "name", SRC_NAMES[i]);
        cJSON_AddBoolToObject(s, "enabled", e.src[i].enabled);
        cJSON_AddBoolToObject(s, "credited", e.src[i].credited);
        cJSON_AddBoolToObject(s, "health_ok", e.src[i].health_ok);
        /* warm == the source has been scored over a full window. Until
         * then shannon/min_entropy are 0 and it earns no credit. */
        cJSON_AddBoolToObject(s, "warm", e.src[i].warm);
        cJSON_AddNumberToObject(s, "shannon", e.src[i].shannon);
        /* min_entropy is the MCV POINT estimate — the figure that is
         * comparable with other nodes. min_entropy_lb is the 99% lower
         * bound and is the only one credited. */
        cJSON_AddNumberToObject(s, "min_entropy", e.src[i].min_entropy);
        cJSON_AddNumberToObject(s, "min_entropy_lb", e.src[i].min_entropy_lb);
        /* Credit cap: this source is credited at most min(lb, cap). Its
         * health tests run at health_h. Both tunable via /api/credit_cap. */
        cJSON_AddNumberToObject(s, "cap", cw_entropy_get_cap((cw_entropy_src_t)i));
        cJSON_AddNumberToObject(s, "cap_default", cw_entropy_cap_default((cw_entropy_src_t)i));
        cJSON_AddNumberToObject(s, "health_h", cw_entropy_health_h((cw_entropy_src_t)i));
        cJSON_AddNumberToObject(s, "chi_square", e.src[i].chi_square);
        cJSON_AddNumberToObject(s, "bytes_in", (double)e.src[i].bytes_in);
        cJSON_AddNumberToObject(s, "bytes_pooled", (double)e.src[i].bytes_pooled);
        cJSON_AddNumberToObject(s, "bytes_dropped", (double)e.src[i].bytes_dropped);
        cJSON_AddNumberToObject(s, "rct_cutoff", e.src[i].health.rct_cutoff);
        cJSON_AddNumberToObject(s, "apt_cutoff", e.src[i].health.apt_cutoff);
        cJSON_AddNumberToObject(s, "rct_fails", e.src[i].health.rct_fails);
        cJSON_AddNumberToObject(s, "apt_fails", e.src[i].health.apt_fails);
        cJSON_AddItemToArray(srcs, s);
    }

    /* conditioned + raw previews as hex */
    char hexbuf[CW_RAW_PREVIEW * 2 + 1];
    to_hex(snap.cond, snap.cond_len, hexbuf, sizeof(hexbuf));
    cJSON_AddStringToObject(root, "cond_hex", hexbuf);
    to_hex(snap.raw_preview, CW_RAW_PREVIEW, hexbuf, sizeof(hexbuf));
    cJSON_AddStringToObject(root, "raw_hex", hexbuf);
    cJSON_AddNumberToObject(root, "seq", snap.seq);

    char *str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return str;
}

static char *build_rf_json(void)
{
    cw_rf_obs_t rf;
    xSemaphoreTake(g_cw.rf_mutex, portMAX_DELAY);
    rf = g_cw.rf;
    xSemaphoreGive(g_cw.rf_mutex);

    cJSON *root = cJSON_CreateObject();
    cJSON_AddBoolToObject(root, "valid", rf.valid);
    cJSON_AddNumberToObject(root, "ap_count", rf.ap_count);
    cJSON_AddNumberToObject(root, "bt_count", rf.bt_count);
    cJSON_AddNumberToObject(root, "bt_pkts_s", rf.bt_pkts_s);
    cJSON_AddNumberToObject(root, "wifi_move", rf.wifi_move);
    cJSON_AddNumberToObject(root, "bt_move", rf.bt_move);
    cJSON_AddNumberToObject(root, "rf_motion_pct", rf.rf_motion_pct);
    cJSON_AddNumberToObject(root, "rssi_min", rf.rssi_min);
    cJSON_AddNumberToObject(root, "rssi_max", rf.rssi_max);
    cJSON_AddNumberToObject(root, "rssi_mean", rf.rssi_mean);
    cJSON_AddNumberToObject(root, "busiest_channel", rf.busiest_channel);
    cJSON *hist = cJSON_AddArrayToObject(root, "rssi_hist");
    for (int i = 0; i < CW_RF_MAX_RSSI_BINS; i++)
        cJSON_AddItemToArray(hist, cJSON_CreateNumber(rf.rssi_hist[i]));

    char *str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return str;
}

static char *build_config_json(void)
{
    cw_runtime_cfg_t c;
    xSemaphoreTake(g_cw.cfg_mutex, portMAX_DELAY);
    c = g_cw.cfg;
    xSemaphoreGive(g_cw.cfg_mutex);

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "sink_host", c.sink_host);
    cJSON_AddNumberToObject(root, "sink_port", c.sink_port);
    cJSON_AddStringToObject(root, "vial_id", c.vial_id);
    cJSON_AddStringToObject(root, "forward_url", c.forward_url);
    cJSON_AddBoolToObject(root, "push_enabled", c.push_enabled);
    cJSON_AddNumberToObject(root, "push_interval_ms", c.push_interval_ms);
    cJSON_AddNumberToObject(root, "frame_ttl_ms", c.frame_ttl_ms);
    cJSON_AddStringToObject(root, "wire_fmt",
                            (c.wire_fmt == CW_WIRE_RAW_HTTP) ? "raw_http" : "chvs_tcp");
    cJSON_AddNumberToObject(root, "sha3_bits", (int)c.sha3_bits);
    cJSON_AddBoolToObject(root, "entropy_enabled", c.entropy_enabled);

    char *str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return str;
}

/* ════════════════════════════════════════════════════
 *  GET handlers
 * ════════════════════════════════════════════════════ */
static esp_err_t root_handler(httpd_req_t *req)
{
    size_t len = index_html_end - index_html_start;
    httpd_resp_set_type(req, "text/html");
    httpd_resp_set_hdr(req, "Cache-Control", "no-cache");
    return httpd_resp_send(req, (const char *)index_html_start, len);
}

#define JSON_GET(name, builder)                                   \
static esp_err_t name(httpd_req_t *req) {                         \
    char *j = builder();                                          \
    if (!j) { httpd_resp_send_500(req); return ESP_FAIL; }        \
    httpd_resp_set_type(req, "application/json");                 \
    set_cors(req);                                                \
    esp_err_t r = httpd_resp_sendstr(req, j);                     \
    free(j);                                                      \
    return r;                                                     \
}
JSON_GET(stats_handler,   build_stats_json)
JSON_GET(entropy_handler, build_entropy_json)
JSON_GET(rf_handler,      build_rf_json)
JSON_GET(config_get_handler, build_config_json)

/* ── POST /api/config — update + persist ──────────── */
static esp_err_t config_post_handler(httpd_req_t *req)
{
    char buf[512];
    int total = req->content_len;
    if (total <= 0 || total >= (int)sizeof(buf)) {
        httpd_resp_set_status(req, "400 Bad Request");
        set_cors(req);
        return httpd_resp_sendstr(req, "{\"error\":\"bad length\"}");
    }
    int got = 0;
    while (got < total) {
        int r = httpd_req_recv(req, buf + got, total - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (r <= 0) { httpd_resp_send_500(req); return ESP_FAIL; }
        got += r;
    }
    buf[got] = '\0';

    cJSON *j = cJSON_Parse(buf);
    if (!j) {
        httpd_resp_set_status(req, "400 Bad Request");
        set_cors(req);
        return httpd_resp_sendstr(req, "{\"error\":\"bad json\"}");
    }

    xSemaphoreTake(g_cw.cfg_mutex, portMAX_DELAY);
    cJSON *it;
    if ((it = cJSON_GetObjectItem(j, "forward_url")) && cJSON_IsString(it))
        strlcpy(g_cw.cfg.forward_url, it->valuestring, sizeof(g_cw.cfg.forward_url));
    if ((it = cJSON_GetObjectItem(j, "push_enabled")) && cJSON_IsBool(it))
        g_cw.cfg.push_enabled = cJSON_IsTrue(it);
    /* 0 is valid and is the default: stream frames as produced. */
    if ((it = cJSON_GetObjectItem(j, "push_interval_ms")) && cJSON_IsNumber(it) && it->valueint >= 0)
        g_cw.cfg.push_interval_ms = (uint32_t)it->valueint;
    if ((it = cJSON_GetObjectItem(j, "sha3_bits")) && cJSON_IsNumber(it))
        g_cw.cfg.sha3_bits = (it->valueint == 512) ? CW_SHA3_512 : CW_SHA3_256;
    if ((it = cJSON_GetObjectItem(j, "entropy_enabled")) && cJSON_IsBool(it))
        g_cw.cfg.entropy_enabled = cJSON_IsTrue(it);
    /* Kagura mesh ingest target. The port is this node's identity on
     * Kagura, so changing it moves the node to a different client_N slot. */
    if ((it = cJSON_GetObjectItem(j, "sink_host")) && cJSON_IsString(it) && it->valuestring[0])
        strlcpy(g_cw.cfg.sink_host, it->valuestring, sizeof(g_cw.cfg.sink_host));
    if ((it = cJSON_GetObjectItem(j, "sink_port")) && cJSON_IsNumber(it) &&
        it->valueint > 0 && it->valueint <= 65535)
        g_cw.cfg.sink_port = (uint16_t)it->valueint;
    if ((it = cJSON_GetObjectItem(j, "vial_id")) && cJSON_IsString(it) && it->valuestring[0])
        strlcpy(g_cw.cfg.vial_id, it->valuestring, sizeof(g_cw.cfg.vial_id));
    if ((it = cJSON_GetObjectItem(j, "frame_ttl_ms")) && cJSON_IsNumber(it) && it->valueint >= 1000)
        g_cw.cfg.frame_ttl_ms = (uint32_t)it->valueint;
    /* "chvs_tcp" (default) or "raw_http" for a sink not yet updated. */
    if ((it = cJSON_GetObjectItem(j, "wire_fmt")) && cJSON_IsString(it))
        g_cw.cfg.wire_fmt = (strncmp(it->valuestring, "raw", 3) == 0)
                          ? CW_WIRE_RAW_HTTP : CW_WIRE_CHVS_TCP;
    xSemaphoreGive(g_cw.cfg_mutex);
    cJSON_Delete(j);

    cw_cfg_save();   /* persist to NVS */

    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    char *out = build_config_json();
    esp_err_t r = httpd_resp_sendstr(req, out ? out : "{}");
    free(out);
    return r;
}

/* ── POST /api/motion ─────────────────────────────── */
static esp_err_t motion_handler(httpd_req_t *req)
{
    char buf[128];
    int got = httpd_req_recv(req, buf, sizeof(buf) - 1);
    if (got <= 0) { httpd_resp_send_500(req); return ESP_FAIL; }
    buf[got] = '\0';
    cJSON *j = cJSON_Parse(buf);
    if (j) {
        cJSON *en = cJSON_GetObjectItem(j, "enabled");
        if (en && cJSON_IsBool(en)) cw_motion_enable(cJSON_IsTrue(en));
        cJSON *th = cJSON_GetObjectItem(j, "threshold");
        cJSON *mp = cJSON_GetObjectItem(j, "min_pct");
        if (th && mp && cJSON_IsNumber(th) && cJSON_IsNumber(mp))
            cw_motion_set_params((uint8_t)th->valueint, (uint8_t)mp->valueint);
        cJSON_Delete(j);
    }
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    return httpd_resp_sendstr(req, "{\"status\":\"ok\"}");
}

/* ── POST /api/quality ────────────────────────────── */
static esp_err_t quality_handler(httpd_req_t *req)
{
    char buf[64];
    int got = httpd_req_recv(req, buf, sizeof(buf) - 1);
    if (got > 0) {
        buf[got] = '\0';
        cJSON *j = cJSON_Parse(buf);
        if (j) {
            cJSON *hd = cJSON_GetObjectItem(j, "hd");
            if (hd && cJSON_IsBool(hd)) cw_camera_set_hd(cJSON_IsTrue(hd));
            cJSON_Delete(j);
        }
    }
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    return httpd_resp_sendstr(req, "{\"status\":\"ok\"}");
}

/* ── GET/POST /api/camera — orientation + image controls ──
 * POST takes any subset of the fields; omitted ones keep their value.
 * {"reset":true} restores the defaults (180 degree turn, neutral colour).
 * Bad JSON or an out-of-range value is a 400 and changes nothing. */
static char *build_camera_json(void)
{
    cw_cam_ctrl_t c;
    cw_camera_get_ctrl(&c);
    cJSON *root = cJSON_CreateObject();
    cJSON_AddBoolToObject(root, "vflip", c.vflip);
    cJSON_AddBoolToObject(root, "hmirror", c.hmirror);
    cJSON_AddNumberToObject(root, "ae_target", c.ae_target);
    cJSON_AddNumberToObject(root, "contrast", c.contrast);
    cJSON_AddNumberToObject(root, "saturation", c.saturation);
    cJSON_AddNumberToObject(root, "brightness", c.brightness);
    cJSON_AddNumberToObject(root, "hue", c.hue);
    cJSON_AddNumberToObject(root, "bayer", c.bayer);
    cJSON_AddStringToObject(root, "bayer_active", cw_camera_bayer_name());
    cJSON_AddBoolToObject(root, "hd_mode", g_cw.cam_hd_mode);
    cJSON_AddNumberToObject(root, "flicker", c.flicker);
    cJSON_AddNumberToObject(root, "max_gain", c.max_gain);
    cJSON_AddNumberToObject(root, "max_exposure_bands", c.max_exp_bands);
    cw_cam_sensor_t d;
    cw_camera_sensor_diag(&d);
    if (d.ok) {
        /* live sensor readout: exposure in lines and ms, gain in x */
        cJSON *sn = cJSON_AddObjectToObject(root, "sensor");
        double lines = d.exposure_lines_x16 / 16.0;
        cJSON_AddNumberToObject(sn, "exposure_lines", lines);
        if (d.line_rate) cJSON_AddNumberToObject(sn, "exposure_ms", lines * 1000.0 / d.line_rate);
        cJSON_AddNumberToObject(sn, "gain", d.gain_x16 / 16.0);
        cJSON_AddNumberToObject(sn, "gain_ceiling", d.gain_ceiling_x16 / 16.0);
        cJSON_AddNumberToObject(sn, "max_exp60_lines", d.max_exp60);
        cJSON_AddNumberToObject(sn, "max_exp50_lines", d.max_exp50);
        if (d.line_rate) cJSON_AddNumberToObject(sn, "max_exposure_ms", d.max_exp60 * 1000.0 / d.line_rate);
        cJSON_AddBoolToObject(sn, "aec_auto", (d.aec_manual & 0x03) == 0);
        cJSON_AddBoolToObject(sn, "banding_on", (d.aec_ctrl & 0x20) != 0);
        cJSON_AddNumberToObject(sn, "band50", d.band50);
        cJSON_AddNumberToObject(sn, "band60", d.band60);
        cJSON_AddNumberToObject(sn, "max_bands50", d.max50);
        cJSON_AddNumberToObject(sn, "max_bands60", d.max60);
        cJSON_AddBoolToObject(sn, "band_manual", (d.band_man & 0x80) != 0);
        cJSON_AddNumberToObject(sn, "band_hz", (d.band_sel & 0x04) ? 50 : 60);
        cJSON_AddNumberToObject(sn, "hts", d.hts);
        cJSON_AddNumberToObject(sn, "vts", d.vts);
        cJSON_AddNumberToObject(sn, "line_rate", d.line_rate);
        cJSON_AddBoolToObject(sn, "line_rate_measured", d.line_rate_measured);
        cJSON_AddBoolToObject(sn, "fw_ae", d.fw_ae);
        cJSON_AddNumberToObject(sn, "ae_luma", d.ae_luma);
        cJSON_AddNumberToObject(sn, "ae_target", d.ae_target);
        cJSON_AddNumberToObject(sn, "ae_periods", d.ae_periods);
        cJSON_AddBoolToObject(sn, "ae_settled", d.ae_settled);
    }
    cJSON *rg = cJSON_AddObjectToObject(root, "ranges");
    struct { const char *k; int lo, hi, def; } R[] = {
        { "ae_target",  2,    235, CW_CAM_AE_DEFAULT },
        { "contrast",   0,    255, CW_CAM_COLOR_UNITY },
        { "saturation", 0,    255, CW_CAM_COLOR_UNITY },
        { "brightness", -128, 127, 0 },
        { "hue",        0,    359, 0 },
        { "bayer",      -1,   3,   -1 },
        { "max_gain",   0,    63,  0 },
        { "max_exposure_bands", 0, 12, CW_CAM_MAX_EXP_DEFAULT },
    };
    for (size_t i = 0; i < sizeof(R) / sizeof(R[0]); i++) {
        cJSON *o = cJSON_AddObjectToObject(rg, R[i].k);
        cJSON_AddNumberToObject(o, "min", R[i].lo);
        cJSON_AddNumberToObject(o, "max", R[i].hi);
        cJSON_AddNumberToObject(o, "default", R[i].def);
    }
    char *str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return str;
}
JSON_GET(camera_get_handler, build_camera_json)

static esp_err_t camera_bad(httpd_req_t *req, const char *why)
{
    char out[96];
    snprintf(out, sizeof(out), "{\"error\":\"%s\"}", why);
    httpd_resp_set_status(req, "400 Bad Request");
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    return httpd_resp_sendstr(req, out);
}

/* Integer field in [lo, hi]. Returns false (and leaves *dst) if present
 * but invalid; absent is fine. */
static bool cam_int(cJSON *j, const char *k, int lo, int hi, int *dst, bool *bad)
{
    cJSON *it = cJSON_GetObjectItem(j, k);
    if (!it) return false;
    if (!cJSON_IsNumber(it) || it->valuedouble != (double)it->valueint ||
        it->valueint < lo || it->valueint > hi) { *bad = true; return false; }
    *dst = it->valueint;
    return true;
}

static esp_err_t camera_post_handler(httpd_req_t *req)
{
    char buf[384];
    int total = req->content_len;
    if (total <= 0 || total >= (int)sizeof(buf)) return camera_bad(req, "bad length");
    int got = 0;
    while (got < total) {
        int r = httpd_req_recv(req, buf + got, total - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (r <= 0) { httpd_resp_send_500(req); return ESP_FAIL; }
        got += r;
    }
    buf[got] = '\0';
    cJSON *j = cJSON_Parse(buf);
    if (!j || !cJSON_IsObject(j)) { cJSON_Delete(j); return camera_bad(req, "bad json"); }

    cw_cam_ctrl_t c;
    cw_camera_get_ctrl(&c);
    cJSON *it;
    bool bad = false;
    if ((it = cJSON_GetObjectItem(j, "reset")) && cJSON_IsTrue(it))
        cw_camera_ctrl_defaults(&c);
    if ((it = cJSON_GetObjectItem(j, "vflip"))) {
        if (cJSON_IsBool(it)) c.vflip = cJSON_IsTrue(it); else bad = true;
    }
    if ((it = cJSON_GetObjectItem(j, "hmirror"))) {
        if (cJSON_IsBool(it)) c.hmirror = cJSON_IsTrue(it); else bad = true;
    }
    int v;
    if (cam_int(j, "ae_target", 2, 235, &v, &bad))     c.ae_target  = (uint8_t)v;
    if (cam_int(j, "contrast", 0, 255, &v, &bad))      c.contrast   = (uint8_t)v;
    if (cam_int(j, "saturation", 0, 255, &v, &bad))    c.saturation = (uint8_t)v;
    if (cam_int(j, "brightness", -128, 127, &v, &bad)) c.brightness = (int8_t)v;
    if (cam_int(j, "hue", 0, 359, &v, &bad))           c.hue        = (uint16_t)v;
    if (cam_int(j, "bayer", -1, 3, &v, &bad))          c.bayer      = (int8_t)v;
    if (cam_int(j, "flicker", 0, 60, &v, &bad)) {
        if (v == 0 || v == 50 || v == 60) c.flicker = (uint8_t)v; else bad = true;
    }
    if (cam_int(j, "max_gain", 0, 63, &v, &bad))       c.max_gain   = (uint8_t)v;
    if (cam_int(j, "max_exposure_bands", 0, 12, &v, &bad)) c.max_exp_bands = (uint8_t)v;
    cJSON_Delete(j);
    if (bad) return camera_bad(req, "value out of range");

    esp_err_t err = cw_camera_set_ctrl(&c);
    if (err == ESP_ERR_INVALID_ARG) return camera_bad(req, "value out of range");
    /* err from NVS still applied live; report it rather than hide it */
    char *out = build_camera_json();
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    if (err != ESP_OK) httpd_resp_set_hdr(req, "X-CW-Save", "failed");
    esp_err_t r = httpd_resp_sendstr(req, out ? out : "{}");
    free(out);
    return r;
}

/* ── GET/POST /api/serial, POST /api/rawdump ── */
static char *build_serial_json(void)
{
    cw_serial_cfg_t c;
    cw_serial_get_cfg(&c);
    cJSON *root = cJSON_CreateObject();
    cJSON_AddBoolToObject(root, "enabled", c.enabled);
    cJSON_AddNumberToObject(root, "baud", c.baud);
    cJSON_AddBoolToObject(root, "split", c.split);
    cJSON_AddBoolToObject(root, "logs", c.logs);
    cJSON *b = cJSON_AddArrayToObject(root, "bauds");
    static const int B[] = { 115200, 230400, 460800, 921600, 1000000, 1500000, 2000000, 3000000 };
    for (size_t i = 0; i < sizeof(B) / sizeof(B[0]); i++) cJSON_AddItemToArray(b, cJSON_CreateNumber(B[i]));
    char *str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return str;
}
JSON_GET(serial_get_handler, build_serial_json)

static int read_body(httpd_req_t *req, char *buf, size_t cap)
{
    int total = req->content_len;
    if (total <= 0 || total >= (int)cap) return -1;
    int got = 0;
    while (got < total) {
        int r = httpd_req_recv(req, buf + got, total - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (r <= 0) return -1;
        got += r;
    }
    buf[got] = '\0';
    return got;
}

static esp_err_t serial_post_handler(httpd_req_t *req)
{
    char buf[256];
    if (read_body(req, buf, sizeof buf) < 0) return camera_bad(req, "bad length");
    cJSON *j = cJSON_Parse(buf);
    if (!j || !cJSON_IsObject(j)) { cJSON_Delete(j); return camera_bad(req, "bad json"); }
    cw_serial_cfg_t c;
    cw_serial_get_cfg(&c);
    bool bad = false;
    cJSON *it;
    if ((it = cJSON_GetObjectItem(j, "enabled"))) { if (cJSON_IsBool(it)) c.enabled = cJSON_IsTrue(it); else bad = true; }
    if ((it = cJSON_GetObjectItem(j, "split")))   { if (cJSON_IsBool(it)) c.split = cJSON_IsTrue(it); else bad = true; }
    if ((it = cJSON_GetObjectItem(j, "logs")))    { if (cJSON_IsBool(it)) c.logs = cJSON_IsTrue(it); else bad = true; }
    if ((it = cJSON_GetObjectItem(j, "baud"))) {
        if (cJSON_IsNumber(it) && cw_serial_baud_ok((uint32_t)it->valuedouble)) c.baud = (uint32_t)it->valuedouble;
        else bad = true;
    }
    cJSON_Delete(j);
    if (bad) return camera_bad(req, "value out of range");
    esp_err_t err = cw_serial_set_cfg(&c);
    if (err == ESP_ERR_INVALID_ARG) return camera_bad(req, "value out of range");
    char *out = build_serial_json();
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    if (err != ESP_OK) httpd_resp_set_status(req, "500 Internal Server Error");
    esp_err_t r = httpd_resp_sendstr(req, out ? out : "{}");
    free(out);
    return r;
}

static int src_by_name(const char *name)
{
    for (int i = 0; i < CW_SRC_COUNT; i++)
        if (strcmp(name, SRC_NAMES[i]) == 0) return i;
    return -1;
}

/* POST /api/credit_cap {"source":"adc","cap":2.4}  (cap 0..8 b/B, saved in NVS)
 * {"source":"adc","default":true} puts the built-in default back. */
static esp_err_t credit_cap_post_handler(httpd_req_t *req)
{
    char buf[128];
    if (read_body(req, buf, sizeof buf) < 0) return camera_bad(req, "bad length");
    cJSON *j = cJSON_Parse(buf);
    if (!j || !cJSON_IsObject(j)) { cJSON_Delete(j); return camera_bad(req, "bad json"); }
    cJSON *src = cJSON_GetObjectItem(j, "source");
    cJSON *cap = cJSON_GetObjectItem(j, "cap");
    cJSON *def = cJSON_GetObjectItem(j, "default");
    int id = (src && cJSON_IsString(src)) ? src_by_name(src->valuestring) : -1;
    double h = -1;
    if (id >= 0 && def && cJSON_IsTrue(def)) h = cw_entropy_cap_default((cw_entropy_src_t)id);
    else if (cap && cJSON_IsNumber(cap)) h = cap->valuedouble;
    cJSON_Delete(j);
    if (id < 0) return camera_bad(req, "unknown source");
    if (h < 0 || h > 8) return camera_bad(req, "cap must be 0..8");
    esp_err_t err = cw_entropy_set_cap((cw_entropy_src_t)id, (float)h);
    if (err != ESP_OK) { httpd_resp_send_500(req); return ESP_FAIL; }
    char out[128];
    snprintf(out, sizeof out, "{\"source\":\"%s\",\"cap\":%.2f,\"health_h\":%.2f}",
             SRC_NAMES[id], (double)cw_entropy_get_cap((cw_entropy_src_t)id),
             (double)cw_entropy_health_h((cw_entropy_src_t)id));
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    return httpd_resp_sendstr(req, out);
}

/* POST /api/restarttest {"source":"mic","rows":1000,"cols":1000}
 * SP 800-90B restart test over the serial route (see cw_serial.h). */
static esp_err_t restarttest_post_handler(httpd_req_t *req)
{
    char buf[128];
    if (read_body(req, buf, sizeof buf) < 0) return camera_bad(req, "bad length");
    cJSON *j = cJSON_Parse(buf);
    if (!j || !cJSON_IsObject(j)) { cJSON_Delete(j); return camera_bad(req, "bad json"); }
    cJSON *src  = cJSON_GetObjectItem(j, "source");
    cJSON *rows = cJSON_GetObjectItem(j, "rows");
    cJSON *cols = cJSON_GetObjectItem(j, "cols");
    int id = (src && cJSON_IsString(src)) ? src_by_name(src->valuestring) : -1;
    double r = (rows && cJSON_IsNumber(rows)) ? rows->valuedouble : 1000;
    double c = (cols && cJSON_IsNumber(cols)) ? cols->valuedouble : 1000;
    cJSON_Delete(j);
    if (id < 0) return camera_bad(req, "unknown source");
    if (r < 1 || r > CW_RESTART_MAX_ROWS || c < 1 || c > CW_RAWDUMP_CHUNK)
        return camera_bad(req, "rows must be 1..1000, cols 1..1024");
    esp_err_t err = cw_serial_restarttest_start((cw_entropy_src_t)id, (uint32_t)r, (uint32_t)c);
    if (err == ESP_ERR_NOT_SUPPORTED) return camera_bad(req, "source cannot be restarted");
    if (err == ESP_ERR_INVALID_STATE)
        return camera_bad(req, "serial route off, source unavailable, or a dump is running");
    if (err != ESP_OK) { httpd_resp_send_500(req); return ESP_FAIL; }
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    return httpd_resp_sendstr(req, "{\"status\":\"started\"}");
}

static esp_err_t rawdump_post_handler(httpd_req_t *req)
{
    char buf[128];
    if (read_body(req, buf, sizeof buf) < 0) return camera_bad(req, "bad length");
    cJSON *j = cJSON_Parse(buf);
    if (!j || !cJSON_IsObject(j)) { cJSON_Delete(j); return camera_bad(req, "bad json"); }
    cJSON *src = cJSON_GetObjectItem(j, "source");
    cJSON *n   = cJSON_GetObjectItem(j, "samples");
    int id = -1;
    if (src && cJSON_IsString(src))
        for (int i = 0; i < CW_SRC_COUNT; i++)
            if (strcmp(src->valuestring, SRC_NAMES[i]) == 0) id = i;
    double samples = (n && cJSON_IsNumber(n)) ? n->valuedouble : 0;
    cJSON_Delete(j);
    if (id < 0) return camera_bad(req, "unknown source");
    if (samples < 1 || samples > CW_RAWDUMP_MAX) return camera_bad(req, "samples must be 1..1000000");
    esp_err_t err = cw_serial_rawdump_start((cw_entropy_src_t)id, (uint32_t)samples);
    if (err == ESP_ERR_INVALID_STATE)
        return camera_bad(req, "serial route off, source unavailable, or a dump is running");
    if (err != ESP_OK) { httpd_resp_send_500(req); return ESP_FAIL; }
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    return httpd_resp_sendstr(req, "{\"status\":\"started\"}");
}

/* ── POST /api/stream/stop — abort active :81 MJPEG client immediately ── */
static esp_err_t stream_stop_handler(httpd_req_t *req)
{
    s_stream_gen++;
    int fd = s_active_stream_fd;
    if (fd >= 0 && s_stream_server) {
        httpd_sess_trigger_close(s_stream_server, fd);
    }
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    return httpd_resp_sendstr(req, "{\"status\":\"ok\"}");
}

/* ── GET /stream — MJPEG ──────────────────────────── */
#define HTTP_JPEG_HDR_PAD  128
static uint8_t *s_http_jpeg_buf = NULL;
static size_t   s_http_jpeg_cap = 0;

/* Copy the active JPEG frame out under frame_mutex into a PSRAM staging buffer
 * (with HTTP_JPEG_HDR_PAD bytes reserved ahead of the payload so stream_handler
 * can prepend the multipart boundary header and send the whole frame in ONE
 * chunk/TCP write). We NEVER hold frame_mutex across blocking TCP writes. */
static size_t copy_active_frame(uint32_t *io_seq, bool require_new)
{
    xSemaphoreTake(g_cw.frame_mutex, portMAX_DELAY);
    cw_frame_t *frame = &g_cw.frame_buf[g_cw.frame_active];
    if (frame->len == 0 || (require_new && frame->seq == *io_seq)) {
        xSemaphoreGive(g_cw.frame_mutex);
        return 0;
    }
    size_t jlen = frame->len;
    size_t need = jlen + HTTP_JPEG_HDR_PAD;
    if (need > s_http_jpeg_cap) {
        uint8_t *nb = heap_caps_malloc(need, MALLOC_CAP_SPIRAM);
        if (!nb) {
            xSemaphoreGive(g_cw.frame_mutex);
            return 0;
        }
        if (s_http_jpeg_buf) heap_caps_free(s_http_jpeg_buf);
        s_http_jpeg_buf = nb;
        s_http_jpeg_cap = need;
    }
    memcpy(s_http_jpeg_buf + HTTP_JPEG_HDR_PAD, frame->data, jlen);
    if (io_seq) *io_seq = frame->seq;
    xSemaphoreGive(g_cw.frame_mutex);
    return jlen;
}

static esp_err_t stream_handler(httpd_req_t *req)
{
    httpd_resp_set_type(req, "multipart/x-mixed-replace;boundary=" MJPEG_BOUNDARY);
    set_cors(req);
    httpd_resp_set_hdr(req, "Cache-Control", "no-cache, no-store");

    char part_hdr[HTTP_JPEG_HDR_PAD];
    uint32_t last_seq = UINT32_MAX;
    uint32_t my_gen = s_stream_gen;
    int fd = httpd_req_to_sockfd(req);
    int nodelay = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    struct timeval tv = { .tv_sec = 4, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    s_active_stream_fd = fd;
    g_cw.stats.stream_active = true;

    /* Give up if the camera never delivers. Without this the loop spins
     * forever on a dead sensor, holding the socket and this server's
     * task indefinitely. */
    int64_t last_frame_us = esp_timer_get_time();

    while (s_stream_gen == my_gen) {
        size_t jlen = copy_active_frame(&last_seq, true);
        if (jlen == 0) {
            if ((esp_timer_get_time() - last_frame_us) > CW_STREAM_IDLE_TIMEOUT_US) {
                ESP_LOGW(TAG, "stream: no camera frame for %d s — closing",
                         (int)(CW_STREAM_IDLE_TIMEOUT_US / 1000000));
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        if (s_stream_gen != my_gen) break;
        last_frame_us = esp_timer_get_time();
        int hlen = snprintf(part_hdr, sizeof(part_hdr), MJPEG_PART_HDR, (unsigned)jlen);
        if (hlen <= 0 || hlen > HTTP_JPEG_HDR_PAD) break;
        uint8_t *start = s_http_jpeg_buf + HTTP_JPEG_HDR_PAD - hlen;
        memcpy(start, part_hdr, (size_t)hlen);
        esp_err_t ret = httpd_resp_send_chunk(req, (const char *)start, (size_t)hlen + jlen);
        if (ret != ESP_OK) break;
    }
    if (s_active_stream_fd == fd) {
        s_active_stream_fd = -1;
        g_cw.stats.stream_active = false;
    }
    return ESP_OK;
}

/* ── GET /capture — served on :80 so live :81 MJPEG never starves it ── */
static uint8_t *s_cap_jpeg_buf = NULL;
static size_t   s_cap_jpeg_cap = 0;

static esp_err_t capture_handler_api(httpd_req_t *req)
{
    xSemaphoreTake(g_cw.frame_mutex, portMAX_DELAY);
    cw_frame_t *frame = &g_cw.frame_buf[g_cw.frame_active];
    size_t jlen = frame->len;
    if (jlen == 0) {
        xSemaphoreGive(g_cw.frame_mutex);
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "no frame");
        return ESP_FAIL;
    }
    if (jlen > s_cap_jpeg_cap) {
        uint8_t *nb = heap_caps_malloc(jlen, MALLOC_CAP_SPIRAM);
        if (!nb) {
            xSemaphoreGive(g_cw.frame_mutex);
            httpd_resp_send_500(req);
            return ESP_FAIL;
        }
        if (s_cap_jpeg_buf) heap_caps_free(s_cap_jpeg_buf);
        s_cap_jpeg_buf = nb;
        s_cap_jpeg_cap = jlen;
    }
    memcpy(s_cap_jpeg_buf, frame->data, jlen);
    xSemaphoreGive(g_cw.frame_mutex);

    httpd_resp_set_type(req, "image/jpeg");
    set_cors(req);
    httpd_resp_set_hdr(req, "Cache-Control", "no-cache, no-store");
    return httpd_resp_send(req, (const char *)s_cap_jpeg_buf, jlen);
}

/* ── GET :81/capture (backwards-compat alias when :81 is idle) ── */
static esp_err_t capture_handler(httpd_req_t *req)
{
    size_t jlen = copy_active_frame(NULL, false);
    if (jlen == 0) {
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "no frame");
        return ESP_FAIL;
    }
    httpd_resp_set_type(req, "image/jpeg");
    set_cors(req);
    return httpd_resp_send(req, (const char *)(s_http_jpeg_buf + HTTP_JPEG_HDR_PAD), jlen);
}

/* ── WS /ws/mic ───────────────────────────────────── */
static void ws_count_mic_locked(void)   /* call with s_ws_mutex held */
{
    int n = 0;
    for (int i = 0; i < MAX_WS_CLIENTS; i++)
        if (s_ws_clients[i].fd && s_ws_clients[i].mic) n++;
    cw_mic_set_listeners(n);
}

static void ws_close_fn(httpd_handle_t hd, int sockfd)
{
    (void)hd;
    if (s_ws_mutex) {
        xSemaphoreTake(s_ws_mutex, portMAX_DELAY);
        for (int i = 0; i < MAX_WS_CLIENTS; i++) {
            if (s_ws_clients[i].fd == sockfd) {
                s_ws_clients[i].fd = 0;
                s_ws_clients[i].mic = false;
            }
        }
        ws_count_mic_locked();
        xSemaphoreGive(s_ws_mutex);
    }
    close(sockfd);
}

static esp_err_t ws_mic_handler(httpd_req_t *req)
{
    if (req->method == HTTP_GET) {
        int fd = httpd_req_to_sockfd(req);
        if (s_ws_mutex && fd >= 0) {
            xSemaphoreTake(s_ws_mutex, portMAX_DELAY);
            int free_slot = -1;
            bool exists = false;
            for (int i = 0; i < MAX_WS_CLIENTS; i++) {
                if (s_ws_clients[i].fd == fd) {
                    s_ws_clients[i].mic = true;
                    exists = true;
                    break;
                }
                if (s_ws_clients[i].fd == 0 && free_slot < 0) free_slot = i;
            }
            if (!exists && free_slot >= 0) {
                s_ws_clients[free_slot].fd = fd;
                s_ws_clients[free_slot].mic = true;
            }
            ws_count_mic_locked();
            xSemaphoreGive(s_ws_mutex);
        }
        return ESP_OK;
    }
    httpd_ws_frame_t pkt; memset(&pkt, 0, sizeof(pkt));
    pkt.type = HTTPD_WS_TYPE_TEXT;
    return httpd_ws_recv_frame(req, &pkt, 0);
}

/* ── CORS preflight ───────────────────────────────── */
static esp_err_t cors_handler(httpd_req_t *req)
{
    set_cors(req);
    httpd_resp_set_hdr(req, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    httpd_resp_set_hdr(req, "Access-Control-Allow-Headers", "Content-Type");
    httpd_resp_set_status(req, "204 No Content");
    return httpd_resp_send(req, NULL, 0);
}

/* ── Mic audio push task (PCM over WS) ─────────────
 *
 * This used to copy g_cw.audio_buf every 33 ms. That buffer is a SNAPSHOT
 * the capture task overwrites every I2S read - 16000/512 = 31.25 times a
 * second - so a 30.3 Hz poll of it is two free-running clocks sampling a
 * mutable variable. Blocks were duplicated and dropped roughly once a
 * second, with no sequence information to detect it. Combined with the
 * browser starting every chunk at "now", the result was overlapping and
 * gapped audio: comb filtering for the metallic timbre, dropouts for the
 * low warble. The pitch was never wrong; the continuity was.
 *
 * cw_mic_stream_read() drains the 1-second ring in cw_mic.c through an
 * absolute cursor instead, so every sample goes out exactly once in order
 * and the send rate self-clocks to what capture actually produced. */
static void mic_push_task(void *arg)
{
    /* 1024 samples = 64 ms at 16 kHz, comfortably more than the ~40 ms
     * each wake should find waiting. Static: 2 KB does not belong on a
     * 4 KB task stack. */
    static int16_t snd[1024];
    uint64_t cursor = 0;

    while (1) {
        vTaskDelay(pdMS_TO_TICKS(40));
        if (!s_ws_mutex || !s_server) continue;

        size_t n = cw_mic_stream_read(snd, sizeof(snd) / sizeof(snd[0]), &cursor);
        if (n == 0) continue;

        httpd_ws_frame_t pkt = {0};
        pkt.type = HTTPD_WS_TYPE_BINARY;
        pkt.payload = (uint8_t *)snd;
        pkt.len = n * sizeof(int16_t);

        xSemaphoreTake(s_ws_mutex, portMAX_DELAY);
        for (int i = 0; i < MAX_WS_CLIENTS; i++) {
            int fd = s_ws_clients[i].fd;
            if (fd && s_ws_clients[i].mic) {
                if (httpd_ws_get_fd_info(s_server, fd) != HTTPD_WS_CLIENT_WEBSOCKET) {
                    s_ws_clients[i].fd = 0;
                    s_ws_clients[i].mic = false;
                    continue;
                }
                esp_err_t werr = httpd_ws_send_frame_async(s_server, fd, &pkt);
                if (werr != ESP_OK) {
                    ESP_LOGW(TAG, "mic WS client fd=%d dropped: %s",
                             fd, esp_err_to_name(werr));
                    s_ws_clients[i].fd = 0;
                    s_ws_clients[i].mic = false;
                }
            }
        }
        ws_count_mic_locked();
        xSemaphoreGive(s_ws_mutex);
    }
}

/* ── PQC link (see components/cwlink/include/cwlink.h) ──────────────
 * GET  /api/link                       status (+ board_pk with ?pk=1)
 * POST /api/link/pair   {"tessa_pk":hex[,"sig":hex]}
 * POST /api/link/unpair {"sig":hex}
 * POST /api/link/config {"plain_fallback":bool[,"sig":hex]}
 * Once paired, the first three changes need "sig" from the paired Tessa
 * key over the current admin_nonce (shown in GET /api/link). */
#define LINK_BODY_MAX 16384

static int unhex(const char *h, uint8_t *out, size_t want)
{
    if (!h || strlen(h) != 2 * want) return -1;
    for (size_t i = 0; i < want; i++) {
        int v = 0;
        for (int k = 0; k < 2; k++) {
            char c = h[2 * i + k];
            int d = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                  : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
            if (d < 0) return -1;
            v = v * 16 + d;
        }
        out[i] = (uint8_t)v;
    }
    return 0;
}

static esp_err_t link_send_status(httpd_req_t *req, bool with_pk)
{
    size_t cap = 1024 + (with_pk ? 2 * CW_MLDSA_PK + 32 : 0);
    char *out = malloc(cap);
    if (!out) { httpd_resp_send_500(req); return ESP_FAIL; }
    size_t n = cw_link_status_json(out, cap, with_pk);
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    esp_err_t r = n ? httpd_resp_send(req, out, (ssize_t)n) : (httpd_resp_send_500(req), ESP_FAIL);
    free(out);
    return r;
}

/* POST /api/illum {"hz":20}  CSI illuminator rate, 0 (off) .. 50, saved in NVS */
static esp_err_t illum_post_handler(httpd_req_t *req)
{
    char buf[64];
    if (read_body(req, buf, sizeof buf) < 0) return camera_bad(req, "bad length");
    cJSON *j = cJSON_Parse(buf);
    cJSON *hz = j ? cJSON_GetObjectItem(j, "hz") : NULL;
    int v = (hz && cJSON_IsNumber(hz)) ? hz->valueint : -1;
    cJSON_Delete(j);
    if (cw_illum_set_hz(v, true) != ESP_OK) return camera_bad(req, "hz must be 0..50");
    char out[64];
    snprintf(out, sizeof out, "{\"hz\":%d}", cw_illum_get_hz());
    httpd_resp_set_type(req, "application/json");
    set_cors(req);
    return httpd_resp_sendstr(req, out);
}

static esp_err_t link_get_handler(httpd_req_t *req)
{
    char q[32] = "", v[4] = "";
    bool pk = httpd_req_get_url_query_str(req, q, sizeof q) == ESP_OK &&
              httpd_query_key_value(q, "pk", v, sizeof v) == ESP_OK && v[0] == '1';
    return link_send_status(req, pk);
}

static esp_err_t link_err(httpd_req_t *req, esp_err_t err)
{
    if (err == ESP_ERR_INVALID_STATE) {
        httpd_resp_set_status(req, "403 Forbidden");
        httpd_resp_set_type(req, "application/json");
        set_cors(req);
        return httpd_resp_sendstr(req, "{\"error\":\"paired: needs a valid sig from the paired Tessa key "
                                        "over the current admin_nonce\"}");
    }
    if (err == ESP_ERR_NOT_FINISHED) return camera_bad(req, "board identity not made yet (entropy pool warming)");
    if (err == ESP_ERR_INVALID_SIZE) return camera_bad(req, "bad key size");
    httpd_resp_send_500(req);
    return ESP_FAIL;
}

/* Parse the body; *sig is heap (or NULL) and owned by the caller. */
static cJSON *link_body(httpd_req_t *req, uint8_t **sig, const char **why)
{
    *sig = NULL;
    char *buf = malloc(LINK_BODY_MAX);
    if (!buf) { *why = "no memory"; return NULL; }
    if (read_body(req, buf, LINK_BODY_MAX) < 0) { free(buf); *why = "bad length"; return NULL; }
    cJSON *j = cJSON_Parse(buf);
    free(buf);
    if (!j || !cJSON_IsObject(j)) { cJSON_Delete(j); *why = "bad json"; return NULL; }
    cJSON *sg = cJSON_GetObjectItem(j, "sig");
    if (sg && cJSON_IsString(sg)) {
        *sig = malloc(CW_MLDSA_SIG);
        if (!*sig || unhex(sg->valuestring, *sig, CW_MLDSA_SIG) != 0) {
            free(*sig); *sig = NULL; cJSON_Delete(j); *why = "bad sig hex"; return NULL;
        }
    }
    return j;
}

static esp_err_t link_pair_handler(httpd_req_t *req)
{
    uint8_t *sig; const char *why = "";
    cJSON *j = link_body(req, &sig, &why);
    if (!j) return camera_bad(req, why);
    cJSON *pk = cJSON_GetObjectItem(j, "tessa_pk");
    uint8_t *tpk = malloc(CW_MLDSA_PK);
    esp_err_t err = ESP_ERR_INVALID_SIZE;
    if (tpk && pk && cJSON_IsString(pk) && unhex(pk->valuestring, tpk, CW_MLDSA_PK) == 0)
        err = cw_link_pair(tpk, CW_MLDSA_PK, sig, sig ? CW_MLDSA_SIG : 0);
    cJSON_Delete(j);
    free(tpk);
    free(sig);
    if (err != ESP_OK) return link_err(req, err);
    return link_send_status(req, true);
}

static esp_err_t link_unpair_handler(httpd_req_t *req)
{
    uint8_t *sig; const char *why = "";
    cJSON *j = link_body(req, &sig, &why);
    if (!j) return camera_bad(req, why);
    cJSON_Delete(j);
    esp_err_t err = cw_link_unpair(sig, sig ? CW_MLDSA_SIG : 0);
    free(sig);
    if (err != ESP_OK) return link_err(req, err);
    return link_send_status(req, false);
}

static esp_err_t link_config_handler(httpd_req_t *req)
{
    uint8_t *sig; const char *why = "";
    cJSON *j = link_body(req, &sig, &why);
    if (!j) return camera_bad(req, why);
    cJSON *fb = cJSON_GetObjectItem(j, "plain_fallback");
    if (!fb || !cJSON_IsBool(fb)) { cJSON_Delete(j); free(sig); return camera_bad(req, "plain_fallback must be bool"); }
    bool on = cJSON_IsTrue(fb);
    cJSON_Delete(j);
    esp_err_t err = cw_link_set_plain_fallback(on, sig, sig ? CW_MLDSA_SIG : 0);
    free(sig);
    if (err != ESP_OK) return link_err(req, err);
    return link_send_status(req, false);
}

/* ── Init ─────────────────────────────────────────── */
esp_err_t cw_web_init(void)
{
    s_ws_mutex = xSemaphoreCreateMutex();
    memset(s_ws_clients, 0, sizeof(s_ws_clients));

    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_uri_handlers = 44;
    cfg.lru_purge_enable = true;
    /* HTTPD_DEFAULT_CONFIG gives 7 sockets. The dashboard polls /api/stats
     * and /api/entropy on a timer, so connections churn constantly, and
     * with lru_purge_enable the server evicts the LEAST RECENTLY USED
     * socket when it runs short.
     *
     * The mic WebSocket is send-only - the browser never writes to it - so
     * from the server's point of view it is the most idle socket on the
     * list and becomes the eviction victim within seconds. That is why
     * Listen played briefly and then went silent: nothing wrong with the
     * audio, the socket was being reclaimed out from under it.
     *
     * LWIP_MAX_SOCKETS is 16, so there is room to give httpd more headroom
     * than the polling loop can consume. */
    /* Keep total sockets across :80, :81, mDNS and CHVS safely inside
     * CONFIG_LWIP_MAX_SOCKETS (16). */
    cfg.max_open_sockets = 7;
    cfg.stack_size = 8192;
    cfg.recv_wait_timeout = 5;
    cfg.send_wait_timeout = 5;
    cfg.close_fn = ws_close_fn;

    esp_err_t ret = httpd_start(&s_server, &cfg);
    if (ret != ESP_OK) { ESP_LOGE(TAG, "httpd_start: %s", esp_err_to_name(ret)); return ret; }

    httpd_uri_t uris[] = {
        { .uri = "/",                .method = HTTP_GET,     .handler = root_handler },
        { .uri = "/capture",         .method = HTTP_GET,     .handler = capture_handler_api },
        { .uri = "/api/stats",       .method = HTTP_GET,     .handler = stats_handler },
        { .uri = "/api/entropy",     .method = HTTP_GET,     .handler = entropy_handler },
        { .uri = "/api/rf",          .method = HTTP_GET,     .handler = rf_handler },
        { .uri = "/api/config",      .method = HTTP_GET,     .handler = config_get_handler },
        { .uri = "/api/config",      .method = HTTP_POST,    .handler = config_post_handler },
        { .uri = "/api/motion",      .method = HTTP_POST,    .handler = motion_handler },
        { .uri = "/api/quality",     .method = HTTP_POST,    .handler = quality_handler },
        { .uri = "/api/stream/stop", .method = HTTP_POST,    .handler = stream_stop_handler },
        { .uri = "/api/config",      .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/motion",      .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/quality",     .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/stream/stop", .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/camera",      .method = HTTP_GET,     .handler = camera_get_handler },
        { .uri = "/api/camera",      .method = HTTP_POST,    .handler = camera_post_handler },
        { .uri = "/api/camera",      .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/serial",      .method = HTTP_GET,     .handler = serial_get_handler },
        { .uri = "/api/serial",      .method = HTTP_POST,    .handler = serial_post_handler },
        { .uri = "/api/serial",      .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/rawdump",     .method = HTTP_POST,    .handler = rawdump_post_handler },
        { .uri = "/api/rawdump",     .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/credit_cap",  .method = HTTP_POST,    .handler = credit_cap_post_handler },
        { .uri = "/api/credit_cap",  .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/restarttest", .method = HTTP_POST,    .handler = restarttest_post_handler },
        { .uri = "/api/restarttest", .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/illum",       .method = HTTP_POST,    .handler = illum_post_handler },
        { .uri = "/api/link",        .method = HTTP_GET,     .handler = link_get_handler },
        { .uri = "/api/link/pair",   .method = HTTP_POST,    .handler = link_pair_handler },
        { .uri = "/api/link/pair",   .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/link/unpair", .method = HTTP_POST,    .handler = link_unpair_handler },
        { .uri = "/api/link/unpair", .method = HTTP_OPTIONS, .handler = cors_handler },
        { .uri = "/api/link/config", .method = HTTP_POST,    .handler = link_config_handler },
        { .uri = "/api/link/config", .method = HTTP_OPTIONS, .handler = cors_handler },
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++)
        httpd_register_uri_handler(s_server, &uris[i]);

    httpd_uri_t ws_mic = {
        .uri = "/ws/mic", .method = HTTP_GET, .handler = ws_mic_handler, .is_websocket = true
    };
    httpd_register_uri_handler(s_server, &ws_mic);

    /* ── Stream server, separate instance and task ── */
    httpd_config_t scfg = HTTPD_DEFAULT_CONFIG();
    scfg.server_port       = CW_STREAM_PORT;
    scfg.ctrl_port         = cfg.ctrl_port + 1;   /* must not collide */
    scfg.max_uri_handlers  = 4;
    scfg.max_open_sockets  = 3;
    scfg.lru_purge_enable  = true;
    scfg.stack_size        = 8192;
    scfg.recv_wait_timeout = 2;
    scfg.send_wait_timeout = 2;
    if (httpd_start(&s_stream_server, &scfg) == ESP_OK) {
        httpd_uri_t su[] = {
            { .uri = "/stream",  .method = HTTP_GET, .handler = stream_handler },
            { .uri = "/capture", .method = HTTP_GET, .handler = capture_handler },
        };
        for (size_t i = 0; i < sizeof(su) / sizeof(su[0]); i++)
            httpd_register_uri_handler(s_stream_server, &su[i]);
        ESP_LOGI(TAG, "Stream server up on :%d (/stream, /capture)", CW_STREAM_PORT);
    } else {
        ESP_LOGE(TAG, "stream server failed to start on :%d — video disabled, "
                      "APIs unaffected", CW_STREAM_PORT);
    }

    xTaskCreate(mic_push_task, "cw_micpush", 4096, NULL, 4, NULL);

    ESP_LOGI(TAG, "Web server up on :80 (lean dashboard + APIs, CORS open for tailnet)");
    return ESP_OK;
}
