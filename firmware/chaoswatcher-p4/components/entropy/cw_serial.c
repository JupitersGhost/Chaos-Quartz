/*
 * ChaosWatcher — USB serial route (see cw_serial.h for the wire format)
 *
 * UART0 is also the ESP-IDF console, and the CH343 on this board bridges
 * it to USB. When the route is enabled we:
 *   1. install the UART driver on UART0 with a TX ring buffer, and point
 *      the console VFS at the driver, so every write (ours and any stray
 *      printf) goes through the driver one call at a time. A record is
 *      always written in ONE uart_write_bytes() call, so nothing can land
 *      in the middle of it;
 *   2. hook ESP_LOG so each log line becomes a CHLG record instead of
 *      raw text;
 *   3. raise the baud rate.
 * ROM output (esp_rom_printf, panic handler) still goes straight to the
 * FIFO and can cut into a record. The reader's CRC catches that and it
 * resyncs on the next SYNC.
 *
 * The one thing read back is CHRQ (media requests), see cw_serial.h.
 *
 * Nothing here ever blocks the entropy task: before a write we check the
 * ring buffer has room for the whole record, and drop + count it if not.
 */

#include "cw_serial.h"
#include "cw_chvs.h"
#include "cw_sources.h"
#include "driver/uart.h"
#include "driver/uart_vfs.h"
#include "nvs.h"
#include "esp_timer.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "freertos/queue.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "sdkconfig.h"
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>

static const char *TAG = "cw_ser";

#define SER_UART        UART_NUM_0
#define SER_BOOT_BAUD   115200u
#define SER_TX_BUF      16384
#define SER_RX_BUF      256
#define SER_NVS_NS      "cwser"
#define SER_LOG_MAX     240                 /* text bytes per CHLG record */
#define SER_REC_MAX     2048                /* biggest record we build    */
#define RAW_META_MAX    224

static cw_serial_cfg_t   s_cfg = { .enabled = false, .logs = true, .split = true,
                                   .baud = CW_SER_BAUD_DEFAULT };
static cw_serial_stats_t s_st;
static portMUX_TYPE      s_st_lock = portMUX_INITIALIZER_UNLOCKED;
static SemaphoreHandle_t s_tx_mutex = NULL;   /* guards s_rec              */
static SemaphoreHandle_t s_cfg_mutex = NULL;
static uint8_t           s_rec[SER_REC_MAX];
static volatile bool     s_live = false;      /* route actually running    */
static vprintf_like_t    s_orig_vprintf = NULL;
static bool              s_hooked = false;

static const char *SRC_NAMES[CW_SRC_COUNT] = {
    "camera", "mic", "adc", "thermal", "timing", "rng_p4", "rf_wifi", "rf_bt"
};

/* ── CRC-32 (IEEE 802.3, reflected 0xEDB88320) — same as zlib.crc32 ── */
static uint32_t s_crc_tab[256];
static void crc_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        s_crc_tab[i] = c;
    }
}
static uint32_t crc32_ieee(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    while (n--) c = s_crc_tab[(c ^ *p++) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

static inline void be16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = (uint8_t)v; }
static inline void be32(uint8_t *p, uint32_t v)
{ p[0] = v >> 24; p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static inline void be64(uint8_t *p, uint64_t v)
{ for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i)); }

#define ST_ADD(field, n) do { portENTER_CRITICAL(&s_st_lock); s_st.field += (n); \
                              portEXIT_CRITICAL(&s_st_lock); } while (0)

/* Wrap the frame already sitting at s_rec+4 (len bytes) with SYNC + CRC and
 * write it in one call. Caller holds s_tx_mutex. Returns false if the TX
 * ring has no room for the whole record (nothing is written then). */
static bool emit_locked(size_t frame_len)
{
    size_t rec = 4 + frame_len + 4;
    if (rec > SER_REC_MAX) return false;
    size_t room = 0;
    if (uart_get_tx_buffer_free_size(SER_UART, &room) != ESP_OK || room < rec)
        return false;
    s_rec[0] = CW_SER_SYNC0; s_rec[1] = CW_SER_SYNC1;
    s_rec[2] = CW_SER_SYNC2; s_rec[3] = CW_SER_SYNC3;
    be32(s_rec + 4 + frame_len, crc32_ieee(s_rec + 4, frame_len));
    int w = uart_write_bytes(SER_UART, s_rec, rec);
    if (w != (int)rec) return false;
    ST_ADD(bytes, rec);
    return true;
}

/* ── ESP_LOG hook ── */
static int ser_vprintf(const char *fmt, va_list ap)
{
    if (!s_live) {
        return s_orig_vprintf ? s_orig_vprintf(fmt, ap) : vprintf(fmt, ap);
    }
    if (!s_cfg.logs) { ST_ADD(log_dropped, 1); return 0; }
    /* Never wait: a log line from inside the UART driver, or from a task
     * that already holds the buffer, is dropped rather than deadlocking. */
    if (!s_tx_mutex || xSemaphoreTake(s_tx_mutex, 0) != pdTRUE) {
        ST_ADD(log_dropped, 1);
        return 0;
    }
    int n = vsnprintf((char *)s_rec + 4 + 6, SER_LOG_MAX + 1, fmt, ap);
    if (n < 0) n = 0;
    if (n > SER_LOG_MAX) n = SER_LOG_MAX;
    memcpy(s_rec + 4, "CHLG", 4);
    be16(s_rec + 8, (uint16_t)n);
    bool ok = emit_locked(6 + (size_t)n);
    xSemaphoreGive(s_tx_mutex);
    if (ok) ST_ADD(log_frames, 1); else ST_ADD(log_dropped, 1);
    return n;
}

/* ── Media over the cable: CHRQ in, CHMD out ──
 *
 * Tessa asks for a photo or N seconds of mic audio with a CHRQ record and
 * gets CHMD chunks back on the same cable, so camera frames and mic audio
 * for Discord never cross the LAN in plaintext. The worker is the only
 * slow writer besides the lab dump: it waits for TX room and leaves 4 KiB
 * of headroom so CHVS and log records keep flowing. */
typedef struct { uint32_t id; uint8_t kind; uint8_t secs; uint8_t route; } media_req_t;
static QueueHandle_t s_media_q = NULL;
static volatile bool s_media_busy = false;
static bool          s_rx_started = false;

static void media_set_busy(bool b)
{
    s_media_busy = b;
    portENTER_CRITICAL(&s_st_lock); s_st.media_busy = b; portEXIT_CRITICAL(&s_st_lock);
}

static bool emit_chmd_serial(uint32_t id, uint8_t kind, uint8_t flags, uint16_t seq,
                             const uint8_t *data, size_t len)
{
    if (len > CW_MEDIA_CHUNK) return false;
    size_t flen = 14 + len;
    size_t rec  = 4 + flen + 4;
    for (int tries = 0; tries < 2000 && s_live; tries++) {
        size_t room = 0;
        uart_get_tx_buffer_free_size(SER_UART, &room);
        if (room >= rec + 4096 &&
            xSemaphoreTake(s_tx_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
            uint8_t *f = s_rec + 4;
            memcpy(f, "CHMD", 4);
            be32(f + 4, id);
            f[8] = kind;
            f[9] = flags;
            be16(f + 10, seq);
            be16(f + 12, (uint16_t)len);
            if (len) memcpy(f + 14, data, len);
            bool sent = emit_locked(flen);
            xSemaphoreGive(s_tx_mutex);
            if (sent) { ST_ADD(media_bytes, len); return true; }
        }
        vTaskDelay(pdMS_TO_TICKS(5));
    }
    return false;
}

/* Over the CWL1 link the same CHMD frame goes without SYNC/CRC: AES-GCM
 * already authenticates it. The big buffer is only used by the media task
 * (data chunks); short frames (errors, from any task) use the stack. */
static bool emit_chmd_link(uint32_t id, uint8_t kind, uint8_t flags, uint16_t seq,
                           const uint8_t *data, size_t len)
{
    static uint8_t big[14 + CW_MEDIA_CHUNK];
    uint8_t small[14 + 80];
    if (len > CW_MEDIA_CHUNK) return false;
    uint8_t *f = len <= 80 ? small : big;
    memcpy(f, "CHMD", 4);
    be32(f + 4, id);
    f[8] = kind;
    f[9] = flags;
    be16(f + 10, seq);
    be16(f + 12, (uint16_t)len);
    if (len) memcpy(f + 14, data, len);
    int64_t until = esp_timer_get_time() + 10000000;
    while (cw_chvs_link_live() && esp_timer_get_time() < until) {
        if (cw_chvs_submit_media(f, 14 + len, 50)) { ST_ADD(media_bytes, len); return true; }
        vTaskDelay(pdMS_TO_TICKS(5));
    }
    return false;
}

static bool emit_chmd(uint8_t route, uint32_t id, uint8_t kind, uint8_t flags, uint16_t seq,
                      const uint8_t *data, size_t len)
{
    return route == CW_MEDIA_ROUTE_LINK ? emit_chmd_link(id, kind, flags, seq, data, len)
                                        : emit_chmd_serial(id, kind, flags, seq, data, len);
}

static bool route_up(uint8_t route)
{
    return route == CW_MEDIA_ROUTE_LINK ? cw_chvs_link_live() : s_live;
}

static void media_error(uint8_t route, uint32_t id, uint8_t kind, uint16_t seq, const char *why)
{
    emit_chmd(route, id, kind, CW_MEDIA_LAST | CW_MEDIA_ERR, seq, (const uint8_t *)why, strlen(why));
    ST_ADD(media_errors, 1);
    ESP_LOGW(TAG, "media req %lu (%s): %s", (unsigned long)id,
             route == CW_MEDIA_ROUTE_LINK ? "link" : "usb", why);
}

static uint8_t *s_photo = NULL;
static size_t   s_photo_cap = 0;

static void media_photo(uint32_t id, uint8_t route)
{
    xSemaphoreTake(g_cw.frame_mutex, portMAX_DELAY);
    cw_frame_t *fr = &g_cw.frame_buf[g_cw.frame_active];
    size_t n = fr->len;
    if (n > 0 && n > s_photo_cap) {
        uint8_t *nb = heap_caps_malloc(n, MALLOC_CAP_SPIRAM);
        if (nb) { if (s_photo) heap_caps_free(s_photo); s_photo = nb; s_photo_cap = n; }
    }
    bool ok = n > 0 && n <= s_photo_cap;
    if (ok) memcpy(s_photo, fr->data, n);
    xSemaphoreGive(g_cw.frame_mutex);
    if (!ok) { media_error(route, id, CW_MEDIA_PHOTO, 0, n ? "no memory" : "no frame"); return; }

    uint16_t seq = 0;
    for (size_t off = 0; off < n; seq++) {
        size_t c = n - off < CW_MEDIA_CHUNK ? n - off : CW_MEDIA_CHUNK;
        uint8_t fl = (off + c == n) ? CW_MEDIA_LAST : 0;
        if (!emit_chmd(route, id, CW_MEDIA_PHOTO, fl, seq, s_photo + off, c)) {
            ST_ADD(media_errors, 1);
            ESP_LOGW(TAG, "media req %lu: photo stalled at %u/%u bytes",
                     (unsigned long)id, (unsigned)off, (unsigned)n);
            return;
        }
        off += c;
    }
    ST_ADD(media_done, 1);
    ESP_LOGI(TAG, "media req %lu: photo %u bytes in %u chunks",
             (unsigned long)id, (unsigned)n, (unsigned)seq);
}

static void media_audio(uint32_t id, uint8_t secs, uint8_t route)
{
    static int16_t pcm[CW_MEDIA_CHUNK / 2];
    const uint32_t total = (uint32_t)secs * CONFIG_CW_MIC_SAMPLE_RATE;
    /* hold first, cursor second: see cw_mic_hold() */
    cw_mic_hold(true);
    uint64_t cur = cw_mic_stream_now();
    if (cur == 0) {
        cw_mic_hold(false);
        media_error(route, id, CW_MEDIA_AUDIO, 0, "mic not running");
        return;
    }
    uint32_t sent = 0;
    uint16_t seq = 0;
    int64_t last = esp_timer_get_time();
    const char *why = NULL;
    while (sent < total) {
        if (!route_up(route)) { why = "route went down"; break; }
        size_t want = total - sent;
        if (want > sizeof(pcm) / 2) want = sizeof(pcm) / 2;
        size_t n = cw_mic_stream_read(pcm, want, &cur);
        if (n == 0) {
            if (esp_timer_get_time() - last > 2000000) { why = "mic stalled"; break; }
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }
        last = esp_timer_get_time();
        uint8_t fl = (sent + n == total) ? CW_MEDIA_LAST : 0;
        /* S16LE on the wire: the P4 is little endian, so the samples go as they are */
        if (!emit_chmd(route, id, CW_MEDIA_AUDIO, fl, seq++, (const uint8_t *)pcm, n * 2)) {
            why = "tx stalled"; break;
        }
        sent += n;
    }
    vTaskDelay(pdMS_TO_TICKS(150));   /* let the tap check of the last block pass */
    cw_mic_hold(false);
    if (why) { media_error(route, id, CW_MEDIA_AUDIO, seq, why); return; }
    ST_ADD(media_done, 1);
    ESP_LOGI(TAG, "media req %lu: audio %u s, %lu samples in %u chunks",
             (unsigned long)id, (unsigned)secs, (unsigned long)sent, (unsigned)seq);
}

static void media_task(void *arg)
{
    (void)arg;
    media_req_t r;
    while (1) {
        if (xQueueReceive(s_media_q, &r, portMAX_DELAY) != pdTRUE) continue;
        if (r.kind == CW_MEDIA_PHOTO) media_photo(r.id, r.route);
        else                          media_audio(r.id, r.secs, r.route);
        media_set_busy(false);
    }
}

/* ── Dashboard API over the cable: CHAP in, CHMD (kind 3) out ──
 *
 * Tessa's tailnet dashboard asks for the same /api/... the board's own page
 * uses. The request comes over USB (or sealed over the CWL1 link), is run
 * against the board's own HTTP server on 127.0.0.1, and the reply goes
 * back as CHMD kind CW_MEDIA_API: u16 HTTP status (big endian) + body.
 * Only /api/... is allowed; camera frames and audio keep to the media
 * path, and pairing, lab dumps and restart tests stay on the board page. */
typedef struct {
    uint32_t id; uint8_t method; uint8_t route; uint16_t blen;
    char path[CW_API_PATH_MAX + 1];
    char body[CW_API_BODY_MAX + 1];
} api_req_t;
static QueueHandle_t s_api_q = NULL;
static char         *s_api_resp = NULL;          /* PSRAM, CW_API_RESP_MAX */

static bool api_allowed(uint8_t method, const char *path)
{
    if (strncmp(path, "/api/", 5) != 0) return false;
    for (const char *c = path; *c; c++)
        if ((unsigned char)*c < 0x21 || *c == '\\') return false;   /* no spaces/controls */
    if (strstr(path, "..")) return false;
    static const char *const never[] = { "/api/link/pair", "/api/link/unpair", "/api/link/config",
                                         "/api/rawdump", "/api/restarttest" };
    for (size_t i = 0; i < sizeof never / sizeof never[0]; i++)
        if (strncmp(path, never[i], strlen(never[i])) == 0) return false;
    return method == CW_API_GET || method == CW_API_POST;
}

static void api_reply(uint8_t route, uint32_t id, int status, const char *body, size_t n)
{
    /* first chunk carries the status; the body follows across chunks */
    static uint8_t chunk[CW_MEDIA_CHUNK];
    size_t off = 0; uint16_t seq = 0;
    bool first = true;
    do {
        size_t hdr = first ? 2 : 0;
        size_t c = n - off < CW_MEDIA_CHUNK - hdr ? n - off : CW_MEDIA_CHUNK - hdr;
        if (first) { chunk[0] = (uint8_t)(status >> 8); chunk[1] = (uint8_t)status; }
        if (c) memcpy(chunk + hdr, body + off, c);
        off += c;
        uint8_t fl = off == n ? CW_MEDIA_LAST : 0;
        if (!emit_chmd(route, id, CW_MEDIA_API, fl, seq++, chunk, hdr + c)) return;
        first = false;
    } while (off < n);
}

static void api_task(void *arg)
{
    (void)arg;
    static api_req_t r;
    while (1) {
        if (xQueueReceive(s_api_q, &r, portMAX_DELAY) != pdTRUE) continue;
        if (!route_up(r.route)) continue;
        char url[24 + CW_API_PATH_MAX];
        snprintf(url, sizeof url, "http://127.0.0.1%s", r.path);
        esp_http_client_config_t hc = { .url = url, .timeout_ms = 5000, .disable_auto_redirect = true };
        esp_http_client_handle_t h = esp_http_client_init(&hc);
        if (!h) { media_error(r.route, r.id, CW_MEDIA_API, 0, "no memory"); continue; }
        esp_http_client_set_method(h, r.method == CW_API_POST ? HTTP_METHOD_POST : HTTP_METHOD_GET);
        if (r.method == CW_API_POST) esp_http_client_set_header(h, "Content-Type", "application/json");
        const char *why = NULL;
        int got = 0, status = 0;
        if (esp_http_client_open(h, r.method == CW_API_POST ? r.blen : 0) != ESP_OK) why = "board API unreachable";
        else if (r.method == CW_API_POST && r.blen &&
                 esp_http_client_write(h, r.body, r.blen) != r.blen) why = "write failed";
        else {
            esp_http_client_fetch_headers(h);
            status = esp_http_client_get_status_code(h);
            while (got < CW_API_RESP_MAX) {
                int k = esp_http_client_read(h, s_api_resp + got, CW_API_RESP_MAX - got);
                if (k <= 0) break;
                got += k;
            }
            if (got >= CW_API_RESP_MAX) why = "reply too large";
        }
        esp_http_client_close(h);
        esp_http_client_cleanup(h);
        ST_ADD(api_reqs, 1);
        if (why) { media_error(r.route, r.id, CW_MEDIA_API, 0, why); continue; }
        api_reply(r.route, r.id, status, s_api_resp, (size_t)got);
    }
}

/* rec = "CHAP" | u32 id | u8 method | u8 0 | u16 path_len | u16 body_len | path | body */
esp_err_t cw_serial_api_request(const uint8_t *rec, size_t n, uint8_t route)
{
    if (n < 14 || memcmp(rec, "CHAP", 4) != 0) return ESP_ERR_INVALID_ARG;
    uint32_t id = ((uint32_t)rec[4] << 24) | ((uint32_t)rec[5] << 16) | ((uint32_t)rec[6] << 8) | rec[7];
    uint16_t pl = (uint16_t)((rec[10] << 8) | rec[11]), bl = (uint16_t)((rec[12] << 8) | rec[13]);
    if (!s_api_q || !s_api_resp) { media_error(route, id, CW_MEDIA_API, 0, "API not ready"); return ESP_ERR_INVALID_STATE; }
    if (pl == 0 || pl > CW_API_PATH_MAX || bl > CW_API_BODY_MAX || (size_t)14 + pl + bl != n) {
        media_error(route, id, CW_MEDIA_API, 0, "bad request");
        return ESP_ERR_INVALID_ARG;
    }
    /* the rx task and the link task both call this: one at a time, and
     * the request is copied into the queue, so one static buffer is enough */
    static api_req_t tmp;
    static SemaphoreHandle_t mu = NULL;
    static portMUX_TYPE init_lk = portMUX_INITIALIZER_UNLOCKED;
    portENTER_CRITICAL(&init_lk);
    if (!mu) mu = xSemaphoreCreateMutex();
    portEXIT_CRITICAL(&init_lk);
    if (!mu || xSemaphoreTake(mu, pdMS_TO_TICKS(200)) != pdTRUE) {
        media_error(route, id, CW_MEDIA_API, 0, "busy");
        return ESP_ERR_INVALID_STATE;
    }
    memset(&tmp, 0, sizeof tmp);
    tmp.id = id; tmp.method = rec[8]; tmp.route = route; tmp.blen = bl;
    memcpy(tmp.path, rec + 14, pl);
    memcpy(tmp.body, rec + 14 + pl, bl);
    esp_err_t e = ESP_OK;
    const char *why = NULL;
    if (!api_allowed(tmp.method, tmp.path)) { why = "not allowed over this route"; e = ESP_ERR_NOT_ALLOWED; }
    else if (xQueueSend(s_api_q, &tmp, 0) != pdTRUE) { why = "busy"; e = ESP_ERR_INVALID_STATE; }
    xSemaphoreGive(mu);
    if (why) media_error(route, id, CW_MEDIA_API, 0, why);
    return e;
}

/* Reads host records on UART0: CHRQ (media, fixed length) and CHAP (API,
 * variable length). Anything else is skipped a byte at a time. */
#define RQ_LEN  (4 + 12 + 4)
#define AP_MAX  (4 + 14 + CW_API_PATH_MAX + CW_API_BODY_MAX + 4)
static void rx_task(void *arg)
{
    (void)arg;
    static uint8_t b[AP_MAX * 2];
    size_t have = 0;
    while (1) {
        if (!s_live) { have = 0; vTaskDelay(pdMS_TO_TICKS(500)); continue; }
        int n = uart_read_bytes(SER_UART, b + have, sizeof(b) - have, pdMS_TO_TICKS(100));
        if (n <= 0) continue;
        have += (size_t)n;
        while (have >= RQ_LEN) {
            bool sync = b[0] == CW_SER_SYNC0 && b[1] == CW_SER_SYNC1 &&
                        b[2] == CW_SER_SYNC2 && b[3] == CW_SER_SYNC3;
            if (sync && memcmp(b + 4, "CHAP", 4) == 0) {
                uint16_t pl = (uint16_t)((b[14] << 8) | b[15]), bl = (uint16_t)((b[16] << 8) | b[17]);
                if (pl == 0 || pl > CW_API_PATH_MAX || bl > CW_API_BODY_MAX) { memmove(b, b + 1, --have); continue; }
                size_t flen = 14 + (size_t)pl + bl, tot = 4 + flen + 4;
                if (have < tot) break;
                uint32_t crc = ((uint32_t)b[4 + flen] << 24) | ((uint32_t)b[5 + flen] << 16) |
                               ((uint32_t)b[6 + flen] << 8) | b[7 + flen];
                if (crc32_ieee(b + 4, flen) != crc) { ST_ADD(rx_crc_bad, 1); memmove(b, b + 1, --have); continue; }
                cw_serial_api_request(b + 4, flen, CW_MEDIA_ROUTE_USB);
                have -= tot;
                memmove(b, b + tot, have);
                continue;
            }
            if (!(sync && memcmp(b + 4, "CHRQ", 4) == 0)) {
                memmove(b, b + 1, --have);
                continue;
            }
            const uint8_t *f = b + 4;
            uint32_t crc = ((uint32_t)b[16] << 24) | ((uint32_t)b[17] << 16) |
                           ((uint32_t)b[18] << 8) | b[19];
            if (crc32_ieee(f, 12) != crc) {
                ST_ADD(rx_crc_bad, 1);
                memmove(b, b + 1, --have);
                continue;
            }
            media_req_t r = {
                .id   = ((uint32_t)f[4] << 24) | ((uint32_t)f[5] << 16) |
                        ((uint32_t)f[6] << 8) | f[7],
                .kind = f[8], .secs = f[9],
            };
            have -= RQ_LEN;
            memmove(b, b + RQ_LEN, have);
            cw_serial_media_request(r.id, r.kind, r.secs, CW_MEDIA_ROUTE_USB);
        }
    }
}

esp_err_t cw_serial_media_request(uint32_t id, uint8_t kind, uint8_t secs, uint8_t route)
{
    if (!s_media_q) return ESP_ERR_INVALID_STATE;
    ST_ADD(media_reqs, 1);
    if (route == CW_MEDIA_ROUTE_LINK) ST_ADD(media_link_reqs, 1);
    if (kind != CW_MEDIA_PHOTO && kind != CW_MEDIA_AUDIO) {
        media_error(route, id, kind, 0, "unknown kind");
        return ESP_ERR_INVALID_ARG;
    }
    if (kind == CW_MEDIA_AUDIO && (secs < 1 || secs > CW_MEDIA_MAX_SECONDS)) {
        media_error(route, id, kind, 0, "seconds must be 1..15");
        return ESP_ERR_INVALID_ARG;
    }
    if (s_media_busy) {
        media_error(route, id, kind, 0, "busy");
        return ESP_ERR_INVALID_STATE;
    }
    media_req_t r = { .id = id, .kind = kind, .secs = secs, .route = route };
    media_set_busy(true);
    if (xQueueSend(s_media_q, &r, 0) != pdTRUE) {
        media_set_busy(false);
        media_error(route, id, kind, 0, "busy");
        return ESP_ERR_INVALID_STATE;
    }
    return ESP_OK;
}

static void rx_start_once(void)
{
    if (s_rx_started) return;
    s_media_q = xQueueCreate(1, sizeof(media_req_t));
    if (!s_media_q) { ESP_LOGE(TAG, "media queue: no memory"); return; }
    s_api_q = xQueueCreate(2, sizeof(api_req_t));
    s_api_resp = heap_caps_malloc(CW_API_RESP_MAX, MALLOC_CAP_SPIRAM);
    if (!s_api_q || !s_api_resp ||
        xTaskCreatePinnedToCore(api_task, "cw_api", 6144, NULL, 2, NULL, 0) != pdPASS)
        ESP_LOGE(TAG, "dashboard API over serial: not started");
    if (xTaskCreatePinnedToCore(media_task, "cw_media", 4096, NULL, 2, NULL, 0) != pdPASS ||
        xTaskCreatePinnedToCore(rx_task, "cw_ser_rx", 3072, NULL, 3, NULL, 0) != pdPASS) {
        ESP_LOGE(TAG, "media tasks: create failed");
        return;
    }
    s_rx_started = true;
}

/* ── Start / stop the route ── */
static esp_err_t route_start(uint32_t baud)
{
    if (!uart_is_driver_installed(SER_UART)) {
        esp_err_t r = uart_driver_install(SER_UART, SER_RX_BUF, SER_TX_BUF, 0, NULL, 0);
        if (r != ESP_OK) {
            ESP_LOGE(TAG, "UART0 driver install failed: %s", esp_err_to_name(r));
            return r;
        }
        uart_vfs_dev_use_driver(SER_UART);
    }
    s_st.driver_ok = true;
    if (!s_hooked) {
        s_orig_vprintf = esp_log_set_vprintf(ser_vprintf);
        s_hooked = true;
    }
    ESP_LOGI(TAG, "serial route ON: switching UART0 to %lu baud (CHVS/CHLG/CHRW records)",
             (unsigned long)baud);
    uart_wait_tx_done(SER_UART, pdMS_TO_TICKS(200));
    uart_set_baudrate(SER_UART, baud);
    uart_flush_input(SER_UART);           /* drop anything typed at 115200 */
    s_live = true;
    rx_start_once();
    return ESP_OK;
}

static void route_stop(void)
{
    if (!s_live) return;
    s_live = false;                       /* hook now falls through to text */
    uart_wait_tx_done(SER_UART, pdMS_TO_TICKS(500));
    uart_set_baudrate(SER_UART, SER_BOOT_BAUD);
    ESP_LOGI(TAG, "serial route OFF: UART0 back to %u baud plain-text console",
             (unsigned)SER_BOOT_BAUD);
}

/* ── Config ── */
bool cw_serial_baud_ok(uint32_t b)
{
    static const uint32_t ok[] = { 115200, 230400, 460800, 921600,
                                   1000000, 1500000, 2000000, 3000000 };
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) if (b == ok[i]) return true;
    return false;
}

static void cfg_save(const cw_serial_cfg_t *c)
{
    nvs_handle_t h;
    if (nvs_open(SER_NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_u8(h, "ser_en", c->enabled);
    nvs_set_u8(h, "ser_logs", c->logs);
    nvs_set_u8(h, "ser_split", c->split);
    nvs_set_u32(h, "ser_baud", c->baud);
    nvs_commit(h);
    nvs_close(h);
}

void cw_serial_get_cfg(cw_serial_cfg_t *out)
{
    if (!out) return;
    if (s_cfg_mutex) xSemaphoreTake(s_cfg_mutex, portMAX_DELAY);
    *out = s_cfg;
    if (s_cfg_mutex) xSemaphoreGive(s_cfg_mutex);
}

esp_err_t cw_serial_set_cfg(const cw_serial_cfg_t *in)
{
    if (!in || !cw_serial_baud_ok(in->baud)) return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_cfg_mutex, portMAX_DELAY);
    cw_serial_cfg_t old = s_cfg;
    s_cfg = *in;
    cfg_save(&s_cfg);
    esp_err_t r = ESP_OK;
    if (in->enabled && !old.enabled) {
        r = route_start(in->baud);
    } else if (!in->enabled && old.enabled) {
        route_stop();
    } else if (in->enabled && in->baud != old.baud && s_live) {
        uart_wait_tx_done(SER_UART, pdMS_TO_TICKS(200));
        uart_set_baudrate(SER_UART, in->baud);
    }
    xSemaphoreGive(s_cfg_mutex);
    return r;
}

void cw_serial_get_stats(cw_serial_stats_t *out)
{
    if (!out) return;
    portENTER_CRITICAL(&s_st_lock);
    *out = s_st;
    portEXIT_CRITICAL(&s_st_lock);
}

esp_err_t cw_serial_init(void)
{
    crc_init();
    s_tx_mutex  = xSemaphoreCreateMutex();
    s_cfg_mutex = xSemaphoreCreateMutex();
    if (!s_tx_mutex || !s_cfg_mutex) return ESP_ERR_NO_MEM;
    s_st.dump_src = -1;

    nvs_handle_t h;
    if (nvs_open(SER_NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        uint8_t u8; uint32_t u32;
        if (nvs_get_u8(h, "ser_en", &u8) == ESP_OK)    s_cfg.enabled = u8 != 0;
        if (nvs_get_u8(h, "ser_logs", &u8) == ESP_OK)  s_cfg.logs = u8 != 0;
        if (nvs_get_u8(h, "ser_split", &u8) == ESP_OK) s_cfg.split = u8 != 0;
        if (nvs_get_u32(h, "ser_baud", &u32) == ESP_OK && cw_serial_baud_ok(u32))
            s_cfg.baud = u32;
        nvs_close(h);
    }
    ESP_LOGI(TAG, "serial route %s (baud %lu, logs %s, split %s)",
             s_cfg.enabled ? "enabled" : "off", (unsigned long)s_cfg.baud,
             s_cfg.logs ? "wrapped" : "dropped", s_cfg.split ? "on" : "off");
    rx_start_once();      /* media worker: serves USB and the CWL1 link; the reader idles while the route is off */
    if (s_cfg.enabled) return route_start(s_cfg.baud);
    return ESP_OK;
}

/* ── CHVS routing ── */
bool cw_serial_route_chvs(const uint8_t *frame, size_t len, uint32_t seq)
{
    if (!s_live) return true;                           /* TCP only, as before */
    bool split = s_cfg.split;
    if (split && (seq & 1)) return true;                /* odd blocks: TCP */
    bool ok = false;
    if (len + 8 <= SER_REC_MAX &&
        xSemaphoreTake(s_tx_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
        memcpy(s_rec + 4, frame, len);
        ok = emit_locked(len);
        xSemaphoreGive(s_tx_mutex);
    }
    if (ok) ST_ADD(chvs_frames, 1); else ST_ADD(dropped, 1);
    if (!split) return true;                            /* mirror: TCP too */
    if (!ok) { ST_ADD(to_tcp_fallback, 1); return true; }
    return false;                                       /* serial had it */
}

/* ── Lab dump and restart test ── */
typedef struct { cw_entropy_src_t src; uint32_t total; uint32_t id; uint32_t rows, cols; } dump_args_t;
static volatile int s_dump_owner = -1;

bool cw_serial_dump_owns(cw_entropy_src_t id) { return s_dump_owner == (int)id; }

/* One CHRW record, laid out like CHVS so one parser reads both. Waits for
 * room in the TX ring, leaving headroom so CHVS and log records still fit;
 * the dump is the one thing allowed to be slow. */
static bool emit_chrw(const char *meta, int ml, const uint8_t *data, size_t got)
{
    size_t plen = 2 + (size_t)ml + got;
    size_t flen = 8 + plen + 8;
    size_t rec  = 4 + flen + 4;
    for (int tries = 0; tries < 2000 && s_live; tries++) {
        size_t room = 0;
        uart_get_tx_buffer_free_size(SER_UART, &room);
        if (room >= rec + 4096 &&
            xSemaphoreTake(s_tx_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
            uint8_t *f = s_rec + 4;
            memcpy(f, "CHRW", 4);
            be32(f + 4, (uint32_t)plen);
            be16(f + 8, (uint16_t)ml);
            memcpy(f + 10, meta, (size_t)ml);
            memcpy(f + 10 + ml, data, got);
            be64(f + 10 + ml + got, (uint64_t)esp_timer_get_time() * 1000ULL);
            bool sent = emit_locked(flen);
            xSemaphoreGive(s_tx_mutex);
            if (sent) return true;
        }
        vTaskDelay(pdMS_TO_TICKS(5));
    }
    return false;
}

/* Read exactly `want` bytes from a source, or fewer if it stalls 30 s. */
static size_t read_src(cw_entropy_src_t src, uint8_t *buf, size_t want)
{
    size_t got = 0;
    int64_t last_data = esp_timer_get_time();
    while (got < want && s_live) {
        ssize_t r = cw_src_read(src, buf + got, want - got);
        if (r > 0) { got += (size_t)r; last_data = esp_timer_get_time(); continue; }
        if (r < 0 || esp_timer_get_time() - last_data > 30000000) break;
        vTaskDelay(pdMS_TO_TICKS(5));
    }
    return got;
}

static void dump_task(void *arg)
{
    dump_args_t a = *(dump_args_t *)arg;
    free(arg);
    static uint8_t chunk[CW_RAWDUMP_CHUNK];
    uint32_t done = 0;
    const char *why = "complete";
    bool restart = a.rows > 0;

    if (restart)
        ESP_LOGI(TAG, "restart test %lu: %lu restarts x %lu samples of %s to serial",
                 (unsigned long)a.id, (unsigned long)a.rows, (unsigned long)a.cols,
                 SRC_NAMES[a.src]);
    else
        ESP_LOGI(TAG, "raw dump %lu: %lu samples of %s to serial",
                 (unsigned long)a.id, (unsigned long)a.total, SRC_NAMES[a.src]);
    int64_t t0 = esp_timer_get_time();
    uint32_t row = 0;
    while (done < a.total) {
        if (!s_live) { why = "serial route turned off"; break; }
        size_t want = a.total - done;
        if (want > CW_RAWDUMP_CHUNK) want = CW_RAWDUMP_CHUNK;
        if (restart) {
            /* SP 800-90B 3.1.4: each row starts from a fresh restart of the
             * noise source, then takes the first `cols` samples it gives. */
            want = a.cols;
            esp_err_t rr = cw_src_restart(a.src);
            if (rr != ESP_OK) rr = cw_src_restart(a.src);      /* one retry */
            if (rr != ESP_OK) {
                ESP_LOGW(TAG, "restart test: %s restart %lu failed: %s", SRC_NAMES[a.src],
                         (unsigned long)row, esp_err_to_name(rr));
                why = "source restart failed";
                break;
            }
        }
        size_t got = read_src(a.src, chunk, want);
        if (got < want) { why = "source stopped producing"; if (got == 0 || restart) break; }

        char meta[RAW_META_MAX];
        int ml = restart
            ? snprintf(meta, sizeof meta,
                "{\"dump_id\":%lu,\"src\":\"%s\",\"offset\":%lu,\"n\":%u,"
                "\"total\":%lu,\"fw\":\"%s\",\"raw\":true,\"restart\":true,"
                "\"row\":%lu,\"rows\":%lu,\"cols\":%lu}",
                (unsigned long)a.id, SRC_NAMES[a.src], (unsigned long)done,
                (unsigned)got, (unsigned long)a.total, CW_VERSION_STRING,
                (unsigned long)row, (unsigned long)a.rows, (unsigned long)a.cols)
            : snprintf(meta, sizeof meta,
                "{\"dump_id\":%lu,\"src\":\"%s\",\"offset\":%lu,\"n\":%u,"
                "\"total\":%lu,\"fw\":\"%s\",\"raw\":true}",
                (unsigned long)a.id, SRC_NAMES[a.src], (unsigned long)done,
                (unsigned)got, (unsigned long)a.total, CW_VERSION_STRING);
        if (ml <= 0 || ml >= (int)sizeof meta) { why = "meta overflow"; break; }
        if (!emit_chrw(meta, ml, chunk, got)) {
            ST_ADD(dropped, 1); why = "serial buffer stuck"; break;
        }
        ST_ADD(raw_frames, 1);
        done += (uint32_t)got;
        row++;
        portENTER_CRITICAL(&s_st_lock);
        s_st.dump_done = done;
        portEXIT_CRITICAL(&s_st_lock);
        if (got < want) break;
    }
    ESP_LOGI(TAG, "%s %lu ended: %lu/%lu samples in %lld s (%s)",
             restart ? "restart test" : "raw dump", (unsigned long)a.id,
             (unsigned long)done, (unsigned long)a.total,
             (long long)((esp_timer_get_time() - t0) / 1000000), why);
    s_dump_owner = -1;
    portENTER_CRITICAL(&s_st_lock);
    s_st.dump_active = false;
    portEXIT_CRITICAL(&s_st_lock);
    vTaskDelete(NULL);
}

static esp_err_t dump_start(cw_entropy_src_t src, uint32_t total, uint32_t rows, uint32_t cols)
{
    if (!s_live || !cw_src_available(src)) return ESP_ERR_INVALID_STATE;
    portENTER_CRITICAL(&s_st_lock);
    if (s_st.dump_active) { portEXIT_CRITICAL(&s_st_lock); return ESP_ERR_INVALID_STATE; }
    s_st.dump_active = true;
    s_st.dump_src    = (int)src;
    s_st.dump_total  = total;
    s_st.dump_done   = 0;
    s_st.dump_rows   = rows;
    s_st.dump_cols   = cols;
    s_st.dump_id++;
    uint32_t id = s_st.dump_id;
    portEXIT_CRITICAL(&s_st_lock);

    dump_args_t *a = malloc(sizeof *a);
    if (!a) goto fail;
    a->src = src; a->total = total; a->id = id; a->rows = rows; a->cols = cols;
    /* While the dump runs, the orchestrator stops pulling from this source,
     * so the dump gets an unbroken run of consecutive samples (what 90B
     * needs) and none of these bytes can also end up in a pool. */
    s_dump_owner = (int)src;
    if (xTaskCreatePinnedToCore(dump_task, "cw_rawdump", 4096, a, 2, NULL, 0) != pdPASS) {
        free(a);
        s_dump_owner = -1;
        goto fail;
    }
    return ESP_OK;
fail:
    portENTER_CRITICAL(&s_st_lock);
    s_st.dump_active = false;
    portEXIT_CRITICAL(&s_st_lock);
    return ESP_ERR_NO_MEM;
}

esp_err_t cw_serial_rawdump_start(cw_entropy_src_t src, uint32_t samples)
{
    if ((int)src < 0 || (int)src >= (int)CW_SRC_COUNT || samples == 0 || samples > CW_RAWDUMP_MAX)
        return ESP_ERR_INVALID_ARG;
    return dump_start(src, samples, 0, 0);
}

esp_err_t cw_serial_restarttest_start(cw_entropy_src_t src, uint32_t rows, uint32_t cols)
{
    if ((int)src < 0 || (int)src >= (int)CW_SRC_COUNT || rows == 0 || cols == 0 ||
        rows > CW_RESTART_MAX_ROWS || cols > CW_RAWDUMP_CHUNK)
        return ESP_ERR_INVALID_ARG;
    switch (src) {
    case CW_SRC_CAMERA: case CW_SRC_MIC: case CW_SRC_ADC:
    case CW_SRC_THERMAL: case CW_SRC_TIMING: break;
    default: return ESP_ERR_NOT_SUPPORTED;
    }
    return dump_start(src, rows * cols, rows, cols);
}
