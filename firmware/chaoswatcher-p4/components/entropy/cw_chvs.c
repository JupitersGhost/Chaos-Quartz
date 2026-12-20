/*
 * ChaosWatcher v2 — CHVS frame emitter
 *
 * Three parts:
 *   1. cw_chvs_encode() / _verify() — pure serialisation of the Kagura
 *      wire format. No globals, no locks, host-testable.
 *   2. A frame queue.
 *   3. A delivery task holding ONE persistent TCP connection.
 *
 * Why a queue rather than a timer reading the latest snapshot:
 * the previous build re-sent whatever the last snapshot held every
 * push_interval_ms, so an idle harvest meant the sink received the SAME
 * conditioned block repeatedly. Repeated entropy is worse than none — a
 * sink that credits it is double-counting. Each block is now enqueued
 * exactly once and delivered at most once.
 *
 * Why ONE connection: Kagura's mesh ingest binds a port per peer and
 * runs handle_client inline in the accept loop, so it serves one peer
 * per port at a time and peer identity IS the port. Opening a second
 * connection would sit unanswered in the backlog behind our own first
 * one. The delivery task therefore holds a single socket for its whole
 * life and reconnects with backoff when it drops.
 *
 * Kagura drops a peer that sends nothing for PEER_IDLE_TIMEOUT_SECS
 * (600). There is no heartbeat in the protocol, so a long gate-out
 * simply results in a disconnect and a later reconnect. That is handled,
 * not prevented.
 */

#include "cwlink.h"
#include "cwlink_proto.h"
#include "cw_chvs.h"
#include "cw_serial.h"
#include "chaoswatcher.h"
#include "esp_http_client.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include <string.h>
#include <stdio.h>
#include <errno.h>      /* EINTR / EAGAIN in the send loop            */
#include <unistd.h>     /* close() — lwIP only aliases it when
                         * LWIP_POSIX_SOCKETS_IO_NAMES is enabled     */

static const char *TAG = "cw_chvs";

/* Queue items are fixed-size (~600 B with the full-provenance meta), so
 * the queue costs depth * sizeof(chvs_item_t) of internal RAM. 24 deep
 * is ~14 KB and still covers a multi-second sink stall at the observed
 * block rate; beyond that the TTL is doing the work anyway. */
#define CHVS_QUEUE_LEN      24
#define CHVS_HTTP_TIMEOUT   4000
#define CHVS_TCP_SEND_TMO   5      /* seconds                          */
#define CHVS_RECONNECT_MIN  1000   /* ms                               */
#define CHVS_RECONNECT_MAX  30000  /* ms                               */

typedef struct {
    uint8_t  frame[CW_CHVS_MAX_FRAME];
    uint16_t len;
    uint32_t seq;
    int64_t  born_us;
} chvs_item_t;

static QueueHandle_t s_q = NULL;
static int           s_sock = -1;
static char          s_conn_host[CW_SINK_HOST_MAX] = {0};
static uint16_t      s_conn_port = 0;
static uint32_t      s_conn_id = 0;      /* bumps on every new connection   */
static bool          s_conn_enc = false; /* this connection runs CWL1       */
static uint32_t      s_conn_gen = 0;     /* cw_link_generation() at connect */
/* Sealed-frame buffer: only the delivery task touches it. */
static uint8_t       s_seal[CW_CHVS_MAX_FRAME + 64];

/* Media over the CWL1 link (fallback to USB serial, see cw_serial.h): CHMD
 * frames queued by the media worker, sealed and sent by the delivery task,
 * which owns the socket. Commands from Tessa (sealed CHRQ) are read here too.
 * Only on an encrypted connection: never plaintext. */
#define MEDIA_Q_LEN      6
#define MEDIA_FRAME_MAX  (14 + CW_MEDIA_CHUNK)
#define LINK_RX_MAX      (4 + 1 + 8 + CWL_MAX_CMD + 16)
typedef struct { uint16_t len; uint8_t frame[MEDIA_FRAME_MAX]; } media_item_t;
static QueueHandle_t     s_mq = NULL;
static SemaphoreHandle_t s_msub = NULL;          /* guards s_msub_item     */
static media_item_t      s_msub_item;            /* submit side            */
static media_item_t      s_mout_item;            /* delivery task side     */
static uint8_t           s_mseal[MEDIA_FRAME_MAX + 64];
static uint8_t           s_lrx[LINK_RX_MAX];
static size_t            s_lrx_have = 0;
static volatile bool     s_link_live = false;
static TaskHandle_t      s_push_task = NULL;

/* ════════════════════════════════════════════════════
 *  Pure serialisation
 * ════════════════════════════════════════════════════ */

/* Big-endian stores. The Kagura/Akari wire format is network byte order
 * throughout; the ESP32-P4 is little-endian, so these are explicit. */
static inline void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}
static inline void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static inline void put_be64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}
static inline uint16_t get_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static inline uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

/* Render a float with 3 decimals, clamped to a sane range. Kagura parses
 * these with a hand-rolled scalar reader that accepts digits, '.', '-',
 * '+', 'e', 'E' — so "nan" or "inf" would abort its parse and silently
 * fall back to measuring our bytes itself. Never emit either. */
static int fmt_q3(char *buf, size_t cap, float v)
{
    double d = (double)v;
    if (!(d == d)) d = 0.0;              /* NaN */
    if (d < 0.0) d = 0.0;
    if (d > 1e9)  d = 1e9;
    return snprintf(buf, cap, "%.3f", d);
}

/* Build the flat meta JSON. Only vial_id / raw_shannon / minH / chiSq
 * are read by Kagura; the rest are for humans reading the journal and
 * for any sink that wants the full accounting. */
static size_t build_meta(const cw_chvs_meta_t *m, char *out, size_t cap)
{
    char sh[24], mh[24], chi[24], rmh[24], rmhlb[24], csh[24], cmh[24];
    char cb[24], hout[24];
    fmt_q3(sh,    sizeof sh,    m->pool_shannon);
    fmt_q3(rmh,   sizeof rmh,   m->pool_min_entropy);
    fmt_q3(rmhlb, sizeof rmhlb, m->pool_min_entropy_lb);
    fmt_q3(csh,   sizeof csh,   m->cond_shannon);
    fmt_q3(cmh,   sizeof cmh,   m->cond_min_entropy);
    fmt_q3(mh,    sizeof mh,    m->cond_entropy_per_byte);   /* the claim */
    fmt_q3(hout,  sizeof hout,  m->cond_entropy_bits);
    fmt_q3(cb,    sizeof cb,    m->credited_bits);
    fmt_q3(chi,   sizeof chi,   m->cond_chi_square);

    const char *vial_raw = (m->vial_id && m->vial_id[0]) ? m->vial_id : "chaoswatcher";
    char vial[CW_VIAL_ID_MAX * 2];
    size_t vi = 0;
    for (const char *p = vial_raw; *p && vi + 2 < sizeof(vial); p++) {
        if (*p == '"' || *p == '\\') vial[vi++] = '\\';
        else if ((unsigned char)*p < 0x20) continue;
        vial[vi++] = *p;
    }
    vial[vi] = '\0';

    /* Provenance. A bare number whose estimator, window and confidence
     * level are unstated cannot be compared against another node's, so
     * every published figure says what it is:
     *
     *   minH        the CLAIM — derived, SP 800-90B 3.1.5.1.2
     *   minH_basis  which rule produced it
     *   h_in/h_out  the input and output entropy budget, in bits
     *   raw_minH    MCV point estimate over the raw window
     *   raw_minH_lb 99% lower bound — what credit is computed from
     *   cond_minH   MCV over conditioned output: TELEMETRY, not a claim
     *   *_window    sample count each figure was measured over
     *
     * chiSq is omitted entirely when the window was too small for it to
     * mean anything (the fleet's chiSq_sufficient convention); Kagura
     * then measures it itself rather than trusting small-sample noise. */
    int n = snprintf(out, cap,
        "{\"vial_id\":\"%s\""
        ",\"raw_shannon\":%s"
        ",\"minH\":%s"
        "%s%s"                                   /* optional chiSq      */
        ",\"minH_basis\":\"sp800-90b-3.1.5.1.2\""
        ",\"full_entropy\":%s"
        ",\"h_in_bits\":%s,\"h_out_bits\":%s"
        ",\"raw_minH\":%s,\"raw_minH_lb\":%s,\"raw_window\":%u"
        ",\"cond_shannon\":%s,\"cond_minH\":%s,\"cond_window\":%u"
        ",\"estimator\":\"mcv-90b-6.3.1\",\"ci\":0.99"
        ",\"pool_bytes\":%u,\"seq\":%llu,\"alg\":\"sha3-%d\""
        ",\"src_mask\":%u,\"healthy\":%s,\"fw\":\"%s\"}",
        vial,
        sh,
        mh,
        (m->cond_chi_square > 0.0f) ? ",\"chiSq\":" : "",
        (m->cond_chi_square > 0.0f) ? chi : "",
        m->full_entropy ? "true" : "false",
        cb, hout,
        rmh, rmhlb, (unsigned)CW_SCORE_RING,
        csh, cmh, (unsigned)CW_COND_WINDOW,
        (unsigned)m->pool_bytes, (unsigned long long)m->seq,
        (int)m->alg, (unsigned)m->src_mask,
        m->all_healthy ? "true" : "false", CW_VERSION_STRING);

    if (n < 0 || (size_t)n >= cap) return 0;   /* truncated -> refuse */
    return (size_t)n;
}

size_t cw_chvs_encode(const cw_chvs_meta_t *m, uint8_t *out, size_t out_cap)
{
    if (!m || !out || !m->payload || m->payload_len == 0) return 0;
    if (m->payload_len > CW_COND_MAX) return 0;

    char meta[CW_CHVS_META_MAX];
    size_t meta_len = build_meta(m, meta, sizeof meta);
    if (meta_len == 0 || meta_len > 0xFFFF) return 0;

    size_t payload_len = 2 + meta_len + m->payload_len;
    if (payload_len > CW_CHVS_MAX_PAYLOAD) return 0;

    size_t total = CW_CHVS_HDR_LEN + payload_len + CW_CHVS_TRAILER_LEN;
    if (out_cap < total) return 0;

    uint8_t *p = out;
    memcpy(p, CW_CHVS_MAGIC, 4);                 p += 4;
    put_be32(p, (uint32_t)payload_len);          p += 4;
    put_be16(p, (uint16_t)meta_len);             p += 2;
    memcpy(p, meta, meta_len);                   p += meta_len;
    memcpy(p, m->payload, m->payload_len);       p += m->payload_len;

    /* Trailer: nanosecond timestamp, big-endian. The receiver skips it,
     * but its 8 bytes are part of the frame — omit them and every
     * subsequent frame mis-parses. */
    put_be64(p, (uint64_t)m->timestamp_us * 1000ULL);

    return total;
}

esp_err_t cw_chvs_verify(const uint8_t *f, size_t len)
{
    if (!f || len < CW_CHVS_HDR_LEN + 2 + CW_CHVS_TRAILER_LEN)
        return ESP_ERR_INVALID_SIZE;
    if (memcmp(f, CW_CHVS_MAGIC, 4) != 0)
        return ESP_ERR_INVALID_RESPONSE;

    uint32_t payload_len = get_be32(f + 4);
    if (payload_len > CW_CHVS_MAX_PAYLOAD)     return ESP_ERR_INVALID_SIZE;
    if (len != (size_t)CW_CHVS_HDR_LEN + payload_len + CW_CHVS_TRAILER_LEN)
        return ESP_ERR_INVALID_SIZE;
    if (payload_len < 2)                       return ESP_ERR_INVALID_SIZE;

    uint16_t meta_len = get_be16(f + CW_CHVS_HDR_LEN);
    if ((size_t)meta_len > (size_t)payload_len - 2)
        return ESP_ERR_INVALID_SIZE;
    /* Kagura rejects frames with no conditioned bytes. */
    if ((size_t)payload_len - 2 - meta_len == 0)
        return ESP_ERR_INVALID_SIZE;
    return ESP_OK;
}

/* ════════════════════════════════════════════════════
 *  Queue
 * ════════════════════════════════════════════════════ */

uint32_t cw_chvs_queue_depth(void)
{
    return s_q ? (uint32_t)uxQueueMessagesWaiting(s_q) : 0;
}

static void bump_u64(uint64_t *field)
{
    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        (*field)++;
        g_cw.entropy.queue_depth = cw_chvs_queue_depth();
        xSemaphoreGive(g_cw.entropy_mutex);
    }
}

esp_err_t cw_chvs_submit(const cw_chvs_meta_t *m)
{
    if (!s_q || !m) return ESP_ERR_INVALID_STATE;

    chvs_item_t it;
    size_t n = cw_chvs_encode(m, it.frame, sizeof(it.frame));
    if (n == 0) {
        ESP_LOGW(TAG, "frame encode failed (payload_len=%u)",
                 (unsigned)m->payload_len);
        return ESP_ERR_INVALID_ARG;
    }
    it.len     = (uint16_t)n;
    it.seq     = (uint32_t)m->seq;
    it.born_us = m->timestamp_us;

    /* USB serial route (off by default). In split mode a block that went
     * out over serial is not also queued for TCP, so the same entropy is
     * never delivered twice. With the route off this always returns true
     * and TCP behaves exactly as before. */
    if (!cw_serial_route_chvs(it.frame, n, it.seq))
        return ESP_OK;

    /* Never block the harvest task. If the queue is full, evict the
     * oldest frame — it is the one closest to being useless anyway. */
    if (xQueueSend(s_q, &it, 0) != pdTRUE) {
        chvs_item_t victim;
        if (xQueueReceive(s_q, &victim, 0) == pdTRUE)
            bump_u64(&g_cw.entropy.frames_dropped);
        if (xQueueSend(s_q, &it, 0) != pdTRUE)
            return ESP_ERR_NO_MEM;
    }
    bump_u64(&g_cw.entropy.frames_queued);
    return ESP_OK;
}

/* ════════════════════════════════════════════════════
 *  Delivery
 * ════════════════════════════════════════════════════ */

typedef struct {
    char          host[CW_SINK_HOST_MAX];
    uint16_t      port;
    char          url[CW_FORWARD_URL_MAX];
    bool          enabled;
    uint32_t      interval_ms;
    uint32_t      ttl_ms;
    cw_wire_fmt_t fmt;
} push_cfg_t;

static bool read_cfg(push_cfg_t *c)
{
    if (xSemaphoreTake(g_cw.cfg_mutex, pdMS_TO_TICKS(100)) != pdTRUE) return false;
    strlcpy(c->host, g_cw.cfg.sink_host, sizeof(c->host));
    strlcpy(c->url,  g_cw.cfg.forward_url, sizeof(c->url));
    c->port        = g_cw.cfg.sink_port;
    c->enabled     = g_cw.cfg.push_enabled;
    c->interval_ms = g_cw.cfg.push_interval_ms;
    c->ttl_ms      = g_cw.cfg.frame_ttl_ms;
    c->fmt         = g_cw.cfg.wire_fmt;
    xSemaphoreGive(g_cw.cfg_mutex);
    return true;
}

static bool wifi_up(void)
{
    bool up = false;
    if (xSemaphoreTake(g_cw.stats_mutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        up = g_cw.stats.wifi_connected;
        xSemaphoreGive(g_cw.stats_mutex);
    }
    return up;
}

static void record_push(bool ok, int status)
{
    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    g_cw.entropy.last_push_us     = esp_timer_get_time();
    g_cw.entropy.last_push_status = status;
    if (ok) { g_cw.entropy.push_ok++;  g_cw.entropy.frames_sent++; }
    else    { g_cw.entropy.push_fail++; }
    g_cw.entropy.queue_depth = cw_chvs_queue_depth();
    xSemaphoreGive(g_cw.entropy_mutex);
}

/* ── TCP path ── */

static void tcp_close(const char *why)
{
    s_link_live = false;
    s_lrx_have = 0;
    if (s_mq) xQueueReset(s_mq);
    if (s_sock >= 0) {
        ESP_LOGW(TAG, "sink connection closed (%s)", why);
        close(s_sock);
        s_sock = -1;
        if (s_conn_enc) cw_link_drop_session();
        s_conn_enc = false;
        s_conn_host[0] = '\0';
        s_conn_port = 0;
    }
}

static bool tcp_connect(const push_cfg_t *cfg)
{
    if (s_sock >= 0) {
        if (strcmp(s_conn_host, cfg->host) == 0 && s_conn_port == cfg->port) {
            return true;
        }
        tcp_close("sink target changed");
    }
    if (cfg->host[0] == '\0' || cfg->port == 0) return false;

    char portstr[8];
    snprintf(portstr, sizeof(portstr), "%u", (unsigned)cfg->port);

    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    int gai = getaddrinfo(cfg->host, portstr, &hints, &res);
    if (gai != 0 || !res) {
        ESP_LOGW(TAG, "resolve %s failed (%d)", cfg->host, gai);
        if (res) freeaddrinfo(res);
        return false;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return false; }

    struct timeval tv = { .tv_sec = CHVS_TCP_SEND_TMO, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));

    int rc = connect(fd, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc != 0) {
        close(fd);
        return false;
    }

    s_sock = fd;
    s_conn_id++;
    strlcpy(s_conn_host, cfg->host, sizeof(s_conn_host));
    s_conn_port = cfg->port;
    ESP_LOGI(TAG, "connected to sink %s:%u", cfg->host, (unsigned)cfg->port);
    return true;
}

/* Write the whole frame. A short write mid-frame would desynchronise the
 * receiver's parser for every subsequent frame, so a partial write that
 * cannot be completed drops the connection rather than continuing. */
static bool tcp_send_all(const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(s_sock, buf + off, len - off, 0);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && (errno == EINTR)) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            /* Send timeout with a partially written frame: the stream is
             * now mid-frame and cannot be recovered. */
            if (off > 0) { tcp_close("send timeout mid-frame"); return false; }
            return false;
        }
        tcp_close("send error");
        return false;
    }
    return true;
}

/* ── Media over the link ── */

bool cw_chvs_link_live(void) { return s_link_live; }

bool cw_chvs_submit_media(const uint8_t *frame, size_t len, uint32_t wait_ms)
{
    if (!s_mq || !s_msub || len > MEDIA_FRAME_MAX || !s_link_live) return false;
    /* The delivery task drains this queue; it must never wait on itself. */
    if (xTaskGetCurrentTaskHandle() == s_push_task) wait_ms = 0;
    if (xSemaphoreTake(s_msub, pdMS_TO_TICKS(wait_ms + 20)) != pdTRUE) return false;
    s_msub_item.len = (uint16_t)len;
    memcpy(s_msub_item.frame, frame, len);
    bool ok = xQueueSend(s_mq, &s_msub_item, pdMS_TO_TICKS(wait_ms)) == pdTRUE;
    xSemaphoreGive(s_msub);
    return ok;
}

/* Called by the delivery task between frames: read sealed commands from
 * Tessa, then seal and send any queued media. A command that fails to open
 * (forged, replayed, malformed) ends the connection. */
static void link_service(void)
{
    bool live = s_sock >= 0 && s_conn_enc && cw_link_session_live();
    s_link_live = live;
    if (!live) {
        if (s_mq) xQueueReset(s_mq);
        s_lrx_have = 0;
        return;
    }
    while (1) {
        ssize_t n = recv(s_sock, s_lrx + s_lrx_have, sizeof s_lrx - s_lrx_have, MSG_DONTWAIT);
        if (n == 0) { tcp_close("sink closed the connection"); return; }
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            tcp_close("recv error");
            return;
        }
        s_lrx_have += (size_t)n;
        while (s_lrx_have >= 4) {
            uint32_t bl = get_be32(s_lrx);
            if (bl < 25 || bl > LINK_RX_MAX - 4) { tcp_close("bad link command length"); return; }
            if (s_lrx_have < 4 + bl) break;
            static uint8_t pt[CWL_MAX_CMD];
            int m = cw_link_open_cmd(s_lrx + 4, bl, pt, sizeof pt);
            s_lrx_have -= 4 + bl;
            memmove(s_lrx, s_lrx + 4 + bl, s_lrx_have);
            if (m < 0) { tcp_close("link command rejected"); return; }
            if (m == 12 && memcmp(pt, "CHRQ", 4) == 0) {
                uint32_t id = get_be32(pt + 4);
                cw_serial_media_request(id, pt[8], pt[9], CW_MEDIA_ROUTE_LINK);
            } else if (m >= 14 && memcmp(pt, "CHAP", 4) == 0) {
                cw_serial_api_request(pt, (size_t)m, CW_MEDIA_ROUTE_LINK);
            } else {
                ESP_LOGW(TAG, "unknown link command (%d bytes) ignored", m);
            }
        }
    }
    while (s_sock >= 0 && xQueueReceive(s_mq, &s_mout_item, 0) == pdTRUE) {
        size_t wn = cw_link_seal(s_mout_item.frame, s_mout_item.len, s_mseal, sizeof s_mseal);
        if (wn == 0 || !tcp_send_all(s_mseal, wn)) {
            if (s_sock >= 0) tcp_close("media send failed");
            return;
        }
    }
}

/* ── Legacy HTTP path ── */

static bool http_post(const push_cfg_t *cfg, const chvs_item_t *it)
{
    esp_http_client_config_t hcfg = {
        .url               = cfg->url,
        .method            = HTTP_METHOD_POST,
        .timeout_ms        = CHVS_HTTP_TIMEOUT,
        .keep_alive_enable = true,
    };
    esp_http_client_handle_t cli = esp_http_client_init(&hcfg);
    if (!cli) return false;

    /* Legacy sink wants the bare conditioned bytes. Recover them from
     * the framed buffer: they are the tail before the 8-byte trailer. */
    uint32_t payload_len = get_be32(it->frame + 4);
    uint16_t meta_len    = get_be16(it->frame + CW_CHVS_HDR_LEN);
    const uint8_t *cond  = it->frame + CW_CHVS_HDR_LEN + 2 + meta_len;
    size_t cond_len      = (size_t)payload_len - 2 - meta_len;

    char hdr[24];
    esp_http_client_set_header(cli, "Content-Type", "application/octet-stream");
    esp_http_client_set_header(cli, "X-CHIRASU-Node", "chaoswatcher");
    snprintf(hdr, sizeof(hdr), "%u", (unsigned)it->seq);
    esp_http_client_set_header(cli, "X-CHIRASU-Seq", hdr);

    esp_http_client_set_post_field(cli, (const char *)cond, (int)cond_len);
    esp_err_t err = esp_http_client_perform(cli);
    int status = esp_http_client_get_status_code(cli);
    esp_http_client_cleanup(cli);

    bool ok = (err == ESP_OK && status >= 200 && status < 300);
    if (!ok)
        ESP_LOGW(TAG, "POST seq=%u failed (err=%s status=%d)",
                 (unsigned)it->seq, esp_err_to_name(err), status);
    record_push(ok, status);
    return ok;
}

/* ── Delivery task ── */

static void chvs_push_task(void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "CHVS delivery task started (queue=%d, max frame=%d B)",
             CHVS_QUEUE_LEN, CW_CHVS_MAX_FRAME);

    chvs_item_t it;
    int64_t  last_send_us = 0;
    uint32_t backoff_ms   = CHVS_RECONNECT_MIN;

    while (1) {
        link_service();
        /* Short waits while the link is up so commands and media move
         * between entropy blocks; idle otherwise. */
        if (xQueueReceive(s_q, &it, pdMS_TO_TICKS(s_link_live ? 20 : 500)) != pdTRUE) continue;

        push_cfg_t cfg;
        if (!read_cfg(&cfg)) continue;

        int64_t now = esp_timer_get_time();

        /* TTL: entropy this old is not worth the sink's storage. Checked
         * before anything else so a backlog drains rather than blocks. */
        if (cfg.ttl_ms > 0 && (now - it.born_us) > (int64_t)cfg.ttl_ms * 1000) {
            bump_u64(&g_cw.entropy.frames_expired);
            continue;
        }
        if (!cfg.enabled) continue;

        /* Optional minimum gap between sends. Default 0 — the stream is
         * a few hundred bytes per second, so throttling only ages frames
         * out for no benefit. */
        if (cfg.interval_ms > 0 && last_send_us != 0) {
            int64_t gap = (int64_t)cfg.interval_ms * 1000;
            int64_t since = now - last_send_us;
            if (since < gap)
                vTaskDelay(pdMS_TO_TICKS((uint32_t)((gap - since) / 1000) + 1));
        }

        if (!wifi_up()) {
            tcp_close("wifi down");
            if (xQueueSendToFront(s_q, &it, 0) != pdTRUE)
                bump_u64(&g_cw.entropy.frames_dropped);
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }

        if (cfg.fmt == CW_WIRE_RAW_HTTP) {
            tcp_close("switched to HTTP mode");
            if (cw_link_required()) {
                /* Paired: the legacy HTTP sink is plaintext, so never. */
                bump_u64(&g_cw.entropy.frames_dropped);
                continue;
            }
            http_post(&cfg, &it);
            last_send_us = esp_timer_get_time();
            continue;
        }

        /* CHVS over one persistent TCP connection. Once the board is
         * paired with Tessa (and the plaintext fallback is off) every
         * connection starts with a fresh CWL1 handshake and carries only
         * sealed frames: no plaintext frame is ever written. */
        bool want_enc = cw_link_required();
        if (s_sock >= 0) {
            if (s_conn_gen != cw_link_generation() || s_conn_enc != want_enc)
                tcp_close("link pairing/config changed");
            else if (s_conn_enc && cw_link_session_expired())
                tcp_close("link session budget used, rekeying");
            else if (s_conn_enc && !cw_link_session_live())
                tcp_close("link session gone");
        }
        uint32_t conn_before = s_conn_id;
        bool up = tcp_connect(&cfg);
        if (up && s_conn_id != conn_before) {
            s_conn_gen = cw_link_generation();
            s_conn_enc = false;
            if (want_enc) {
                if (cw_link_handshake(s_sock) == ESP_OK) {
                    s_conn_enc = true;
                    s_lrx_have = 0;
                } else {
                    tcp_close("link handshake failed");
                    up = false;
                }
            }
        }
        if (!up) {
            /* Put the frame back and back off. It is TTL-checked again
             * on the next pass, so a long outage expires the backlog
             * instead of delivering stale entropy on reconnect. */
            if (xQueueSendToFront(s_q, &it, 0) != pdTRUE)
                bump_u64(&g_cw.entropy.frames_dropped);
            record_push(false, 0);
            vTaskDelay(pdMS_TO_TICKS(backoff_ms));
            backoff_ms = (backoff_ms * 2 > CHVS_RECONNECT_MAX)
                       ? CHVS_RECONNECT_MAX : backoff_ms * 2;
            continue;
        }
        backoff_ms = CHVS_RECONNECT_MIN;

        bool sent;
        if (s_conn_enc) {
            size_t wn = cw_link_seal(it.frame, it.len, s_seal, sizeof s_seal);
            if (wn == 0) { tcp_close("link seal failed"); sent = false; }
            else sent = tcp_send_all(s_seal, wn);
        } else {
            sent = tcp_send_all(it.frame, it.len);
        }
        if (sent) {
            record_push(true, 200);
        } else {
            /* Connection is gone. The frame is NOT requeued: it may have
             * been partially written, and re-sending it would either
             * duplicate entropy or corrupt the receiver's framing. */
            record_push(false, 0);
        }
        last_send_us = esp_timer_get_time();
    }
}

esp_err_t cw_chvs_init(void)
{
    if (s_q) return ESP_OK;

    s_mq = xQueueCreate(MEDIA_Q_LEN, sizeof(media_item_t));
    s_msub = xSemaphoreCreateMutex();
    if (!s_mq || !s_msub) {
        ESP_LOGE(TAG, "media queue alloc failed");
        return ESP_ERR_NO_MEM;
    }
    s_q = xQueueCreate(CHVS_QUEUE_LEN, sizeof(chvs_item_t));
    if (!s_q) {
        ESP_LOGE(TAG, "frame queue alloc failed (%u B)",
                 (unsigned)(CHVS_QUEUE_LEN * sizeof(chvs_item_t)));
        return ESP_ERR_NO_MEM;
    }

    /* Core 0 alongside the orchestrator; camera capture owns core 1. */
    if (xTaskCreatePinnedToCore(chvs_push_task, "cw_chvs", 6144, NULL, 3, &s_push_task, 0)
        != pdPASS) {
        vQueueDelete(s_q);
        s_q = NULL;
        ESP_LOGE(TAG, "delivery task create failed");
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
