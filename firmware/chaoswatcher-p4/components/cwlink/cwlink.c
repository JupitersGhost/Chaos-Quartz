/* CWL1 link, board side: identity, pairing, sessions. See include/cwlink.h. */
#include "cwlink.h"
#include "cwlink_proto.h"
#include "cwlink_platform.h"
#include "cw_mixers.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "nvs.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "lwip/sockets.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *TAG = "cw_link";

#define NVS_NS        "cwlink"
#define BIG_STACK     49152      /* ML-DSA-87 / ML-KEM-1024 need about 27 KB; keep margin */
#define REFRESH_EVERY 4096u      /* pool blocks between random-generator refreshes */

void cwp_rng_mix(const uint8_t *block, size_t len);   /* cwlink_platform_esp.c */

static SemaphoreHandle_t s_lock;
static uint8_t *s_sk, *s_pk, *s_tpk;
static uint8_t  s_bfpr[32], s_tfpr[32];
static volatile bool s_have_id, s_paired, s_plain_fb, s_rng_fed;
static volatile uint32_t s_blocks_since_feed;

static cwl_sess_t s_sess;
static volatile bool s_live;
static volatile uint32_t s_gen;
static uint8_t s_nonce[16];          /* admin challenge, see "pairing and admin" */
static void new_nonce(void) { esp_fill_random(s_nonce, sizeof s_nonce); }      /* bumps on any pairing/config change */
static int64_t s_sess_start_us;

static struct {
    uint32_t hs_ok, hs_fail, frames, sessions_expired;
    cwl_hs_stats_t last;
    char last_err[48];
    char id_seeded[64];
} s_st;

static uint32_t now_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

static void hex(const uint8_t *b, size_t n, char *out)
{
    static const char *d = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = d[b[i] >> 4]; out[2 * i + 1] = d[b[i] & 15]; }
    out[2 * n] = '\0';
}

/* ── run crypto on a temporary task with a big (internal RAM) stack ── */
typedef struct { int (*fn)(void *); void *arg; int rc; SemaphoreHandle_t done; } big_job_t;

static void big_task(void *a)
{
    big_job_t *j = a;
    j->rc = j->fn(j->arg);
    xSemaphoreGive(j->done);
    vTaskDelete(NULL);
}

static int run_big(int (*fn)(void *), void *arg, const char *name)
{
    big_job_t j = { .fn = fn, .arg = arg, .rc = -1, .done = xSemaphoreCreateBinary() };
    if (!j.done) return -1;
    if (xTaskCreatePinnedToCore(big_task, name, BIG_STACK, &j, 4, NULL, 1) != pdPASS) {
        vSemaphoreDelete(j.done);
        return -1;
    }
    xSemaphoreTake(j.done, portMAX_DELAY);
    vSemaphoreDelete(j.done);
    return j.rc;
}

static int derive_keys(void *seed)
{
    return cw_mldsa_keypair_internal(s_pk, s_sk, (const uint8_t *)seed);
}

static esp_err_t load_identity(const uint8_t seed[32])
{
    if (run_big(derive_keys, (void *)seed, "cw_link_kg") != 0) return ESP_FAIL;
    cwl_fpr(s_pk, s_bfpr);
    s_have_id = true;
    return ESP_OK;
}

esp_err_t cw_link_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    s_sk  = heap_caps_malloc(CW_MLDSA_SK, MALLOC_CAP_SPIRAM);
    s_pk  = heap_caps_malloc(CW_MLDSA_PK, MALLOC_CAP_SPIRAM);
    s_tpk = heap_caps_malloc(CW_MLDSA_PK, MALLOC_CAP_SPIRAM);
    if (!s_lock || !s_sk || !s_pk || !s_tpk) return ESP_ERR_NO_MEM;
    new_nonce();

    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        uint8_t seed[32];
        size_t n = sizeof seed;
        if (nvs_get_blob(h, "seed", seed, &n) == ESP_OK && n == 32) {
            if (load_identity(seed) == ESP_OK)
                snprintf(s_st.id_seeded, sizeof s_st.id_seeded, "stored seed (NVS)");
        }
        cwp_wipe(seed, sizeof seed);
        n = CW_MLDSA_PK;
        if (nvs_get_blob(h, "tessa_pk", s_tpk, &n) == ESP_OK && n == CW_MLDSA_PK) {
            cwl_fpr(s_tpk, s_tfpr);
            s_paired = true;
        }
        uint8_t fb = 0;
        if (nvs_get_u8(h, "plain_fb", &fb) == ESP_OK) s_plain_fb = fb != 0;
        nvs_close(h);
    }
    char bf[17] = "-", tf[17] = "-";
    if (s_have_id) hex(s_bfpr, 8, bf);
    if (s_paired) hex(s_tfpr, 8, tf);
    ESP_LOGI(TAG, "identity %s (board fpr %s), %s (tessa fpr %s), plaintext fallback %s",
             s_have_id ? "loaded" : "not yet made, waiting for the entropy pool",
             bf, s_paired ? "paired" : "not paired", tf, s_plain_fb ? "ON" : "off");
    return ESP_OK;
}

bool cw_link_wants_entropy(void)
{
    return !s_rng_fed || !s_have_id || s_blocks_since_feed >= REFRESH_EVERY;
}

/* Called from the entropy task with a conditioned block that passed the
 * gate and will NOT be emitted. */
void cw_link_feed_entropy(const uint8_t *block, size_t len)
{
    cwp_rng_mix(block, len);
    s_rng_fed = true;
    s_blocks_since_feed = 0;
    if (s_have_id) return;

    /* First block since boot and no identity yet: make the identity seed
     * from this never-sent pool block plus fresh hardware RNG output. */
    uint8_t in[11 + 64 + 32], seed[32];
    memcpy(in, "cwl1-idseed", 11);
    size_t take = len < 64 ? len : 64;
    memset(in + 11, 0, 64);
    memcpy(in + 11, block, take);
    esp_fill_random(in + 75, 32);
    cw_sha3_256_2(in, sizeof in, NULL, 0, seed);
    cwp_wipe(in, sizeof in);

    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_blob(h, "seed", seed, sizeof seed);
        if (err == ESP_OK) err = nvs_commit(h);
        nvs_close(h);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "cannot store identity seed: %s", esp_err_to_name(err));
        cwp_wipe(seed, sizeof seed);
        return;
    }
    if (load_identity(seed) == ESP_OK) {
        char bf[17];
        hex(s_bfpr, 8, bf);
        snprintf(s_st.id_seeded, sizeof s_st.id_seeded,
                 "made at uptime %lld s from a gated pool block", (long long)(esp_timer_get_time() / 1000000));
        ESP_LOGI(TAG, "identity made: ML-DSA-87, board fpr %s (seed = SHA3-256 of a gated, "
                      "never-sent pool block + hardware RNG)", bf);
    }
    cwp_wipe(seed, sizeof seed);
}

void cw_link_count_block(void) { s_blocks_since_feed++; }

bool cw_link_ready(void)    { return s_have_id; }
bool cw_link_required(void) { return s_paired && !s_plain_fb; }
bool cw_link_session_live(void) { return s_live; }

void cw_link_drop_session(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_live = false;
    cwp_wipe(&s_sess, sizeof s_sess);
    xSemaphoreGive(s_lock);
}

bool cw_link_session_expired(void)
{
    if (!s_live) return false;
    return s_sess.ctr >= CWL_MAX_FRAMES ||
           esp_timer_get_time() - s_sess_start_us > (int64_t)CWL_MAX_SECONDS * 1000000;
}

/* ── socket I/O for the protocol core ── */
static int io_send(void *io, const uint8_t *b, size_t n)
{
    int fd = *(int *)io;
    size_t off = 0;
    while (off < n) {
        ssize_t k = send(fd, b + off, n - off, 0);
        if (k > 0) { off += (size_t)k; continue; }
        if (k < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int io_recv(void *io, uint8_t *b, size_t n, int timeout_ms)
{
    int fd = *(int *)io;
    size_t got = 0;
    int64_t until = esp_timer_get_time() + (int64_t)timeout_ms * 1000;
    while (got < n) {
        int64_t left = until - esp_timer_get_time();
        if (left <= 0) return -1;
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        struct timeval tv = { .tv_sec = left / 1000000, .tv_usec = left % 1000000 };
        int r = select(fd + 1, &rf, NULL, NULL, &tv);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; return -1; }
        ssize_t k = recv(fd, b + got, n - got, 0);
        if (k <= 0) { if (k < 0 && errno == EINTR) continue; return -1; }
        got += (size_t)k;
    }
    return 0;
}

typedef struct { int sock; cwl_sess_t sess; cwl_hs_stats_t st; } hs_job_t;

static int hs_run(void *a)
{
    hs_job_t *j = a;
    cwl_io_t io = { io_send, io_recv, &j->sock };
    return cwl_client_handshake(&io, s_sk, s_pk, s_tpk, &j->sess, &j->st, now_ms);
}

static const char *hs_err(int rc)
{
    switch (rc) {
    case CWL_E_IO:      return "connection lost or timed out";
    case CWL_E_PROTO:   return "protocol error (not a CWL1 server?)";
    case CWL_E_SIG:     return "Tessa's signature invalid (wrong pinned key)";
    case CWL_E_CRYPTO:  return "crypto failure";
    case CWL_E_CONFIRM: return "key confirmation failed";
    case CWL_E_NOMEM:   return "out of memory";
    default:            return "error";
    }
}

esp_err_t cw_link_handshake(int sock)
{
    cw_link_drop_session();
    if (!s_have_id || !s_paired) return ESP_ERR_INVALID_STATE;
    hs_job_t *j = calloc(1, sizeof *j);
    if (!j) return ESP_ERR_NO_MEM;
    j->sock = sock;
    /* Hold the lock so a pairing change cannot swap s_tpk mid-handshake. */
    xSemaphoreTake(s_lock, portMAX_DELAY);
    int rc = run_big(hs_run, j, "cw_link_hs");
    s_st.last = j->st;
    if (rc == CWL_OK) {
        s_sess = j->sess;
        s_sess_start_us = esp_timer_get_time();
        s_live = true;
        s_st.hs_ok++;
        s_st.last_err[0] = '\0';
        ESP_LOGI(TAG, "session up in %u ms (verify %u, encaps %u, sign %u, waits %u+%u ms)",
                 (unsigned)j->st.ms_total, (unsigned)j->st.ms_verify, (unsigned)j->st.ms_encaps,
                 (unsigned)j->st.ms_sign, (unsigned)j->st.ms_wait_m2, (unsigned)j->st.ms_wait_m4);
    } else {
        s_st.hs_fail++;
        snprintf(s_st.last_err, sizeof s_st.last_err, "%s", hs_err(rc));
        ESP_LOGW(TAG, "handshake failed: %s", hs_err(rc));
    }
    xSemaphoreGive(s_lock);
    cwp_wipe(j, sizeof *j);
    free(j);
    return rc == CWL_OK ? ESP_OK : ESP_FAIL;
}

size_t cw_link_seal(const uint8_t *frame, size_t n, uint8_t *out, size_t cap)
{
    if (cap < n + 4 + CWL_DATA_OVERHEAD) return 0;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    size_t w = s_live ? cwl_seal_data(&s_sess, frame, n, out) : 0;
    if (w) s_st.frames++;
    xSemaphoreGive(s_lock);
    return w;
}

int cw_link_open_cmd(const uint8_t *body, size_t n, uint8_t *pt, size_t cap)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    int r = s_live ? cwl_open_cmd(&s_sess, body, n, pt, cap) : CWL_E_PROTO;
    xSemaphoreGive(s_lock);
    return r;
}

/* ── pairing and admin ──
 * First pairing (board unpaired) is trust on first use: anyone on the LAN
 * may send a key, and p4pair confirms both fingerprints against the
 * PAIRED line on USB serial before Tessa trusts the board. Once paired,
 * changing the key, unpairing or turning the plaintext fallback ON needs
 * an ML-DSA-87 signature by the CURRENT Tessa key over
 *   admin_nonce(16) || op(1) || SHA3-256(payload) || board_fpr(32)
 * with context "cwl1-admin". The nonce is fresh at boot and after every
 * admin attempt, so a captured request cannot be replayed. Lost Tessa key:
 * erase the "cwlink" NVS namespace over USB (physical access). */

typedef struct { const uint8_t *sig; uint8_t m[16 + 1 + 32 + 32]; } admin_job_t;

static int admin_verify(void *a)
{
    admin_job_t *j = a;
    return cw_mldsa_verify(j->sig, j->m, sizeof j->m, (const uint8_t *)"cwl1-admin", 10, s_tpk);
}

/* Caller holds s_lock. ESP_OK when unpaired or the signature checks out. */
static esp_err_t admin_ok(uint8_t op, const uint8_t *payload, size_t plen,
                          const uint8_t *sig, size_t siglen)
{
    if (!s_paired) return ESP_OK;
    esp_err_t r = ESP_ERR_INVALID_STATE;          /* no or bad signature */
    if (sig && siglen == CW_MLDSA_SIG) {
        admin_job_t *j = calloc(1, sizeof *j);
        if (!j) return ESP_ERR_NO_MEM;
        j->sig = sig;
        memcpy(j->m, s_nonce, 16);
        j->m[16] = op;
        cw_sha3_256_2(payload, plen, NULL, 0, j->m + 17);
        memcpy(j->m + 49, s_bfpr, 32);
        if (run_big(admin_verify, j, "cw_link_adm") == 0) r = ESP_OK;
        free(j);
    }
    new_nonce();
    if (r != ESP_OK) ESP_LOGW(TAG, "admin op %u refused: needs the paired Tessa's signature", op);
    return r;
}

esp_err_t cw_link_pair(const uint8_t *tessa_pk, size_t len, const uint8_t *sig, size_t siglen)
{
    if (len != CW_MLDSA_PK) return ESP_ERR_INVALID_SIZE;
    if (!s_have_id) return ESP_ERR_NOT_FINISHED;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t err = admin_ok(CW_LINK_OP_PAIR, tessa_pk, len, sig, siglen);
    if (err == ESP_OK) {
        nvs_handle_t h;
        err = nvs_open(NVS_NS, NVS_READWRITE, &h);
        if (err == ESP_OK) {
            err = nvs_set_blob(h, "tessa_pk", tessa_pk, len);
            if (err == ESP_OK) err = nvs_commit(h);
            nvs_close(h);
        }
    }
    if (err == ESP_OK) {
        memcpy(s_tpk, tessa_pk, len);
        cwl_fpr(s_tpk, s_tfpr);
        s_paired = true;
        s_live = false;
        cwp_wipe(&s_sess, sizeof s_sess);
        s_gen++;
    }
    xSemaphoreGive(s_lock);
    if (err != ESP_OK) return err;
    char bf[65], tf[65];
    hex(s_bfpr, 32, bf);
    hex(s_tfpr, 32, tf);
    /* This line goes out on USB serial too: p4pair checks both fingerprints
     * against it, so a key swapped on the (plaintext) HTTP request is caught. */
    ESP_LOGI(TAG, "PAIRED tessa_fpr=%s board_fpr=%s", tf, bf);
    return ESP_OK;
}

esp_err_t cw_link_unpair(const uint8_t *sig, size_t siglen)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t err = admin_ok(CW_LINK_OP_UNPAIR, NULL, 0, sig, siglen);
    if (err == ESP_OK) {
        nvs_handle_t h;
        err = nvs_open(NVS_NS, NVS_READWRITE, &h);
        if (err == ESP_OK) {
            nvs_erase_key(h, "tessa_pk");
            err = nvs_commit(h);
            nvs_close(h);
        }
    }
    if (err == ESP_OK) {
        s_paired = false;
        s_live = false;
        cwp_wipe(&s_sess, sizeof s_sess);
        s_gen++;
    }
    xSemaphoreGive(s_lock);
    if (err == ESP_OK) ESP_LOGW(TAG, "UNPAIRED: link back to plaintext");
    return err;
}

esp_err_t cw_link_set_plain_fallback(bool on, const uint8_t *sig, size_t siglen)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    /* Turning encryption back on never needs a signature. */
    esp_err_t err = on ? admin_ok(CW_LINK_OP_PLAIN_ON, NULL, 0, sig, siglen) : ESP_OK;
    if (err == ESP_OK) {
        nvs_handle_t h;
        err = nvs_open(NVS_NS, NVS_READWRITE, &h);
        if (err == ESP_OK) {
            err = nvs_set_u8(h, "plain_fb", on ? 1 : 0);
            if (err == ESP_OK) err = nvs_commit(h);
            nvs_close(h);
        }
    }
    if (err == ESP_OK) {
        s_plain_fb = on;
        s_live = false;
        cwp_wipe(&s_sess, sizeof s_sess);
        s_gen++;
    }
    xSemaphoreGive(s_lock);
    if (err == ESP_OK) ESP_LOGW(TAG, "plaintext fallback %s", on ? "ON" : "off");
    return err;
}

uint32_t cw_link_generation(void) { return s_gen; }

size_t cw_link_status_json(char *buf, size_t cap, bool with_pk)
{
    char bf[65] = "", tf[65] = "";
    if (s_have_id) hex(s_bfpr, 32, bf);
    if (s_paired) hex(s_tfpr, 32, tf);
    char nh[33];
    hex(s_nonce, 16, nh);
    int n = snprintf(buf, cap,
        "{\"protocol\":\"CWL1 X25519+ML-KEM-1024, ML-DSA-87, AES-256-GCM\","
        "\"identity\":%s,\"identity_source\":\"%s\",\"paired\":%s,\"plain_fallback\":%s,"
        "\"encrypted_only\":%s,\"board_fpr\":\"%s\",\"tessa_fpr\":\"%s\","
        "\"admin_nonce\":\"%s\",\"session\":%s,\"handshakes_ok\":%lu,\"handshakes_failed\":%lu,"
        "\"last_error\":\"%s\",\"frames_sealed\":%lu,"
        "\"last_handshake_ms\":{\"total\":%lu,\"verify\":%lu,\"encaps\":%lu,\"sign\":%lu,"
        "\"wait_m2\":%lu,\"wait_m4\":%lu}",
        s_have_id ? "true" : "false", s_st.id_seeded, s_paired ? "true" : "false",
        s_plain_fb ? "true" : "false", cw_link_required() ? "true" : "false", bf, tf,
        nh, s_live ? "true" : "false",
        (unsigned long)s_st.hs_ok, (unsigned long)s_st.hs_fail, s_st.last_err,
        (unsigned long)s_st.frames, (unsigned long)s_st.last.ms_total,
        (unsigned long)s_st.last.ms_verify, (unsigned long)s_st.last.ms_encaps,
        (unsigned long)s_st.last.ms_sign, (unsigned long)s_st.last.ms_wait_m2,
        (unsigned long)s_st.last.ms_wait_m4);
    if (n < 0 || (size_t)n >= cap) return 0;
    size_t off = (size_t)n;
    if (with_pk && s_have_id) {
        if (off + 16 + 2 * CW_MLDSA_PK + 4 > cap) return 0;
        off += (size_t)snprintf(buf + off, cap - off, ",\"board_pk\":\"");
        hex(s_pk, CW_MLDSA_PK, buf + off);
        off += 2 * CW_MLDSA_PK;
        buf[off++] = '"';
    }
    if (off + 2 > cap) return 0;
    buf[off++] = '}';
    buf[off] = '\0';
    return off;
}
