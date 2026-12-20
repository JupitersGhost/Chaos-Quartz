/*
 * ChaosWatcher v2 — Main Entry Point
 *
 * Boot order:
 *   1. NVS + event loops + shared state (mutexes, PSRAM frame buffers)
 *   2. Runtime config load from NVS (forward URL, SHA3 width, push cfg)
 *   3. WiFi (via C6 coprocessor)
 *   4. mDNS
 *   5. sources  (camera + mic + motion + ADC/thermal/timing/RF taps)
 *   6. entropy  (orchestrator: pool, health tests, conditioning, push)
 *   7. web      (dashboard data API, MJPEG/mic WS, RF panel, config)
 */

#include "cwlink.h"
#include "chaoswatcher.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "esp_event.h"
#include "esp_timer.h"
#include "esp_chip_info.h"
#include "esp_psram.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "mdns.h"
#include "cw_serial.h"
#include <string.h>

static const char *TAG = "cw_main";

/* ── Global state instance ──────────────────────── */
cw_state_t g_cw = {0};

/* ── Event bases ────────────────────────────────── */
ESP_EVENT_DEFINE_BASE(CW_CAMERA_EVENTS);
ESP_EVENT_DEFINE_BASE(CW_MOTION_EVENTS);
ESP_EVENT_DEFINE_BASE(CW_MIC_EVENTS);
ESP_EVENT_DEFINE_BASE(CW_SYSTEM_EVENTS);
ESP_EVENT_DEFINE_BASE(CW_ENTROPY_EVENTS);

/* NVS namespace + keys for runtime config */
#define CW_NVS_NS         "cwcfg"
#define CW_NVS_K_URL      "fwd_url"
#define CW_NVS_K_PUSH_EN  "push_en"
#define CW_NVS_K_PUSH_MS  "push_ms"
#define CW_NVS_K_SHA3     "sha3"
#define CW_NVS_K_ENT_EN   "ent_en"
#define CW_NVS_K_VIAL     "vial_id"
#define CW_NVS_K_HOST     "sink_host"
#define CW_NVS_K_PORT     "sink_port"
#define CW_NVS_K_TTL_MS   "ttl_ms"
#define CW_NVS_K_WIRE     "wire"

const char *cw_get_version_string(void) { return CW_VERSION_STRING; }

/* ════════════════════════════════════════════════════
 *  Runtime config (NVS-persisted, dashboard-editable)
 * ════════════════════════════════════════════════════ */

/* Apply compile-time Kconfig defaults into g_cw.cfg. Caller holds cfg_mutex
 * or runs before tasks start. */
static void cfg_apply_defaults(void)
{
    cw_runtime_cfg_t *c = &g_cw.cfg;
    memset(c, 0, sizeof(*c));
    strlcpy(c->forward_url, CONFIG_CW_ENTROPY_FORWARD_URL, sizeof(c->forward_url));
    strlcpy(c->sink_host,   CONFIG_CW_ENTROPY_SINK_HOST,   sizeof(c->sink_host));
    strlcpy(c->vial_id,     CONFIG_CW_ENTROPY_VIAL_ID,     sizeof(c->vial_id));
    c->sink_port       = CONFIG_CW_ENTROPY_SINK_PORT;
    c->push_enabled    = true;
    c->push_interval_ms = CONFIG_CW_ENTROPY_PUSH_INTERVAL_MS;
    c->frame_ttl_ms    = CONFIG_CW_ENTROPY_FRAME_TTL_MS;
    c->wire_fmt        = (CONFIG_CW_ENTROPY_WIRE_FMT == 1)
                       ? CW_WIRE_RAW_HTTP : CW_WIRE_CHVS_TCP;
    c->sha3_bits       = (CONFIG_CW_ENTROPY_SHA3_BITS == 512) ? CW_SHA3_512 : CW_SHA3_256;
    c->entropy_enabled = true;
}

esp_err_t cw_cfg_load(void)
{
    /* Start from defaults, then overlay anything persisted in NVS. */
    cfg_apply_defaults();

    nvs_handle_t h;
    esp_err_t ret = nvs_open(CW_NVS_NS, NVS_READONLY, &h);
    if (ret == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGI(TAG, "No saved config — using Kconfig defaults");
        return ESP_OK;
    }
    if (ret != ESP_OK) {
        ESP_LOGW(TAG, "nvs_open(load) failed: %s — using defaults", esp_err_to_name(ret));
        return ESP_OK;
    }

    cw_runtime_cfg_t *c = &g_cw.cfg;

    /* Only overlay a stored string if it is non-empty — an empty saved
     * URL must not silently wipe the Kconfig default. */
    char tmp[CW_FORWARD_URL_MAX];
    size_t len = sizeof(tmp);
    if (nvs_get_str(h, CW_NVS_K_URL, tmp, &len) == ESP_OK && tmp[0])
        strlcpy(c->forward_url, tmp, sizeof(c->forward_url));

    len = sizeof(tmp);
    if (nvs_get_str(h, CW_NVS_K_VIAL, tmp, &len) == ESP_OK && tmp[0])
        strlcpy(c->vial_id, tmp, sizeof(c->vial_id));

    len = sizeof(tmp);
    if (nvs_get_str(h, CW_NVS_K_HOST, tmp, &len) == ESP_OK && tmp[0])
        strlcpy(c->sink_host, tmp, sizeof(c->sink_host));

    uint16_t p16;
    if (nvs_get_u16(h, CW_NVS_K_PORT, &p16) == ESP_OK && p16 != 0)
        c->sink_port = p16;

    uint8_t u8;
    if (nvs_get_u8(h, CW_NVS_K_PUSH_EN, &u8) == ESP_OK) c->push_enabled = u8;
    if (nvs_get_u8(h, CW_NVS_K_ENT_EN,  &u8) == ESP_OK) c->entropy_enabled = u8;
    if (nvs_get_u8(h, CW_NVS_K_WIRE,    &u8) == ESP_OK)
        c->wire_fmt = (u8 == 1) ? CW_WIRE_RAW_HTTP : CW_WIRE_CHVS_TCP;

    uint32_t u32;
    if (nvs_get_u32(h, CW_NVS_K_PUSH_MS, &u32) == ESP_OK) c->push_interval_ms = u32;
    if (nvs_get_u32(h, CW_NVS_K_TTL_MS,  &u32) == ESP_OK && u32 >= 1000) c->frame_ttl_ms = u32;

    uint16_t u16;
    if (nvs_get_u16(h, CW_NVS_K_SHA3, &u16) == ESP_OK)
        c->sha3_bits = (u16 == 512) ? CW_SHA3_512 : CW_SHA3_256;

    nvs_close(h);
    ESP_LOGI(TAG, "Config loaded: wire=%s sink=%s:%u vial=%s url=%s "
                  "push=%d/%lums ttl=%lums sha3=%d ent=%d",
             (c->wire_fmt == CW_WIRE_RAW_HTTP) ? "RAW_HTTP" : "CHVS_TCP",
             c->sink_host, (unsigned)c->sink_port, c->vial_id, c->forward_url,
             c->push_enabled, (unsigned long)c->push_interval_ms,
             (unsigned long)c->frame_ttl_ms,
             (int)c->sha3_bits, c->entropy_enabled);
    return ESP_OK;
}

esp_err_t cw_cfg_save(void)
{
    nvs_handle_t h;
    esp_err_t ret = nvs_open(CW_NVS_NS, NVS_READWRITE, &h);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open(save) failed: %s", esp_err_to_name(ret));
        return ret;
    }

    /* Snapshot under the mutex so we don't write a half-updated struct. */
    cw_runtime_cfg_t snap;
    if (xSemaphoreTake(g_cw.cfg_mutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
        snap = g_cw.cfg;
        xSemaphoreGive(g_cw.cfg_mutex);
    } else {
        nvs_close(h);
        ESP_LOGE(TAG, "cfg_mutex timeout in save");
        return ESP_ERR_TIMEOUT;
    }

    nvs_set_str(h, CW_NVS_K_URL,     snap.forward_url);
    nvs_set_str(h, CW_NVS_K_VIAL,    snap.vial_id);
    nvs_set_str(h, CW_NVS_K_HOST,    snap.sink_host);
    nvs_set_u16(h, CW_NVS_K_PORT,    snap.sink_port);
    nvs_set_u8 (h, CW_NVS_K_PUSH_EN, snap.push_enabled ? 1 : 0);
    nvs_set_u8 (h, CW_NVS_K_ENT_EN,  snap.entropy_enabled ? 1 : 0);
    nvs_set_u8 (h, CW_NVS_K_WIRE,    (snap.wire_fmt == CW_WIRE_RAW_HTTP) ? 1 : 0);
    nvs_set_u32(h, CW_NVS_K_PUSH_MS, snap.push_interval_ms);
    nvs_set_u32(h, CW_NVS_K_TTL_MS,  snap.frame_ttl_ms);
    nvs_set_u16(h, CW_NVS_K_SHA3,    (uint16_t)snap.sha3_bits);

    ret = nvs_commit(h);
    nvs_close(h);
    if (ret == ESP_OK) ESP_LOGI(TAG, "Config saved to NVS");
    else               ESP_LOGE(TAG, "nvs_commit failed: %s", esp_err_to_name(ret));
    return ret;
}

/* ════════════════════════════════════════════════════
 *  Banner / sysinfo
 * ════════════════════════════════════════════════════ */
static void print_banner(void)
{
    ESP_LOGI(TAG, "");
    ESP_LOGI(TAG, "+==========================================+");
    ESP_LOGI(TAG, "|  ChaosWatcher v%s  CHIRASU Watcher Node |", CW_VERSION_STRING);
    ESP_LOGI(TAG, "|  Jupiter Labs  ESP32-P4 + C6 WiFi 6      |");
    ESP_LOGI(TAG, "|  camera + mic + motion + entropy mesh    |");
    ESP_LOGI(TAG, "+==========================================+");
    ESP_LOGI(TAG, "");
}

static void print_sys_info(void)
{
    esp_chip_info_t chip;
    esp_chip_info(&chip);
    uint32_t flash_sz = 0;
    esp_flash_get_size(NULL, &flash_sz);

    ESP_LOGI(TAG, "Chip: ESP32-P4, cores: %d, rev: %d", chip.cores, chip.revision);
    ESP_LOGI(TAG, "Flash: %lu MB", (unsigned long)(flash_sz / (1024 * 1024)));
    ESP_LOGI(TAG, "PSRAM: %u KB", (unsigned)(esp_psram_get_size() / 1024));
    ESP_LOGI(TAG, "Free heap: %lu B  Free PSRAM: %u B",
             (unsigned long)esp_get_free_heap_size(),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
}

/* ════════════════════════════════════════════════════
 *  Shared state init (all static / boot-time allocation)
 * ════════════════════════════════════════════════════ */
static esp_err_t init_shared_state(void)
{
    g_cw.frame_mutex   = xSemaphoreCreateMutex();
    g_cw.audio_mutex   = xSemaphoreCreateMutex();
    g_cw.stats_mutex   = xSemaphoreCreateMutex();
    g_cw.entropy_mutex = xSemaphoreCreateMutex();
    g_cw.rf_mutex      = xSemaphoreCreateMutex();
    g_cw.cfg_mutex     = xSemaphoreCreateMutex();

    if (!g_cw.frame_mutex || !g_cw.audio_mutex || !g_cw.stats_mutex ||
        !g_cw.entropy_mutex || !g_cw.rf_mutex || !g_cw.cfg_mutex) {
        ESP_LOGE(TAG, "Failed to create mutexes");
        return ESP_ERR_NO_MEM;
    }

    /* Frame double-buffer in PSRAM. This is only a FLOOR: the real size
     * depends on the sensor mode, which is not known until the camera
     * brings the sensor up, so cw_camera.c grows these to fit and updates
     * .cap. Sized here for a small frame so a camera-less build is cheap. */
    for (int i = 0; i < 2; i++) {
        /* JPEG output buffers are DMA targets for the hardware encoder,
         * which requires cache-line alignment. heap_caps_malloc does not
         * guarantee it, which is what produced "jpeg encode bit stream is
         * not aligned" on every frame. The SIZE must be a cache-line
         * multiple too, so the encoder's final burst stays in-bounds. */
        g_cw.frame_buf[i].data = heap_caps_aligned_alloc(64, CW_FRAME_BUF_MIN, MALLOC_CAP_SPIRAM);
        if (!g_cw.frame_buf[i].data) {
            ESP_LOGE(TAG, "Failed to alloc frame buffer %d in PSRAM", i);
            return ESP_ERR_NO_MEM;
        }
        g_cw.frame_buf[i].len = 0;
        g_cw.frame_buf[i].cap = CW_FRAME_BUF_MIN;
    }
    g_cw.frame_active = 0;

    /* Motion defaults */
    g_cw.motion_detect_on = false;
    g_cw.motion_threshold = CONFIG_CW_MOTION_THRESHOLD;
    g_cw.motion_min_pct   = CONFIG_CW_MOTION_MIN_CHANGED_PCT;
    g_cw.cam_hd_mode      = false;

    /* Entropy stats default to a sane zeroed state; sources fill in. */
    g_cw.entropy.sha3_bits = CW_SHA3_256;

    ESP_LOGI(TAG, "Shared state ready (2x200KB frame buffers in PSRAM)");
    return ESP_OK;
}

static esp_err_t init_event_loop(void)
{
    esp_event_loop_args_t loop_args = {
        .queue_size      = 32,
        .task_name       = "cw_events",
        .task_priority   = 5,
        .task_stack_size = 4096,
        .task_core_id    = tskNO_AFFINITY,
    };
    esp_err_t ret = esp_event_loop_create(&loop_args, &g_cw.event_loop);
    if (ret != ESP_OK) ESP_LOGE(TAG, "event loop create: %s", esp_err_to_name(ret));
    return ret;
}

static esp_err_t init_mdns(void)
{
    esp_err_t ret = mdns_init();
    if (ret != ESP_OK) { ESP_LOGW(TAG, "mDNS init: %s", esp_err_to_name(ret)); return ret; }
    mdns_hostname_set(CONFIG_CW_HOSTNAME);
    mdns_instance_name_set(CW_NODE_NAME);
    mdns_service_add(NULL, "_http", "_tcp", 80, NULL, 0);
    mdns_service_add(NULL, "_chaoswatcher", "_tcp", 80, NULL, 0);
    ESP_LOGI(TAG, "mDNS: %s.local", CONFIG_CW_HOSTNAME);
    return ESP_OK;
}

/* ════════════════════════════════════════════════════
 *  app_main
 * ════════════════════════════════════════════════════ */
void app_main(void)
{
    esp_err_t ret;
    print_banner();

    /* ── Stage 1: Foundation ── */
    ESP_LOGI(TAG, "-- Stage 1: Foundation --");
    ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "NVS needs erase...");
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(init_event_loop());
    ESP_ERROR_CHECK(init_shared_state());
    print_sys_info();

    /* ── Stage 2: Config ── */
    ESP_LOGI(TAG, "-- Stage 2: Config --");
    cw_cfg_load();
    /* Mirror loaded SHA3 width into the live entropy stats view. */
    g_cw.entropy.sha3_bits = g_cw.cfg.sha3_bits;

    /* USB serial route. Off by default; when on, UART0 switches to framed
     * records from here on (everything before this is plain text). */
    if (cw_serial_init() != ESP_OK)
        ESP_LOGW(TAG, "serial route init failed - console stays plain text");

    /* PQC link: loads its identity and pairing from NVS. The identity key
     * is only created later, from a block that passed the entropy gate. */
    if (cw_link_init() != ESP_OK)
        ESP_LOGW(TAG, "cwlink init failed - encrypted link unavailable");

    /* ── Stage 3: Network ── */
    ESP_LOGI(TAG, "-- Stage 3: Network --");
    ESP_ERROR_CHECK(cw_wifi_init());

    ESP_LOGI(TAG, "Waiting for WiFi...");
    int waited = 0;
    while (!g_cw.stats.wifi_connected && waited < 30) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        waited++;
    }
    if (!g_cw.stats.wifi_connected)
        ESP_LOGW(TAG, "WiFi not up after 30s — continuing (push will retry)");

    init_mdns();

    /* ── Stage 4: Sources (camera + mic + motion + sensors) ── */
    ESP_LOGI(TAG, "-- Stage 4: Sources --");
    ESP_ERROR_CHECK(cw_sources_init());

    /* ── Stage 5: Entropy orchestrator ── */
#if CONFIG_CW_ENTROPY_ENABLE
    if (g_cw.cfg.entropy_enabled) {
        ESP_LOGI(TAG, "-- Stage 5: Entropy Harvester --");
        /* Not fatal. The harvester needs ~56 KB of PSRAM for its scoring
         * windows; if that fails we still want the camera, mic, motion
         * detection and dashboard to come up rather than panicking the
         * whole node. */
        ret = cw_entropy_init();
        if (ret != ESP_OK)
            ESP_LOGE(TAG, "entropy init failed: %s — continuing without the "
                          "harvester (camera/mic/motion unaffected)",
                     esp_err_to_name(ret));
    } else {
        ESP_LOGI(TAG, "-- Entropy disabled in runtime config --");
    }
#else
    ESP_LOGI(TAG, "-- Entropy compiled out --");
#endif

    /* ── Stage 6: Web ── */
    ESP_LOGI(TAG, "-- Stage 6: Web --");
    ESP_ERROR_CHECK(cw_web_init());

    ESP_LOGI(TAG, "");
    ESP_LOGI(TAG, "========================================");
    ESP_LOGI(TAG, "  ChaosWatcher ONLINE — %s", g_cw.stats.ip_addr);
    ESP_LOGI(TAG, "  Dashboard: http://%s.local", CONFIG_CW_HOSTNAME);
    ESP_LOGI(TAG, "========================================");
    ESP_LOGI(TAG, "");

    /* Sample dual-core CPU utilization every 2 s using FreeRTOS runtime stats
     * (IDLE0 / IDLE1 delta vs wall-clock total delta). Static array avoids
     * heap churn. */
    static TaskStatus_t s_tasks[48];
    uint32_t prev_tot = 0, prev_i0 = 0, prev_i1 = 0;
    bool cpu_primed = false;

    while (1) {
        vTaskDelay(pdMS_TO_TICKS(2000));
#if CONFIG_FREERTOS_GENERATE_RUN_TIME_STATS
        uint32_t cur_tot = 0, cur_i0 = 0, cur_i1 = 0;
        bool has_i0 = false, has_i1 = false;
        UBaseType_t n = uxTaskGetSystemState(s_tasks, 48, &cur_tot);
        for (UBaseType_t i = 0; i < n; i++) {
            if (strcmp(s_tasks[i].pcTaskName, "IDLE0") == 0) {
                cur_i0 = s_tasks[i].ulRunTimeCounter; has_i0 = true;
            } else if (strcmp(s_tasks[i].pcTaskName, "IDLE1") == 0) {
                cur_i1 = s_tasks[i].ulRunTimeCounter; has_i1 = true;
            }
        }
        if (cpu_primed && has_i0 && has_i1) {
            uint32_t dt = cur_tot - prev_tot;
            if (dt > 0) {
                float u0 = 100.0f * (1.0f - (float)(cur_i0 - prev_i0) / (float)dt);
                float u1 = 100.0f * (1.0f - (float)(cur_i1 - prev_i1) / (float)dt);
                if (u0 < 0.0f) u0 = 0.0f; else if (u0 > 100.0f) u0 = 100.0f;
                if (u1 < 0.0f) u1 = 0.0f; else if (u1 > 100.0f) u1 = 100.0f;
                if (xSemaphoreTake(g_cw.stats_mutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                    g_cw.stats.cpu0_pct      = u0;
                    g_cw.stats.cpu1_pct      = u1;
                    g_cw.stats.cpu_usage_pct = 0.5f * (u0 + u1);
                    xSemaphoreGive(g_cw.stats_mutex);
                }
            }
        }
        if (has_i0 && has_i1) {
            prev_tot = cur_tot; prev_i0 = cur_i0; prev_i1 = cur_i1;
            cpu_primed = true;
        }
#endif
    }
}
