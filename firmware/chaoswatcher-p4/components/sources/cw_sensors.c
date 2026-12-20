/*
 * ChaosWatcher v2 — Sensor entropy taps (cw_sensors.c)
 *
 * Raw-noise sources beyond camera/mic:
 *
 *   CW_SRC_ADC      floating ADC1 pins (GPIO20/21/22 on P4; GPIO14-19 are
 *                   reserved for the C6 SDIO bus) — analog quantization noise.
 *   CW_SRC_THERMAL  internal temperature sensor LSB jitter.
 *   CW_SRC_TIMING   asynchronous cycle-counter phase jitter sampled at real
 *                   hardware/radio/DMA wakeups (camera, mic, BLE, WiFi).
 *   CW_SRC_RNG_P4   esp_random() — Tier-2 stir only.
 *   CW_SRC_RF_WIFI  passive AP link RSSI multipath delta + RPC timing jitter.
 *   CW_SRC_RF_BT    passive BLE observer (NimBLE over Hosted VHCI/SDIO) —
 *                   arrival-jitter + per-emitter RSSI delta (no MACs stored).
 */

#include "cw_sources.h"
#include "chaoswatcher.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_cpu.h"
#include "esp_adc/adc_oneshot.h"
#include "driver/i2c_master.h"
#include "driver/gpio.h"
#include "esp_rom_sys.h"
#include "driver/temperature_sensor.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "freertos/event_groups.h"
#include <string.h>
#include <math.h>
#include <stdlib.h>

#if CONFIG_BT_NIMBLE_ENABLED && CONFIG_ESP_HOSTED_ENABLE_BT_NIMBLE
#include "esp_hosted.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_gap.h"
#define CW_HAS_HOSTED_BLE 1
#else
#define CW_HAS_HOSTED_BLE 0
#endif

static const char *TAG = "cw_sensors";

/* SDIO bus to the ESP32-C6 WiFi coprocessor, from the esp_hosted
 * pinout this board reports at boot:
 *   D0[14] D1[15] D2[16] D3[17] CLK[18] CMD[19]
 * Nothing else may claim these pads while WiFi is up. */
#define CW_SDIO_GPIO_LO  14
#define CW_SDIO_GPIO_HI  19

/* Entropy drains implemented in cw_camera.c / cw_mic.c. */
extern size_t cw_cam_entropy_drain(uint8_t *out, size_t want);
extern size_t cw_mic_entropy_drain(uint8_t *out, size_t want);

/* â”€â”€ ADC channel config (from Kconfig; P4 ADC1 ch0..2 = GPIO16/17/18) â”€â”€ */
#if CONFIG_CW_ENTROPY_ENABLE
  #define ADC_N   CONFIG_CW_ADC_CH_COUNT
#else
  #define ADC_N   0
#endif

static adc_oneshot_unit_handle_t s_adc1 = NULL;
static adc_channel_t  s_adc_ch[3];
static int            s_adc_n = 0;

static temperature_sensor_handle_t s_temp = NULL;
static int32_t s_last_scaled = INT32_MIN;   /* read_thermal: last reading emitted */

/* Timing-jitter state: async IRQ/DMA arrival cycle-counter phase ring. */
#define TIMING_ENT_RING  512
static uint32_t     s_last_ccount = 0;
static uint8_t      s_timing_ring[TIMING_ENT_RING];
static size_t       s_timing_head = 0;
static size_t       s_timing_tail = 0;
static portMUX_TYPE s_timing_lock = portMUX_INITIALIZER_UNLOCKED;

void cw_timing_tap(void)
{
    uint32_t now = esp_cpu_get_cycle_count();
    portENTER_CRITICAL(&s_timing_lock);
    uint32_t d = now - s_last_ccount;
    s_last_ccount = now;
    uint8_t b = (uint8_t)((d & 0xFFu) ^ ((d >> 8) & 0xFFu) ^ ((d >> 16) & 0xFFu));
    size_t nh = (s_timing_head + 1) % TIMING_ENT_RING;
    if (nh != s_timing_tail) {
        s_timing_ring[s_timing_head] = b;
        s_timing_head = nh;
    }
    portEXIT_CRITICAL(&s_timing_lock);
}

/* â”€â”€ helper: set per-source enabled/credited flags safely â”€â”€ */
static void mark_source(cw_entropy_src_t id, bool enabled, bool credited)
{
    /* Called only at init, before the orchestrator task starts; still guard
     * with the mutex to be consistent with all other writers. */
    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        cw_src_stat_t *s = &g_cw.entropy.src[id];
        s->enabled   = enabled;
        s->credited  = credited;
        s->health_ok = true;
        s->warm      = false;
        /* Health-test cutoffs are NOT set here. cw_entropy_init() derives
         * them from the claimed min-entropy via cw_health_init(), so the
         * cutoffs and the credit cap can never drift apart. The old fixed
         * apt_cutoff of 410/512 (~80%) was far too lax: NIST SP 800-90B at
         * alpha=2^-20 wants 13 for a claim of 8 bits/byte, and 62 at 4. */
        xSemaphoreGive(g_cw.entropy_mutex);
    }
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 *  Init
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */
static esp_err_t init_adc(void)
{
#if ADC_N > 0
    adc_oneshot_unit_init_cfg_t unit_cfg = {
        .unit_id = ADC_UNIT_1,
        .ulp_mode = ADC_ULP_MODE_DISABLE,
    };
    esp_err_t ret = adc_oneshot_new_unit(&unit_cfg, &s_adc1);
    if (ret != ESP_OK) {
        ESP_LOGW(TAG, "ADC unit init failed: %s", esp_err_to_name(ret));
        return ret;
    }

    /* P4 ADC1: channel index == (gpio - 16). We trust Kconfig GPIOs are
     * ADC1-capable (16..23); map them to channels. */
    const int gpios[3] = { CONFIG_CW_ADC_GPIO_0, CONFIG_CW_ADC_GPIO_1, CONFIG_CW_ADC_GPIO_2 };
    adc_oneshot_chan_cfg_t ch_cfg = {
        .atten    = ADC_ATTEN_DB_12,   /* widest range -> noisiest LSBs */
        .bitwidth = ADC_BITWIDTH_DEFAULT,
    };

    s_adc_n = 0;
    for (int i = 0; i < ADC_N && i < 3; i++) {
        int gpio = gpios[i];
        /* HARD REFUSAL: GPIO14-19 are the SDIO bus to the C6 WiFi
         * coprocessor (D0-D3, CLK, CMD). Handing one to the ADC
         * reassigns the pad; the first conversion corrupts the bus and
         * esp_hosted reboots the P4 with "Unrecoverable host sdio
         * state". A config typo must never be able to do that. */
        if (gpio >= CW_SDIO_GPIO_LO && gpio <= CW_SDIO_GPIO_HI) {
            ESP_LOGE(TAG, "REFUSING GPIO%d as an ADC tap: it is part of the"
                          " SDIO bus to the C6 (GPIO%d-%d). Sampling it would"
                          " kill WiFi and reboot the board. Move it to"
                          " GPIO20-23.", gpio, CW_SDIO_GPIO_LO, CW_SDIO_GPIO_HI);
            continue;
        }
        if (gpio < 16 || gpio > 23) {
            ESP_LOGW(TAG, "GPIO%d not ADC1-capable on P4, skipping", gpio);
            continue;
        }
        adc_channel_t ch = (adc_channel_t)(gpio - 16);
        if (adc_oneshot_config_channel(s_adc1, ch, &ch_cfg) == ESP_OK) {
            s_adc_ch[s_adc_n++] = ch;
            ESP_LOGI(TAG, "ADC entropy tap: GPIO%d -> ADC1_CH%d", gpio, (int)ch);
        }
    }
    return (s_adc_n > 0) ? ESP_OK : ESP_ERR_NOT_FOUND;
#else
    return ESP_OK;
#endif
}

static esp_err_t init_thermal(void)
{
    temperature_sensor_config_t cfg = TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
    esp_err_t ret = temperature_sensor_install(&cfg, &s_temp);
    if (ret == ESP_OK) ret = temperature_sensor_enable(s_temp);
    if (ret != ESP_OK) ESP_LOGW(TAG, "temp sensor: %s", esp_err_to_name(ret));
    return ret;
}

float cw_sensors_chip_temp_c(void)
{
    float t = 0.0f;
    if (s_temp) temperature_sensor_get_celsius(s_temp, &t);
    return t;
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 *  RF-observe background task â€” publishes g_cw.rf
 *  Pure ambient density + signal statistics. No MACs stored.
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */
/* ── Passive RF Movement Harvester (BLE + WiFi RSSI) ──
 * Zero active WiFi scans (never leaves the AP channel or stalls SDIO/video)
 * and zero MAC addresses stored or exposed.
 *
 *  - Passive BLE observer (NimBLE over Hosted VHCI/SDIO, 25% duty cycle):
 *    hashes each ambient advertiser to an ephemeral 16-bit tag, tracks per-
 *    emitter RSSI movement (|delta RSSI|), packet rate, and harvests arrival-
 *    jitter + RSSI-movement bytes into s_rf_bt_ring.
 *  - Passive WiFi link movement (4 Hz esp_wifi_sta_get_ap_info):
 *    tracks AP RSSI multipath fluctuations (|delta RSSI|) and SDIO/radio RPC
 *    microsecond timing jitter into s_rf_wifi_ring. */

#define RF_ENT_RING  512
static uint8_t         s_rf_wifi_ring[RF_ENT_RING];
static volatile size_t s_rf_wifi_head = 0, s_rf_wifi_tail = 0;
static uint8_t         s_rf_bt_ring[RF_ENT_RING];
static volatile size_t s_rf_bt_head = 0, s_rf_bt_tail = 0;

static inline void rf_ring_push(uint8_t *ring, volatile size_t *head,
                                volatile size_t *tail, uint8_t b)
{
    size_t nh = (*head + 1) % RF_ENT_RING;
    if (nh != *tail) { ring[*head] = b; *head = nh; }
}

static size_t rf_ring_drain(const uint8_t *ring, volatile size_t *head,
                            volatile size_t *tail, uint8_t *out, size_t want)
{
    size_t got = 0;
    while (got < want && *tail != *head) {
        out[got++] = ring[*tail];
        *tail = (*tail + 1) % RF_ENT_RING;
    }
    return got;
}

static int rssi_to_bin(int8_t r)
{
    int bin = ((int)r + 100) / 10;
    if (bin < 0) bin = 0;
    if (bin >= CW_RF_MAX_RSSI_BINS) bin = CW_RF_MAX_RSSI_BINS - 1;
    return bin;
}

/* ── Passive BLE observer state (ephemeral hashed tags, no MACs) ── */
#define BT_PEER_SLOTS      32
#define BT_PEER_TTL_US     (25LL * 1000000LL)
#define RF_FLUX_WINDOW_S   15

typedef struct {
    uint16_t tag;
    int8_t   last_rssi;
    int64_t  last_seen_us;
} bt_peer_t;

static bt_peer_t    s_bt_peers[BT_PEER_SLOTS];
static portMUX_TYPE s_bt_lock = portMUX_INITIALIZER_UNLOCKED;
static uint32_t     s_bt_pkts_sec = 0;
static uint32_t     s_bt_delta_sec = 0;
static int64_t      s_bt_last_adv_us = 0;
static volatile bool s_bt_ready = false;
static volatile bool s_bt_scanning = false;

#if CW_HAS_HOSTED_BLE
static uint16_t hash_ble_addr(const uint8_t addr[6])
{
    uint16_t h = 0x811C;
    for (int i = 0; i < 6; i++) {
        h ^= addr[i];
        h = (uint16_t)(h * 0x0193);
    }
    return h ? h : 1;
}

static void ble_trigger_passive_burst(int32_t duration_ms);

static int ble_gap_cb(struct ble_gap_event *ev, void *arg)
{
    (void)arg;
    if (ev->type == BLE_GAP_EVENT_DISC) {
        int64_t now = esp_timer_get_time();
        int8_t rssi = ev->disc.rssi;
        uint16_t tag = hash_ble_addr(ev->disc.addr.val);

        uint8_t pay_xor = 0;
        for (uint8_t i = 0; i < ev->disc.length_data && i < 31; i++) {
            pay_xor ^= ev->disc.data[i];
        }

        int delta = 0;
        int64_t dt_us = 0;

        portENTER_CRITICAL(&s_bt_lock);
        dt_us = (s_bt_last_adv_us > 0) ? (now - s_bt_last_adv_us) : 0;
        s_bt_last_adv_us = now;
        s_bt_pkts_sec++;

        int slot = -1, oldest = 0;
        int64_t oldest_ts = INT64_MAX;
        for (int i = 0; i < BT_PEER_SLOTS; i++) {
            if (s_bt_peers[i].tag == tag) { slot = i; break; }
            if (s_bt_peers[i].tag == 0 || (now - s_bt_peers[i].last_seen_us) > BT_PEER_TTL_US) {
                if (slot < 0) slot = i;
            }
            if (s_bt_peers[i].last_seen_us < oldest_ts) {
                oldest_ts = s_bt_peers[i].last_seen_us;
                oldest = i;
            }
        }
        if (slot < 0) slot = oldest;
        if (s_bt_peers[slot].tag == tag && (now - s_bt_peers[slot].last_seen_us) <= BT_PEER_TTL_US) {
            delta = (int)rssi - (int)s_bt_peers[slot].last_rssi;
            int ad = (delta < 0) ? -delta : delta;
            if (ad > 30) ad = 30;
            /* Small deadband removes stationary 3-channel adv jitter from the
             * movement meter while raw delta still feeds the entropy ring. */
            if (ad > 2) s_bt_delta_sec += (uint32_t)(ad - 2);
        }
        s_bt_peers[slot].tag = tag;
        s_bt_peers[slot].last_rssi = rssi;
        s_bt_peers[slot].last_seen_us = now;
        portEXIT_CRITICAL(&s_bt_lock);

        /* Harvest physical BLE arrival jitter + RSSI multipath movement. */
        cw_timing_tap();
        uint8_t b0 = (uint8_t)((uint8_t)rssi ^ (uint8_t)(delta << 3) ^
                               (uint8_t)(dt_us & 0xFF) ^ pay_xor);
        rf_ring_push(s_rf_bt_ring, &s_rf_bt_head, &s_rf_bt_tail, b0);
        if (delta != 0) {
            uint8_t b1 = (uint8_t)(((dt_us >> 8) & 0xFF) ^ (tag & 0xFF) ^
                                   (uint8_t)(delta * 17));
            rf_ring_push(s_rf_bt_ring, &s_rf_bt_head, &s_rf_bt_tail, b1);
        }
        return 0;
    }
    if (ev->type == BLE_GAP_EVENT_DISC_COMPLETE) {
        /* Burst complete — leave radio 100% idle for WiFi until next slot. */
        s_bt_scanning = false;
    }
    return 0;
}

static void ble_trigger_passive_burst(int32_t duration_ms)
{
    if (!s_bt_ready || s_bt_scanning) return;

    uint8_t own_addr_type = BLE_OWN_ADDR_PUBLIC;
    ble_hs_id_infer_auto(0, &own_addr_type);

    struct ble_gap_disc_params dp;
    memset(&dp, 0, sizeof(dp));
    dp.passive           = 1;   /* 100% passive receive-only */
    dp.filter_duplicates = 0;   /* keep every packet to measure RSSI movement */
    dp.limited           = 0;
    dp.filter_policy     = 0;
    dp.itvl              = 48;  /* 30 ms interval inside the short burst */
    dp.window            = 44;  /* 27.5 ms window — sweeps all 3 adv channels */

    s_bt_scanning = true;
    int rc = ble_gap_disc(own_addr_type, duration_ms, &dp, ble_gap_cb, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        s_bt_scanning = false;
        CW_LOGW_EVERY(10000, TAG, "BLE passive burst rc=%d", rc);
    }
}

static void ble_on_reset(int reason)
{
    s_bt_scanning = false;
    ESP_LOGW(TAG, "BLE host reset (reason=%d)", reason);
}

static void ble_on_sync(void)
{
    s_bt_ready = true;
    mark_source(CW_SRC_RF_BT, true, false);
    ESP_LOGI(TAG, "BLE VHCI host synced — passive burst observer ready");
    ble_trigger_passive_burst(250);
}

static void ble_host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static esp_err_t init_passive_ble(void)
{
    /* Start NimBLE host over Hosted VHCI/SDIO directly first: factory C6
     * firmware already brings up BLE HCI over SDIO on boot and does not
     * implement the newer Req_FeatureControl (0x183) RPC. */
    esp_err_t ret = nimble_port_init();
    if (ret != ESP_OK) {
        ESP_LOGW(TAG, "nimble_port_init: %s", esp_err_to_name(ret));
        return ret;
    }
    ble_hs_cfg.reset_cb = ble_on_reset;
    ble_hs_cfg.sync_cb  = ble_on_sync;
    nimble_port_freertos_init(ble_host_task);

    /* Wait briefly for VHCI sync; if a newer C6 firmware starts BT off,
     * fall back to explicit hosted BT controller init/enable RPCs. */
    for (int i = 0; i < 20 && !s_bt_ready; i++) {
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    if (!s_bt_ready) {
        ESP_LOGI(TAG, "BLE VHCI not yet synced; requesting C6 BT controller enable");
        if (esp_hosted_bt_controller_init() == ESP_OK) {
            esp_hosted_bt_controller_enable();
        }
    }
    return ESP_OK;
}
#endif

/* ── Passive WiFi + BLE movement aggregator task (4 Hz WiFi, 1 Hz publish) ── */
static void rf_observe_task(void *arg)
{
    (void)arg;
#if CW_HAS_HOSTED_BLE
    init_passive_ble();
#endif
    uint32_t wifi_delta_ring[RF_FLUX_WINDOW_S] = {0};
    uint32_t bt_delta_ring[RF_FLUX_WINDOW_S]   = {0};
    uint32_t bt_pkts_ring[RF_FLUX_WINDOW_S]    = {0};
    int      win_idx = 0;

    int8_t   prev_wifi_rssi = 0;
    bool     have_prev_wifi = false;
    uint32_t wifi_delta_sec = 0;
    uint8_t  wifi_ch = 0;
    int8_t   wifi_last_rssi = 0;
    bool     wifi_valid = false;
    int      tick = 0;
    int      ble_wait_s = 0;

    while (1) {
        vTaskDelay(pdMS_TO_TICKS(500));

        if (g_cw.stats.wifi_connected) {
            wifi_ap_record_t ap;
            int64_t t0 = esp_timer_get_time();
            esp_err_t r = esp_wifi_sta_get_ap_info(&ap);
            int64_t t1 = esp_timer_get_time();
            if (r == ESP_OK) {
                int delta = have_prev_wifi ? ((int)ap.rssi - (int)prev_wifi_rssi) : 0;
                int ad = (delta < 0) ? -delta : delta;
                if (ad > 30) ad = 30;
                if (ad > 1) wifi_delta_sec += (uint32_t)(ad - 1);
                prev_wifi_rssi = ap.rssi;
                have_prev_wifi = true;
                wifi_last_rssi = ap.rssi;
                wifi_ch        = ap.primary;
                wifi_valid     = true;

                /* Harvest passive WiFi multipath delta + radio RPC timing jitter. */
                cw_timing_tap();
                uint32_t rpc_us = (uint32_t)(t1 - t0);
                uint32_t cyc = esp_cpu_get_cycle_count();
                uint8_t wb0 = (uint8_t)((uint8_t)ap.rssi ^ (uint8_t)(delta << 4) ^
                                        (uint8_t)(rpc_us & 0xFF) ^ (uint8_t)(cyc & 0xFF));
                rf_ring_push(s_rf_wifi_ring, &s_rf_wifi_head, &s_rf_wifi_tail, wb0);
                if (delta != 0) {
                    uint8_t wb1 = (uint8_t)(((rpc_us >> 4) & 0xFF) ^ (uint8_t)(delta * 29) ^
                                            (uint8_t)((cyc >> 8) & 0xFF));
                    rf_ring_push(s_rf_wifi_ring, &s_rf_wifi_head, &s_rf_wifi_tail, wb1);
                }
            }
        } else {
            have_prev_wifi = false;
            wifi_valid = false;
        }

        if (++tick < 2) continue;
        tick = 0;

#if CW_HAS_HOSTED_BLE
        /* Burst-schedule passive BLE so the C6 shared 2.4 GHz radio stays
         * 100% dedicated to WiFi between bursts (every 6 s during live video
         * streaming, every 2 s when headless). */
        int ble_period_s = g_cw.stats.stream_active ? 6 : 2;
        if (s_bt_ready && !s_bt_scanning && ++ble_wait_s >= ble_period_s) {
            ble_wait_s = 0;
            ble_trigger_passive_burst(g_cw.stats.stream_active ? 200 : 250);
        }
#endif

        /* Snapshot BLE per-second counters & active ambient emitters (15s TTL). */
        int64_t now = esp_timer_get_time();
        uint32_t bt_pkts = 0, bt_dsec = 0;
        uint16_t bt_active = 0;
        int32_t  rssi_sum = 0;
        int32_t  rssi_cnt = 0;
        int8_t   rssi_mn = 0, rssi_mx = -127;
        uint16_t hist[CW_RF_MAX_RSSI_BINS] = {0};

        portENTER_CRITICAL(&s_bt_lock);
        bt_pkts = s_bt_pkts_sec;   s_bt_pkts_sec  = 0;
        bt_dsec = s_bt_delta_sec;  s_bt_delta_sec = 0;
        for (int i = 0; i < BT_PEER_SLOTS; i++) {
            if (s_bt_peers[i].tag && (now - s_bt_peers[i].last_seen_us) <= BT_PEER_TTL_US) {
                int8_t rr = s_bt_peers[i].last_rssi;
                bt_active++;
                rssi_sum += rr;
                rssi_cnt++;
                if (rr < rssi_mn) rssi_mn = rr;
                if (rr > rssi_mx) rssi_mx = rr;
                hist[rssi_to_bin(rr)]++;
            }
        }
        portEXIT_CRITICAL(&s_bt_lock);

        if (wifi_valid) {
            rssi_sum += wifi_last_rssi;
            rssi_cnt++;
            if (wifi_last_rssi < rssi_mn) rssi_mn = wifi_last_rssi;
            if (wifi_last_rssi > rssi_mx) rssi_mx = wifi_last_rssi;
            hist[rssi_to_bin(wifi_last_rssi)]++;
        }

        wifi_delta_ring[win_idx] = wifi_delta_sec;
        bt_delta_ring[win_idx]   = bt_dsec;
        bt_pkts_ring[win_idx]    = bt_pkts;
        wifi_delta_sec = 0;
        win_idx = (win_idx + 1) % RF_FLUX_WINDOW_S;

        uint32_t w_sum = 0, b_sum = 0, pk_sum = 0;
        for (int i = 0; i < RF_FLUX_WINDOW_S; i++) {
            w_sum  += wifi_delta_ring[i];
            b_sum  += bt_delta_ring[i];
            pk_sum += bt_pkts_ring[i];
        }
        uint32_t bt_rate = (pk_sum > 0) ? ((pk_sum + RF_FLUX_WINDOW_S / 2) / RF_FLUX_WINDOW_S) : 0;
        if (pk_sum > 0 && bt_rate == 0) bt_rate = 1;

        /* Normalize combined 15 s RF movement flux (post-deadband) to 0..100%.
         * Quiet room sits around ~10-35%; physical motion spikes toward 100%. */
        float flux = (float)w_sum * 1.8f + (float)b_sum * 0.35f;
        float motion_pct = (flux > 100.0f) ? 100.0f : flux;

        cw_rf_obs_t obs = {0};
        obs.valid           = (wifi_valid || bt_active > 0);
        obs.timestamp_us    = now;
        obs.ap_count        = wifi_valid ? 1 : 0;
        obs.bt_count        = bt_active;
        obs.bt_pkts_s       = (uint16_t)(bt_rate > 65535 ? 65535 : bt_rate);
        obs.wifi_move       = (float)w_sum;
        obs.bt_move         = (float)b_sum;
        obs.rf_motion_pct   = motion_pct;
        obs.busiest_channel = wifi_ch;
        if (rssi_cnt > 0) {
            obs.rssi_min  = rssi_mn;
            obs.rssi_max  = rssi_mx;
            obs.rssi_mean = (int8_t)(rssi_sum / rssi_cnt);
            memcpy(obs.rssi_hist, hist, sizeof(hist));
        }

        if (xSemaphoreTake(g_cw.rf_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
            g_cw.rf = obs;
            xSemaphoreGive(g_cw.rf_mutex);
        }
    }
}

esp_err_t cw_sensors_init(void)
{
    init_adc();
    init_thermal();
    s_last_ccount = esp_cpu_get_cycle_count();

    /* Register sources: Tier-1 = credited, Tier-2 = stir only.
     * CW_SRC_RF_BT is marked enabled asynchronously once BLE VHCI syncs. */
    mark_source(CW_SRC_ADC,     (s_adc_n > 0), true);   /* Tier 1 */
    mark_source(CW_SRC_THERMAL, (s_temp != NULL), true);/* Tier 1 */
    mark_source(CW_SRC_TIMING,  true,  true);           /* Tier 1 */
    mark_source(CW_SRC_RNG_P4,  true,  false);          /* Tier 2 stir */
    mark_source(CW_SRC_RF_WIFI, true,  false);          /* Tier 2 passive WiFi movement */
    mark_source(CW_SRC_RF_BT,   false, false);          /* Tier 2 passive BLE movement  */
    /* camera + mic mark themselves Tier-1 in their own files. */

    xTaskCreate(rf_observe_task, "cw_rfobs", 4096, NULL, 3, NULL);

    ESP_LOGI(TAG, "Sensor taps ready: ADC=%d thermal=%d timing/RNG on | RF passive WiFi=1 BLE=starting",
             s_adc_n, (s_temp != NULL));
    return ESP_OK;
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 *  Umbrella init â€” called once from app_main.
 *  Brings up the proven peripherals then the new sensor taps.
 *  Camera/mic self-register as Tier-1 sources in their own init.
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */
/* ════════════════════════════════════════════════════
 *  Shared I2C / SCCB bus
 * ════════════════════════════════════════════════════
 * Both the ES8311 audio codec (0x18) and the OV5647 camera (0x36) sit
 * on this bus. It used to be created inside cw_mic_init(), which meant
 * the camera - initialised FIRST - had no way to reach its sensor.
 *
 * Internal pull-ups are enabled deliberately. They are weak and no
 * substitute for proper external resistors, but without them this
 * board's bus sat stuck low and every transaction failed with
 * "clear bus failed", taking out the codec AND the camera. */
#define CW_I2C_SDA_GPIO  7
#define CW_I2C_SCL_GPIO  8
#define CW_I2C_PORT      I2C_NUM_0

static i2c_master_bus_handle_t s_i2c_bus = NULL;
static int  s_i2c_diag_count  = 0;
static bool s_i2c_diag_has_0c = false;
static bool s_i2c_diag_has_18 = false;
static bool s_i2c_diag_has_36 = false;

i2c_master_bus_handle_t cw_i2c_bus(void)
{
    return s_i2c_bus;
}

void cw_i2c_get_diag(int *count, bool *has_0c, bool *has_18, bool *has_36)
{
    if (count)  *count  = s_i2c_diag_count;
    if (has_0c) *has_0c = s_i2c_diag_has_0c;
    if (has_18) *has_18 = s_i2c_diag_has_18;
    if (has_36) *has_36 = s_i2c_diag_has_36;
}

bool cw_i2c_probe_addr(uint8_t addr)
{
    if (!s_i2c_bus) return false;
    esp_log_level_set("i2c.master", ESP_LOG_NONE);
    esp_err_t r = i2c_master_probe(s_i2c_bus, addr, 30);
    esp_log_level_set("i2c.master", ESP_LOG_WARN);
    return (r == ESP_OK);
}

/* ── I2C bus recovery ──────────────────────────────────────────────
 * esptool resets the P4 via RTS, but the ES8311 and OV5647 keep their
 * power across that reset. If a slave was mid-transaction when the host
 * reset, it carries on holding SDA low waiting for clocks that never
 * come - and an I2C master brought up onto a low SDA is dead on
 * arrival. Every probe 'succeeds', because a stuck-low SDA looks
 * exactly like an ACK.
 *
 * That is what a scan reporting all 112 addresses means. Not 112
 * devices: one wedged slave.
 *
 * Recovery is the standard sequence - release SDA, pulse SCL until the
 * slave finishes whatever byte it thought it was sending, then issue a
 * STOP. Done by bit-banging GPIO BEFORE the I2C peripheral takes the
 * pins, because the peripheral cannot drive them once it has failed. */
static void cw_i2c_bus_recover(void)
{
    gpio_config_t io = {
        .pin_bit_mask = (1ULL << CW_I2C_SCL_GPIO) | (1ULL << CW_I2C_SDA_GPIO),
        .mode         = GPIO_MODE_INPUT_OUTPUT_OD,
        .pull_up_en   = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type    = GPIO_INTR_DISABLE,
    };
    if (gpio_config(&io) != ESP_OK) return;

    gpio_set_level(CW_I2C_SDA_GPIO, 1);
    gpio_set_level(CW_I2C_SCL_GPIO, 1);
    esp_rom_delay_us(200);   /* let a real bus RC settle before judging */

    if (gpio_get_level(CW_I2C_SDA_GPIO)) {
        gpio_reset_pin(CW_I2C_SDA_GPIO);
        gpio_reset_pin(CW_I2C_SCL_GPIO);
        return;                      /* bus already idle */
    }

    ESP_LOGW(TAG, "I2C SDA stuck LOW - a slave is mid-transaction from "
                  "before the reset. Clocking the bus free...");
    int pulses = 0;
    for (; pulses < 18 && gpio_get_level(CW_I2C_SDA_GPIO) == 0; pulses++) {
        gpio_set_level(CW_I2C_SCL_GPIO, 0); esp_rom_delay_us(5);
        gpio_set_level(CW_I2C_SCL_GPIO, 1); esp_rom_delay_us(5);
    }

    /* STOP condition: SDA rises while SCL is high. */
    gpio_set_level(CW_I2C_SDA_GPIO, 0); esp_rom_delay_us(5);
    gpio_set_level(CW_I2C_SCL_GPIO, 1); esp_rom_delay_us(5);
    gpio_set_level(CW_I2C_SDA_GPIO, 1); esp_rom_delay_us(5);

    if (gpio_get_level(CW_I2C_SDA_GPIO))
        ESP_LOGW(TAG, "I2C bus recovered after %d clock pulses", pulses);
    else
        ESP_LOGE(TAG, "I2C bus STILL stuck after %d pulses - power-cycle "
                      "the board (a reset does not reset the peripherals)",
                 pulses);

    gpio_reset_pin(CW_I2C_SDA_GPIO);
    gpio_reset_pin(CW_I2C_SCL_GPIO);
}

esp_err_t cw_i2c_init(void)
{
    if (s_i2c_bus) return ESP_OK;

    /* Give external power supplies and camera onboard regulators a short settle
     * window on cold power-up before probing the shared I2C bus. */
    vTaskDelay(pdMS_TO_TICKS(200));

    cw_i2c_bus_recover();

    i2c_master_bus_config_t cfg = {
        .clk_source        = I2C_CLK_SRC_DEFAULT,
        .i2c_port          = CW_I2C_PORT,
        .sda_io_num        = CW_I2C_SDA_GPIO,
        .scl_io_num        = CW_I2C_SCL_GPIO,
        .glitch_ignore_cnt = 7,
        /* EXTERNAL pull-ups. The board carries proper ones for its
         * onboard ES8311 and the camera connector; the P4's internal
         * pull-ups are ~45 kOhm, which against real bus capacitance
         * gives rise times far too slow for 100 kHz - the master samples
         * SDA before it reaches VIH and every transfer times out.
         *
         * I originally switched these ON after seeing "clear bus failed"
         * with them off, and read that as missing pull-ups. It was not:
         * it was a slave left holding SDA from the previous session,
         * which cw_i2c_bus_recover() above now clears. Weak internal
         * pull-ups then papered over it just well enough to work once,
         * which is why this has been erratic across boots. */
        .flags.enable_internal_pullup = false,
    };
    esp_err_t ret = i2c_new_master_bus(&cfg, &s_i2c_bus);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "I2C bus create failed: %s", esp_err_to_name(ret));
        return ret;
    }

    int found = 0, consec_timeout = 0;
    s_i2c_diag_count = 0;
    s_i2c_diag_has_0c = s_i2c_diag_has_18 = s_i2c_diag_has_36 = false;
    ESP_LOGI(TAG, "I2C scan on SDA=%d SCL=%d ...", CW_I2C_SDA_GPIO, CW_I2C_SCL_GPIO);
    /* The i2c driver logs an error per failed probe. Across 112 addresses
     * on a broken bus that is hundreds of lines that bury everything else,
     * so mute it for the duration and restore afterwards. */
    esp_log_level_set("i2c.master", ESP_LOG_NONE);
    for (uint8_t a = 0x08; a <= 0x77; a++) {
        esp_err_t pr = i2c_master_probe(s_i2c_bus, a, 20);
        if (pr != ESP_OK) {
            /* Only treat actual bus timeouts (not normal NACK / NOT_FOUND)
             * as a dead/unpulled bus. */
            if (pr == ESP_ERR_TIMEOUT && ++consec_timeout >= 12 && found == 0) {
                esp_log_level_set("i2c.master", ESP_LOG_WARN);
                ESP_LOGE(TAG, "I2C: first %d addresses all timed out - the bus "
                              "is not usable. SDA/SCL are not being pulled high. "
                              "Check pull-ups on GPIO%d/%d and that peripherals "
                              "are powered.", consec_timeout,
                         CW_I2C_SDA_GPIO, CW_I2C_SCL_GPIO);
                return ESP_ERR_INVALID_STATE;
            }
            continue;
        }
        consec_timeout = 0;
        const char *who = "";
        if (a == 0x0C) s_i2c_diag_has_0c = true;
        else if (a == 0x18) { who = " (ES8311 audio codec)"; s_i2c_diag_has_18 = true; }
        else if (a == 0x36) { who = " (OV5647 camera)";      s_i2c_diag_has_36 = true; }
        ESP_LOGI(TAG, "  I2C device @ 0x%02X%s", a, who);
        found++;
    }
    s_i2c_diag_count = found;
    /* A real board has a handful of devices. Anything approaching the
     * full 112-address space means SDA is low and every probe is a
     * phantom ACK - report the fault, not the phantoms. */
    esp_log_level_set("i2c.master", ESP_LOG_WARN);
    if (found > 16) {
        ESP_LOGE(TAG, "I2C scan ACKed %d of 112 addresses - SDA is stuck "
                      "LOW. These are phantom ACKs, not devices. Recovery "
                      "did not clear it; power-cycle the board.", found);
        return ESP_ERR_INVALID_STATE;
    }
    if (found == 0) {
        ESP_LOGE(TAG, "I2C scan found NOTHING - the bus is dead. Check "
                      "ribbon seating and orientation, pull-ups, and "
                      "peripheral power.");
    } else {
        ESP_LOGI(TAG, "I2C scan complete: %d device(s)", found);
    }
    return ESP_OK;
}

esp_err_t cw_sources_init(void)
{
    esp_err_t ret;

    /* Shared I2C first: the camera's SCCB and the audio codec both need
     * it, and the camera initialises before the mic. */
    if ((ret = cw_i2c_init()) != ESP_OK)
        ESP_LOGE(TAG, "I2C bus init failed: %s - camera and mic will both "
                      "be unavailable", esp_err_to_name(ret));

#if CONFIG_CW_CAMERA_ENABLE
    if ((ret = cw_camera_init()) != ESP_OK) {
        ESP_LOGE(TAG, "camera init failed: %s - continuing without video; "
                      "the entropy harvester and dashboard are unaffected",
                 esp_err_to_name(ret));
    }
#else
    ESP_LOGW(TAG, "camera disabled at build time (CONFIG_CW_CAMERA_ENABLE=n)");
#endif

    if ((ret = cw_mic_init()) != ESP_OK) {
        ESP_LOGW(TAG, "mic init failed: %s â€” continuing without mic", esp_err_to_name(ret));
    }
    if ((ret = cw_motion_init()) != ESP_OK) {
        ESP_LOGW(TAG, "motion init failed: %s â€” continuing", esp_err_to_name(ret));
    }
    if ((ret = cw_illum_init()) != ESP_OK) {
        ESP_LOGW(TAG, "illuminator init failed: %s", esp_err_to_name(ret));
    }
    if ((ret = cw_sensors_init()) != ESP_OK) {
        ESP_LOGW(TAG, "sensor taps partial: %s", esp_err_to_name(ret));
    }

    ESP_LOGI(TAG, "All sources initialized");
    return ESP_OK;
}

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
 *  Synchronous reads (called by the orchestrator)
 *  Each returns raw bytes; LSB-biased where the noise lives.
 * â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

static size_t read_adc(uint8_t *out, size_t want)
{
#if ADC_N > 0
    size_t got = 0;
    int stalls = 0;
    /* Bounded. The previous form looped forever if every conversion
     * failed: `got` never advanced and there was no exit condition. */
    while (got < want && s_adc_n > 0 && stalls < 8) {
        bool progressed = false;
        for (int i = 0; i < s_adc_n && got < want; i++) {
            int raw = 0;
            if (adc_oneshot_read(s_adc1, s_adc_ch[i], &raw) == ESP_OK) {
                /* Keep the low byte - that is where thermal and
                 * quantization noise dominate on a floating pin. */
                out[got++] = (uint8_t)(raw & 0xFF);
                progressed = true;
            }
        }
        if (!progressed) stalls++;
    }
    return got;
#else
    (void)out; (void)want; return 0;
#endif
}

static size_t read_thermal(uint8_t *out, size_t want)
{
    /* The die temperature sensor updates far slower than this function
     * can be called. The previous version read it in a tight loop and
     * emitted the resulting identical bytes. That is not entropy, and
     * under a correctly derived RCT cutoff (6 at a 4.0 bits/byte claim)
     * it would trip the health test within microseconds and exclude
     * thermal from the pool permanently.
     *
     * Emit a byte only when the reading actually changed. Returning
     * fewer bytes than asked is honest; duplicating them is not. */
    size_t got = 0;
    int tries = 0;
    while (got < want && tries < 16) {
        float t = 0.0f;
        if (!s_temp || temperature_sensor_get_celsius(s_temp, &t) != ESP_OK) break;
        int32_t scaled = (int32_t)(t * 256.0f);
        tries++;
        if (scaled == s_last_scaled) break;   /* no new measurement yet */
        s_last_scaled = scaled;
        out[got++] = (uint8_t)(scaled & 0xFF);
    }
    return got;
}

static size_t read_timing(uint8_t *out, size_t want)
{
    /* Drain genuine asynchronous IRQ/DMA/radio arrival phase-jitter bytes
     * populated by cw_timing_tap() — never spin in a deterministic loop. */
    size_t got = 0;
    portENTER_CRITICAL(&s_timing_lock);
    while (got < want && s_timing_tail != s_timing_head) {
        out[got++] = s_timing_ring[s_timing_tail];
        s_timing_tail = (s_timing_tail + 1) % TIMING_ENT_RING;
    }
    portEXIT_CRITICAL(&s_timing_lock);
    return got;
}

static size_t read_rng_p4(uint8_t *out, size_t want)
{
    /* esp_random() is the P4 hardware RNG (already mixes radio noise).
     * Tier-2 stir only. */
    size_t got = 0;
    while (got + 4 <= want) {
        uint32_t r = esp_random();
        memcpy(out + got, &r, 4);
        got += 4;
    }
    while (got < want) out[got++] = (uint8_t)(esp_random() & 0xFF);
    return got;
}

static size_t read_rf_wifi(uint8_t *out, size_t want)
{
    /* Drain passive WiFi multipath movement + radio timing jitter bytes. */
    return rf_ring_drain(s_rf_wifi_ring, &s_rf_wifi_head, &s_rf_wifi_tail, out, want);
}

static size_t read_rf_bt(uint8_t *out, size_t want)
{
    /* Drain passive BLE ambient arrival-jitter + RSSI movement bytes. */
    return rf_ring_drain(s_rf_bt_ring, &s_rf_bt_head, &s_rf_bt_tail, out, want);
}

/* Health testing and entropy scoring deliberately do NOT live here.
 *
 * This function used to run the 90B most-common-value estimator over
 * whatever a single cw_src_read() returned - typically 32 bytes. That
 * estimator cannot report more than log2(N) bits/symbol, and with its
 * 99% confidence bound a 32-byte window caps out near 2.5 bits/byte for
 * a *perfect* source. Every source was therefore permanently
 * under-credited by 4+ bits/byte.
 *
 * Its APT was also a no-op: the per-byte branch compared each sample to
 * the window reference but never incremented a counter, so the test
 * could not fail. And a tripped health_ok was never cleared, so one
 * transient stall disabled a source until reboot.
 *
 * The orchestrator now owns both jobs: cw_health_feed() runs RCT and APT
 * over every byte in write order with cutoffs derived from the claimed
 * min-entropy, and scoring runs over a full CW_SCORE_RING window. */

ssize_t cw_src_read(cw_entropy_src_t id, uint8_t *out, size_t want)
{
    if (!out || want == 0) return 0;
    size_t got = 0;

    switch (id) {
    case CW_SRC_CAMERA:  got = cw_cam_entropy_drain(out, want); break;
    case CW_SRC_MIC:     got = cw_mic_entropy_drain(out, want); break;
    case CW_SRC_ADC:     got = read_adc(out, want);     break;
    case CW_SRC_THERMAL: got = read_thermal(out, want); break;
    case CW_SRC_TIMING:  got = read_timing(out, want);  break;
    case CW_SRC_RNG_P4:  got = read_rng_p4(out, want);  break;
    case CW_SRC_RF_WIFI: got = read_rf_wifi(out, want); break;
    case CW_SRC_RF_BT:   got = read_rf_bt(out, want);   break;
    default: return 0;
    }

    return (ssize_t)got;
}

/* Restart one source for an SP 800-90B restart test: take it down and
 * bring it back up the way boot does, so the samples that follow are what
 * a fresh start produces. Blocks until the source is producing again (or
 * failed). Only the restart-test task calls this, while it owns the source,
 * so the orchestrator is not reading it concurrently. */
esp_err_t cw_src_restart(cw_entropy_src_t id)
{
    switch (id) {
    case CW_SRC_CAMERA:
        return cw_camera_restart_entropy(15000);
    case CW_SRC_MIC:
        return cw_mic_restart_entropy();
    case CW_SRC_ADC: {
#if ADC_N > 0
        if (s_adc1) {
            int n = s_adc_n;
            s_adc_n = 0;                       /* cw_src_available() -> false */
            (void)n;
            adc_oneshot_del_unit(s_adc1);
            s_adc1 = NULL;
        }
        return init_adc();
#else
        return ESP_ERR_NOT_SUPPORTED;
#endif
    }
    case CW_SRC_THERMAL:
        if (!s_temp) return ESP_ERR_INVALID_STATE;
        temperature_sensor_disable(s_temp);
        s_last_scaled = INT32_MIN;
        return temperature_sensor_enable(s_temp);
    case CW_SRC_TIMING:
        /* No hardware to re-init: the tap is the cycle counter sampled at
         * interrupt arrival. A restart drops everything queued and forgets
         * the previous arrival, so the next byte starts a fresh chain. */
        portENTER_CRITICAL(&s_timing_lock);
        s_timing_tail = s_timing_head;
        s_last_ccount = esp_cpu_get_cycle_count();
        portEXIT_CRITICAL(&s_timing_lock);
        return ESP_OK;
    default:
        return ESP_ERR_NOT_SUPPORTED;
    }
}

bool cw_src_available(cw_entropy_src_t id)
{
    switch (id) {
    case CW_SRC_CAMERA:  return g_cw.entropy.src[CW_SRC_CAMERA].enabled;
    case CW_SRC_MIC:     return g_cw.entropy.src[CW_SRC_MIC].enabled;
    case CW_SRC_ADC:     return s_adc_n > 0;
    case CW_SRC_THERMAL: return s_temp != NULL;
    case CW_SRC_TIMING:
    case CW_SRC_RNG_P4:  return true;
    case CW_SRC_RF_WIFI: return g_cw.entropy.src[CW_SRC_RF_WIFI].enabled;
    case CW_SRC_RF_BT:   return g_cw.entropy.src[CW_SRC_RF_BT].enabled && s_bt_ready;
    default:             return false;
    }
}

