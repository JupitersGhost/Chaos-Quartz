/*
 * ChaosWatcher v2 — WiFi Manager
 *
 * Connects via the ESP32-C6-MINI-1 coprocessor over SDIO. On the P4 the
 * standard esp_wifi API is transparently shimmed over the hosted link by
 * the esp_wifi_remote component (declared as a dependency in
 * components/sources/idf_component.yml). No API changes are needed here;
 * the radio simply lives on the other die.
 *
 * Handles association, reconnection with backoff, IP acquisition, and an
 * RSSI polling task. The RSSI value feeds both the dashboard and (later)
 * the RF-observation entropy stir source.
 */

#include "chaoswatcher.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_event.h"
#include <string.h>
#include "nvs.h"

/* WiFi credentials: prefer a local git-ignored secrets.h if present,
 * otherwise fall back to the menuconfig (Kconfig) values. */
#if defined(__has_include)
#  if __has_include("secrets.h")
#    include "secrets.h"
#  endif
#endif

#ifdef CW_WIFI_SSID_OVERRIDE
#  define CW_WIFI_SSID      CW_WIFI_SSID_OVERRIDE
#else
#  define CW_WIFI_SSID      CONFIG_CW_WIFI_SSID
#endif

#ifdef CW_WIFI_PASSWORD_OVERRIDE
#  define CW_WIFI_PASSWORD  CW_WIFI_PASSWORD_OVERRIDE
#else
#  define CW_WIFI_PASSWORD  CONFIG_CW_WIFI_PASSWORD
#endif

static const char *TAG = "cw_wifi";

#define CW_WIFI_MAX_RETRY  10
static int  s_retry_count = 0;

/* ── Event handler ──────────────────────────────── */
static void wifi_event_handler(void *arg, esp_event_base_t base,
                               int32_t id, void *data)
{
    if (base == WIFI_EVENT) {
        switch (id) {
        case WIFI_EVENT_STA_START:
            ESP_LOGI(TAG, "STA started, connecting...");
            esp_wifi_connect();
            break;

        case WIFI_EVENT_STA_DISCONNECTED: {
            wifi_event_sta_disconnected_t *e = (wifi_event_sta_disconnected_t *)data;
            ESP_LOGW(TAG, "Disconnected (reason %d)", e ? e->reason : -1);

            xSemaphoreTake(g_cw.stats_mutex, portMAX_DELAY);
            g_cw.stats.wifi_connected = false;
            g_cw.stats.wifi_rssi = 0;
            memset(g_cw.stats.ip_addr, 0, sizeof(g_cw.stats.ip_addr));
            xSemaphoreGive(g_cw.stats_mutex);

            esp_event_post_to(g_cw.event_loop, CW_SYSTEM_EVENTS,
                              CW_SYS_EVT_WIFI_DISCONNECTED, NULL, 0, pdMS_TO_TICKS(100));

            if (s_retry_count < CW_WIFI_MAX_RETRY) {
                s_retry_count++;
                ESP_LOGI(TAG, "Reconnect attempt %d/%d", s_retry_count, CW_WIFI_MAX_RETRY);
                vTaskDelay(pdMS_TO_TICKS(2000));
            } else {
                ESP_LOGE(TAG, "Max retries — backing off 30s");
                vTaskDelay(pdMS_TO_TICKS(30000));
                s_retry_count = 0;
            }
            esp_wifi_connect();
            break;
        }

        case WIFI_EVENT_STA_CONNECTED:
            ESP_LOGI(TAG, "Associated with AP");
            s_retry_count = 0;
            break;

        default: break;
        }
    }

    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = (ip_event_got_ip_t *)data;
        char ip_str[16];
        snprintf(ip_str, sizeof(ip_str), IPSTR, IP2STR(&e->ip_info.ip));
        ESP_LOGI(TAG, "Got IP: %s", ip_str);

        xSemaphoreTake(g_cw.stats_mutex, portMAX_DELAY);
        g_cw.stats.wifi_connected = true;
        strlcpy(g_cw.stats.ip_addr, ip_str, sizeof(g_cw.stats.ip_addr));
        xSemaphoreGive(g_cw.stats_mutex);

        esp_event_post_to(g_cw.event_loop, CW_SYSTEM_EVENTS,
                          CW_SYS_EVT_WIFI_CONNECTED, NULL, 0, pdMS_TO_TICKS(100));
    }
}

/* ── RSSI polling task ──────────────────────────── */
static void rssi_task(void *arg)
{
    wifi_ap_record_t ap;
    while (1) {
        if (g_cw.stats.wifi_connected && esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
            xSemaphoreTake(g_cw.stats_mutex, portMAX_DELAY);
            g_cw.stats.wifi_rssi = ap.rssi;
            xSemaphoreGive(g_cw.stats_mutex);
        }
        vTaskDelay(pdMS_TO_TICKS(5000));
    }
}

/* ── Init ───────────────────────────────────────── */
esp_err_t cw_wifi_init(void)
{
    ESP_LOGI(TAG, "Init WiFi (C6 coprocessor over SDIO / esp_wifi_remote)");

    ESP_ERROR_CHECK(esp_netif_init());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    cfg.static_rx_buf_num  = 10;
    cfg.dynamic_rx_buf_num = 32;
    cfg.tx_buf_type        = 1;
    cfg.dynamic_tx_buf_num = 32;
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL, NULL));

    wifi_config_t wc = {
        .sta = {
            .ssid               = CW_WIFI_SSID,
            .password           = CW_WIFI_PASSWORD,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
            .sae_pwe_h2e        = WPA3_SAE_PWE_BOTH,
        },
    };
    if (strlen(CW_WIFI_PASSWORD) == 0)
        wc.sta.threshold.authmode = WIFI_AUTH_OPEN;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    /* CSI illuminator on (NVS cwillum/hz > 0): the Tessa CSI sensor is an original ESP32, which
     * cannot decode 802.11ax (HE) frames, so the C6 sends in b/g/n instead. Off: unchanged. */
    {
        nvs_handle_t h;
        uint8_t hz = 0;
        if (nvs_open("cwillum", NVS_READONLY, &h) == ESP_OK) { nvs_get_u8(h, "hz", &hz); nvs_close(h); }
        if (hz > 0) {
            esp_err_t pe = esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
            ESP_LOGI(TAG, "CSI illuminator %u Hz: Wi-Fi b/g/n only (%s)", hz, esp_err_to_name(pe));
        }
    }
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));  /* no power save while streaming */
    ESP_ERROR_CHECK(esp_wifi_start());

    xTaskCreate(rssi_task, "cw_rssi", 2048, NULL, 3, NULL);

    ESP_LOGI(TAG, "WiFi up — joining '%s'", CW_WIFI_SSID);
    return ESP_OK;
}
