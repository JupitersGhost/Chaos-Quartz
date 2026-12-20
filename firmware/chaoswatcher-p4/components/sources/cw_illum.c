/*
 * ChaosWatcher — CSI illuminator.
 *
 * The Tessa CSI sensor (a separate ESP32) measures how the radio channel bends
 * packets this board sends. Normal traffic is bursty, so this task sends a tiny
 * UDP datagram (8 bytes, to the discard port 9 of the Wi-Fi gateway) at a
 * steady rate. It is ordinary station traffic: no beacons, no raw frames, so
 * it needs nothing from the C6 beyond what esp_hosted already does.
 *
 * Off by default. Rate 0..50 Hz in NVS ("cwillum"/"hz"); set by
 * POST /api/illum {"hz":20} (also over the USB cable / CWL1 via CHAP).
 */
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "nvs.h"
#include "lwip/sockets.h"
#include "cw_sources.h"

static const char *TAG = "cw_illum";
static volatile int s_hz;
static volatile uint32_t s_sent, s_fail;
static TaskHandle_t s_task;

static void illum_task(void *arg)
{
    int sock = -1;
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    uint32_t n = 0;
    TickType_t last = xTaskGetTickCount();
    for (;;) {
        int hz = s_hz;
        if (hz <= 0) {
            if (sock >= 0) { close(sock); sock = -1; }
            ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
            last = xTaskGetTickCount();
            continue;
        }
        vTaskDelayUntil(&last, pdMS_TO_TICKS(1000 / hz) ? pdMS_TO_TICKS(1000 / hz) : 1);
        esp_netif_t *nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
        esp_netif_ip_info_t ip;
        if (!nif || esp_netif_get_ip_info(nif, &ip) != ESP_OK || ip.gw.addr == 0) { s_fail++; continue; }
        to.sin_addr.s_addr = ip.gw.addr;
        if (sock < 0) {
            sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (sock < 0) { s_fail++; vTaskDelay(pdMS_TO_TICKS(1000)); continue; }
        }
        uint8_t msg[8] = {'C', 'W', 'I', 'L'};
        n++;
        memcpy(msg + 4, &n, 4);
        if (sendto(sock, msg, sizeof msg, 0, (struct sockaddr *)&to, sizeof to) == sizeof msg) s_sent++;
        else s_fail++;
    }
}

esp_err_t cw_illum_set_hz(int hz, bool save)
{
    if (hz < 0 || hz > 50) return ESP_ERR_INVALID_ARG;
    s_hz = hz;
    if (save) {
        nvs_handle_t h;
        if (nvs_open("cwillum", NVS_READWRITE, &h) == ESP_OK) {
            nvs_set_u8(h, "hz", (uint8_t)hz);
            nvs_commit(h);
            nvs_close(h);
        }
    }
    if (s_task) xTaskNotifyGive(s_task);
    ESP_LOGI(TAG, "illuminator %d Hz", hz);
    return ESP_OK;
}

int cw_illum_get_hz(void) { return s_hz; }
uint32_t cw_illum_sent(void) { return s_sent; }
uint32_t cw_illum_failed(void) { return s_fail; }

esp_err_t cw_illum_init(void)
{
    nvs_handle_t h;
    uint8_t hz = 0;
    if (nvs_open("cwillum", NVS_READONLY, &h) == ESP_OK) {
        nvs_get_u8(h, "hz", &hz);
        nvs_close(h);
    }
    s_hz = hz > 50 ? 0 : hz;
    if (xTaskCreate(illum_task, "cw_illum", 3072, NULL, 2, &s_task) != pdPASS) return ESP_ERR_NO_MEM;
    return ESP_OK;
}
