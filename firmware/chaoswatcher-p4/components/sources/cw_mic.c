/*
 * ChaosWatcher v2 — Microphone (ES8311 codec) — proven carry-over
 *
 * Unchanged from v1 except: an entropy tap. After each I2S read we push
 * the noise-floor LSBs of the samples into a small internal entropy ring;
 * the entropy orchestrator drains it via cw_src_read(CW_SRC_MIC,...).
 *
 * The ES8311 ADC noise floor is genuine analog thermal noise from the mic
 * preamp digitized into the low bits — a Tier-1 credited source.
 *
 * Pin mapping (ESP32-P4-WIFI6 schematic):
 *   I2S_MCLK=13 BCLK=12 WS/LRCK=10 ASDOUT(mic in)=11 DSDIN(spk out)=9
 *   I2C SDA=7 SCL=8   ES8311 addr 0x18
 */

#include "cw_sources.h"
#include "chaoswatcher.h"
#include "driver/i2s_std.h"
#include "driver/i2c_master.h"
#include "esp_timer.h"
#include <math.h>
#include <string.h>

static const char *TAG = "cw_mic";

#define I2S_MCLK_GPIO   GPIO_NUM_13
#define I2S_BCLK_GPIO   GPIO_NUM_12
#define I2S_WS_GPIO     GPIO_NUM_10
#define I2S_DOUT_GPIO   GPIO_NUM_11   /* ES8311 ASDOUT -> P4 (mic in)   */
#define I2S_DIN_GPIO    GPIO_NUM_9    /* P4 -> ES8311 DSDIN (spk out)   */
#define I2C_SCL_GPIO    GPIO_NUM_8
#define I2C_SDA_GPIO    GPIO_NUM_7
#define ES8311_ADDR     0x18

#define ES8311_REG_RESET        0x00
#define ES8311_REG_CLK_MGR1     0x01
#define ES8311_REG_CLK_MGR2     0x02
#define ES8311_REG_CLK_MGR3     0x03
#define ES8311_REG_CLK_MGR4     0x04
#define ES8311_REG_CLK_MGR5     0x05
#define ES8311_REG_CLK_MGR6     0x06
#define ES8311_REG_CLK_MGR7     0x07
#define ES8311_REG_CLK_MGR8     0x08
#define ES8311_REG_SDP_IN       0x09
#define ES8311_REG_SDP_OUT      0x0A
#define ES8311_REG_SYSTEM       0x0D
#define ES8311_REG_ADC_CFG      0x0F
#define ES8311_REG_ADC_VOL      0x17
#define ES8311_REG_ADC_MIC_GAIN 0x14
#define ES8311_REG_GPIO_CFG     0x44

static i2s_chan_handle_t       s_rx_chan = NULL;
static i2s_chan_handle_t       s_tx_chan = NULL;
static i2c_master_dev_handle_t s_es8311  = NULL;
static TaskHandle_t            s_mic_task = NULL;
static bool                    s_running = false;
static volatile bool           s_task_alive = false;
static float                   s_rms_db  = -60.0f;
static float                   s_peak_db = -60.0f;

/* WebSocket streaming ring (PSRAM) */
#define MIC_RING_SIZE   (CONFIG_CW_MIC_SAMPLE_RATE * 2)
static int16_t          *s_ring_buf  = NULL;
static size_t            s_ring_head = 0;
static SemaphoreHandle_t s_ring_mutex = NULL;
/* Absolute count of samples ever written. Readers hold their own absolute
 * cursor and diff against this, which is what makes a gapless drain
 * possible and lets an overrun be detected instead of silently wrapping. */
static uint64_t          s_ring_written = 0;

/* ── Entropy LSB ring (internal RAM, tiny, lock-light) ──
 * Single-producer (mic_task) / single-consumer (orchestrator). */
#define ENT_RING  256
static uint8_t           s_ent[ENT_RING];
static volatile size_t   s_ent_head = 0;   /* producer writes */
static volatile size_t   s_ent_tail = 0;   /* consumer reads  */

static inline void ent_push(uint8_t b)
{
    size_t nh = (s_ent_head + 1) % ENT_RING;
    if (nh != s_ent_tail) {        /* drop on full — never block capture */
        s_ent[s_ent_head] = b;
        s_ent_head = nh;
    }
}

/* Drain up to want bytes for the orchestrator. */
/* Which sample bit carries noise. -1 = still probing, -2 = none found. */
#define MIC_BIT_PROBE_SAMPLES  8000
/* Explicit states. The previous code used -1 for "probing" and -2 for
  * "give up", then tested `< 0` - which matches BOTH, so the probe
  * re-ran and re-logged on every single I2S read. Named constants and
  * an exact comparison, so the latch actually latches. */
#define MIC_BIT_PROBING  (-1)
#define MIC_BIT_NONE     (-2)
static int      s_ent_bit = -1;
static uint32_t s_bit_toggles[16];
static uint32_t s_bit_samples;

static volatile int      s_listeners = 0;
static volatile uint32_t s_tap_skipped = 0;   /* samples kept out of the tap */
void     cw_mic_set_listeners(int n) { s_listeners = n; }
int      cw_mic_listeners(void)      { return s_listeners; }
/* Serial captures (cw_serial media) hold the tap the same way a /ws/mic
 * listener does. Separate from s_listeners: the WS code rewrites that
 * count from its own client table on every push. */
static volatile int      s_holds = 0;
void     cw_mic_hold(bool on)        { if (on) s_holds++; else if (s_holds > 0) s_holds--; }
uint64_t cw_mic_stream_now(void)
{
    if (!s_ring_mutex) return 0;
    xSemaphoreTake(s_ring_mutex, portMAX_DELAY);
    uint64_t w = s_ring_written;
    xSemaphoreGive(s_ring_mutex);
    return w;
}
uint32_t cw_mic_tap_skipped(void)    { return s_tap_skipped; }

size_t cw_mic_entropy_drain(uint8_t *out, size_t want)
{
    size_t got = 0;
    while (got < want && s_ent_tail != s_ent_head) {
        out[got++] = s_ent[s_ent_tail];
        s_ent_tail = (s_ent_tail + 1) % ENT_RING;
    }
    return got;
}

/* ── ES8311 I2C helpers ─────────────────────────── */
static esp_err_t es8311_write_reg(uint8_t reg, uint8_t val)
{
    uint8_t d[2] = { reg, val };
    return i2c_master_transmit(s_es8311, d, sizeof(d), pdMS_TO_TICKS(100));
}
static esp_err_t es8311_read_reg(uint8_t reg, uint8_t *val)
{
    return i2c_master_transmit_receive(s_es8311, &reg, 1, val, 1, pdMS_TO_TICKS(100));
}

static esp_err_t es8311_init_record(void)
{
    ESP_LOGI(TAG, "Configuring ES8311 for record");
    /* ── ES8311 record-path init ──
     * The previous sequence produced a permanently silent ADC: every
     * I2S sample came back identical, so the entropy tap saw a constant
     * and the bit-liveness probe measured 0.000 toggle rate on all 16
     * bits. Two concrete faults, both fixed here:
     *
     *  1. SDP word length. REG09/REG0A bits[4:2] select the serial-port
     *     word length: 000 = 24-bit, 011 = 16-bit. The old code wrote
     *     0x00 (24-bit) while the I2S channel is configured for 16-bit
     *     slots. The codec and the host disagreed about frame size.
     *
     *  2. REG0E was never written at all. That register enables the
     *     analog PGA and the ADC modulator. Without it the ADC is
     *     powered but not running, and the serial port shovels out
     *     zeros forever - exactly the symptom observed.
     *
     * Also added: REG10/REG11 charge-pump and bias settings, REG1B/REG1C
     * ADC high-pass filter, and the REG0D power-up value corrected from
     * 0x10 to 0x01. */
    /* Identify the part before configuring it. REGFD/REGFE are the chip
     * ID (0x83, 0x11 on an ES8311). If this does not match, everything
     * below is writing to whatever else answers at 0x18, and the failure
     * shows up 8000 samples later as a silent entropy tap instead of
     * here as a wrong ID. */
    uint8_t id1 = 0, id2 = 0;
    if (es8311_read_reg(0xFD, &id1) != ESP_OK ||
        es8311_read_reg(0xFE, &id2) != ESP_OK) {
        ESP_LOGE(TAG, "no I2C response at 0x%02X - codec not reachable", ES8311_ADDR);
        return ESP_ERR_NOT_FOUND;
    }
    if (id1 != 0x83 || id2 != 0x11) {
        ESP_LOGE(TAG, "device at 0x%02X reports ID 0x%02X%02X, expected 0x8311 "
                      "- this is not an ES8311", ES8311_ADDR, id1, id2);
        return ESP_ERR_NOT_FOUND;
    }
    ESP_LOGI(TAG, "ES8311 identified (ID 0x%02X%02X)", id1, id2);

    es8311_write_reg(ES8311_REG_RESET, 0x1F); vTaskDelay(pdMS_TO_TICKS(20));
    es8311_write_reg(ES8311_REG_RESET, 0x00); vTaskDelay(pdMS_TO_TICKS(20));

    /* ── Clock manager ──
     * I2S_STD_CLK_DEFAULT_CONFIG uses I2S_MCLK_MULTIPLE_256, so with
     * CONFIG_CW_MIC_SAMPLE_RATE = 16000 the P4 drives MCLK at 4.096 MHz.
     * The ES8311 divider coefficients below are the {4096000, 16000} row
     * of the codec's clock table:
     *   pre_div 1, pre_mult 1, adc_div 1, dac_div 1, fs_mode 0,
     *   lrck 0x00FF, bclk_div 4, adc_osr 0x10, dac_osr 0x20
     * If CW_MIC_SAMPLE_RATE is ever changed, THESE MUST CHANGE TOO -
     * there is no runtime table lookup here.
     *
     * REG01 was 0x30: MCLK_ON (bit5) and BCLK_ON (bit4) only. Bits 3 and
     * 1 - CLKADC_ON and ANA_CLKADC_ON - were left clear, so the digital
     * and analog ADC clocks never started. The codec ACKs on I2C, the
     * I2S link runs, and the serial port shifts out a constant forever.
     * That is the "0.000 toggle rate on all 16 bits" the entropy probe
     * kept reporting: not a bad mic, an ADC that was never clocked.
     * 0x3F enables all six clock domains, MCLK sourced from the MCLK pin
     * (bit7 clear). */
    es8311_write_reg(ES8311_REG_CLK_MGR1, 0x3F);
    es8311_write_reg(ES8311_REG_CLK_MGR2, 0x00);  /* pre_div 1, pre_mult 1 */
    es8311_write_reg(ES8311_REG_CLK_MGR3, 0x10);  /* fs_mode 0 | adc_osr 0x10 */
    es8311_write_reg(ES8311_REG_CLK_MGR4, 0x20);  /* dac_osr 0x20 (was 0x10) */
    es8311_write_reg(ES8311_REG_CLK_MGR5, 0x00);  /* adc_div 1, dac_div 1 */
    es8311_write_reg(ES8311_REG_CLK_MGR6, 0x03);  /* bclk_div 4 -> field 3 */
    es8311_write_reg(ES8311_REG_CLK_MGR7, 0x00);  /* lrck_h */
    es8311_write_reg(ES8311_REG_CLK_MGR8, 0xFF);  /* lrck_l */

    /* Serial port: 16-bit word length (bits[4:2] = 011). MUST match the
     * I2S slot width or the codec emits nothing usable. */
    es8311_write_reg(ES8311_REG_SDP_IN,  0x0C);
    es8311_write_reg(ES8311_REG_SDP_OUT, 0x0C);

    /* System: power up analog, then ENABLE the PGA + ADC modulator. */
    es8311_write_reg(0x0B, 0x00);
    es8311_write_reg(0x0C, 0x00);
    es8311_write_reg(ES8311_REG_SYSTEM, 0x01);   /* REG0D power up analog */
    es8311_write_reg(0x0E, 0x02);                /* REG0E enable PGA+ADC  */
    es8311_write_reg(ES8311_REG_ADC_CFG, 0x00);  /* REG0F                 */
    es8311_write_reg(0x10, 0x1F);                /* charge pump           */
    es8311_write_reg(0x11, 0x7F);                /* bias                  */
    es8311_write_reg(0x12, 0x00);
    es8311_write_reg(0x13, 0x10);

    /* ADC path: analog mic, PGA gain, soft-ramp off, HPF on. */
    es8311_write_reg(ES8311_REG_ADC_MIC_GAIN, 0x1A);
    es8311_write_reg(0x15, 0x00);
    es8311_write_reg(0x16, 0x24);
    es8311_write_reg(ES8311_REG_ADC_VOL, 0xBF);
    es8311_write_reg(0x1B, 0x0A);
    es8311_write_reg(0x1C, 0x6A);
    es8311_write_reg(0x37, 0x08);

    es8311_write_reg(ES8311_REG_GPIO_CFG, 0x00);
    es8311_write_reg(ES8311_REG_RESET, 0x80); vTaskDelay(pdMS_TO_TICKS(50));

    uint8_t v = 0;
    if (es8311_read_reg(ES8311_REG_RESET, &v) != ESP_OK) {
        ESP_LOGE(TAG, "ES8311 read failed — check I2C wiring");
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "ES8311 reg0=0x%02X (slave, Philips, 16-bit, +24dB)", v);
    return ESP_OK;
}

static void compute_levels(const int16_t *s, size_t n, float *rms_db, float *peak_db)
{
    if (n == 0) { *rms_db = -60.0f; *peak_db = -60.0f; return; }
    int64_t ss = 0; int32_t pk = 0;
    for (size_t i = 0; i < n; i++) {
        int32_t v = s[i];
        ss += (int64_t)v * v;
        int32_t a = (v < 0) ? -v : v;
        if (a > pk) pk = a;
    }
    float rms = sqrtf((float)ss / (float)n);
    *rms_db  = (rms > 0) ? 20.0f * log10f(rms / 32768.0f) : -60.0f;
    *peak_db = (pk  > 0) ? 20.0f * log10f((float)pk / 32768.0f) : -60.0f;
    if (*rms_db  < -60.0f) *rms_db  = -60.0f;
    if (*peak_db < -60.0f) *peak_db = -60.0f;
}

static void mic_task(void *arg)
{
    ESP_LOGI(TAG, "Mic capture task started");
    s_running = true;
    s_task_alive = true;
    int16_t buf[CW_MIC_BUFFER_SAMPLES];
    size_t  br = 0;

    while (s_running) {
        if (i2s_channel_read(s_rx_chan, buf, sizeof(buf), &br, pdMS_TO_TICKS(100)) != ESP_OK || br == 0) {
            vTaskDelay(pdMS_TO_TICKS(5));
            continue;
        }
        cw_timing_tap();
        size_t n = br / sizeof(int16_t);

        float rms, peak;
        compute_levels(buf, n, &rms, &peak);
        s_rms_db = rms; s_peak_db = peak;

        /* shared audio buffer */
        xSemaphoreTake(g_cw.audio_mutex, portMAX_DELAY);
        size_t cc = (n > CW_MIC_BUFFER_SAMPLES) ? CW_MIC_BUFFER_SAMPLES : n;
        memcpy(g_cw.audio_buf.samples, buf, cc * sizeof(int16_t));
        g_cw.audio_buf.num_samples  = cc;
        g_cw.audio_buf.timestamp_us = esp_timer_get_time();
        g_cw.audio_buf.rms_db = rms;
        g_cw.audio_buf.peak_db = peak;
        xSemaphoreGive(g_cw.audio_mutex);

        /* WS ring */
        if (s_ring_mutex) {
            xSemaphoreTake(s_ring_mutex, portMAX_DELAY);
            for (size_t i = 0; i < n; i++) {
                s_ring_buf[s_ring_head] = buf[i];
                s_ring_head = (s_ring_head + 1) % MIC_RING_SIZE;
            }
            s_ring_written += n;
            xSemaphoreGive(s_ring_mutex);
        }

        /* ── ENTROPY TAP ──
         * The original tap took bit 0 of every sample on the assumption
         * it was preamp thermal noise. On this codec bit 0 is CONSTANT:
         * the ES8311 delivers fewer real bits than the 16-bit slot, so
         * the low bit(s) are padding. That fed the pool a stream of
         * identical bytes, which the repetition-count test correctly
         * rejected tens of thousands of times.
         *
         * So measure instead of assume: count how often each bit
         * position toggles over a warm-up window and use the lowest bit
         * that actually behaves like noise. If no bit does, the tap
         * disables itself rather than feeding the pool constants. */
        if (s_ent_bit == MIC_BIT_PROBING) {
            for (size_t i = 1; i < n; i++) {
                uint16_t diff = (uint16_t)(buf[i] ^ buf[i - 1]);
                for (int b = 0; b < 16; b++)
                    if (diff & (1u << b)) s_bit_toggles[b]++;
            }
            s_bit_samples += (n ? n - 1 : 0);
            if (s_bit_samples >= MIC_BIT_PROBE_SAMPLES) {
                for (int b = 0; b < 16; b++) {
                    float rate = (float)s_bit_toggles[b] / (float)s_bit_samples;
                    if (rate > 0.30f && rate < 0.70f) { s_ent_bit = b; break; }
                }
                if (s_ent_bit == MIC_BIT_PROBING) {
                    CW_LOGE_EVERY(30000, TAG, "no sample bit toggles like noise - mic "
                                  "entropy tap DISABLED (bit rates: b0=%.3f "
                                  "b1=%.3f b2=%.3f b3=%.3f)",
                             (double)s_bit_toggles[0] / s_bit_samples,
                             (double)s_bit_toggles[1] / s_bit_samples,
                             (double)s_bit_toggles[2] / s_bit_samples,
                             (double)s_bit_toggles[3] / s_bit_samples);
                    s_ent_bit = MIC_BIT_NONE;   /* latched off */
                    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
                        g_cw.entropy.src[CW_SRC_MIC].enabled  = false;
                        g_cw.entropy.src[CW_SRC_MIC].credited = false;
                        xSemaphoreGive(g_cw.entropy_mutex);
                    }
                } else {
                    ESP_LOGI(TAG, "mic entropy tap using sample bit %d "
                                  "(toggle rate %.3f over %u samples)",
                             s_ent_bit,
                             (double)s_bit_toggles[s_ent_bit] / s_bit_samples,
                             (unsigned)s_bit_samples);
                }
            }
        } else if (s_ent_bit >= 0 && (s_listeners > 0 || s_holds > 0)) {
            /* Someone is streaming the mic (/ws/mic, plaintext on the LAN)
             * or a serial capture is taking it for Discord: those samples
             * are exposed, so none of them feed the tap. */
            s_tap_skipped += n;
        } else if (s_ent_bit >= 0) {
            uint8_t acc = 0; int bit = 0;
            for (size_t i = 0; i < n; i++) {
                acc = (uint8_t)((acc << 1) | ((buf[i] >> s_ent_bit) & 1));
                if (++bit == 8) { ent_push(acc); acc = 0; bit = 0; }
            }
        }

        esp_event_post_to(g_cw.event_loop, CW_MIC_EVENTS,
                          CW_MIC_EVT_DATA_READY, NULL, 0, pdMS_TO_TICKS(10));
    }
    ESP_LOGI(TAG, "Mic capture task stopped");
    s_task_alive = false;
    vTaskDelete(NULL);
}

/* ── Public API ─────────────────────────────────── */
esp_err_t cw_mic_init(void)
{
    ESP_LOGI(TAG, "Init ES8311 + I2S @ %d Hz", CONFIG_CW_MIC_SAMPLE_RATE);

    /* The bus is created once by cw_i2c_init() and shared with the
     * camera's SCCB - both devices live on SDA=7 / SCL=8. */
    i2c_master_bus_handle_t bus = cw_i2c_bus();
    if (!bus) {
        ESP_LOGE(TAG, "shared I2C bus not initialised");
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t ret;

    i2c_device_config_t dev_cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address  = ES8311_ADDR,
        .scl_speed_hz    = 100000,
    };
    ret = i2c_master_bus_add_device(bus, &dev_cfg, &s_es8311);
    if (ret != ESP_OK) { ESP_LOGE(TAG, "ES8311 add: %s", esp_err_to_name(ret)); return ret; }

    i2s_chan_config_t chan_cfg = I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
    chan_cfg.dma_desc_num  = 8;
    chan_cfg.dma_frame_num = CW_MIC_BUFFER_SAMPLES;
    ret = i2s_new_channel(&chan_cfg, &s_tx_chan, &s_rx_chan);
    if (ret != ESP_OK) { ESP_LOGE(TAG, "I2S chan: %s", esp_err_to_name(ret)); return ret; }

    i2s_std_config_t std_cfg = {
        .clk_cfg  = I2S_STD_CLK_DEFAULT_CONFIG(CONFIG_CW_MIC_SAMPLE_RATE),
        .slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_MONO),
        .gpio_cfg = {
            .mclk = I2S_MCLK_GPIO, .bclk = I2S_BCLK_GPIO, .ws = I2S_WS_GPIO,
            .dout = I2S_DIN_GPIO,  .din = I2S_DOUT_GPIO,
            .invert_flags = { .mclk_inv = false, .bclk_inv = false, .ws_inv = false },
        },
    };
    /* ── Take ONE slot, not both ──
     * I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG sets slot_mask = I2S_STD_SLOT_BOTH
     * even when slot_mode is MONO. The ES8311 puts its single ADC channel on
     * both the left and right slots, so receiving both gives every sample
     * twice: [a,a,b,b,c,c,...].
     *
     * That one fault produced both of the symptoms we were chasing:
     *   - Playback: 16000 duplicated samples carry only 8000 samples of real
     *     audio, so a second of sound takes two seconds to play. An octave
     *     down, drawled - the "alien voice".
     *   - Entropy: XOR of adjacent samples is zero half the time, which
     *     halves every bit's measured toggle rate. The probe reported
     *     b0=0.250 b1=0.259 b2=0.250 b3=0.248 - almost exactly half of the
     *     ~0.5 a live noise bit should show, on every bit at once. Reading
     *     one slot should roughly double all four. */
    std_cfg.slot_cfg.slot_mask = I2S_STD_SLOT_LEFT;

    ret = i2s_channel_init_std_mode(s_rx_chan, &std_cfg);
    if (ret != ESP_OK) { ESP_LOGE(TAG, "I2S RX: %s", esp_err_to_name(ret)); return ret; }
    i2s_channel_init_std_mode(s_tx_chan, &std_cfg);

    ret = es8311_init_record();
    if (ret != ESP_OK) return ret;

    i2s_channel_enable(s_rx_chan);
    i2s_channel_enable(s_tx_chan);

    s_ring_buf = heap_caps_malloc(MIC_RING_SIZE * sizeof(int16_t), MALLOC_CAP_SPIRAM);
    if (!s_ring_buf) { ESP_LOGE(TAG, "ring alloc failed"); return ESP_ERR_NO_MEM; }
    s_ring_mutex = xSemaphoreCreateMutex();

    /* Register as Tier-1 credited entropy source. */
    if (xSemaphoreTake(g_cw.entropy_mutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        cw_src_stat_t *s = &g_cw.entropy.src[CW_SRC_MIC];
        s->enabled = true; s->credited = true; s->health_ok = true;
        s->warm = false;
        /* Health-test cutoffs are NOT set here. cw_entropy_init()
         * derives them from the claimed min-entropy via
         * cw_health_init(), so the cutoffs and the credit cap can
         * never drift apart. */
        xSemaphoreGive(g_cw.entropy_mutex);
    }

    /* Keep priority below tcpip_thread (18) and esp_hosted SDIO (23) so
     * audio level math never preempts WiFi streaming (8 DMA bufs = 256 ms). */
    xTaskCreatePinnedToCore(mic_task, "cw_mic", 4096, NULL,
                            8, &s_mic_task, 0);
    ESP_LOGI(TAG, "Mic ready (entropy tap active)");
    esp_event_post_to(g_cw.event_loop, CW_MIC_EVENTS, CW_MIC_EVT_STARTED, NULL, 0, pdMS_TO_TICKS(100));
    return ESP_OK;
}

esp_err_t cw_mic_start(void)
{
    if (s_running) return ESP_OK;
    i2s_channel_enable(s_rx_chan);
    i2s_channel_enable(s_tx_chan);
    xTaskCreatePinnedToCore(mic_task, "cw_mic", 4096, NULL,
                            8, &s_mic_task, 0);
    return ESP_OK;
}

esp_err_t cw_mic_stop(void)
{
    s_running = false;
    vTaskDelay(pdMS_TO_TICKS(100));
    i2s_channel_disable(s_rx_chan);
    i2s_channel_disable(s_tx_chan);
    esp_event_post_to(g_cw.event_loop, CW_MIC_EVENTS, CW_MIC_EVT_STOPPED, NULL, 0, pdMS_TO_TICKS(100));
    return ESP_OK;
}

/* Restart for the SP 800-90B restart test: stop capture, wait for the task
 * to exit, forget the entropy ring and the bit probe, start again. The probe
 * re-runs over its 8000-sample warm-up exactly as at boot, and no entropy
 * bytes are produced until it has picked a bit. Returns once the tap is
 * producing (or ESP_FAIL if the probe found no noisy bit). */
esp_err_t cw_mic_restart_entropy(void)
{
    cw_mic_stop();
    for (int i = 0; i < 50 && s_task_alive; i++) vTaskDelay(pdMS_TO_TICKS(10));
    if (s_task_alive) return ESP_ERR_TIMEOUT;
    s_ent_tail = s_ent_head;
    s_ent_bit = MIC_BIT_PROBING;
    memset(s_bit_toggles, 0, sizeof(s_bit_toggles));
    s_bit_samples = 0;
    esp_err_t r = cw_mic_start();
    if (r != ESP_OK) return r;
    for (int i = 0; i < 300; i++) {             /* probe needs about 0.5 s */
        if (s_ent_bit >= 0) return ESP_OK;
        if (s_ent_bit == MIC_BIT_NONE) return ESP_FAIL;
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    return ESP_ERR_TIMEOUT;
}

float cw_mic_get_rms_db(void)  { return s_rms_db; }
float cw_mic_get_peak_db(void) { return s_peak_db; }

size_t cw_mic_stream_read(int16_t *out, size_t max, uint64_t *cursor)
{
    if (!out || !cursor || max == 0 || !s_ring_buf || !s_ring_mutex) return 0;

    xSemaphoreTake(s_ring_mutex, portMAX_DELAY);
    uint64_t w = s_ring_written;

    /* Resynchronise on first use (cursor 0) or after an overrun - the
     * reader was too slow and the samples it wanted have been overwritten.
     * Jumping to the oldest surviving sample drops audio, which is the
     * correct trade for a live monitor: never emit a sample twice and
     * never emit one out of order, because either destroys continuity and
     * that is what the ear notices. */
    if (*cursor == 0 || (w - *cursor) > MIC_RING_SIZE)
        *cursor = (w > MIC_RING_SIZE) ? (w - MIC_RING_SIZE) : 0;

    size_t avail = (size_t)(w - *cursor);
    size_t n     = (avail < max) ? avail : max;
    for (size_t i = 0; i < n; i++)
        out[i] = s_ring_buf[(size_t)((*cursor + i) % MIC_RING_SIZE)];
    *cursor += n;

    xSemaphoreGive(s_ring_mutex);
    return n;
}
