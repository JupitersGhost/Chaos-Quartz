/*
 * ChaosWatcher — USB serial route (UART0 through the board's CH343 bridge)
 *
 * A second delivery route for CHVS frames, next to the Wi-Fi TCP sink.
 * OFF by default: with it off the console is untouched and `idf.py monitor`
 * works exactly as before.
 *
 * Wire format on the serial line, one record after another:
 *
 *   SYNC   A5 5A C3 3C                         4 bytes
 *   FRAME  one of:
 *     "CHVS" | u32 BE plen | plen bytes | u64 BE ns      (byte-identical to
 *                                                         the TCP frame)
 *     "CHRW" | u32 BE plen | u16 BE meta_len | meta JSON | raw bytes
 *            | u64 BE ns                                 (lab dump, raw
 *                                                         pre-conditioning
 *                                                         samples, serial only)
 *     "CHLG" | u16 BE len  | len bytes of log text       (ESP_LOG lines)
 *     "CHMD" | u32 BE req_id | u8 kind | u8 flags | u16 BE seq
 *            | u16 BE len | len bytes                (media reply chunk)
 *   CRC32  u32 BE, IEEE/zlib CRC-32 over the FRAME bytes
 *
 * Host to board (the only thing the board reads on UART0), same SYNC/CRC:
 *     "CHRQ" | u32 BE req_id | u8 kind | u8 seconds | u16 reserved (0)
 *   kind 1 = photo: the current JPEG frame, seconds ignored.
 *   kind 2 = audio: `seconds` (1..15) of mic PCM from the moment the
 *            request arrives, S16LE mono at CONFIG_CW_MIC_SAMPLE_RATE.
 *   The reply is CHMD chunks with seq 0,1,2,... The last one has flags
 *   bit0 (LAST). An error is a single chunk with LAST|ERR and a short text.
 *   One request at a time; a second one while busy gets "busy".
 *     "CHAP" | u32 BE req_id | u8 method (0 GET, 1 POST) | u8 0
 *            | u16 BE path_len | u16 BE body_len | path | body
 *   Dashboard API: the board runs the request against its own /api/...
 *   on 127.0.0.1 and replies with CHMD kind 3: the first chunk starts with
 *   the u16 BE HTTP status, then the body. Pairing, rawdump and restart
 *   tests are refused. Same reply rules as media (LAST, ERR).
 *   Media goes over the cable only, never the LAN. Mic samples taken for a
 *   capture are kept out of the entropy tap (cw_mic_hold).
 *
 * Anything else on the line (ROM / bootloader text before the app starts,
 * a panic dump) is plain text. A reader resyncs by searching for SYNC and
 * accepting a record only when the magic, length and CRC all check out.
 *
 * Settings persist in NVS namespace "cwser": ser_en, ser_logs, ser_split,
 * ser_baud. The baud rate only changes once the app is running and the
 * route is enabled; ROM, bootloader and flashing stay at 115200.
 *
 * split (default ON): each conditioned block goes to exactly ONE route,
 * alternating by sequence number, so the same entropy is never delivered to
 * both Tessa and the Wi-Fi sink. A block whose serial write would not fit
 * falls back to the TCP queue. split OFF mirrors every block to both.
 */
#pragma once

#include "esp_err.h"
#include "chaoswatcher.h"
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CW_SER_SYNC0 0xA5
#define CW_SER_SYNC1 0x5A
#define CW_SER_SYNC2 0xC3
#define CW_SER_SYNC3 0x3C

#define CW_SER_BAUD_DEFAULT   2000000u
#define CW_RAWDUMP_MAX        1000000u   /* samples per lab dump */
#define CW_RAWDUMP_CHUNK      1024u      /* raw bytes per CHRW frame */
#define CW_RESTART_MAX_ROWS   1000u      /* SP 800-90B restart test: 1000 x 1000 */
#define CW_MEDIA_PHOTO        1
#define CW_MEDIA_AUDIO        2
#define CW_MEDIA_LAST         0x01
#define CW_MEDIA_ERR          0x02
#define CW_MEDIA_CHUNK        1800u      /* bytes per CHMD record */
#define CW_MEDIA_MAX_SECONDS  15
#define CW_MEDIA_ROUTE_USB    0
#define CW_MEDIA_ROUTE_LINK   1
#define CW_MEDIA_API          3          /* CHMD kind for CHAP replies */
#define CW_API_GET            0
#define CW_API_POST           1
#define CW_API_PATH_MAX       96u
#define CW_API_BODY_MAX       900u
#define CW_API_RESP_MAX       (32u * 1024u)
#define CW_API_REC_MAX        (14u + CW_API_PATH_MAX + CW_API_BODY_MAX)

typedef struct {
    bool     enabled;
    bool     logs;      /* wrap ESP_LOG lines as CHLG frames (else dropped) */
    bool     split;     /* each block to one route only (see above)        */
    uint32_t baud;
} cw_serial_cfg_t;

typedef struct {
    bool     driver_ok;
    uint64_t chvs_frames;     /* CHVS records written                  */
    uint64_t log_frames;      /* CHLG records written                  */
    uint64_t raw_frames;      /* CHRW records written                  */
    uint64_t dropped;         /* records dropped: TX buffer full       */
    uint64_t log_dropped;     /* log lines dropped (busy / full)       */
    uint64_t to_tcp_fallback; /* split blocks sent to TCP because full */
    uint64_t bytes;           /* bytes handed to the UART              */
    /* lab dump */
    bool     dump_active;
    int      dump_src;
    uint32_t dump_total;
    uint32_t dump_done;
    uint32_t dump_id;
    uint32_t dump_rows;     /* restart test: restarts asked (0 = plain dump) */
    uint32_t dump_cols;     /* restart test: samples per restart */
    /* media over serial (CHRQ -> CHMD) */
    uint32_t media_reqs;    /* valid requests received                */
    uint32_t media_link_reqs; /* of those, over the CWL1 link          */
    uint32_t media_done;    /* replies completed                      */
    uint32_t media_errors;  /* error replies (busy, bad, no frame...)  */
    uint64_t media_bytes;   /* media payload bytes sent               */
    uint32_t rx_crc_bad;    /* host records that failed CRC            */
    uint32_t api_reqs;      /* dashboard API requests served (CHAP)    */
    bool     media_busy;
} cw_serial_stats_t;

/* Load NVS settings and, if enabled, take over UART0. Call once, early. */
esp_err_t cw_serial_init(void);

void      cw_serial_get_cfg(cw_serial_cfg_t *out);
/* Validates (baud must be one of the supported rates), saves, applies live. */
esp_err_t cw_serial_set_cfg(const cw_serial_cfg_t *in);
void      cw_serial_get_stats(cw_serial_stats_t *out);
bool      cw_serial_baud_ok(uint32_t baud);

/* Route decision for one encoded CHVS frame, called by cw_chvs_submit().
 * Returns true if the TCP queue should ALSO (or instead) get the frame. */
bool      cw_serial_route_chvs(const uint8_t *frame, size_t len, uint32_t seq);

/* Start a lab dump of `samples` raw bytes from one source, serial only.
 * ESP_ERR_INVALID_STATE if serial is off or a dump is already running. */
esp_err_t cw_serial_rawdump_start(cw_entropy_src_t src, uint32_t samples);

/* True while a lab dump owns this source: the orchestrator must not pull
 * from it, so the dump sees consecutive samples and none reach a pool. */
bool      cw_serial_dump_owns(cw_entropy_src_t id);

/* SP 800-90B restart test: `rows` times, fully restart the source
 * (cw_src_restart) and send its first `cols` raw samples as one CHRW record
 * with "restart":true and the row index in its meta. Serial only, owns the
 * source like a dump. rows <= 1000, cols <= 1024. ESP_ERR_NOT_SUPPORTED for
 * sources that cannot be restarted (rng_p4, rf). */
esp_err_t cw_serial_restarttest_start(cw_entropy_src_t src, uint32_t rows, uint32_t cols);

/* A media request from either route (USB CHRQ, or a CHRQ command opened from
 * the CWL1 link). Validates, replies with an error chunk on that route if it
 * cannot run, else queues it for the media worker. */
esp_err_t cw_serial_media_request(uint32_t id, uint8_t kind, uint8_t secs, uint8_t route);

/* A dashboard API request (a whole CHAP frame, from USB or opened from the
 * CWL1 link). Checks the path against the allow list and queues it; the
 * reply is CHMD kind CW_MEDIA_API on the same route. */
esp_err_t cw_serial_api_request(const uint8_t *rec, size_t n, uint8_t route);

#ifdef __cplusplus
}
#endif
