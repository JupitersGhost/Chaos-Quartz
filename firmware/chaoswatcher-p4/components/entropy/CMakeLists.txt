idf_component_register(
    SRCS
        "cw_entropy.c"
        "cw_chvs.c"       # CHVS frame serialiser + queued push task
        "cw_serial.c"     # USB serial route (UART0 via CH343) + lab dumps
    INCLUDE_DIRS
        "include"
        "../../main"      # chaoswatcher.h shared contract
    REQUIRES
        sources
        mixers
        cwlink            # PQC link: key seeding + encrypted TCP
        esp_http_client
        esp_timer
        esp_event
        heap              # heap_caps_calloc for the PSRAM scoring rings
        lwip              # BSD sockets for the CHVS TCP stream
        esp_driver_uart   # serial route on UART0
        nvs_flash         # serial route settings ("cwser")
        log
)
