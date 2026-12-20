idf_component_register(
    SRCS "main.c" "wifi.c"
    INCLUDE_DIRS "."
    REQUIRES
        sources
        entropy
        cwlink
        web
        esp_wifi
        esp_netif
        nvs_flash
        mdns
        esp_event
        esp_timer
        esp_psram
        spi_flash
        esp_hw_support
)
