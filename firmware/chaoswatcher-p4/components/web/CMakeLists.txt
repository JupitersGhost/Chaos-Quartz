idf_component_register(
    SRCS
        "cw_web.c"
    INCLUDE_DIRS
        "include"
        "../../main"      # chaoswatcher.h shared contract
    REQUIRES
        sources
        entropy
        cwlink            # PQC link status / pairing API
        esp_http_server
        json              # cJSON
        esp_timer
        esp_event
    EMBED_FILES
        "www/index.html"
)
