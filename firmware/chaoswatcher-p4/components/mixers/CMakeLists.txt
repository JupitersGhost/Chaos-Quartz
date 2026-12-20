idf_component_register(
    SRCS
        "cw_sha3.c"
        "cw_tests.c"
    INCLUDE_DIRS
        "include"
        "../../main"      # chaoswatcher.h shared contract

    # cw_mixers.h includes chaoswatcher.h, and chaoswatcher.h exposes IDF types.
    # So this component is not a pure leaf from the build system's perspective.
    REQUIRES
        esp_common
        esp_event
        freertos
        log
)
