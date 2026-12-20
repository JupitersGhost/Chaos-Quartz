idf_component_register(
    SRCS "cwlink.c" "cwlink_proto.c" "cwlink_platform_esp.c"
         "pq/cw_pq_mlkem.c" "pq/cw_pq_mldsa.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "pq/mlkem" "pq/mldsa"
    REQUIRES mbedtls nvs_flash esp_timer lwip log mixers
)
# The PQC code is hot during a handshake only; -O2 roughly halves signing time.
set_source_files_properties("pq/cw_pq_mlkem.c" "pq/cw_pq_mldsa.c"
    PROPERTIES COMPILE_OPTIONS "-O2;-Wno-unused-function")
