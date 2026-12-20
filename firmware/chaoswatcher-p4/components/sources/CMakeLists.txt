idf_component_register(
    SRCS
        "cw_camera.c"
        "cw_mic.c"
        "cw_motion.c"
        "cw_illum.c"
        "cw_sensors.c"
    INCLUDE_DIRS
        "include"
        "../../main"          # for chaoswatcher.h (shared contract; no cyclic dep)
    REQUIRES
        driver
        esp_timer
        esp_event
        esp_driver_cam
        esp_driver_isp
        esp_driver_i2s
        esp_driver_i2c
        esp_driver_gpio
        esp_adc
        esp_wifi
        esp_netif
        lwip
        bt
        espressif__esp_hosted
        esp_hw_support      # esp_random, esp_cpu cycle count
        esp_driver_jpeg
        nvs_flash           # camera controls persist in NVS ("cwcam")

        # Camera sensor bring-up. esp_cam_sensor provides the OV5647 driver
        # and the detect-function linker section; esp_sccb_intf wraps the
        # shared I2C bus as an SCCB register interface for it.
        #
        # These are REQUIRES rather than PRIV_REQUIRES because cw_sources.h
        # is a public header and now exposes i2c_master_bus_handle_t, so
        # every consumer of this component needs the same include paths.
        espressif__esp_cam_sensor
        espressif__esp_sccb_intf
)

