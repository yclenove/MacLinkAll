idf_component_register(
    SRCS "maclink_hid_bridge.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES esp_driver_gpio
)
