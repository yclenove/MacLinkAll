cmake_minimum_required(VERSION 3.22)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)

# Apple MT2 Feature 0xDB is 75 bytes; raise TinyUSB HID EP/control buffer from default 64 bytes.
idf_build_set_property(COMPILE_OPTIONS "-DCFG_TUD_HID_EP_BUFSIZE=160" APPEND)

idf_build_set_property(MINIMAL_BUILD ON)
project(maclink_hid_bridge)
