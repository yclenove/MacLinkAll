/*
 * MacLinkAll - Native macOS Multi-Mac Link & HID Bridge Firmware
 * Copyright (C) 2026 yclenove
 * Licensed under GNU GPL v3.0 (see LICENSE)
 *
 * ESP32-S3 USB-OTG Composite HID Bridge:
 *   - Interface 0 (EP 0x81 IN): Apple Magic Trackpad 2 (05AC:0265) mouse + multi-touch
 *   - Interface 1 (EP 0x02 OUT / 0x82 IN): Actuator + MacLink Bridge (0xE0/0xE1/0xE2) + debug log (0xEE/0xEF)
 *   - Interface 2 (EP 0x83 IN): Boot-compatible Keyboard (Report ID 0x01) + Consumer Control (Report ID 0x02)
 *
 * Safety guarantees:
 *   - Strict packet bounds validation before enqueueing
 *   - 500 ms hardware dead-man watchdog auto-releases all held keys, buttons, and fingers on link loss
 *   - Feature 0xE1 mode=0x01 preserves buttonless ROM download boot entry so updates never brick
 */

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "class/hid/hid_device.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "soc/rtc_cntl_reg.h"
#include "tinyusb.h"
#include "tinyusb_default_config.h"

static const char *TAG = "maclink_bridge";

#define BOOT_BUTTON_GPIO GPIO_NUM_0
#define BRIDGE_PROTO_VERSION 1
#define BRIDGE_FW_MAJOR 0
#define BRIDGE_FW_MINOR 2

#define BRIDGE_REPORT_STATUS 0xE0
#define BRIDGE_REPORT_ADMIN  0xE1
#define BRIDGE_REPORT_INPUT  0xE2
#define BRIDGE_REPORT_LOG    0xEE
#define BRIDGE_REPORT_LOGOFF 0xEF

#define BRIDGE_OP_KEEPALIVE   0x00
#define BRIDGE_OP_MOUSE       0x01
#define BRIDGE_OP_MULTITOUCH  0x02
#define BRIDGE_OP_KEYBOARD    0x03
#define BRIDGE_OP_CONSUMER    0x04
#define BRIDGE_OP_RELEASE_ALL 0x05

#define BRIDGE_ADMIN_DOWNLOAD 0x01
#define BRIDGE_ADMIN_REBOOT   0x02
#define BRIDGE_ADMIN_RELEASE  0x11

#define BRIDGE_MAX_FINGERS 5
#define BRIDGE_MAX_PAYLOAD 63
#define BRIDGE_QUEUE_LEN   64
#define WATCHDOG_TIMEOUT_MS 500

#define MT2_MIN_X (-3678)
#define MT2_MAX_X 3934
#define MT2_MIN_Y (-2587)
#define MT2_MAX_Y 2478

#define GF_START  3
#define GF_ACTIVE 4
#define GF_STOP   7

/* ---------------- Debug Ring Log (Feature 0xEE / 0xEF) ---------------- */
#define LOG_CAP 4096
static char s_log[LOG_CAP];
static int s_log_len;
static int s_log_off;
static portMUX_TYPE s_log_mux = portMUX_INITIALIZER_UNLOCKED;

static void bridge_log(const char *fmt, ...)
{
    char tmp[160];
    int pre = snprintf(tmp, sizeof(tmp), "[%lu] ", (unsigned long)(xTaskGetTickCount() * portTICK_PERIOD_MS));
    if (pre < 0) pre = 0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp + pre, sizeof(tmp) - (size_t)pre, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    int total = pre + n;
    if (total >= (int)sizeof(tmp)) total = (int)sizeof(tmp) - 1;
    portENTER_CRITICAL(&s_log_mux);
    if (s_log_len + total + 1 >= LOG_CAP) {
        s_log_len = 0;
        s_log_off = 0;
    }
    memcpy(s_log + s_log_len, tmp, (size_t)total);
    s_log_len += total;
    s_log[s_log_len++] = '\n';
    portEXIT_CRITICAL(&s_log_mux);
}

/* ---------------- USB Identity & Descriptors ---------------- */
static const tusb_desc_device_t s_device_desc = {
    .bLength = sizeof(tusb_desc_device_t),
    .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = 0x0200,
    .bDeviceClass = 0,
    .bDeviceSubClass = 0,
    .bDeviceProtocol = 0,
    .bMaxPacketSize0 = 64,
    .idVendor = 0x05AC,
    .idProduct = 0x0265,
    .bcdDevice = 0x0871,
    .iManufacturer = 1,
    .iProduct = 2,
    .iSerialNumber = 3,
    .bNumConfigurations = 1,
};

static const char *s_usb_strings[7] = {
    (const char[]){0x09, 0x04},
    "Apple Inc.",
    "Magic Trackpad",
    "MACLINK_S3_V2",
    "Magic Trackpad",
    "Magic Trackpad Actuator",
    "MacLink Keyboard",
};

/* Apple Magic Trackpad 2 Trackpad HID Report Descriptor (110 bytes) */
static const uint8_t s_trackpad_report_desc[110] = {
    /* Collection 1: Mouse (Report ID 0x02, 8 bytes) */
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00,
    0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
    0x85, 0x02, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01,
    0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31,
    0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
    0x95, 0x04, 0x75, 0x08, 0x81, 0x01, 0xC0, 0xC0,
    /* Collection 2: Digitizer Touch Pad (Report ID 0x3F) */
    0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01, 0x06, 0x00, 0xFF, 0x09,
    0x0C, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x10,
    0x85, 0x3F, 0x81, 0x22, 0xC0,
    /* Collection 3: Vendor Multitouch (Report ID 0x44, max 1387 bytes) */
    0x06, 0x00, 0xFF, 0x09, 0x0C, 0xA1, 0x01, 0x06, 0x00, 0xFF,
    0x09, 0x0C, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x85, 0x44, 0x75,
    0x08, 0x96, 0x6B, 0x05, 0x81, 0x00, 0xC0,
};

/* Interface 1: MT2 Actuator + Explicit MacLink Bridge Control & Live Stream Reports */
static const uint8_t s_actuator_report_desc[] = {
    0x06, 0x00, 0xFF, 0x09, 0x0D, 0xA1, 0x01,
    0x06, 0x00, 0xFF, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08,
    /* Actuator Input 0x3F (15B) & Output 0x53 (63B) */
    0x09, 0x0D, 0x85, 0x3F, 0x96, 0x0F, 0x00, 0x81, 0x02,
    0x09, 0x0D, 0x85, 0x53, 0x96, 0x3F, 0x00, 0x91, 0x02,
    /* MacLink Bridge Live Stream 0xE2 (63B Output + 63B Feature fallback) */
    0x09, 0xE2, 0x85, 0xE2, 0x96, 0x3F, 0x00, 0x91, 0x02,
    0x09, 0xE2, 0x85, 0xE2, 0x96, 0x3F, 0x00, 0xB1, 0x02,
    /* MacLink Bridge Status Feature 0xE0 (16B) */
    0x09, 0xE0, 0x85, 0xE0, 0x96, 0x10, 0x00, 0xB1, 0x02,
    /* MacLink Bridge Admin Feature 0xE1 (8B) */
    0x09, 0xE1, 0x85, 0xE1, 0x96, 0x08, 0x00, 0xB1, 0x02,
    /* Debug Ring Log Feature 0xEE (60B) & Offset 0xEF (4B) */
    0x09, 0xEE, 0x85, 0xEE, 0x96, 0x3C, 0x00, 0xB1, 0x02,
    0x09, 0xEF, 0x85, 0xEF, 0x96, 0x04, 0x00, 0xB1, 0x02,
    0xC0,
};

/* Interface 2: Standard Boot-Compatible Keyboard (ID 0x01) + Consumer Control (ID 0x02) */
static const uint8_t s_keyboard_report_desc[] = {
    TUD_HID_REPORT_DESC_KEYBOARD(HID_REPORT_ID(1)),
    TUD_HID_REPORT_DESC_CONSUMER(HID_REPORT_ID(2)),
};

#define BRIDGE_CONFIG_DESC_LEN (TUD_CONFIG_DESC_LEN + TUD_HID_DESC_LEN + TUD_HID_INOUT_DESC_LEN + TUD_HID_DESC_LEN)
static const uint8_t s_config_desc[BRIDGE_CONFIG_DESC_LEN] = {
    TUD_CONFIG_DESCRIPTOR(1, 3, 0, BRIDGE_CONFIG_DESC_LEN, 0, 500),
    TUD_HID_DESCRIPTOR(0, 4, HID_ITF_PROTOCOL_NONE, sizeof(s_trackpad_report_desc), 0x81, 64, 1),
    TUD_HID_INOUT_DESCRIPTOR(1, 5, HID_ITF_PROTOCOL_NONE, sizeof(s_actuator_report_desc), 0x02, 0x82, 64, 1),
    TUD_HID_DESCRIPTOR(2, 6, HID_ITF_PROTOCOL_NONE, sizeof(s_keyboard_report_desc), 0x83, 16, 1),
};

/* ---------------- MT2 Driver Handshake Feature Tables ---------------- */
static const uint8_t s_feature_db_if1[75] = {
    0x01, 0x02, 0x00, 0xD1, 0x81, 0x0F, 0x00, 0xD3, 0x01, 0x16, 0x1E, 0x05, 0x15, 0x00, 0x14, 0x1E,
    0x62, 0x05, 0x00, 0x00, 0x01, 0x00, 0x10, 0x00, 0xD0, 0x02, 0x01, 0x00, 0x14, 0x01, 0x00, 0x1E,
    0x00, 0x02, 0x14, 0x02, 0x01, 0x0E, 0x02, 0x00, 0x07, 0x00, 0xA1, 0x00, 0x00, 0x05, 0x00, 0xFA,
    0x01, 0x11, 0x00, 0xD9, 0xF0, 0x3C, 0x00, 0x00, 0x20, 0x2B, 0x00, 0x00, 0x44, 0xE3, 0x52,
    0xFF, 0xBD, 0x1E, 0xE4, 0x26,
    0x05, 0x00, 0x7F, 0x00, 0x00, 0x00, 0x00,
};

static const uint8_t s_tpl_gone[30] = {
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x31, 0x00, 0x00, 0x88,
    0xAF, 0xDB, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x85,
    0xDA, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08,
};

static uint8_t s_feature_01[4] = {0x99, 0x00, 0x02, 0x00};
static uint8_t s_feature_99[2] = {0x00, 0x00};
static uint8_t s_actuator_feat[4][16];
static uint8_t s_actuator_feat_len[4];

static bool s_mt_enabled;
static int s_reboot_req;
static bool s_release_req;
static bool s_release_retry_pending;
static bool s_logged_first_rx;
static uint32_t s_dropped_pkts;
static uint8_t s_status_fingers;
static uint8_t s_status_buttons;
static uint8_t s_prev_mouse_buttons;

typedef struct {
    uint8_t len;
    uint8_t data[BRIDGE_MAX_PAYLOAD];
} bridge_pkt_t;

static QueueHandle_t s_bridge_queue;

typedef struct {
    int16_t x;
    int16_t y;
    uint8_t type;
    uint8_t state;
    uint8_t id;
    uint8_t major;
    uint8_t minor;
    uint8_t pressure;
} mt_finger_t;

static uint16_t s_ts = 10000;
static TickType_t s_last_mt_tx_tick;
static TickType_t s_last_input_tick;

static uint8_t s_held_buttons;
static uint8_t s_held_mods;
static uint8_t s_held_keys[6];
static uint16_t s_held_consumer;
static bool s_touch_active;
static mt_finger_t s_last_fingers[BRIDGE_MAX_FINGERS];
static uint8_t s_last_finger_count;
static int s_lift_tail_ticks;

static int16_t clamp_i16(int32_t v, int16_t lo, int16_t hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return (int16_t)v;
}

static int16_t read_i16_le(const uint8_t *p)
{
    uint16_t u = (uint16_t)p[0] | ((uint16_t)p[1] << 8);
    return (int16_t)u;
}

static uint16_t read_u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static bool send_if_report(uint8_t instance, uint8_t report_id, const void *buf, uint16_t len)
{
    for (int k = 0; k < 25; k++) {
        if (tud_hid_n_ready(instance)) break;
        vTaskDelay(1);
    }
    if (!tud_hid_n_ready(instance)) {
        return false;
    }
    return tud_hid_n_report(instance, report_id, buf, len);
}

static void encode_mt2_finger(uint8_t *dst, const mt_finger_t *f)
{
    uint32_t packed = ((uint32_t)f->x & 0x1FFFU)
                    | (((uint32_t)f->y & 0x1FFFU) << 13)
                    | (((uint32_t)(f->type & 0x07U)) << 26)
                    | (((uint32_t)(f->state & 0x07U)) << 29);
    dst[0] = (uint8_t)(packed & 0xFFU);
    dst[1] = (uint8_t)((packed >> 8) & 0xFFU);
    dst[2] = (uint8_t)((packed >> 16) & 0xFFU);
    dst[3] = (uint8_t)((packed >> 24) & 0xFFU);
    dst[4] = f->major ? f->major : 0x66;
    dst[5] = f->minor ? f->minor : 0x58;
    dst[6] = 0x17;
    dst[7] = f->pressure ? f->pressure : 0x25;
    dst[8] = (uint8_t)((f->id & 0x0FU) | 0x80U);
}

static void advance_mt_timestamp(void)
{
    TickType_t now = xTaskGetTickCount();
    uint32_t dt_ms = (uint32_t)((now - s_last_mt_tx_tick) * portTICK_PERIOD_MS);
    if (dt_ms < 1) dt_ms = 1;
    if (dt_ms > 50) dt_ms = 50;
    s_ts = (uint16_t)(s_ts + dt_ms * 8U);
    s_last_mt_tx_tick = now;
}

static bool is_allowed_consumer_usage(uint16_t usage)
{
    switch (usage) {
    case 0x0000:
    case 0x00E9: /* Sound Up */
    case 0x00EA: /* Sound Down */
    case 0x006F: /* Brightness Up */
    case 0x0070: /* Brightness Down */
    case 0x00E2: /* Mute */
    case 0x00CD: /* Play / Pause */
    case 0x00B5: /* Scan Next Track */
    case 0x00B6: /* Scan Previous Track */
    case 0x00B3: /* Fast Forward */
    case 0x00B4: /* Rewind */
        return true;
    default:
        return false;
    }
}

static bool send_mt2_touch_frame(const mt_finger_t *fingers, int count, uint8_t buttons)
{
    uint8_t rep[64];
    if (count < 0) count = 0;
    if (count > BRIDGE_MAX_FINGERS) count = BRIDGE_MAX_FINGERS;
    int len = 12 + 9 * count;
    memset(rep, 0, (size_t)len);
    advance_mt_timestamp();
    rep[0] = 0x02;
    rep[1] = buttons;
    rep[7] = (count > 0) ? 0x01 : 0x00;
    rep[8] = 0x31;
    rep[9] = (uint8_t)(s_ts & 0xFFU);
    rep[10] = (uint8_t)(s_ts >> 8);
    rep[11] = 0x88;
    for (int i = 0; i < count; i++) {
        encode_mt2_finger(rep + 12 + 9 * i, &fingers[i]);
    }
    if (!send_if_report(0, 0, rep, (uint16_t)len)) {
        __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
        return false;
    }
    return true;
}

static bool send_mt2_mouse_report(uint8_t buttons, int16_t dx, int16_t dy, bool allow_abort, bool *out_sent_any)
{
    bool sent_any = false;
    do {
        if (allow_abort) {
            if (gpio_get_level(BOOT_BUTTON_GPIO) == 0) {
                __atomic_store_n(&s_release_req, true, __ATOMIC_RELEASE);
                if (out_sent_any) *out_sent_any = sent_any;
                return false;
            }
            if (__atomic_load_n(&s_release_req, __ATOMIC_ACQUIRE)) {
                if (out_sent_any) *out_sent_any = sent_any;
                return false;
            }
        }
        int8_t sx = (int8_t)clamp_i16(dx, -127, 127);
        int8_t sy = (int8_t)clamp_i16(dy, -127, 127);
        uint8_t rep[8] = {0x02, buttons, (uint8_t)sx, (uint8_t)sy, 0, 0, 0, 0};
        if (!send_if_report(0, 0, rep, sizeof(rep))) {
            __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
            if (out_sent_any) *out_sent_any = sent_any;
            return false;
        }
        sent_any = true;
        dx = (int16_t)(dx - sx);
        dy = (int16_t)(dy - sy);
    } while (dx != 0 || dy != 0);
    if (out_sent_any) *out_sent_any = sent_any;
    return true;
}

static bool send_keyboard_report(uint8_t mods, const uint8_t keys[6])
{
    for (int k = 0; k < 25; k++) {
        if (tud_hid_n_ready(2)) break;
        vTaskDelay(1);
    }
    if (!tud_hid_n_ready(2) || !tud_hid_n_keyboard_report(2, 1, mods, keys)) {
        __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
        return false;
    }
    return true;
}

static bool send_consumer_report(uint16_t usage)
{
    uint8_t le[2] = {(uint8_t)(usage & 0xFFU), (uint8_t)(usage >> 8)};
    if (!send_if_report(2, 2, le, sizeof(le))) {
        __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
        return false;
    }
    return true;
}

static bool send_mt2_wheel_gesture(int8_t wheel, uint8_t buttons)
{
    if (!__atomic_load_n(&s_mt_enabled, __ATOMIC_RELAXED) || s_touch_active || wheel == 0) {
        return false;
    }
    int32_t clamped = wheel;
    if (clamped > 12) clamped = 12;
    if (clamped < -12) clamped = -12;

    mt_finger_t f[2] = {
        { .x = -800, .y = 0, .type = 2, .state = GF_START, .id = 1, .major = 0x66, .minor = 0x58, .pressure = 0x25 },
        { .x = 800,  .y = 0, .type = 2, .state = GF_START, .id = 2, .major = 0x66, .minor = 0x58, .pressure = 0x25 },
    };
    if (!send_mt2_touch_frame(f, 2, buttons)) {
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(4));

    bool aborted = false;
    for (int k = 1; k <= 4; k++) {
        if (gpio_get_level(BOOT_BUTTON_GPIO) == 0) {
            __atomic_store_n(&s_release_req, true, __ATOMIC_RELEASE);
            aborted = true;
            break;
        }
        if (__atomic_load_n(&s_release_req, __ATOMIC_ACQUIRE)) {
            aborted = true;
            break;
        }
        int16_t y = clamp_i16((clamped * 110 * k) / 4, MT2_MIN_Y, MT2_MAX_Y);
        f[0].y = y;
        f[1].y = y;
        f[0].state = GF_ACTIVE;
        f[1].state = GF_ACTIVE;
        (void)send_mt2_touch_frame(f, 2, buttons);
        vTaskDelay(pdMS_TO_TICKS(4));
    }

    f[0].state = GF_STOP;
    f[1].state = GF_STOP;
    bool ok_stop = send_mt2_touch_frame(f, 2, buttons);
    vTaskDelay(pdMS_TO_TICKS(4));

    f[0].type = 0;
    f[0].state = 0;
    f[1].type = 0;
    f[1].state = 0;
    bool ok_clr = send_mt2_touch_frame(f, 2, buttons);
    if (!ok_stop || !ok_clr) {
        memcpy(s_last_fingers, f, sizeof(f));
        s_last_fingers[0].type = 2;
        s_last_fingers[1].type = 2;
        s_last_finger_count = 2;
        __atomic_store_n(&s_status_fingers, 2, __ATOMIC_RELAXED);
        s_touch_active = true;
        s_release_retry_pending = true;
        return false;
    }
    s_touch_active = false;
    s_last_finger_count = 0;
    __atomic_store_n(&s_status_fingers, 0, __ATOMIC_RELAXED);
    s_lift_tail_ticks = 6;
    return !aborted;
}

static void send_gone_heartbeat(void)
{
    uint8_t rep[30];
    memcpy(rep, s_tpl_gone, sizeof(rep));
    advance_mt_timestamp();
    rep[9] = (uint8_t)(s_ts & 0xFFU);
    rep[10] = (uint8_t)(s_ts >> 8);
    (void)send_if_report(0, 0, rep, sizeof(rep));
}

static bool begin_lift_if_needed(uint8_t buttons)
{
    if (!s_touch_active || s_last_finger_count == 0) {
        s_touch_active = false;
        s_last_finger_count = 0;
        __atomic_store_n(&s_status_fingers, 0, __ATOMIC_RELAXED);
        return true;
    }
    mt_finger_t lift[BRIDGE_MAX_FINGERS];
    int n = s_last_finger_count;
    memcpy(lift, s_last_fingers, (size_t)n * sizeof(mt_finger_t));
    for (int i = 0; i < n; i++) {
        lift[i].state = GF_STOP;
    }
    bool ok1 = send_mt2_touch_frame(lift, n, buttons);
    vTaskDelay(pdMS_TO_TICKS(8));
    for (int i = 0; i < n; i++) {
        lift[i].type = 0;
        lift[i].state = 0;
    }
    bool ok2 = send_mt2_touch_frame(lift, n, buttons);
    if (!ok1 || !ok2) {
        return false;
    }
    s_touch_active = false;
    s_last_finger_count = 0;
    __atomic_store_n(&s_status_fingers, 0, __ATOMIC_RELAXED);
    s_lift_tail_ticks = 14;
    return true;
}

static void release_all_inputs(const char *reason)
{
    bool all_ok = true;
    uint8_t zero_keys[6] = {0};
    if (send_keyboard_report(0, zero_keys)) {
        s_held_mods = 0;
        memset(s_held_keys, 0, sizeof(s_held_keys));
    } else {
        all_ok = false;
    }

    if (s_held_consumer != 0) {
        if (send_consumer_report(0)) {
            s_held_consumer = 0;
        } else {
            all_ok = false;
        }
    }
    if (s_held_buttons != 0 || s_prev_mouse_buttons != 0) {
        if (send_mt2_mouse_report(0, 0, 0, false, NULL)) {
            s_held_buttons = 0;
            s_prev_mouse_buttons = 0;
            __atomic_store_n(&s_status_buttons, 0, __ATOMIC_RELAXED);
        } else {
            all_ok = false;
        }
    }
    if (s_touch_active) {
        if (!begin_lift_if_needed(0)) {
            all_ok = false;
        }
    }
    s_release_retry_pending = !all_ok;
    if (reason) {
        bridge_log("RELEASE_ALL (%s)%s", reason, all_ok ? "" : " retry");
    }
}

static void note_valid_rx(uint8_t op, uint8_t len)
{
    if (!s_logged_first_rx) {
        s_logged_first_rx = true;
        bridge_log("RX_FIRST op=%u len=%u", op, len);
    }
}

static void process_bridge_packet(const bridge_pkt_t *pkt)
{
    if (pkt->len < 1) return;
    const uint8_t *p = pkt->data;
    uint8_t op = p[0];

    switch (op) {
    case BRIDGE_OP_KEEPALIVE:
        note_valid_rx(op, pkt->len);
        if (!s_release_retry_pending) {
            __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
        }
        break;

    case BRIDGE_OP_MOUSE: {
        if (pkt->len < 6) {
            __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
            return;
        }
        note_valid_rx(op, pkt->len);
        uint8_t buttons = p[1] & 0x07U;
        int16_t dx = read_i16_le(p + 2);
        int16_t dy = read_i16_le(p + 4);
        int8_t wheel = (pkt->len >= 7) ? (int8_t)p[6] : 0;
        bool releasing_buttons = ((s_held_buttons & ~buttons) != 0) || ((s_prev_mouse_buttons & ~buttons) != 0);
        bool need_mouse = (buttons != s_prev_mouse_buttons || buttons != s_held_buttons || dx != 0 || dy != 0 || wheel == 0);
        bool mouse_ok = true;
        bool did_valid_tx = false;
        if (need_mouse) {
            bool allow_abort = !releasing_buttons && (buttons != 0 || dx != 0 || dy != 0);
            bool sent_any = false;
            if (send_mt2_mouse_report(buttons, dx, dy, allow_abort, &sent_any)) {
                did_valid_tx = true;
                s_held_buttons = buttons;
                s_prev_mouse_buttons = buttons;
                __atomic_store_n(&s_status_buttons, buttons, __ATOMIC_RELAXED);
            } else {
                mouse_ok = false;
                if (sent_any && buttons != 0) {
                    s_held_buttons = buttons;
                    s_prev_mouse_buttons = buttons;
                    __atomic_store_n(&s_status_buttons, buttons, __ATOMIC_RELAXED);
                }
                if (releasing_buttons) {
                    s_release_retry_pending = true;
                }
            }
        }
        if (wheel != 0) {
            if (send_mt2_wheel_gesture(wheel, s_held_buttons)) {
                did_valid_tx = true;
            } else {
                mouse_ok = false;
            }
        }
        if (did_valid_tx && mouse_ok && !s_release_retry_pending) {
            __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
        }
        break;
    }

    case BRIDGE_OP_MULTITOUCH: {
        if (pkt->len < 4) {
            __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
            return;
        }
        uint8_t count = p[1];
        uint8_t buttons = p[2] & 0x07U;
        uint8_t flags = p[3];
        if (count > BRIDGE_MAX_FINGERS || pkt->len < (uint8_t)(4 + count * 10)) {
            __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
            return;
        }
        note_valid_rx(op, pkt->len);
        bool releasing_buttons = ((s_held_buttons & ~buttons) != 0) || ((s_prev_mouse_buttons & ~buttons) != 0);
        if (count == 0 || (flags & 0x01U) != 0) {
            if (s_touch_active) {
                if (begin_lift_if_needed(buttons)) {
                    s_held_buttons = buttons;
                    s_prev_mouse_buttons = buttons;
                    __atomic_store_n(&s_status_buttons, buttons, __ATOMIC_RELAXED);
                    if (!s_release_retry_pending) {
                        __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
                    }
                } else {
                    s_release_retry_pending = true;
                }
            } else if (buttons != s_prev_mouse_buttons || buttons != s_held_buttons) {
                if (send_mt2_mouse_report(buttons, 0, 0, !releasing_buttons && (buttons != 0), NULL)) {
                    s_held_buttons = buttons;
                    s_prev_mouse_buttons = buttons;
                    __atomic_store_n(&s_status_buttons, buttons, __ATOMIC_RELAXED);
                    if (!s_release_retry_pending) {
                        __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
                    }
                } else if (releasing_buttons) {
                    s_release_retry_pending = true;
                }
            } else if (!s_release_retry_pending) {
                __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
            }
            return;
        }
        mt_finger_t fingers[BRIDGE_MAX_FINGERS];
        for (int i = 0; i < count; i++) {
            const uint8_t *fp = p + 4 + i * 10;
            uint8_t fid = fp[4] & 0x0FU;
            for (int j = 0; j < i; j++) {
                if (fingers[j].id == fid) {
                    __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
                    return;
                }
            }
            fingers[i].x = clamp_i16(read_i16_le(fp), MT2_MIN_X, MT2_MAX_X);
            fingers[i].y = clamp_i16(read_i16_le(fp + 2), MT2_MIN_Y, MT2_MAX_Y);
            fingers[i].id = fid;
            uint8_t st = fp[5] & 0x07U;
            fingers[i].state = st ? st : GF_ACTIVE;
            uint8_t ft = fp[6] & 0x07U;
            fingers[i].type = ft ? ft : 2;
            fingers[i].major = fp[7];
            fingers[i].minor = fp[8];
            fingers[i].pressure = fp[9];
        }
        if (send_mt2_touch_frame(fingers, count, buttons)) {
            s_lift_tail_ticks = 0;
            memcpy(s_last_fingers, fingers, (size_t)count * sizeof(mt_finger_t));
            s_last_finger_count = count;
            __atomic_store_n(&s_status_fingers, count, __ATOMIC_RELAXED);
            s_touch_active = true;
            s_held_buttons = buttons;
            s_prev_mouse_buttons = buttons;
            __atomic_store_n(&s_status_buttons, buttons, __ATOMIC_RELAXED);
            if (!s_release_retry_pending) {
                __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
            }
        } else if (releasing_buttons) {
            s_release_retry_pending = true;
        }
        break;
    }

    case BRIDGE_OP_KEYBOARD: {
        if (pkt->len < 3) {
            __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
            return;
        }
        uint8_t mods = p[1];
        uint8_t count = p[2];
        if (count > 6 || pkt->len < (uint8_t)(3 + count)) {
            __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
            return;
        }
        uint8_t keys[6] = {0};
        for (int i = 0; i < count; i++) {
            uint8_t kc = p[3 + i];
            if (kc < 0x04 || kc > 0xE7) {
                __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
                return;
            }
            for (int j = 0; j < i; j++) {
                if (keys[j] == kc) {
                    __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
                    return;
                }
            }
            keys[i] = kc;
        }
        bool releasing_any = ((s_held_mods & ~mods) != 0);
        if (!releasing_any) {
            for (int i = 0; i < 6; i++) {
                uint8_t prev_k = s_held_keys[i];
                if (prev_k == 0) continue;
                bool still_held = false;
                for (int j = 0; j < count; j++) {
                    if (keys[j] == prev_k) {
                        still_held = true;
                        break;
                    }
                }
                if (!still_held) {
                    releasing_any = true;
                    break;
                }
            }
        }
        if (send_keyboard_report(mods, keys)) {
            s_held_mods = mods;
            memcpy(s_held_keys, keys, sizeof(keys));
            if (!s_release_retry_pending) {
                __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
            }
        } else if (releasing_any) {
            s_release_retry_pending = true;
        }
        break;
    }

    case BRIDGE_OP_CONSUMER: {
        if (pkt->len < 3) {
            __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
            return;
        }
        uint16_t usage = read_u16_le(p + 1);
        if (!is_allowed_consumer_usage(usage)) {
            __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
            return;
        }
        bool releasing_consumer = (s_held_consumer != 0 && usage != s_held_consumer);
        if (send_consumer_report(usage)) {
            s_held_consumer = usage;
            if (!s_release_retry_pending) {
                __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
            }
        } else if (releasing_consumer) {
            s_release_retry_pending = true;
        }
        break;
    }

    case BRIDGE_OP_RELEASE_ALL:
        release_all_inputs("host");
        if (!s_release_retry_pending) {
            __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
        }
        break;

    default:
        __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
        break;
    }
}

static void enqueue_bridge_packet(const uint8_t *buf, uint16_t len)
{
    if (!s_bridge_queue || !tud_mounted() || len < 1 || len > BRIDGE_MAX_PAYLOAD) {
        __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
        return;
    }
    bridge_pkt_t pkt;
    pkt.len = (uint8_t)len;
    memcpy(pkt.data, buf, len);
    if (xQueueSend(s_bridge_queue, &pkt, 0) != pdTRUE) {
        __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
    }
}

/* ---------------- TinyUSB HID Callbacks ---------------- */
uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance)
{
    if (instance == 0) return s_trackpad_report_desc;
    if (instance == 1) return s_actuator_report_desc;
    return s_keyboard_report_desc;
}

uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t report_id, hid_report_type_t report_type,
                               uint8_t *buffer, uint16_t reqlen)
{
    if (instance == 0 && report_type == HID_REPORT_TYPE_FEATURE) {
        switch (report_id) {
        case 0x00:
            if (reqlen < 1) return 0;
            buffer[0] = 0x01;
            return 1;
        case 0x01: {
            uint16_t n = reqlen < sizeof(s_feature_01) ? reqlen : (uint16_t)sizeof(s_feature_01);
            memcpy(buffer, s_feature_01, n);
            return n;
        }
        case 0x02:
            if (reqlen < 1) return 0;
            buffer[0] = __atomic_load_n(&s_mt_enabled, __ATOMIC_RELAXED) ? 0x01 : 0x00;
            return 1;
        case 0xDB: {
            uint16_t n = reqlen < sizeof(s_feature_db_if1) ? reqlen : (uint16_t)sizeof(s_feature_db_if1);
            memcpy(buffer, s_feature_db_if1, n);
            bridge_log("GET FDB n=%u", n);
            return n;
        }
        case 0x99: {
            uint16_t n = reqlen < sizeof(s_feature_99) ? reqlen : (uint16_t)sizeof(s_feature_99);
            memcpy(buffer, s_feature_99, n);
            return n;
        }
        default:
            return 0;
        }
    }

    if (instance == 1 && report_type == HID_REPORT_TYPE_FEATURE) {
        if (report_id == BRIDGE_REPORT_STATUS) {
            uint8_t st[16] = {0};
            uint32_t drops = __atomic_load_n(&s_dropped_pkts, __ATOMIC_RELAXED);
            uint32_t up_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
            bool mt_on = __atomic_load_n(&s_mt_enabled, __ATOMIC_RELAXED);
            st[0] = 'M';
            st[1] = 'L';
            st[2] = BRIDGE_PROTO_VERSION;
            st[3] = BRIDGE_FW_MAJOR;
            st[4] = BRIDGE_FW_MINOR;
            st[5] = (uint8_t)((tud_mounted() ? 0x01U : 0x00U)
                            | (mt_on ? 0x02U : 0x00U)
                            | (tud_hid_n_ready(2) ? 0x04U : 0x00U));
            st[6] = __atomic_load_n(&s_status_fingers, __ATOMIC_RELAXED);
            st[7] = __atomic_load_n(&s_status_buttons, __ATOMIC_RELAXED);
            memcpy(st + 8, &drops, 4);
            memcpy(st + 12, &up_ms, 4);
            uint16_t n = reqlen < sizeof(st) ? reqlen : (uint16_t)sizeof(st);
            memcpy(buffer, st, n);
            return n;
        }
        if (report_id == BRIDGE_REPORT_LOG) {
            uint16_t n = reqlen < 60 ? reqlen : 60;
            portENTER_CRITICAL(&s_log_mux);
            for (int i = 0; i < (int)n; i++) {
                int p = s_log_off + i;
                buffer[i] = (p < s_log_len && p < LOG_CAP) ? (uint8_t)s_log[p] : 0;
            }
            portEXIT_CRITICAL(&s_log_mux);
            return n;
        }
        if (report_id >= 0x21 && report_id <= 0x24) {
            int idx = report_id - 0x21;
            uint16_t n = s_actuator_feat_len[idx];
            if (n > reqlen) n = reqlen;
            memcpy(buffer, s_actuator_feat[idx], n);
            return n;
        }
    }
    return 0;
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t report_id, hid_report_type_t report_type,
                           uint8_t const *buffer, uint16_t bufsize)
{
    if (!buffer || bufsize == 0) return;

    if (instance == 0 && report_type == HID_REPORT_TYPE_FEATURE) {
        switch (report_id) {
        case 0x01: {
            uint8_t sub = 0;
            bool is_sel = false;
            if (bufsize == 1) {
                sub = buffer[0];
                is_sel = true;
            } else if (bufsize >= 2 && buffer[0] == 0x01) {
                sub = buffer[1];
                is_sel = true;
            }
            if (is_sel) {
                uint16_t data_len = 0;
                if (sub == 0xDB) data_len = (uint16_t)sizeof(s_feature_db_if1);
                else if (sub == 0x99) data_len = (uint16_t)sizeof(s_feature_99);
                s_feature_01[0] = sub;
                s_feature_01[1] = 0x00;
                s_feature_01[2] = (uint8_t)(data_len & 0xFFU);
                s_feature_01[3] = (uint8_t)(data_len >> 8);
                bridge_log("SET F01 sel=%02X len=%u", sub, data_len);
            } else {
                uint16_t n = bufsize < sizeof(s_feature_01) ? bufsize : (uint16_t)sizeof(s_feature_01);
                memcpy(s_feature_01, buffer, n);
            }
            break;
        }
        case 0x02: {
            bool mt_on = (buffer[0] != 0);
            __atomic_store_n(&s_mt_enabled, mt_on, __ATOMIC_RELAXED);
            bridge_log("SET F02 -> MT %d", (int)mt_on);
            break;
        }
        case 0x99: {
            uint16_t n = bufsize < sizeof(s_feature_99) ? bufsize : (uint16_t)sizeof(s_feature_99);
            memcpy(s_feature_99, buffer, n);
            break;
        }
        default:
            break;
        }
        return;
    }

    if (instance != 1) return;

    /* Interface 1 live input stream (Output or Feature 0xE2) */
    if (report_id == BRIDGE_REPORT_INPUT) {
        const uint8_t *payload = buffer;
        uint16_t plen = bufsize;
        if (payload[0] == BRIDGE_REPORT_INPUT && plen >= 2) {
            payload++;
            plen--;
        }
        if (plen >= 1 && payload[0] == BRIDGE_OP_RELEASE_ALL) {
            __atomic_store_n(&s_release_req, true, __ATOMIC_RELEASE);
        } else {
            enqueue_bridge_packet(payload, plen);
        }
        return;
    }
    if (report_id == 0) {
        if (buffer[0] == BRIDGE_REPORT_INPUT && bufsize >= 2) {
            if (buffer[1] == BRIDGE_OP_RELEASE_ALL) {
                __atomic_store_n(&s_release_req, true, __ATOMIC_RELEASE);
            } else {
                enqueue_bridge_packet(buffer + 1, bufsize - 1);
            }
            return;
        }
        if (report_type == HID_REPORT_TYPE_OUTPUT && buffer[0] != 0x53) {
            __atomic_fetch_add(&s_dropped_pkts, 1, __ATOMIC_RELAXED);
            bridge_log("DROP_OUT b0=%02X len=%u", buffer[0], bufsize);
        }
        return;
    }

    if (report_type != HID_REPORT_TYPE_FEATURE) return;

    if (report_id == BRIDGE_REPORT_ADMIN) {
        const uint8_t *cmd = buffer;
        uint16_t clen = bufsize;
        if (cmd[0] == BRIDGE_REPORT_ADMIN && clen >= 2) {
            cmd++;
            clen--;
        }
        uint8_t mode = cmd[0];
        if (mode == BRIDGE_ADMIN_DOWNLOAD || mode == BRIDGE_ADMIN_REBOOT) {
            __atomic_store_n(&s_reboot_req, (int)mode, __ATOMIC_RELAXED);
            bridge_log("ADMIN reboot=%u", mode);
        } else if (mode == BRIDGE_ADMIN_RELEASE) {
            __atomic_store_n(&s_release_req, true, __ATOMIC_RELEASE);
        }
        return;
    }

    if (report_id == BRIDGE_REPORT_LOGOFF) {
        int next_off = (bufsize >= 2) ? (buffer[0] | (buffer[1] << 8)) : buffer[0];
        if (next_off < 0) next_off = 0;
        if (next_off > LOG_CAP) next_off = LOG_CAP;
        portENTER_CRITICAL(&s_log_mux);
        s_log_off = next_off;
        portEXIT_CRITICAL(&s_log_mux);
        return;
    }

    if (report_id >= 0x21 && report_id <= 0x24) {
        int idx = report_id - 0x21;
        uint16_t n = bufsize < 16 ? bufsize : 16;
        memcpy(s_actuator_feat[idx], buffer, n);
        s_actuator_feat_len[idx] = (uint8_t)n;
    }
}

/* ---------------- FreeRTOS Tasks ---------------- */
static void handle_emergency_release_if_needed(void)
{
    if (__atomic_exchange_n(&s_release_req, false, __ATOMIC_ACQ_REL)) {
        xQueueReset(s_bridge_queue);
        release_all_inputs("host");
        if (!s_release_retry_pending) {
            __atomic_store_n(&s_last_input_tick, xTaskGetTickCount(), __ATOMIC_RELAXED);
        }
    }
}

static void bridge_tx_task(void *arg)
{
    (void)arg;
    bool was_mounted = false;
    bool hb_logged = false;
    int prev_boot = 1;
    s_last_mt_tx_tick = xTaskGetTickCount();
    __atomic_store_n(&s_last_input_tick, s_last_mt_tx_tick, __ATOMIC_RELAXED);

    while (1) {
        if (!tud_mounted()) {
            if (was_mounted) {
                was_mounted = false;
                if (s_bridge_queue != NULL) {
                    xQueueReset(s_bridge_queue);
                }
                __atomic_store_n(&s_mt_enabled, false, __ATOMIC_RELAXED);
                __atomic_store_n(&s_release_req, false, __ATOMIC_RELAXED);
                s_release_retry_pending = false;
                s_logged_first_rx = false;
                s_held_mods = 0;
                memset(s_held_keys, 0, sizeof(s_held_keys));
                s_held_consumer = 0;
                s_held_buttons = 0;
                s_prev_mouse_buttons = 0;
                s_touch_active = false;
                s_last_finger_count = 0;
                __atomic_store_n(&s_status_fingers, 0, __ATOMIC_RELAXED);
                __atomic_store_n(&s_status_buttons, 0, __ATOMIC_RELAXED);
                s_lift_tail_ticks = 0;
                bridge_log("UNMOUNTED");
            }
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }
        if (!was_mounted) {
            was_mounted = true;
            hb_logged = false;
            s_last_mt_tx_tick = xTaskGetTickCount();
            bridge_log("MOUNTED");
        }

        if (!__atomic_load_n(&s_mt_enabled, __ATOMIC_RELAXED) && (xTaskGetTickCount() - s_last_mt_tx_tick) >= pdMS_TO_TICKS(20)) {
            if (!hb_logged) {
                hb_logged = true;
                bridge_log("HEARTBEAT start");
            }
            send_gone_heartbeat();
        }

        /* Emergency physical BOOT button or atomic host release executes immediately before queued frames */
        int boot_lvl = gpio_get_level(BOOT_BUTTON_GPIO);
        if (prev_boot == 1 && boot_lvl == 0) {
            xQueueReset(s_bridge_queue);
            release_all_inputs("boot-button");
        }
        prev_boot = boot_lvl;
        handle_emergency_release_if_needed();
        if (s_release_retry_pending) {
            vTaskDelay(pdMS_TO_TICKS(15));
            release_all_inputs("retry");
            if (s_release_retry_pending) {
                continue;
            }
        }

        bridge_pkt_t pkt;
        if (xQueueReceive(s_bridge_queue, &pkt, pdMS_TO_TICKS(8)) == pdTRUE) {
            for (int batch = 0; batch < 8; batch++) {
                boot_lvl = gpio_get_level(BOOT_BUTTON_GPIO);
                if (prev_boot == 1 && boot_lvl == 0) {
                    xQueueReset(s_bridge_queue);
                    release_all_inputs("boot-button");
                    prev_boot = boot_lvl;
                    break;
                }
                prev_boot = boot_lvl;
                if (__atomic_load_n(&s_release_req, __ATOMIC_ACQUIRE)) {
                    handle_emergency_release_if_needed();
                    break;
                }
                process_bridge_packet(&pkt);
                if (s_release_retry_pending) {
                    break;
                }
                if (batch == 7 || xQueueReceive(s_bridge_queue, &pkt, 0) != pdTRUE) {
                    break;
                }
            }
        } else if (s_lift_tail_ticks > 0) {
            if (send_mt2_touch_frame(NULL, 0, s_held_buttons)) {
                s_lift_tail_ticks--;
            }
        }

        bool any_held = (s_held_mods != 0) || (s_held_consumer != 0) || (s_held_buttons != 0) || (s_prev_mouse_buttons != 0) || s_touch_active || s_release_retry_pending;
        for (int i = 0; i < 6; i++) {
            if (s_held_keys[i] != 0) any_held = true;
        }
        TickType_t last_rx = __atomic_load_n(&s_last_input_tick, __ATOMIC_RELAXED);
        if (any_held && (xTaskGetTickCount() - last_rx) >= pdMS_TO_TICKS(WATCHDOG_TIMEOUT_MS)) {
            release_all_inputs("watchdog-500ms");
        }
    }
}

static void admin_task(void *arg)
{
    (void)arg;
    while (1) {
        int mode = __atomic_exchange_n(&s_reboot_req, 0, __ATOMIC_RELAXED);
        if (mode) {
            __atomic_store_n(&s_release_req, true, __ATOMIC_RELEASE);
            vTaskDelay(pdMS_TO_TICKS(180));
            if (mode == BRIDGE_ADMIN_DOWNLOAD) {
                REG_SET_BIT(RTC_CNTL_OPTION1_REG, RTC_CNTL_FORCE_DOWNLOAD_BOOT);
            }
            esp_restart();
        }
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

void app_main(void)
{
    const gpio_config_t boot_cfg = {
        .pin_bit_mask = BIT64(BOOT_BUTTON_GPIO),
        .mode = GPIO_MODE_INPUT,
        .intr_type = GPIO_INTR_DISABLE,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&boot_cfg));

    s_bridge_queue = xQueueCreate(BRIDGE_QUEUE_LEN, sizeof(bridge_pkt_t));
    ESP_ERROR_CHECK(s_bridge_queue != NULL ? ESP_OK : ESP_ERR_NO_MEM);

    bridge_log("BOOT maclink_hid_bridge v%d.%d", BRIDGE_FW_MAJOR, BRIDGE_FW_MINOR);

    tinyusb_config_t tusb_cfg = TINYUSB_DEFAULT_CONFIG();
    tusb_cfg.descriptor.device = &s_device_desc;
    tusb_cfg.descriptor.full_speed_config = s_config_desc;
    tusb_cfg.descriptor.string = s_usb_strings;
    tusb_cfg.descriptor.string_count = sizeof(s_usb_strings) / sizeof(s_usb_strings[0]);

    ESP_ERROR_CHECK(tinyusb_driver_install(&tusb_cfg));
    ESP_LOGI(TAG, "MacLinkAll ESP32-S3 HID bridge ready (05AC:0265 MACLINK_S3_V2)");

    xTaskCreate(bridge_tx_task, "bridge_tx", 6144, NULL, 6, NULL);
    xTaskCreate(admin_task, "admin_task", 3072, NULL, 7, NULL);
}
