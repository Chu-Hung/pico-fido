/*
 * This file is part of a fork of the Pico FIDO distribution (https://github.com/polhenarejos/pico-fido).
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

/* Built-in user verification with the ZW111 (v0.1 FR-30, FR-34, FR-35). Runs in the card thread (DD-18).
 * While waiting for a finger the keepalive status is UPNEEDED (DD-23) and the LED shows the "touch" pattern.
 * uvRetries is persisted in EF_BIO_STATE (bio_store.c), so a power cycle does not reset it (FR-34). */

#if defined(ENABLE_FP_UV)

#include <stdio.h>
#include "picokeys.h"
#include "button.h"
#include "led/led.h"
#include "ctap.h"
#include "fp_uv.h"
#include "bio_store.h"
#include "../fp/fp_driver.h"
#include "../fp/fp_hal.h"

#define UV_TRIES_PER_REQUEST 3
#define UV_TIMEOUT_MS        30000   /* FR-10 */
#define UV_REPROBE_MS        30000

static uint8_t  uv_retries = UV_RETRIES_MAX;
static bool     retries_loaded = false;
static bool     probed = false;
static bool     sensor_ok = false;
static uint16_t enrolled = 0;
static uint32_t last_probe = 0;

static void retries_load(void) {
    if (!retries_loaded) {
        uv_retries = bio_uv_retries_load(UV_RETRIES_MAX);
        retries_loaded = true;
    }
}

static void retries_set(uint8_t r) {
    retries_load();
    if (r != uv_retries) {
        uv_retries = r;
        bio_uv_retries_store(r);
    }
}

static void probe(void) {
    uint32_t now = fp_hal_millis();
    if (probed && (sensor_ok || now - last_probe < UV_REPROBE_MS)) {
        return;
    }
    if (fp_enroll_active()) {
        return;     /* fp_init would power the module off and drop the open enrollment */
    }
    fp_info_t info;
    probed = true;
    last_probe = now;
    sensor_ok = (fp_init(&info) == FP_OK);
    enrolled = sensor_ok ? info.enrolled : 0;
    printf("fp_uv: sensor %s, %u enrolled\n", sensor_ok ? "ok" : "not responding", enrolled);
}

bool uv_builtin_supported(void) {
    return true;
}

bool uv_builtin_available(void) {
    probe();
    return sensor_ok && enrolled > 0;
}

bool uv_sensor_ready(void) {
    probe();
    return sensor_ok;
}

void uv_enrolled_update(uint16_t count) {
    enrolled = count;
}

uint8_t uv_retries_get(void) {
    retries_load();
    return uv_retries;
}

void uv_retries_reset(void) {
    retries_set(UV_RETRIES_MAX);
}

static bool uv_hook(void *ctx) {
    (void)ctx;
    return !cancel_button;
}

int uv_verify(void) {
    if (!uv_builtin_available()) {
        return CTAP2_ERR_NOT_ALLOWED;
    }
    if (uv_retries_get() == 0) {
        return CTAP2_ERR_UV_BLOCKED;
    }
    uint32_t saved_led = led_get_mode();
    led_set_mode(MODE_BUTTON);
    cancel_button = false;
    user_action_pending_set(true);

    int ret = CTAP2_ERR_USER_ACTION_TIMEOUT;
    int tries = 0;
    uint32_t t0 = fp_hal_millis();
    while (fp_hal_millis() - t0 < UV_TIMEOUT_MS) {
        fp_match_t m;
        fp_status_t st = fp_identify(UV_TIMEOUT_MS - (fp_hal_millis() - t0), uv_hook, NULL, &m);
        if (st == FP_OK) {
            printf("fp_uv: match id %u score %u\n", m.template_id, m.score);
            retries_set(UV_RETRIES_MAX);
            ret = 0;
            break;
        }
        if (st == FP_CANCELLED) {
            ret = CTAP2_ERR_KEEPALIVE_CANCEL;
            break;
        }
        if (st == FP_NO_MATCH) {
            retries_set((uint8_t)(uv_retries - 1));
            if (uv_retries == 0) {
                ret = CTAP2_ERR_UV_BLOCKED;
                break;
            }
            if (++tries >= UV_TRIES_PER_REQUEST) {
                ret = CTAP2_ERR_UV_INVALID;
                break;
            }
            continue;
        }
        if (st == FP_TIMEOUT) {
            ret = CTAP2_ERR_USER_ACTION_TIMEOUT;
            break;
        }
        /* sensor error or empty database: report UV as unavailable until the next probe */
        sensor_ok = false;
        ret = CTAP2_ERR_PROCESSING;
        break;
    }
    user_action_pending_set(false);
    led_set_mode(saved_led);
    return ret;
}

#endif
