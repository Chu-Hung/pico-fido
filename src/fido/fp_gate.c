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

/* Roadmap step 2, fingerprint gate: every user-presence request (CTAP2 makeCredential / getAssertion,
 * U2F register / authenticate, vendor and OATH touch checks) is satisfied only by a ZW111 match.
 * Runs in the card thread (DD-18); the USB thread keeps sending keepalives and handles CTAPHID_CANCEL.
 * Fails closed: if the sensor does not answer, user presence is never granted. */

#if defined(ENABLE_FP_GATE)

#include <stdio.h>
#include "picokeys.h"
#include "button.h"
#include "led/led.h"
#include "../fp/fp_hal.h"
#include "fp_gate.h"
#include "../fp/fp_driver.h"

#define FP_GATE_DEFAULT_TIMEOUT_S 30   /* FR-10 */
#define FP_GATE_MAX_NO_MATCH      3    /* UV retry policy: 3 tries per request */

static bool gate_ready = false;

static bool gate_hook(void *ctx) {
    (void)ctx;
    return !cancel_button;
}

int fp_gate_wait(uint32_t timeout_seconds) {
    if (!gate_ready) {
        fp_info_t info;
        gate_ready = (fp_init(&info) == FP_OK);
        if (!gate_ready) {
            printf("fp_gate: sensor not responding, user presence denied\n");
            return 1;
        }
    }
    uint32_t timeout_ms = (timeout_seconds ? timeout_seconds : FP_GATE_DEFAULT_TIMEOUT_S) * 1000;
    uint32_t saved_led = led_get_mode();
    led_set_mode(MODE_BUTTON);
    cancel_button = false;
    user_action_pending_set(true);    /* keepalive UPNEEDED while waiting (DD-23) */

    int ret = 1;
    int no_match = 0;
    uint32_t t0 = fp_hal_millis();
    while (fp_hal_millis() - t0 < timeout_ms) {
        fp_match_t m;
        fp_status_t st = fp_identify(timeout_ms - (fp_hal_millis() - t0), gate_hook, NULL, &m);
        if (st == FP_OK) {
            printf("fp_gate: match id %u score %u\n", m.template_id, m.score);
            ret = 0;
            break;
        }
        if (st == FP_CANCELLED) {
            ret = 2;
            break;
        }
        if (st == FP_NO_MATCH && ++no_match < FP_GATE_MAX_NO_MATCH) {
            continue;
        }
        if (st == FP_ERR_COMM) {
            gate_ready = false;   /* re-probe the sensor on the next request */
        }
        break;                    /* timeout, too many non-matches, empty database or sensor error */
    }
    user_action_pending_set(false);
    led_set_mode(saved_led);
    return ret;
}

#endif
