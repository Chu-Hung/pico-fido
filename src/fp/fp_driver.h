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

/* Hardware-independent fingerprint API (docs/versions/v0.1/system-design/fingerprint-driver.md).
 * This first cut implements what the fingerprint gate needs: init, power and 1:N identify.
 * Enrollment, delete and list follow with feat/fp-uv and feat/bio-enroll. */

#ifndef _FP_DRIVER_H_
#define _FP_DRIVER_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    FP_OK = 0,
    FP_NO_MATCH,
    FP_NO_FINGER,
    FP_TIMEOUT,
    FP_CANCELLED,
    FP_BAD_SAMPLE,
    FP_DB_FULL,
    FP_NOT_FOUND,          /* e.g. no template enrolled */
    FP_ERR_COMM,           /* UART / checksum / no response */
    FP_ERR_SENSOR,
} fp_status_t;

typedef struct {
    uint16_t capacity;           /* DataBaseSize */
    uint8_t  samples_per_enroll; /* EnrollTimes (DD-27) */
    uint8_t  score_level;        /* module default match threshold */
    uint16_t enrolled;           /* templates stored on the module (PS_ValidTempleteNum) */
} fp_info_t;

typedef struct {
    uint16_t template_id;
    uint16_t score;
} fp_match_t;

/* Return false to cancel the running operation (checked about every 100 ms). */
typedef bool (*fp_wait_hook_t)(void *ctx);

/* Power the module, handshake, read the basic parameters, then power it off again. */
fp_status_t fp_init(fp_info_t *out);
fp_status_t fp_power(bool on);
/* TOUCH_OUT; false unless the module is asleep (TOUCH_OUT is undefined while it is awake). */
bool        fp_touch_active(void);
/* 1:N identification. Re-issues PS_AutoIdentify on the module's own 10 s timeout until timeout_ms. */
fp_status_t fp_identify(uint32_t timeout_ms, fp_wait_hook_t hook, void *ctx, fp_match_t *out);

#endif
