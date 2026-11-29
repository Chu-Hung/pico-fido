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
 * Init, power, 1:N identify, manual enrollment (DD-16), delete and list. */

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

/* CTAP 2.1 lastEnrollSampleStatus values the ZW111 can produce (it reports quality, never position). */
typedef enum {
    FP_SAMPLE_GOOD          = 0x00,
    FP_SAMPLE_POOR_QUALITY  = 0x07,
    FP_SAMPLE_MERGE_FAILURE = 0x0A,
    FP_SAMPLE_EXISTS        = 0x0B,
    FP_SAMPLE_NO_ACTIVITY   = 0x0D,
} fp_sample_status_t;

typedef struct {
    fp_sample_status_t last_status;
    uint8_t            remaining;    /* samples still needed; 0 = template stored */
} fp_enroll_progress_t;

#define FP_INDEX_BYTES 32            /* PS_ReadIndexTable page 0: template ids 0..255 */

/* Return false to cancel the running operation (checked about every 100 ms). */
typedef bool (*fp_wait_hook_t)(void *ctx);

/* Power the module, handshake, read the basic parameters, then power it off again. */
fp_status_t fp_init(fp_info_t *out);
fp_status_t fp_power(bool on);
/* TOUCH_OUT; false unless the module is asleep (TOUCH_OUT is undefined while it is awake). */
bool        fp_touch_active(void);
/* 1:N identification. Re-issues PS_AutoIdentify on the module's own 10 s timeout until timeout_ms. */
fp_status_t fp_identify(uint32_t timeout_ms, fp_wait_hook_t hook, void *ctx, fp_match_t *out);

/* Manual enrollment (DD-16): one call = one sample, samples = module EnrollTimes (DD-27).
 * FP_OK means *out is valid: a sample was taken (GOOD / POOR_QUALITY), the enrollment ended (EXISTS / MERGE_FAILURE,
 * or GOOD with remaining 0 = stored), or no finger arrived within timeout_ms (NO_ACTIVITY, enrollment stays open).
 * Errors (FP_CANCELLED, FP_ERR_*) end the enrollment. The module stays powered while an enrollment is open. */
fp_status_t fp_enroll_begin(uint16_t template_id, uint32_t timeout_ms, fp_wait_hook_t hook, void *ctx,
                            fp_enroll_progress_t *out);
fp_status_t fp_enroll_next(uint32_t timeout_ms, fp_wait_hook_t hook, void *ctx, fp_enroll_progress_t *out);
/* Discard the open enrollment (buffers are dropped) and power the module off. */
void        fp_enroll_cancel(void);
bool        fp_enroll_active(void);
uint16_t    fp_enroll_template(void);
/* Milliseconds since the last enrollment call returned (DD-25 abandoned-enrollment timer). */
uint32_t    fp_enroll_idle_ms(void);

fp_status_t fp_delete(uint16_t template_id);
fp_status_t fp_delete_all(void);
/* Occupied template slots, bit (id % 8) of byte (id / 8). */
fp_status_t fp_list(uint8_t bitmap[FP_INDEX_BYTES]);
/* Last parameters read by fp_init (capacity, EnrollTimes). */
const fp_info_t *fp_info(void);

#endif
