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

#ifndef _FP_UV_H_
#define _FP_UV_H_

#include <stdbool.h>
#include <stdint.h>

#define UV_RETRIES_MAX 8

/* Built-in UV is usable: the sensor answers and at least one finger is enrolled. Cached; re-probed after failures. */
bool    uv_builtin_available(void);
/* Built-in UV is supported by this build (getInfo "uv" key present). */
bool    uv_builtin_supported(void);
/* Sensor answers (probed at most every 30 s while it does not). */
bool    uv_sensor_ready(void);
/* Number of templates on the sensor changed (bio enrollment / removal). */
void    uv_enrolled_update(uint16_t count);
uint8_t uv_retries_get(void);
/* Called after a successful PIN entry or an authenticator reset. Persisted (FR-34). */
void    uv_retries_reset(void);
/* Fingerprint verification for one request: up to 3 tries. Returns 0 or a CTAP2 error code
 * (UV_INVALID, UV_BLOCKED, USER_ACTION_TIMEOUT, KEEPALIVE_CANCEL, NOT_ALLOWED, PROCESSING). */
int     uv_verify(void);

#endif
