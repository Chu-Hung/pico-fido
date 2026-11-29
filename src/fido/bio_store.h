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

#ifndef _BIO_STORE_H_
#define _BIO_STORE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Persistent fingerprint data (docs/versions/v0.1/system-design/data-storage.md). The templates themselves live
 * on the ZW111; the MCU keeps only the friendly names and the uvRetries counter. */

#define BIO_NAME_MAX 64     /* maxTemplateFriendlyName */

/* Copy the name of template_id into name (not NUL-terminated). Returns its length, 0 if none. */
size_t  bio_name_get(uint16_t template_id, char name[BIO_NAME_MAX]);
/* len == 0 removes the name. Returns false on a flash error. */
bool    bio_name_set(uint16_t template_id, const char *name, size_t len);
/* Drop names whose template is no longer on the sensor (FR-36). bitmap: fp_list() layout. */
void    bio_names_prune(const uint8_t *bitmap, size_t bitmap_len);

/* uvRetries persisted across power cycles (FR-34). */
uint8_t bio_uv_retries_load(uint8_t dflt);
void    bio_uv_retries_store(uint8_t retries);

#endif
