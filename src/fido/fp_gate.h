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

#ifndef _FP_GATE_H_
#define _FP_GATE_H_

#include <stdint.h>

/* Wait for a fingerprint match. Same return convention as wait_button_pressed_timeout():
 * 0 = user present (match), 1 = timeout / no match / sensor error, 2 = cancelled. */
int fp_gate_wait(uint32_t timeout_seconds);

#endif
