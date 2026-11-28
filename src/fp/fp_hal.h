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

/* Thin platform layer for the fingerprint sensor: UART, two GPIOs and time.
 * Backends: fp_hal_esp.c (ESP-IDF, ESP32-S3 prototype) and fp_hal_pico.c (pico-sdk, RP2350-Zero target). */

#ifndef _FP_HAL_H_
#define _FP_HAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Configure pins; sensor VCC off, UART lines released. Safe to call more than once. */
void fp_hal_init(void);

/* FP_PWR_EN: true = sensor processor powered (active HIGH load switch, DD-15). */
void fp_hal_power(bool on);

/* Route the UART to the pins (true) or release TX/RX to low/input so an unpowered module is not back-powered. */
void fp_hal_uart_attach(bool attach);

void fp_hal_uart_write(const uint8_t *data, size_t len);

/* Read up to len bytes, waiting at most timeout_ms in total. Returns the number of bytes read. */
size_t fp_hal_uart_read(uint8_t *data, size_t len, uint32_t timeout_ms);

void fp_hal_uart_flush(void);

/* TOUCH_OUT level (HIGH = finger). Only meaningful while the module is asleep. */
bool fp_hal_touch(void);

uint32_t fp_hal_millis(void);
void fp_hal_delay_ms(uint32_t ms);

#endif
