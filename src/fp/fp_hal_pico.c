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

/* RP2350-Zero target backend (hardware/wiring/wiring.md): UART0 TX GP0 / RX GP1, TOUCH_OUT GP2, FP_PWR_EN GP3.
 * Not built or tested yet: the RP2350 build comes after the ESP32-S3 bring-up (DD-14). */

/* PICO_PLATFORM is only defined by picokeys.h; the SDK puts PICO_RP2040 / PICO_RP2350 on the command line. */
#if (defined(PICO_RP2040) || defined(PICO_RP2350)) && !defined(ESP_PLATFORM) && !defined(ENABLE_EMULATION)

#include "fp_hal.h"
#include "hardware/gpio.h"
#include "hardware/uart.h"
#include "pico/time.h"

#define FP_UART      uart0
#define FP_PIN_TX    0
#define FP_PIN_RX    1
#define FP_PIN_TOUCH 2
#define FP_PIN_PWR   3
#define FP_BAUD      57600

static bool hal_ready = false;

static void release_lines(void) {
    gpio_set_function(FP_PIN_TX, GPIO_FUNC_SIO);
    gpio_set_dir(FP_PIN_TX, GPIO_OUT);
    gpio_put(FP_PIN_TX, 0);
    gpio_set_function(FP_PIN_RX, GPIO_FUNC_SIO);
    gpio_set_dir(FP_PIN_RX, GPIO_IN);
    gpio_pull_down(FP_PIN_RX);
}

void fp_hal_init(void) {
    if (hal_ready) {
        return;
    }
    gpio_init(FP_PIN_PWR);
    gpio_set_dir(FP_PIN_PWR, GPIO_OUT);
    gpio_put(FP_PIN_PWR, 0);

    gpio_init(FP_PIN_TOUCH);
    gpio_set_dir(FP_PIN_TOUCH, GPIO_IN);
    gpio_pull_down(FP_PIN_TOUCH);

    gpio_init(FP_PIN_TX);
    gpio_init(FP_PIN_RX);
    uart_init(FP_UART, FP_BAUD);
    uart_set_format(FP_UART, 8, 1, UART_PARITY_NONE);
    release_lines();
    hal_ready = true;
}

void fp_hal_power(bool on) {
    gpio_put(FP_PIN_PWR, on);
}

void fp_hal_uart_attach(bool attach) {
    if (attach) {
        gpio_set_function(FP_PIN_TX, GPIO_FUNC_UART);
        gpio_set_function(FP_PIN_RX, GPIO_FUNC_UART);
        fp_hal_uart_flush();
    }
    else {
        uart_tx_wait_blocking(FP_UART);
        release_lines();
    }
}

void fp_hal_uart_write(const uint8_t *data, size_t len) {
    uart_write_blocking(FP_UART, data, len);
}

size_t fp_hal_uart_read(uint8_t *data, size_t len, uint32_t timeout_ms) {
    size_t n = 0;
    absolute_time_t deadline = make_timeout_time_ms(timeout_ms);
    while (n < len) {
        int64_t left_us = absolute_time_diff_us(get_absolute_time(), deadline);
        if (left_us <= 0 || !uart_is_readable_within_us(FP_UART, (uint32_t)left_us)) {
            break;
        }
        data[n++] = (uint8_t)uart_getc(FP_UART);
    }
    return n;
}

void fp_hal_uart_flush(void) {
    while (uart_is_readable(FP_UART)) {
        (void)uart_getc(FP_UART);
    }
}

bool fp_hal_touch(void) {
    return gpio_get(FP_PIN_TOUCH);
}

uint32_t fp_hal_millis(void) {
    return to_ms_since_boot(get_absolute_time());
}

void fp_hal_delay_ms(uint32_t ms) {
    sleep_ms(ms);
}

#endif
