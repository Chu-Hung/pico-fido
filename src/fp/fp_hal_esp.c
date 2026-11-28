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

/* ESP32-S3 prototype backend (DD-21): UART1 TX GPIO17 / RX GPIO18, TOUCH_OUT GPIO4, FP_PWR_EN GPIO5. */

#if defined(ESP_PLATFORM)

#include "fp_hal.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define FP_UART      UART_NUM_1
#define FP_PIN_TX    GPIO_NUM_17
#define FP_PIN_RX    GPIO_NUM_18
#define FP_PIN_TOUCH GPIO_NUM_4
#define FP_PIN_PWR   GPIO_NUM_5
#define FP_BAUD      57600

static bool hal_ready = false;

static void release_lines(void) {
    gpio_reset_pin(FP_PIN_TX);
    gpio_set_direction(FP_PIN_TX, GPIO_MODE_OUTPUT);
    gpio_set_level(FP_PIN_TX, 0);
    gpio_reset_pin(FP_PIN_RX);
    gpio_set_direction(FP_PIN_RX, GPIO_MODE_INPUT);
    gpio_set_pull_mode(FP_PIN_RX, GPIO_PULLDOWN_ONLY);
}

void fp_hal_init(void) {
    if (hal_ready) {
        return;
    }
    gpio_reset_pin(FP_PIN_PWR);
    gpio_set_direction(FP_PIN_PWR, GPIO_MODE_OUTPUT);
    gpio_set_level(FP_PIN_PWR, 0);

    gpio_reset_pin(FP_PIN_TOUCH);
    gpio_set_direction(FP_PIN_TOUCH, GPIO_MODE_INPUT);
    gpio_set_pull_mode(FP_PIN_TOUCH, GPIO_PULLDOWN_ONLY);

    const uart_config_t cfg = {
        .baud_rate = FP_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    uart_driver_install(FP_UART, 1024, 0, 0, NULL, 0);
    uart_param_config(FP_UART, &cfg);
    release_lines();
    hal_ready = true;
}

void fp_hal_power(bool on) {
    gpio_set_level(FP_PIN_PWR, on ? 1 : 0);
}

void fp_hal_uart_attach(bool attach) {
    if (attach) {
        uart_set_pin(FP_UART, FP_PIN_TX, FP_PIN_RX, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
        uart_flush_input(FP_UART);
    }
    else {
        uart_wait_tx_done(FP_UART, pdMS_TO_TICKS(50));
        release_lines();
    }
}

void fp_hal_uart_write(const uint8_t *data, size_t len) {
    uart_write_bytes(FP_UART, (const char *)data, len);
}

size_t fp_hal_uart_read(uint8_t *data, size_t len, uint32_t timeout_ms) {
    int n = uart_read_bytes(FP_UART, data, len, pdMS_TO_TICKS(timeout_ms));
    return n > 0 ? (size_t)n : 0;
}

void fp_hal_uart_flush(void) {
    uart_flush_input(FP_UART);
}

bool fp_hal_touch(void) {
    return gpio_get_level(FP_PIN_TOUCH) != 0;
}

uint32_t fp_hal_millis(void) {
    return (uint32_t)(esp_timer_get_time() / 1000);
}

void fp_hal_delay_ms(uint32_t ms) {
    vTaskDelay(pdMS_TO_TICKS(ms > 0 ? ms : 1));
}

#endif
