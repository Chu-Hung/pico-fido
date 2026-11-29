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

/* Hi-Link ZW111 implementation of fp_driver.h (protocol notes: tools/zw111/README.md in the parent repo).
 * Only allowlisted commands can be sent (DD-17); forbidden ones such as PS_WriteReg, PS_SetPwd, PS_SetChipAddr,
 * PS_BurnCode, PS_RestSetting, PS_GetKeyt and PS_LockKeyt are rejected before reaching the UART. */

#if defined(ENABLE_FP_GATE)

#include <string.h>
#include "fp_driver.h"
#include "fp_hal.h"

#define ZW_HANDSHAKE        0x35
#define ZW_READ_SYS_PARA    0x0F
#define ZW_VALID_TEMPL_NUM  0x1D
#define ZW_AUTO_IDENTIFY    0x32
#define ZW_CANCEL           0x30
#define ZW_SLEEP            0x33
#define ZW_READ_INDEX_TABLE 0x1F
#define ZW_GET_ENROLL_IMAGE 0x29
#define ZW_GEN_CHAR         0x02
#define ZW_SEARCH           0x04
#define ZW_REG_MODEL        0x05
#define ZW_STORE_CHAR       0x06
#define ZW_DELETE_CHAR      0x0C
#define ZW_EMPTY            0x0D

static const uint8_t zw_allowlist[] = {
    0x35, 0x0F, 0x16, 0x1D, 0x1F, 0x29, 0x02, 0x04, 0x05, 0x06, 0x32, 0x30, 0x0C, 0x0D, 0x33, 0x3C, 0x34, 0x36,
};

#define ZW_OK          0x00
#define ZW_NO_FINGER   0x02
#define ZW_NO_MATCH    0x09
#define ZW_NOT_MATCH   0x08
#define ZW_TIMEOUT     0x26
#define ZW_DB_EMPTY    0x24

#define ZW_ERR_IO      (-1)   /* timeout, framing or checksum error */
#define ZW_ERR_DENIED  (-2)   /* command not allowlisted */

#define ZW_MAX_PAYLOAD 64

typedef enum { ST_OFF = 0, ST_AWAKE, ST_ASLEEP } zw_state_t;

static zw_state_t zw_state = ST_OFF;
static fp_info_t zw_info = { 0 };

/* Open manual enrollment (DD-16). Sample k goes into CharBuffer k; PS_RegModel merges buffers 1..EnrollTimes. */
static struct {
    bool     active;
    bool     need_lift;    /* a sample is only taken after the finger has left the sensor (DD-26) */
    uint16_t template_id;
    uint8_t  samples;
    uint8_t  good;
    uint32_t last_call;
} en = { 0 };

static bool zw_allowed(uint8_t cmd) {
    for (size_t i = 0; i < sizeof(zw_allowlist); i++) {
        if (zw_allowlist[i] == cmd) {
            return true;
        }
    }
    return false;
}

static int zw_send(uint8_t cmd, const uint8_t *params, size_t n) {
    if (!zw_allowed(cmd) || n > 16) {
        return ZW_ERR_DENIED;
    }
    uint8_t pkt[9 + 1 + 16 + 2];
    uint16_t len = (uint16_t)(n + 3); /* cmd + params + checksum */
    size_t p = 0;
    pkt[p++] = 0xEF; pkt[p++] = 0x01;
    pkt[p++] = 0xFF; pkt[p++] = 0xFF; pkt[p++] = 0xFF; pkt[p++] = 0xFF;
    pkt[p++] = 0x01;
    pkt[p++] = (uint8_t)(len >> 8); pkt[p++] = (uint8_t)len;
    pkt[p++] = cmd;
    if (n) {
        memcpy(pkt + p, params, n);
        p += n;
    }
    uint16_t sum = 0;
    for (size_t i = 6; i < p; i++) {
        sum += pkt[i];
    }
    pkt[p++] = (uint8_t)(sum >> 8); pkt[p++] = (uint8_t)sum;
    fp_hal_uart_write(pkt, p);
    return 0;
}

/* Receive one packet. first_byte_ms bounds the wait for the start of a packet; the rest must follow quickly.
 * Returns the payload length (payload[0] = confirmation code) or ZW_ERR_IO. */
static int zw_recv(uint8_t *payload, size_t cap, uint32_t first_byte_ms) {
    uint8_t b, prev = 0;
    uint32_t t0 = fp_hal_millis();
    bool started = false;
    for (;;) {
        uint32_t elapsed = fp_hal_millis() - t0;
        uint32_t budget = started ? 300 : (elapsed < first_byte_ms ? first_byte_ms - elapsed : 0);
        if (budget == 0 || fp_hal_uart_read(&b, 1, budget) != 1) {
            return ZW_ERR_IO;
        }
        started = true;
        if (prev == 0xEF && b == 0x01) {
            break;
        }
        prev = b;
    }
    uint8_t hdr[7];
    if (fp_hal_uart_read(hdr, sizeof(hdr), 300) != sizeof(hdr)) {
        return ZW_ERR_IO;
    }
    uint16_t len = (uint16_t)((hdr[5] << 8) | hdr[6]);
    if (len < 3 || (size_t)(len - 2) > cap) {
        return ZW_ERR_IO;
    }
    if (fp_hal_uart_read(payload, len - 2, 300) != (size_t)(len - 2)) {
        return ZW_ERR_IO;
    }
    uint8_t sum_be[2];
    if (fp_hal_uart_read(sum_be, 2, 300) != 2) {
        return ZW_ERR_IO;
    }
    uint16_t sum = (uint16_t)(hdr[4] + hdr[5] + hdr[6]);
    for (uint16_t i = 0; i < len - 2; i++) {
        sum += payload[i];
    }
    if (sum != (uint16_t)((sum_be[0] << 8) | sum_be[1])) {
        return ZW_ERR_IO;
    }
    return len - 2;
}

/* Send a command and return its confirmation code (>= 0), or a negative error. */
static int zw_cmd(uint8_t cmd, const uint8_t *params, size_t n, uint8_t *resp, size_t cap, uint32_t timeout_ms) {
    uint8_t buf[ZW_MAX_PAYLOAD];
    int r = zw_send(cmd, params, n);
    if (r < 0) {
        return r;
    }
    r = zw_recv(buf, sizeof(buf), timeout_ms);
    if (r < 1) {
        return ZW_ERR_IO;
    }
    if (resp && cap) {
        size_t m = (size_t)(r - 1) < cap ? (size_t)(r - 1) : cap;
        memcpy(resp, buf + 1, m);
    }
    return buf[0];
}

static fp_status_t zw_wake(void) {
    if (zw_state == ST_AWAKE) {
        return FP_OK;
    }
    fp_hal_init();
    fp_hal_power(true);           /* VCC first, then the UART (protocol power sequencing) */
    fp_hal_delay_ms(200);
    fp_hal_uart_attach(true);
    zw_state = ST_AWAKE;
    for (int i = 0; i < 3; i++) {
        if (zw_cmd(ZW_HANDSHAKE, NULL, 0, NULL, 0, 500) == ZW_OK) {
            return FP_OK;
        }
        fp_hal_delay_ms(50);
    }
    return FP_ERR_COMM;
}

static void zw_off(void) {
    if (zw_state == ST_AWAKE) {
        (void)zw_cmd(ZW_SLEEP, NULL, 0, NULL, 0, 300);
    }
    fp_hal_uart_attach(false);    /* release TX/RX before cutting VCC */
    fp_hal_power(false);
    zw_state = ST_OFF;
}

fp_status_t fp_power(bool on) {
    if (on) {
        return zw_wake();
    }
    zw_off();
    return FP_OK;
}

bool fp_touch_active(void) {
    return zw_state == ST_ASLEEP && fp_hal_touch();
}

fp_status_t fp_init(fp_info_t *out) {
    en.active = false;          /* zw_off() below drops the module's buffers */
    fp_status_t st = zw_wake();
    if (st == FP_OK) {
        uint8_t p[16];
        int code = zw_cmd(ZW_READ_SYS_PARA, NULL, 0, p, sizeof(p), 500);
        if (code == ZW_OK) {
            /* Parameter table, protocol V1.1 Table 2-1 */
            zw_info.samples_per_enroll = p[1];
            zw_info.capacity = (uint16_t)((p[4] << 8) | p[5]);
            zw_info.score_level = p[7];
        }
        else {
            st = FP_ERR_COMM;
        }
        uint8_t n[2];
        if (st == FP_OK && zw_cmd(ZW_VALID_TEMPL_NUM, NULL, 0, n, sizeof(n), 500) == ZW_OK) {
            zw_info.enrolled = (uint16_t)((n[0] << 8) | n[1]);
        }
        else if (st == FP_OK) {
            st = FP_ERR_COMM;
        }
    }
    zw_off();
    if (out) {
        *out = zw_info;
    }
    return st;
}

static fp_status_t map_code(uint8_t code) {
    switch (code) {
        case ZW_OK:       return FP_OK;
        case ZW_NO_MATCH:
        case ZW_NOT_MATCH: return FP_NO_MATCH;
        case ZW_TIMEOUT:  return FP_TIMEOUT;
        case ZW_DB_EMPTY: return FP_NOT_FOUND;
        default:          return FP_ERR_SENSOR;
    }
}

/* Abort a running PS_AutoIdentify and drop whatever the module still sends. */
static void zw_abort(void) {
    uint8_t buf[ZW_MAX_PAYLOAD];
    (void)zw_send(ZW_CANCEL, NULL, 0);
    while (zw_recv(buf, sizeof(buf), 300) > 0) {
    }
    fp_hal_uart_flush();
}

fp_status_t fp_identify(uint32_t timeout_ms, fp_wait_hook_t hook, void *ctx, fp_match_t *out) {
    en.active = false;          /* identification powers the module off at the end */
    fp_status_t st = zw_wake();
    if (st != FP_OK) {
        zw_off();
        return st;
    }
    uint8_t level = zw_info.score_level ? zw_info.score_level : 3;
    const uint8_t params[5] = { level, 0xFF, 0xFF, 0x00, 0x00 }; /* 1:N search, report every step */
    uint32_t t0 = fp_hal_millis();
    uint8_t buf[ZW_MAX_PAYLOAD];

    st = FP_TIMEOUT;
    while (fp_hal_millis() - t0 < timeout_ms) {
        if (zw_send(ZW_AUTO_IDENTIFY, params, sizeof(params)) < 0) {
            st = FP_ERR_SENSOR;
            break;
        }
        bool reissue = false;
        uint32_t quiet_since = fp_hal_millis();
        while (!reissue) {
            if (hook && !hook(ctx)) {
                zw_abort();
                st = FP_CANCELLED;
                goto done;
            }
            if (fp_hal_millis() - t0 >= timeout_ms) {
                zw_abort();
                st = FP_TIMEOUT;
                goto done;
            }
            int r = zw_recv(buf, sizeof(buf), 100);
            if (r < 0) {
                /* the module answers within its own 10 s finger wait; silence beyond that means trouble */
                if (fp_hal_millis() - quiet_since > 12000) {
                    st = FP_ERR_COMM;
                    goto done;
                }
                continue;
            }
            quiet_since = fp_hal_millis();
            uint8_t code = buf[0];
            uint8_t step = r > 1 ? buf[1] : 0;
            if (code == ZW_TIMEOUT) {
                reissue = true;              /* no finger within 10 s: ask again */
            }
            else if (code != ZW_OK) {
                st = map_code(code);
                goto done;
            }
            else if (step == 0x05 && r >= 6) {
                if (out) {
                    out->template_id = (uint16_t)((buf[2] << 8) | buf[3]);
                    out->score = (uint16_t)((buf[4] << 8) | buf[5]);
                }
                st = FP_OK;
                goto done;
            }
        }
    }
done:
    zw_off();
    return st;
}

const fp_info_t *fp_info(void) {
    return &zw_info;
}

/* ---- manual enrollment ------------------------------------------------------------------------------------ */

static void enroll_end(void) {
    en.active = false;
    zw_off();
}

bool fp_enroll_active(void) {
    return en.active;
}

uint16_t fp_enroll_template(void) {
    return en.template_id;
}

uint32_t fp_enroll_idle_ms(void) {
    return en.active ? fp_hal_millis() - en.last_call : 0;
}

void fp_enroll_cancel(void) {
    if (en.active) {
        enroll_end();
    }
}

/* Wait for one sample and process it. Called with the module awake and en.active set. */
static fp_status_t enroll_capture(uint32_t timeout_ms, fp_wait_hook_t hook, void *ctx, fp_enroll_progress_t *out) {
    uint32_t t0 = fp_hal_millis();
    int comm_errors = 0;
    out->remaining = (uint8_t)(en.samples - en.good);
    out->last_status = FP_SAMPLE_NO_ACTIVITY;
    for (;;) {
        if (hook && !hook(ctx)) {
            enroll_end();
            return FP_CANCELLED;
        }
        if (fp_hal_millis() - t0 >= timeout_ms) {
            return FP_OK;                        /* NO_ACTIVITY, enrollment stays open */
        }
        int code = zw_cmd(ZW_GET_ENROLL_IMAGE, NULL, 0, NULL, 0, 1000);
        if (code < 0) {
            if (++comm_errors > 3) {
                enroll_end();
                return FP_ERR_COMM;
            }
            fp_hal_delay_ms(50);
            continue;
        }
        comm_errors = 0;
        if (code == ZW_NO_FINGER) {
            en.need_lift = false;
        }
        if (code != ZW_OK || en.need_lift) {
            fp_hal_delay_ms(100);
            continue;
        }
        en.need_lift = true;                     /* this press is used up, whatever the result */
        uint8_t buf_id = (uint8_t)(en.good + 1);
        code = zw_cmd(ZW_GEN_CHAR, &buf_id, 1, NULL, 0, 2000);
        if (code < 0) {
            enroll_end();
            return FP_ERR_COMM;
        }
        if (code != ZW_OK) {
            out->last_status = FP_SAMPLE_POOR_QUALITY;   /* same buffer next time */
            return FP_OK;
        }
        if (en.good == 0) {
            /* reject a finger that is already enrolled */
            uint16_t cap = zw_info.capacity ? zw_info.capacity : 100;
            const uint8_t sp[5] = { 1, 0, 0, (uint8_t)(cap >> 8), (uint8_t)cap };
            code = zw_cmd(ZW_SEARCH, sp, sizeof(sp), NULL, 0, 3000);
            if (code == ZW_OK) {
                out->last_status = FP_SAMPLE_EXISTS;
                enroll_end();
                return FP_OK;
            }
        }
        en.good++;
        out->last_status = FP_SAMPLE_GOOD;
        out->remaining = (uint8_t)(en.samples - en.good);
        if (out->remaining > 0) {
            return FP_OK;
        }
        code = zw_cmd(ZW_REG_MODEL, NULL, 0, NULL, 0, 3000);
        if (code != ZW_OK) {
            out->last_status = FP_SAMPLE_MERGE_FAILURE;
            enroll_end();
            return code < 0 ? FP_ERR_COMM : FP_OK;
        }
        const uint8_t sc[3] = { 1, (uint8_t)(en.template_id >> 8), (uint8_t)en.template_id };
        code = zw_cmd(ZW_STORE_CHAR, sc, sizeof(sc), NULL, 0, 3000);
        enroll_end();
        if (code != ZW_OK) {
            return code < 0 ? FP_ERR_COMM : FP_ERR_SENSOR;
        }
        zw_info.enrolled++;
        return FP_OK;
    }
}

fp_status_t fp_enroll_begin(uint16_t template_id, uint32_t timeout_ms, fp_wait_hook_t hook, void *ctx,
                            fp_enroll_progress_t *out) {
    fp_enroll_cancel();
    if (zw_info.samples_per_enroll == 0 || template_id >= zw_info.capacity) {
        return FP_ERR_SENSOR;                    /* fp_init has not read the parameters */
    }
    fp_status_t st = zw_wake();
    if (st != FP_OK) {
        zw_off();
        return st;
    }
    en.active = true;
    en.need_lift = false;
    en.template_id = template_id;
    en.samples = zw_info.samples_per_enroll;
    en.good = 0;
    st = enroll_capture(timeout_ms, hook, ctx, out);
    en.last_call = fp_hal_millis();
    return st;
}

fp_status_t fp_enroll_next(uint32_t timeout_ms, fp_wait_hook_t hook, void *ctx, fp_enroll_progress_t *out) {
    if (!en.active) {
        return FP_NOT_FOUND;
    }
    fp_status_t st = enroll_capture(timeout_ms, hook, ctx, out);
    en.last_call = fp_hal_millis();
    return st;
}

/* ---- template database ------------------------------------------------------------------------------------ */

/* Run one command with the module awake; keeps it powered if an enrollment is open. */
static int zw_oneshot(uint8_t cmd, const uint8_t *params, size_t n, uint8_t *resp, size_t cap, uint32_t timeout_ms) {
    bool keep = (zw_state == ST_AWAKE);
    if (zw_wake() != FP_OK) {
        if (!keep) {
            zw_off();
        }
        return ZW_ERR_IO;
    }
    int code = zw_cmd(cmd, params, n, resp, cap, timeout_ms);
    if (!keep) {
        zw_off();
    }
    return code;
}

static fp_status_t db_status(int code) {
    if (code < 0) {
        return FP_ERR_COMM;
    }
    return code == ZW_OK ? FP_OK : FP_ERR_SENSOR;
}

fp_status_t fp_delete(uint16_t template_id) {
    const uint8_t p[4] = { (uint8_t)(template_id >> 8), (uint8_t)template_id, 0, 1 };
    fp_status_t st = db_status(zw_oneshot(ZW_DELETE_CHAR, p, sizeof(p), NULL, 0, 3000));
    if (st == FP_OK && zw_info.enrolled > 0) {
        zw_info.enrolled--;
    }
    return st;
}

fp_status_t fp_delete_all(void) {
    fp_enroll_cancel();
    fp_status_t st = db_status(zw_oneshot(ZW_EMPTY, NULL, 0, NULL, 0, 5000));
    if (st == FP_OK) {
        zw_info.enrolled = 0;
    }
    return st;
}

fp_status_t fp_list(uint8_t bitmap[FP_INDEX_BYTES]) {
    const uint8_t page = 0;
    memset(bitmap, 0, FP_INDEX_BYTES);
    fp_status_t st = db_status(zw_oneshot(ZW_READ_INDEX_TABLE, &page, 1, bitmap, FP_INDEX_BYTES, 1000));
    if (st == FP_OK) {
        uint16_t n = 0;
        for (int i = 0; i < FP_INDEX_BYTES * 8; i++) {
            n += (bitmap[i / 8] >> (i % 8)) & 1;
        }
        zw_info.enrolled = n;
    }
    return st;
}

#endif
