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

/* CTAP 2.1 authenticatorBioEnrollment (0x09, prototype 0x40) for the ZW111 (v0.1 FR-31...FR-33, FR-36, FR-38).
 * Interface: docs/versions/v0.1/system-design/ctap-interface.md. Runs in the card thread (DD-18); while waiting for
 * a finger the keepalive status is UPNEEDED (DD-23). templateId = 2-byte big-endian ZW111 page id. */

#if defined(ENABLE_FP_UV)

#include <string.h>
#include "picokeys.h"
#include "fido.h"
#include "ctap.h"
#include "ctap2_cbor.h"
#if defined(PICO_PLATFORM)
#include "bsp/board.h"
#endif
#include "hid/ctap_hid.h"
#include "apdu.h"
#include "button.h"
#include "led/led.h"
#include "fp_uv.h"
#include "bio_store.h"
#include "../fp/fp_driver.h"

#define BIO_MODALITY_FINGERPRINT   0x01
#define BIO_FINGERPRINT_KIND_TOUCH 0x01
#define BIO_DEFAULT_TIMEOUT_MS     30000
#define BIO_MIN_TIMEOUT_MS         1000
#define BIO_ABANDON_MS             (3u * 60u * 1000u)   /* DD-25 */

/* cbor_client_pin.c: the token is dropped TRANSPORT_TIME_LIMIT after this; refreshed after each bio command so an
 * enrollment of EnrollTimes samples does not outlive the token between two capture calls. */
extern uint32_t initial_usage_time_limit;

void cbor_bio_enroll_tick(void) {
    if (fp_enroll_active() && fp_enroll_idle_ms() >= BIO_ABANDON_MS) {
        printf("bio: enrollment abandoned, cancelled\n");
        fp_enroll_cancel();
    }
}

bool cbor_bio_enroll_open(void) {
    return fp_enroll_active();
}

static bool bio_hook(void *ctx) {
    (void)ctx;
    return !cancel_button;
}

static int fp_to_ctap(fp_status_t st) {
    switch (st) {
        case FP_OK:        return 0;
        case FP_CANCELLED: return CTAP2_ERR_KEEPALIVE_CANCEL;
        case FP_TIMEOUT:   return CTAP2_ERR_USER_ACTION_TIMEOUT;
        case FP_DB_FULL:   return CTAP2_ERR_FP_DATABASE_FULL;
        case FP_NOT_FOUND: return CTAP2_ERR_INVALID_OPTION;
        case FP_NO_MATCH:
        case FP_NO_FINGER:
        case FP_BAD_SAMPLE:
        case FP_ERR_COMM:
        case FP_ERR_SENSOR:
        default:           return CTAP1_ERR_OTHER;
    }
}

static bool template_id_parse(const CborByteString *b, uint16_t *id) {
    if (!b->present || b->len != 2) {
        return false;
    }
    *id = (uint16_t)((b->data[0] << 8) | b->data[1]);
    return true;
}

static bool slot_used(const uint8_t *bitmap, uint16_t id) {
    return id < FP_INDEX_BYTES * 8 && ((bitmap[id / 8] >> (id % 8)) & 1);
}

/* Capture with the "touch" LED and UPNEEDED keepalives. */
static fp_status_t capture(bool begin, uint16_t id, uint32_t timeout_ms, fp_enroll_progress_t *prog) {
    uint32_t saved_led = led_get_mode();
    led_set_mode(MODE_BUTTON);
    cancel_button = false;
    user_action_pending_set(true);
    fp_status_t st = begin ? fp_enroll_begin(id, timeout_ms, bio_hook, NULL, prog)
                           : fp_enroll_next(timeout_ms, bio_hook, NULL, prog);
    user_action_pending_set(false);
    led_set_mode(saved_led);
    if (st == FP_OK && !fp_enroll_active()) {
        uv_enrolled_update(fp_info()->enrolled);
    }
    printf("bio: sample status 0x%02x remaining %u (%d)\n", prog->last_status, prog->remaining, st);
    return st;
}

int cbor_bio_enroll(const uint8_t *data, size_t len) {
    CborParser parser;
    CborValue map;
    CborError error = CborNoError;
    CborEncoder encoder, mapEncoder, arrayEncoder, tmplEncoder;
    uint64_t modality = 0, subcommand = 0, pinUvAuthProtocol = 0, timeout = 0;
    bool modality_present = false, subcommand_present = false, protocol_present = false;
    const bool *getModality = NULL;
    CborByteString pinUvAuthParam = { 0 }, templateId = { 0 };
    CborCharString friendlyName = { 0 };
    const uint8_t *raw_params = NULL;
    size_t raw_params_len = 0, resp_size = 0;
    bool is_preview = *(data - 1) == 0x40, authed = false;

    CBOR_CHECK(cbor_parser_init(data, len, 0, &parser, &map));
    CBOR_PARSE_MAP_START(map, 1)
    {
        uint64_t key = 0;
        CBOR_FIELD_GET_UINT(key, 1);
        if (key == 0x01) {
            CBOR_FIELD_GET_UINT(modality, 1);
            modality_present = true;
        }
        else if (key == 0x02) {
            CBOR_FIELD_GET_UINT(subcommand, 1);
            subcommand_present = true;
        }
        else if (key == 0x03) {
            raw_params = cbor_value_get_next_byte(&_f1);
            CBOR_PARSE_MAP_START(_f1, 2)
            {
                uint64_t pkey = 0;
                CBOR_FIELD_GET_UINT(pkey, 2);
                if (pkey == 0x01) {
                    CBOR_FIELD_GET_BYTES(templateId, 2);
                }
                else if (pkey == 0x02) {
                    CBOR_FIELD_GET_TEXT(friendlyName, 2);
                }
                else if (pkey == 0x03) {
                    CBOR_FIELD_GET_UINT(timeout, 2);
                }
                else {
                    CBOR_ADVANCE(2);
                }
            }
            CBOR_PARSE_MAP_END(_f1, 2);
            raw_params_len = (size_t)(cbor_value_get_next_byte(&_f1) - raw_params);
        }
        else if (key == 0x04) {
            CBOR_FIELD_GET_UINT(pinUvAuthProtocol, 1);
            protocol_present = true;
        }
        else if (key == 0x05) {
            CBOR_FIELD_GET_BYTES(pinUvAuthParam, 1);
        }
        else if (key == 0x06) {
            CBOR_FIELD_GET_BOOL(getModality, 1);
        }
        else {
            CBOR_ADVANCE(1);
        }
    }
    CBOR_PARSE_MAP_END(map, 1);

    cbor_encoder_init(&encoder, ctap_resp->init.data + 1, CTAP_MAX_CBOR_PAYLOAD, 0);

    if (getModality == ptrue) {
        CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, 1));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x01));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, BIO_MODALITY_FINGERPRINT));
        CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
        goto done;
    }
    if (!modality_present || !subcommand_present) {
        CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
    }
    if (modality != BIO_MODALITY_FINGERPRINT) {
        CBOR_ERROR(CTAP2_ERR_UNSUPPORTED_OPTION);
    }

    if (subcommand == 0x07) { // getFingerprintSensorInfo
        if (!uv_sensor_ready()) {
            CBOR_ERROR(CTAP1_ERR_OTHER);
        }
        CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, 4));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x01));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, BIO_MODALITY_FINGERPRINT));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x02));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, BIO_FINGERPRINT_KIND_TOUCH));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x03));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, fp_info()->samples_per_enroll)); // = EnrollTimes (DD-27)
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x08));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, BIO_NAME_MAX));
        CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
        goto done;
    }
    if (subcommand == 0x03) { // cancelCurrentEnrollment
        if (!fp_enroll_active()) {
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }
        fp_enroll_cancel();
        goto done;
    }
    if (subcommand < 0x01 || subcommand > 0x06) {
        CBOR_ERROR(CTAP2_ERR_INVALID_SUBCOMMAND);
    }

    /* pinUvAuthParam = authenticate(token, modality || subCommand || subCommandParams) */
    if (!pinUvAuthParam.present) {
        CBOR_ERROR(CTAP2_ERR_PUAT_REQUIRED);
    }
    if (!protocol_present) {
        CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
    }
    if (pinUvAuthProtocol != 1 && pinUvAuthProtocol != 2) {
        CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
    }
    {
        uint8_t msg[2 + 128];
        if (raw_params_len > sizeof(msg) - 2) {
            CBOR_ERROR(CTAP2_ERR_LIMIT_EXCEEDED);
        }
        msg[0] = (uint8_t)modality;
        msg[1] = (uint8_t)subcommand;
        if (raw_params_len) {
            memcpy(msg + 2, raw_params, raw_params_len);
        }
        if (verify((uint8_t)pinUvAuthProtocol, paut.data, msg, (uint16_t)(2 + raw_params_len), pinUvAuthParam.data) != 0) {
            CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
        }
        if (!paut.in_use || (!is_preview && !(paut.permissions & CTAP_PERMISSION_BE))) {
            CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
        }
        authed = true;
    }
    if (!uv_sensor_ready()) {
        CBOR_ERROR(CTAP1_ERR_OTHER);
    }
    uint32_t timeout_ms = timeout ? (uint32_t)timeout : BIO_DEFAULT_TIMEOUT_MS;
    if (timeout_ms < BIO_MIN_TIMEOUT_MS) {
        timeout_ms = BIO_MIN_TIMEOUT_MS;
    }
    if (timeout_ms > BIO_DEFAULT_TIMEOUT_MS) {
        timeout_ms = BIO_DEFAULT_TIMEOUT_MS;
    }

    if (subcommand == 0x01) { // enrollBegin
        uint8_t bitmap[FP_INDEX_BYTES];
        fp_enroll_cancel();
        fp_status_t st = fp_list(bitmap);
        if (st != FP_OK) {
            CBOR_ERROR(fp_to_ctap(st));
        }
        bio_names_prune(bitmap, sizeof(bitmap));
        uint16_t cap = fp_info()->capacity, id = 0;
        if (cap > FP_INDEX_BYTES * 8) {
            cap = FP_INDEX_BYTES * 8;
        }
        while (id < cap && slot_used(bitmap, id)) {
            id++;
        }
        if (id >= cap) {
            CBOR_ERROR(CTAP2_ERR_FP_DATABASE_FULL);
        }
        fp_enroll_progress_t prog;
        st = capture(true, id, timeout_ms, &prog);
        if (st != FP_OK) {
            CBOR_ERROR(fp_to_ctap(st));
        }
        uint8_t tid[2] = { (uint8_t)(id >> 8), (uint8_t)id };
        CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, 3));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x04));
        CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, tid, sizeof(tid)));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x05));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, prog.last_status));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x06));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, prog.remaining));
        CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
    }
    else if (subcommand == 0x02) { // enrollCaptureNextSample
        uint16_t id;
        if (!templateId.present) {
            CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
        }
        if (!template_id_parse(&templateId, &id) || !fp_enroll_active() || id != fp_enroll_template()) {
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }
        fp_enroll_progress_t prog;
        fp_status_t st = capture(false, id, timeout_ms, &prog);
        if (st != FP_OK) {
            CBOR_ERROR(fp_to_ctap(st));
        }
        CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, 2));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x05));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, prog.last_status));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x06));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, prog.remaining));
        CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
    }
    else if (subcommand == 0x04) { // enumerateEnrollments
        uint8_t bitmap[FP_INDEX_BYTES];
        fp_status_t st = fp_list(bitmap);
        if (st != FP_OK) {
            CBOR_ERROR(fp_to_ctap(st));
        }
        if (!fp_enroll_active()) {
            uv_enrolled_update(fp_info()->enrolled);
        }
        bio_names_prune(bitmap, sizeof(bitmap));
        size_t count = 0;
        for (uint16_t id = 0; id < FP_INDEX_BYTES * 8; id++) {
            count += slot_used(bitmap, id);
        }
        if (count == 0) {
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }
        CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, 1));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x07));
        CBOR_CHECK(cbor_encoder_create_array(&mapEncoder, &arrayEncoder, count));
        for (uint16_t id = 0; id < FP_INDEX_BYTES * 8; id++) {
            if (!slot_used(bitmap, id)) {
                continue;
            }
            char name[BIO_NAME_MAX];
            size_t nlen = bio_name_get(id, name);
            uint8_t tid[2] = { (uint8_t)(id >> 8), (uint8_t)id };
            CBOR_CHECK(cbor_encoder_create_map(&arrayEncoder, &tmplEncoder, nlen ? 2 : 1));
            CBOR_CHECK(cbor_encode_uint(&tmplEncoder, 0x01));
            CBOR_CHECK(cbor_encode_byte_string(&tmplEncoder, tid, sizeof(tid)));
            if (nlen) {
                CBOR_CHECK(cbor_encode_uint(&tmplEncoder, 0x02));
                CBOR_CHECK(cbor_encode_text_string(&tmplEncoder, name, nlen));
            }
            CBOR_CHECK(cbor_encoder_close_container(&arrayEncoder, &tmplEncoder));
        }
        CBOR_CHECK(cbor_encoder_close_container(&mapEncoder, &arrayEncoder));
        CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
    }
    else if (subcommand == 0x05 || subcommand == 0x06) { // setFriendlyName, removeEnrollment
        uint16_t id;
        uint8_t bitmap[FP_INDEX_BYTES];
        if (!templateId.present || (subcommand == 0x05 && !friendlyName.present)) {
            CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
        }
        if (!template_id_parse(&templateId, &id)) {
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }
        fp_status_t st = fp_list(bitmap);
        if (st != FP_OK) {
            CBOR_ERROR(fp_to_ctap(st));
        }
        if (!slot_used(bitmap, id)) {
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }
        if (subcommand == 0x05) {
            if (friendlyName.len > BIO_NAME_MAX) {
                CBOR_ERROR(CTAP2_ERR_LIMIT_EXCEEDED);
            }
            if (!bio_name_set(id, friendlyName.data, friendlyName.len)) {
                CBOR_ERROR(CTAP2_ERR_PROCESSING);
            }
        }
        else {
            st = fp_delete(id);
            if (st != FP_OK) {
                CBOR_ERROR(fp_to_ctap(st));
            }
            (void)bio_name_set(id, NULL, 0);
            if (!fp_enroll_active()) {
                uv_enrolled_update(fp_info()->enrolled);
            }
        }
    }

done:
    resp_size = cbor_encoder_get_buffer_size(&encoder, ctap_resp->init.data + 1);
    if (authed && paut.in_use) {
        initial_usage_time_limit = board_millis();
    }
err:
    CBOR_FREE_BYTE_STRING(pinUvAuthParam);
    CBOR_FREE_BYTE_STRING(templateId);
    CBOR_FREE_BYTE_STRING(friendlyName);
    if (error != CborNoError) {
        if (error == CborErrorImproperValue) {
            return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
        }
        return error;
    }
    res_APDU_size = (uint16_t)resp_size;
    return 0;
}

#endif
