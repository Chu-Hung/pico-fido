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

/* EF_BIO_NAMES: version byte (1), then records [template_id u16 BE][len u8][name, len bytes].
 * EF_BIO_STATE: bio_state_t. Both are cleared by authenticatorReset (cbor_reset.c). */

#if defined(ENABLE_FP_UV)

#include <stdlib.h>
#include <string.h>
#include "picokeys.h"
#include "files.h"
#include "bio_store.h"

#define BIO_NAMES_VERSION 1
#define BIO_STATE_VERSION 1

typedef struct {
    uint8_t  version;
    uint8_t  uv_retries;
    uint16_t reserved;
    uint32_t enroll_count;      /* diagnostics, not used yet */
} bio_state_t;

static file_t *names_file(void) {
    return file_search_by_fid(EF_BIO_NAMES, NULL, SPECIFY_EF);
}

/* Walk the records: calls fn for each; stops when fn returns false. */
typedef bool (*rec_fn_t)(uint16_t id, const uint8_t *name, uint8_t len, void *ctx);

static void names_walk(rec_fn_t fn, void *ctx) {
    file_t *ef = names_file();
    if (!file_has_data(ef)) {
        return;
    }
    const uint8_t *d = file_get_data(ef);
    size_t n = file_get_size(ef), p = 1;
    if (n < 1 || d[0] != BIO_NAMES_VERSION) {
        return;
    }
    while (p + 3 <= n) {
        uint16_t id = (uint16_t)((d[p] << 8) | d[p + 1]);
        uint8_t len = d[p + 2];
        if (p + 3 + len > n) {
            return;
        }
        if (!fn(id, d + p + 3, len, ctx)) {
            return;
        }
        p += 3 + (size_t)len;
    }
}

typedef struct {
    uint16_t id;
    char    *out;
    size_t   len;
} get_ctx_t;

static bool get_fn(uint16_t id, const uint8_t *name, uint8_t len, void *ctx) {
    get_ctx_t *g = (get_ctx_t *)ctx;
    if (id != g->id) {
        return true;
    }
    g->len = len > BIO_NAME_MAX ? BIO_NAME_MAX : len;
    memcpy(g->out, name, g->len);
    return false;
}

size_t bio_name_get(uint16_t template_id, char name[BIO_NAME_MAX]) {
    get_ctx_t g = { template_id, name, 0 };
    names_walk(get_fn, &g);
    return g.len;
}

/* Rebuild the file keeping the records for which keep() returns true, optionally appending one record. */
typedef struct {
    uint8_t       *buf;
    size_t         used;
    bool         (*keep)(uint16_t id, void *kctx);
    void          *kctx;
} copy_ctx_t;

static bool copy_fn(uint16_t id, const uint8_t *name, uint8_t len, void *ctx) {
    copy_ctx_t *c = (copy_ctx_t *)ctx;
    if (c->keep(id, c->kctx)) {
        c->buf[c->used++] = (uint8_t)(id >> 8);
        c->buf[c->used++] = (uint8_t)id;
        c->buf[c->used++] = len;
        memcpy(c->buf + c->used, name, len);
        c->used += len;
    }
    return true;
}

static bool names_rewrite(bool (*keep)(uint16_t, void *), void *kctx, uint16_t add_id, const char *add, size_t add_len) {
    file_t *ef = names_file();
    if (!ef) {
        return false;
    }
    size_t old = file_has_data(ef) ? file_get_size(ef) : 0;
    uint8_t *buf = (uint8_t *)calloc(1, old + 1 + 3 + add_len);
    if (!buf) {
        return false;
    }
    copy_ctx_t c = { buf, 1, keep, kctx };
    buf[0] = BIO_NAMES_VERSION;
    names_walk(copy_fn, &c);
    if (add_len > 0) {
        buf[c.used++] = (uint8_t)(add_id >> 8);
        buf[c.used++] = (uint8_t)add_id;
        buf[c.used++] = (uint8_t)add_len;
        memcpy(buf + c.used, add, add_len);
        c.used += add_len;
    }
    bool changed = c.used != old || old == 0 || memcmp(buf, file_get_data(ef), old) != 0;
    int ret = PICOKEYS_OK;
    if (changed) {
        ret = file_put_data(ef, CONST_BYTE_ARRAY(buf, (uint32_t)c.used));
        flash_commit();
    }
    free(buf);
    return ret == PICOKEYS_OK;
}

static bool keep_not_id(uint16_t id, void *kctx) {
    return id != *(uint16_t *)kctx;
}

bool bio_name_set(uint16_t template_id, const char *name, size_t len) {
    if (len > BIO_NAME_MAX) {
        return false;
    }
    return names_rewrite(keep_not_id, &template_id, template_id, name, len);
}

typedef struct {
    const uint8_t *bitmap;
    size_t         len;
} prune_ctx_t;

static bool keep_enrolled(uint16_t id, void *kctx) {
    prune_ctx_t *p = (prune_ctx_t *)kctx;
    return (size_t)(id / 8) < p->len && (p->bitmap[id / 8] >> (id % 8)) & 1;
}

void bio_names_prune(const uint8_t *bitmap, size_t bitmap_len) {
    if (!file_has_data(names_file())) {
        return;
    }
    prune_ctx_t p = { bitmap, bitmap_len };
    (void)names_rewrite(keep_enrolled, &p, 0, NULL, 0);
}

uint8_t bio_uv_retries_load(uint8_t dflt) {
    file_t *ef = file_search_by_fid(EF_BIO_STATE, NULL, SPECIFY_EF);
    if (file_has_data(ef) && file_get_size(ef) >= sizeof(bio_state_t) && file_get_data(ef)[0] == BIO_STATE_VERSION) {
        uint8_t r = file_get_data(ef)[1];
        return r > dflt ? dflt : r;
    }
    return dflt;
}

void bio_uv_retries_store(uint8_t retries) {
    file_t *ef = file_search_by_fid(EF_BIO_STATE, NULL, SPECIFY_EF);
    if (!ef) {
        return;
    }
    bio_state_t st = { 0 };
    if (file_has_data(ef) && file_get_size(ef) >= sizeof(st)) {
        memcpy(&st, file_get_data(ef), sizeof(st));
        if (st.version == BIO_STATE_VERSION && st.uv_retries == retries) {
            return;
        }
    }
    st.version = BIO_STATE_VERSION;
    st.uv_retries = retries;
    file_put_data(ef, CONST_BYTE_ARRAY((uint8_t *)&st, sizeof(st)));
    flash_commit();
}

#endif
