/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file data_sync_wire_body.c
 * @brief Request body writer for Data Sync POST, PUT and PATCH calls.
 *
 * Bodies are written straight into the request's OBJ buffer. Only the
 * caller's own JSON trees go through the serialization provider, so
 * building a body allocates nothing beyond the buffer itself. On the
 * arena allocator every general allocation takes at least one 256-byte
 * cell, which made per-field value trees cost several kilobytes per write.
 */

#include "data_sync_internal.h"

#include "core/clear_value_internal.h"
#include "pubnub/config.h"

#include <stdint.h>
#include <string.h>

/** Wire names indexed by pubnub_data_sync_patch_op_type_t (0 unused). */
static const char* const s_patch_op_names[] =
    {NULL, "add", "remove", "replace", "move", "copy", "test"};

/** Lowercase hex digits for @c \\u00XX escapes. */
static const char s_hex_digits[] = "0123456789abcdef";

/**
 * Upper bound on buffer doublings while serializing one tree. cJSON
 * reports internal print failures as BUFFER_TOO_SMALL, so growth alone
 * might never satisfy the provider.
 */
#define PN_DS_MAX_TREE_GROWS 16

/** Append cursor over a purpose buffer. */
typedef struct pn_ds_writer {
    /** Allocator for buffer growth (borrowed, may be NULL). */
    pubnub_allocator_provider_t* alloc;
    /** Destination buffer (borrowed); @c len is written on close only. */
    pubnub_buffer_t* buf;
    /** Bytes written so far. */
    size_t len;
} pn_ds_writer_t;

/** Return non-zero when the operation type carries "value". */
static int patch_op_has_value(const pubnub_data_sync_patch_op_type_t op)
{
    return PUBNUB_DATA_SYNC_PATCH_ADD == op || PUBNUB_DATA_SYNC_PATCH_REPLACE == op
        || PUBNUB_DATA_SYNC_PATCH_TEST == op;
}

/** Return non-zero when the operation type carries "from". */
static int patch_op_has_from(const pubnub_data_sync_patch_op_type_t op)
{
    return PUBNUB_DATA_SYNC_PATCH_MOVE == op || PUBNUB_DATA_SYNC_PATCH_COPY == op;
}

/**
 * Validate the shared builder arguments and start writing at offset 0.
 *
 * @return PUBNUB_OK, or PUBNUB_ERR_INVALID_ARGUMENT for a missing
 *         serializer or an unusable buffer.
 */
static pubnub_res_t writer_open(pn_ds_writer_t*                        w,
                                const pubnub_serialization_provider_t* serial,
                                pubnub_allocator_provider_t*           alloc,
                                pubnub_buffer_t*                       buf)
{
    w->alloc = alloc;
    w->buf   = buf;
    w->len   = 0;
    if (NULL == serial || NULL == buf || NULL == buf->data || 0U == buf->cap) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    return PUBNUB_OK;
}

/** Publish the written length on success, or leave the body empty. */
static void writer_close(pn_ds_writer_t* w, const pubnub_res_t rc)
{
    if (NULL != w->buf) {
        w->buf->len = (PUBNUB_OK == rc) ? w->len : 0U;
    }
}

/**
 * Double the buffer once, under the same policy as pn_buf_serialize_grow:
 * no allocator growth or a doubling past PUBNUB_CFG_MAX_OBJ_BUFFER_SIZE
 * means the body does not fit. Written bytes are preserved.
 */
static pubnub_res_t writer_grow(pn_ds_writer_t* w)
{
    const size_t old_cap = w->buf->cap;
    const size_t new_cap = old_cap * 2U;

    if (NULL == w->alloc || NULL == w->alloc->buf_grow || new_cap <= old_cap) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }
    if (0 != PUBNUB_CFG_MAX_OBJ_BUFFER_SIZE
        && new_cap > PUBNUB_CFG_MAX_OBJ_BUFFER_SIZE) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }
    if (0 != w->alloc->buf_grow(w->alloc, w->buf, new_cap) || w->buf->cap < new_cap) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }
    return PUBNUB_OK;
}

/** Make room for @p extra more bytes, doubling as often as needed. */
static pubnub_res_t writer_reserve(pn_ds_writer_t* w, const size_t extra)
{
    size_t       need;
    pubnub_res_t rc;

    if (extra > SIZE_MAX - w->len) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }
    need = w->len + extra;
    while (w->buf->cap < need) {
        rc = writer_grow(w);
        if (PUBNUB_OK != rc) {
            return rc;
        }
    }
    return PUBNUB_OK;
}

/** Append @p len bytes verbatim. */
static pubnub_res_t put_bytes(pn_ds_writer_t* w, const char* bytes, const size_t len)
{
    const pubnub_res_t rc = writer_reserve(w, len);

    if (PUBNUB_OK == rc && 0U != len) {
        memcpy(w->buf->data + w->len, bytes, len);
        w->len += len;
    }
    return rc;
}

/** Append a string literal verbatim. */
#define PUT_LITERAL(w, lit) put_bytes((w), (lit), sizeof(lit) - 1U)

/**
 * Return the letter of the two-character escape for @p c (@c \\n and
 * friends), or 0 when @p c has none.
 */
static char short_escape(const unsigned char c)
{
    switch (c) {
    case '"': return '"';
    case '\\': return '\\';
    case '\b': return 'b';
    case '\f': return 'f';
    case '\n': return 'n';
    case '\r': return 'r';
    case '\t': return 't';
    default: return 0;
    }
}

/**
 * Append @p str as a quoted JSON string, escaped exactly as the bundled
 * serialization providers escape strings (RFC 8259): quote, backslash
 * and the short control escapes, other bytes below 0x20 as lowercase
 * @c \\u00XX, everything else (UTF-8 and @c /) verbatim.
 */
static pubnub_res_t put_string(pn_ds_writer_t* w, const char* str, const size_t len)
{
    size_t       out_len = 2U;
    uint8_t*     out;
    pubnub_res_t rc;
    size_t       i;

    for (i = 0; i < len; ++i) {
        const unsigned char c = (unsigned char)str[i];
        if (0 != short_escape(c)) {
            out_len += 2U;
        } else if (c < 0x20U) {
            out_len += 6U;
        } else {
            out_len += 1U;
        }
    }
    rc = writer_reserve(w, out_len);
    if (PUBNUB_OK != rc) {
        return rc;
    }

    out    = w->buf->data + w->len;
    *out++ = '"';
    for (i = 0; i < len; ++i) {
        const unsigned char c   = (unsigned char)str[i];
        const char          esc = short_escape(c);
        if (0 != esc) {
            *out++ = '\\';
            *out++ = (uint8_t)esc;
        } else if (c < 0x20U) {
            *out++ = '\\';
            *out++ = 'u';
            *out++ = '0';
            *out++ = '0';
            *out++ = (uint8_t)s_hex_digits[c >> 4];
            *out++ = (uint8_t)s_hex_digits[c & 0x0FU];
        } else {
            *out++ = c;
        }
    }
    *out = '"';
    w->len += out_len;
    return PUBNUB_OK;
}

/** Append @p value in decimal. */
static pubnub_res_t put_uint(pn_ds_writer_t* w, uint32_t value)
{
    char   digits[10];
    size_t pos = sizeof(digits);

    do {
        digits[--pos] = (char)('0' + (value % 10U));
        value /= 10U;
    } while (0U != value);
    return put_bytes(w, digits + pos, sizeof(digits) - pos);
}

/**
 * Append an object member prefix: a separator unless @p first, then the
 * quoted key and a colon. @p key is an SDK literal that needs no escaping.
 */
static pubnub_res_t
put_key(pn_ds_writer_t* w, int* first, const char* key, const size_t key_len)
{
    const size_t sep = (0 != *first) ? 0U : 1U;
    uint8_t*     out;
    pubnub_res_t rc;

    rc = writer_reserve(w, sep + key_len + 3U);
    if (PUBNUB_OK != rc) {
        return rc;
    }
    out = w->buf->data + w->len;
    if (0U != sep) {
        *out++ = ',';
    }
    *out++ = '"';
    memcpy(out, key, key_len);
    out += key_len;
    *out++ = '"';
    *out   = ':';
    w->len += sep + key_len + 3U;
    *first = 0;
    return PUBNUB_OK;
}

/** Append caller-supplied raw JSON verbatim (@p len 0 = strlen). */
static pubnub_res_t put_raw(pn_ds_writer_t* w, const char* raw, const size_t len)
{
    return put_bytes(w, raw, (0U != len) ? len : strlen(raw));
}

/**
 * Serialize @p tree into the remaining space, doubling the buffer while
 * the provider reports it too small. The tree is only read.
 *
 * @return PUBNUB_OK, PUBNUB_ERR_SERIALIZATION when the provider cannot
 *         serialize or destroy trees (or overruns the space it was
 *         given), PUBNUB_ERR_BUFFER_TOO_SMALL when the body cannot grow,
 *         or the provider's own error.
 */
static pubnub_res_t put_tree(pn_ds_writer_t*                  w,
                             pubnub_serialization_provider_t* serial,
                             const pubnub_json_value_t*       tree)
{
    pubnub_res_t rc      = PUBNUB_ERR_BUFFER_TOO_SMALL;
    size_t       written = 0;
    int          grows;

    if (NULL == serial->serialize || NULL == serial->value_destroy) {
        return PUBNUB_ERR_SERIALIZATION;
    }
    for (grows = 0; grows <= PN_DS_MAX_TREE_GROWS; ++grows) {
        const size_t room = w->buf->cap - w->len;

        written = 0;
        rc = (0U != room)
               ? serial->serialize(serial, tree, w->buf->data + w->len, room, &written)
               : PUBNUB_ERR_BUFFER_TOO_SMALL;
        if (PUBNUB_ERR_BUFFER_TOO_SMALL != rc) {
            break;
        }
        if (grows == PN_DS_MAX_TREE_GROWS || PUBNUB_OK != writer_grow(w)) {
            return PUBNUB_ERR_BUFFER_TOO_SMALL;
        }
    }
    if (PUBNUB_OK != rc) {
        return rc;
    }
    if (written > w->buf->cap - w->len) {
        return PUBNUB_ERR_SERIALIZATION;
    }
    w->len += written;
    return PUBNUB_OK;
}

void pn_data_sync_discard_trees(pubnub_serialization_provider_t* serial,
                                pubnub_json_value_t*             payload_value,
                                const pubnub_data_sync_patch_op_t* ops,
                                const size_t                       count)
{
    size_t i;

    if (NULL == serial || NULL == serial->value_destroy) {
        return;
    }
    if (NULL != payload_value) {
        serial->value_destroy(serial, payload_value);
    }
    for (i = 0; NULL != ops && i < count; ++i) {
        if (NULL != ops[i].value_tree) {
            serial->value_destroy(serial, ops[i].value_tree);
        }
    }
}

pubnub_res_t pn_data_sync_build_document(pubnub_serialization_provider_t* serial,
                                         pubnub_allocator_provider_t* alloc,
                                         const pn_data_sync_field_t*  fields,
                                         const size_t         field_count,
                                         const char*          payload,
                                         const size_t         payload_len,
                                         pubnub_json_value_t* payload_value,
                                         pubnub_buffer_t*     body_buf)
{
    pn_ds_writer_t w;
    int            first = 1;
    pubnub_res_t   rc;
    size_t         i;

    rc = writer_open(&w, serial, alloc, body_buf);
    if (PUBNUB_OK == rc && NULL == fields && 0U != field_count) {
        rc = PUBNUB_ERR_INVALID_ARGUMENT;
    }
    if (PUBNUB_OK != rc) {
        goto cleanup;
    }

    rc = PUT_LITERAL(&w, "{\"data\":{");
    for (i = 0; PUBNUB_OK == rc && i < field_count; ++i) {
        const pn_data_sync_field_t* f = &fields[i];
        if (0U != f->is_int) {
            rc = put_key(&w, &first, f->key, f->key_len);
            if (PUBNUB_OK == rc) {
                rc = put_uint(&w, f->num);
            }
        } else if (pn_data_sync_is_set(f->str)) {
            rc = put_key(&w, &first, f->key, f->key_len);
            if (PUBNUB_OK == rc) {
                rc = put_string(&w, f->str, strlen(f->str));
            }
        }
    }
    if (PUBNUB_OK == rc && (NULL != payload_value || NULL != payload)) {
        rc = put_key(&w, &first, "payload", 7U);
        if (PUBNUB_OK == rc) {
            rc = (NULL != payload_value) ? put_tree(&w, serial, payload_value)
                                         : put_raw(&w, payload, payload_len);
        }
    }
    if (PUBNUB_OK == rc) {
        rc = PUT_LITERAL(&w, "}}");
    }

cleanup:
    writer_close(&w, rc);
    pn_data_sync_discard_trees(serial, payload_value, NULL, 0);
    return rc;
}

/** Append one RFC 6902 operation object; @p op is already validated. */
static pubnub_res_t put_patch_op(pn_ds_writer_t*                    w,
                                 pubnub_serialization_provider_t*   serial,
                                 const pubnub_data_sync_patch_op_t* op)
{
    const char*  name = s_patch_op_names[op->op];
    pubnub_res_t rc;

    rc = PUT_LITERAL(w, "{\"op\":\"");
    if (PUBNUB_OK == rc) {
        rc = put_bytes(w, name, strlen(name));
    }
    if (PUBNUB_OK == rc) {
        rc = PUT_LITERAL(w, "\",\"path\":");
    }
    if (PUBNUB_OK == rc) {
        rc = put_string(w, op->path, strlen(op->path));
    }
    if (PUBNUB_OK == rc && patch_op_has_value(op->op)) {
        rc = PUT_LITERAL(w, ",\"value\":");
        if (PUBNUB_OK == rc) {
            if (NULL != op->value_tree) {
                rc = put_tree(w, serial, op->value_tree);
            } else if (PN_IS_CLEAR_VALUE(op->value)) {
                rc = PUT_LITERAL(w, "null");
            } else {
                rc = put_raw(w, op->value, op->value_len);
            }
        }
    }
    if (PUBNUB_OK == rc && patch_op_has_from(op->op)) {
        rc = PUT_LITERAL(w, ",\"from\":");
        if (PUBNUB_OK == rc) {
            rc = put_string(w, op->from, strlen(op->from));
        }
    }
    if (PUBNUB_OK == rc) {
        rc = PUT_LITERAL(w, "}");
    }
    return rc;
}

pubnub_res_t pn_data_sync_build_patch(pubnub_serialization_provider_t*   serial,
                                      pubnub_allocator_provider_t*       alloc,
                                      const pubnub_data_sync_patch_op_t* ops,
                                      const size_t                       count,
                                      pubnub_buffer_t* body_buf)
{
    pn_ds_writer_t w;
    pubnub_res_t   rc;
    size_t         i;

    rc = writer_open(&w, serial, alloc, body_buf);
    if (PUBNUB_OK == rc) {
        rc = pn_data_sync_check_patch(ops, count);
    }
    if (PUBNUB_OK != rc) {
        goto cleanup;
    }

    rc = PUT_LITERAL(&w, "[");
    for (i = 0; PUBNUB_OK == rc && i < count; ++i) {
        if (0U != i) {
            rc = PUT_LITERAL(&w, ",");
        }
        if (PUBNUB_OK == rc) {
            rc = put_patch_op(&w, serial, &ops[i]);
        }
    }
    if (PUBNUB_OK == rc) {
        rc = PUT_LITERAL(&w, "]");
    }

cleanup:
    writer_close(&w, rc);
    pn_data_sync_discard_trees(serial, NULL, ops, count);
    return rc;
}
