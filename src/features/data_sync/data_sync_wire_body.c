/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

#include "core/clear_value_internal.h"
#include "core/protocol_common/pn_buf_serialize.h"

#include <string.h>

/** Wire names indexed by pubnub_data_sync_patch_op_type_t (0 unused). */
static const char* const s_patch_op_names[] =
    {NULL, "add", "remove", "replace", "move", "copy", "test"};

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

/** Attach @p child under @p key; destroys @p child when attaching fails. */
static pubnub_res_t set_child(pubnub_serialization_provider_t* serial,
                              pubnub_json_value_t*             obj,
                              const char*                      key,
                              const size_t                     key_len,
                              pubnub_json_value_t*             child)
{
    pubnub_res_t rc;

    if (NULL == child) {
        return PUBNUB_ERR_OUT_OF_MEMORY;
    }
    rc = serial->object_set(serial, obj, key, key_len, child);
    if (PUBNUB_OK != rc) {
        serial->value_destroy(serial, child);
    }
    return rc;
}

/** Attach a copied string value under @p key. */
static pubnub_res_t set_string(pubnub_serialization_provider_t* serial,
                               pubnub_json_value_t*             obj,
                               const char*                      key,
                               const size_t                     key_len,
                               const char*                      value)
{
    return set_child(serial,
                     obj,
                     key,
                     key_len,
                     serial->value_create_string(serial, value, strlen(value)));
}

/** Create a raw node for @p raw (length 0 = strlen). */
static pubnub_json_value_t* create_raw(pubnub_serialization_provider_t* serial,
                                       const char*                      raw,
                                       const size_t                     raw_len)
{
    const size_t len = (0 != raw_len) ? raw_len : strlen(raw);
    return serial->value_create_raw(serial, (const uint8_t*)raw, len);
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
    pubnub_json_value_t* pending = payload_value;
    pubnub_json_value_t* root    = NULL;
    pubnub_json_value_t* data    = NULL;
    pubnub_res_t         rc      = PUBNUB_OK;
    size_t               i;

    if (NULL == serial || NULL == body_buf || NULL == body_buf->data
        || 0 == body_buf->cap || (NULL == fields && 0 != field_count)) {
        rc = PUBNUB_ERR_INVALID_ARGUMENT;
        goto cleanup;
    }
    if (NULL == serial->value_create_object || NULL == serial->object_set
        || NULL == serial->value_create_string || NULL == serial->value_create_int
        || NULL == serial->serialize || NULL == serial->value_destroy
        || (NULL != payload && NULL == serial->value_create_raw)) {
        rc = PUBNUB_ERR_SERIALIZATION;
        goto cleanup;
    }

    root = serial->value_create_object(serial);
    data = serial->value_create_object(serial);
    if (NULL == root || NULL == data) {
        rc = PUBNUB_ERR_OUT_OF_MEMORY;
        goto cleanup;
    }

    for (i = 0; i < field_count; ++i) {
        const pn_data_sync_field_t* f = &fields[i];
        if (0 != f->is_int) {
            rc = set_child(serial,
                           data,
                           f->key,
                           f->key_len,
                           serial->value_create_int(serial, (int)f->num));
        } else if (pn_data_sync_is_set(f->str)) {
            rc = set_string(serial, data, f->key, f->key_len, f->str);
        }
        if (PUBNUB_OK != rc) {
            goto cleanup;
        }
    }

    if (NULL != pending) {
        rc = serial->object_set(serial, data, "payload", 7, pending);
        if (PUBNUB_OK != rc) {
            goto cleanup;
        }
        pending = NULL;
    } else if (NULL != payload) {
        rc = set_child(
            serial, data, "payload", 7, create_raw(serial, payload, payload_len));
        if (PUBNUB_OK != rc) {
            goto cleanup;
        }
    }

    rc = serial->object_set(serial, root, "data", 4, data);
    if (PUBNUB_OK != rc) {
        goto cleanup;
    }
    data = NULL;

    rc = pn_buf_serialize_grow(alloc, serial, root, body_buf);

cleanup:
    pn_data_sync_discard_trees(serial, pending, NULL, 0);
    if (NULL != data) {
        serial->value_destroy(serial, data);
    }
    if (NULL != root) {
        serial->value_destroy(serial, root);
    }
    return rc;
}

pubnub_res_t pn_data_sync_build_patch(pubnub_serialization_provider_t*   serial,
                                      pubnub_allocator_provider_t*       alloc,
                                      const pubnub_data_sync_patch_op_t* ops,
                                      const size_t                       count,
                                      pubnub_buffer_t* body_buf)
{
    pubnub_json_value_t* arr   = NULL;
    pubnub_json_value_t* obj   = NULL;
    pubnub_json_value_t* value = NULL;
    /* ops[next..count) still own their value_tree. */
    size_t       next = 0;
    pubnub_res_t rc   = PUBNUB_OK;
    size_t       i;

    if (NULL == serial || NULL == body_buf || NULL == body_buf->data
        || 0 == body_buf->cap) {
        rc = PUBNUB_ERR_INVALID_ARGUMENT;
        goto cleanup;
    }
    rc = pn_data_sync_check_patch(ops, count);
    if (PUBNUB_OK != rc) {
        goto cleanup;
    }
    if (NULL == serial->value_create_array || NULL == serial->value_create_object
        || NULL == serial->value_create_string
        || NULL == serial->value_create_raw || NULL == serial->value_create_null
        || NULL == serial->object_set || NULL == serial->array_append
        || NULL == serial->serialize || NULL == serial->value_destroy) {
        rc = PUBNUB_ERR_SERIALIZATION;
        goto cleanup;
    }

    arr = serial->value_create_array(serial);
    if (NULL == arr) {
        rc = PUBNUB_ERR_OUT_OF_MEMORY;
        goto cleanup;
    }

    for (i = 0; i < count; ++i) {
        const pubnub_data_sync_patch_op_t* op = &ops[i];

        obj = serial->value_create_object(serial);
        if (NULL == obj) {
            rc = PUBNUB_ERR_OUT_OF_MEMORY;
            goto cleanup;
        }
        rc = set_string(serial, obj, "op", 2, s_patch_op_names[op->op]);
        if (PUBNUB_OK != rc) {
            goto cleanup;
        }
        rc = set_string(serial, obj, "path", 4, op->path);
        if (PUBNUB_OK != rc) {
            goto cleanup;
        }

        value = op->value_tree;
        next  = i + 1;
        if (patch_op_has_value(op->op)) {
            if (NULL == value) {
                value = PN_IS_CLEAR_VALUE(op->value)
                          ? serial->value_create_null(serial)
                          : create_raw(serial, op->value, op->value_len);
                if (NULL == value) {
                    rc = PUBNUB_ERR_OUT_OF_MEMORY;
                    goto cleanup;
                }
            }
            rc = serial->object_set(serial, obj, "value", 5, value);
            if (PUBNUB_OK != rc) {
                goto cleanup;
            }
        } else if (NULL != value) {
            serial->value_destroy(serial, value);
        }
        value = NULL;

        if (patch_op_has_from(op->op)) {
            rc = set_string(serial, obj, "from", 4, op->from);
            if (PUBNUB_OK != rc) {
                goto cleanup;
            }
        }

        rc = serial->array_append(serial, arr, obj);
        if (PUBNUB_OK != rc) {
            goto cleanup;
        }
        obj = NULL;
    }

    rc = pn_buf_serialize_grow(alloc, serial, arr, body_buf);

cleanup:
    if (NULL != ops && next < count) {
        pn_data_sync_discard_trees(serial, NULL, ops + next, count - next);
    }
    if (NULL != serial && NULL != serial->value_destroy) {
        if (NULL != value) {
            serial->value_destroy(serial, value);
        }
        if (NULL != obj) {
            serial->value_destroy(serial, obj);
        }
        if (NULL != arr) {
            serial->value_destroy(serial, arr);
        }
    }
    return rc;
}
