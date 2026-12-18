/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

#include "core/pn_format.h"
#include "core/runtime/middleware/middleware_internal.h"
#include "pubnub/pubnub_compat.h"

#include <string.h>

/* v1 / datasync / subkeys / {sub_key} / {collection} / {id} */
PUBNUB_STATIC_ASSERT(PUBNUB_CFG_HTTP_MAX_PATH_SEGMENTS >= 6,
                     "data_sync needs 6 HTTP path segments");

#if PUBNUB_CFG_HTTP_SCRATCH_SIZE < 512
#pragma message(                                                             \
    "PubNub: data_sync list filters, cursors and percent-encoded IDs"        \
    " require at least 512 bytes of scratch (PUBNUB_CFG_HTTP_SCRATCH_SIZE);" \
    " set PUBNUB_CFG_HTTP_SCRATCH_SIZE >= 512 when enabling data_sync on embedded targets")
#endif

#if PUBNUB_CFG_HTTP_MAX_QUERY_PARAMS < 13
#pragma message(                                                       \
    "PubNub: a data_sync relationships list with every filter sends 8" \
    " query parameters plus up to 5 middleware parameters; set"        \
    " PUBNUB_CFG_HTTP_MAX_QUERY_PARAMS >= 13 to avoid BUFFER_TOO_SMALL")
#endif

/** Resource row: collection segment @p c and object type name @p n. */
#define PN_DS_RESOURCE(c, n) \
    {(c), sizeof(c) - 1U, "application/vnd.pubnub.objects." n "+json;version=1"}

// clang-format off
const pn_data_sync_resource_t pn_data_sync_resources[PN_DATA_SYNC_FAMILY_COUNT] = {
    [PN_DATA_SYNC_FAMILY_ENTITY]       = PN_DS_RESOURCE("entities", "entity"),
    [PN_DATA_SYNC_FAMILY_RELATIONSHIP] = PN_DS_RESOURCE("relationships", "relationship"),
    [PN_DATA_SYNC_FAMILY_USER]         = PN_DS_RESOURCE("users", "user"),
    [PN_DATA_SYNC_FAMILY_CHANNEL]      = PN_DS_RESOURCE("channels", "channel"),
    [PN_DATA_SYNC_FAMILY_MEMBERSHIP]   = PN_DS_RESOURCE("memberships", "membership"),
};
// clang-format on

pubnub_res_t pn_data_sync_build_path(pubnub_http_request_t*      request,
                                     const char*                 subscribe_key,
                                     const pn_data_sync_family_t family,
                                     const char*                 id)
{
    pubnub_string_view_t           sub_key_view;
    pubnub_string_view_t           id_view = {NULL, 0};
    const pn_data_sync_resource_t* res;
    unsigned int                   n = 0;
    pubnub_res_t                   rc;

    if (NULL == request || NULL == subscribe_key
        || (unsigned)family >= (unsigned)PN_DATA_SYNC_FAMILY_COUNT) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    res = &pn_data_sync_resources[family];

    rc = pn_request_scratch_encode(
        request, subscribe_key, &sub_key_view, PN_ENCODE_NONE);
    if (PUBNUB_OK != rc) {
        return rc;
    }
    if (NULL != id) {
        rc = pn_request_scratch_encode(request, id, &id_view, PN_ENCODE_FULL);
        if (PUBNUB_OK != rc) {
            return rc;
        }
    }

    request->path_segments[n++] = (pubnub_string_view_t){"v1", 2};
    request->path_segments[n++] = (pubnub_string_view_t){"datasync", 8};
    request->path_segments[n++] = (pubnub_string_view_t){"subkeys", 7};
    request->path_segments[n++] = sub_key_view;
    request->path_segments[n++] =
        (pubnub_string_view_t){res->collection, res->collection_len};
    if (NULL != id) {
        request->path_segments[n++] = id_view;
    }
    request->path_segment_count = n;

    return PUBNUB_OK;
}

/** Append @p value as a decimal query parameter. */
static pubnub_res_t add_u32_param(pubnub_http_request_t* request,
                                  const char*            key,
                                  const uint32_t         value)
{
    char buf[12]; /* max uint32 is 10 digits + NUL */
    int  len = pn_snprintf(buf, sizeof(buf), "%u", (unsigned)value);
    if (len < 0 || (size_t)len >= sizeof(buf)) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }
    return pn_request_add_query_param(request, key, buf, PN_ENCODE_NONE);
}

/** Append @p value percent-encoded when it is non-empty. */
static pubnub_res_t add_str_param(pubnub_http_request_t* request,
                                  const char*            key,
                                  const char*            value)
{
    if (!pn_data_sync_is_set(value)) {
        return PUBNUB_OK;
    }
    return pn_request_add_query_param(request, key, value, PN_ENCODE_FULL);
}

pubnub_res_t pn_data_sync_add_list_params(pubnub_http_request_t*     request,
                                          const pn_data_sync_list_t* list)
{
    pubnub_res_t rc = PUBNUB_OK;
    size_t       i;

    if (NULL == request || NULL == list) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    for (i = 0; i < list->param_count && PUBNUB_OK == rc; ++i) {
        const pn_data_sync_param_t* p = &list->params[i];
        if (0 != p->is_int) {
            if (0 != p->num) {
                rc = add_u32_param(request, p->key, p->num);
            }
        } else {
            rc = add_str_param(request, p->key, p->str);
        }
    }
    if (PUBNUB_OK == rc) {
        rc = add_u32_param(request,
                           "limit",
                           (0 != list->limit) ? list->limit
                                              : PUBNUB_DATA_SYNC_DEFAULT_LIMIT);
    }
    if (PUBNUB_OK == rc) {
        rc = add_str_param(request, "cursor", list->cursor);
    }
    if (PUBNUB_OK == rc) {
        rc = add_str_param(request, "filter_fast", list->filter_fast);
    }
    if (PUBNUB_OK == rc) {
        rc = add_str_param(request, "filter", list->filter);
    }
    if (PUBNUB_OK == rc) {
        rc = add_str_param(request, "sort", list->sort);
    }
    return rc;
}

/** Index of the first non-whitespace byte of @p body, or @p len. */
static size_t skip_json_ws(const uint8_t* body, const size_t len)
{
    size_t i = 0;
    while (i < len
           && (' ' == body[i] || '\t' == body[i] || '\r' == body[i]
               || '\n' == body[i])) {
        ++i;
    }
    return i;
}

pubnub_res_t pn_data_sync_response_validator(const uint8_t* body,
                                             const size_t   body_len,
                                             const int      http_status)
{
    size_t i;

    if (http_status < 200 || http_status >= 300 || NULL == body) {
        return PUBNUB_ERR_SERVER;
    }
    i = skip_json_ws(body, body_len);
    return (i < body_len && '{' == body[i]) ? PUBNUB_OK : PUBNUB_ERR_SERVER;
}

pubnub_res_t pn_data_sync_remove_response_validator(const uint8_t* body,
                                                    const size_t   body_len,
                                                    const int      http_status)
{
    size_t i;

    if (http_status < 200 || http_status >= 300) {
        return PUBNUB_ERR_SERVER;
    }
    if (NULL == body || 0 == body_len) {
        return PUBNUB_OK;
    }
    i = skip_json_ws(body, body_len);
    return (i == body_len || '{' == body[i]) ? PUBNUB_OK : PUBNUB_ERR_SERVER;
}

void pn_data_sync_state_cleanup(void* state, pubnub_allocator_provider_t* allocator)
{
    pn_data_sync_state_t* s = (pn_data_sync_state_t*)state;

    if (NULL == s || NULL == allocator) {
        return;
    }
    if (NULL != s->body_buf.data && NULL != allocator->buf_release) {
        allocator->buf_release(allocator, &s->body_buf);
    }
    if (NULL != allocator->free) {
        PN_FREE(allocator, s);
    }
}
