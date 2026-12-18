/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "data_sync_internal.h"

#include "core/clear_value_internal.h"

#include <string.h>

pubnub_res_t pn_data_sync_check_json_pointer(const char* pointer)
{
    const char* tilde;

    if (NULL == pointer || PN_IS_CLEAR_VALUE(pointer)) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    if ('\0' == pointer[0]) {
        return PUBNUB_OK;
    }
    if ('/' != pointer[0]) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    /* A valid escape is two bytes, so the scan resumes after it. */
    for (tilde = strchr(pointer, '~'); NULL != tilde;
         tilde = strchr(tilde + 2, '~')) {
        if ('0' != tilde[1] && '1' != tilde[1]) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
    }
    return PUBNUB_OK;
}

pubnub_res_t pubnub_data_sync_json_pointer_append(char* const       buf,
                                                  const size_t      buf_size,
                                                  size_t* const     len,
                                                  const char* const token)
{
    const char* src;
    char*       dst;
    size_t      cur;
    size_t      need = 1U; /* Leading '/'. */

    if (NULL == buf || NULL == token || 0U == buf_size) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }
    if (NULL != len) {
        cur = *len;
        if (cur >= buf_size) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
    } else {
        const char* end = (const char*)memchr(buf, '\0', buf_size);
        if (NULL == end) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        cur = (size_t)(end - buf);
    }

    for (src = token; '\0' != *src; ++src) {
        need += ('~' == *src || '/' == *src) ? 2U : 1U;
    }
    /* cur < buf_size, so the subtraction cannot wrap; one byte stays
     * reserved for the terminating NUL. */
    if (need >= buf_size - cur) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }

    dst    = buf + cur;
    *dst++ = '/';
    for (src = token; '\0' != *src; ++src) {
        if ('~' == *src) {
            *dst++ = '~';
            *dst++ = '0';
        } else if ('/' == *src) {
            *dst++ = '~';
            *dst++ = '1';
        } else {
            *dst++ = *src;
        }
    }
    *dst = '\0';
    if (NULL != len) {
        *len = cur + need;
    }
    return PUBNUB_OK;
}
