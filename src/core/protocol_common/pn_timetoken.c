/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

#include "pn_timetoken.h"

#include <stddef.h>

pubnub_res_t pn_validate_timetoken(const char* tt)
{
    size_t len;

    if (NULL == tt || '\0' == tt[0]) {
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    for (len = 0; '\0' != tt[len]; ++len) {
        if (len >= PN_TIMETOKEN_MAX_DIGITS || tt[len] < '0' || tt[len] > '9') {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
    }

    return PUBNUB_OK;
}
