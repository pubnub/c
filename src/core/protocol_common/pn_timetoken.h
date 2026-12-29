/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/** @brief Shared timetoken argument validation (internal, not installed). */

#ifndef PN_TIMETOKEN_H
#define PN_TIMETOKEN_H

#include "pubnub/error.h"

#ifdef __cplusplus
// clang-format off
extern "C" {
// clang-format on
#endif

/** @brief Maximum number of decimal digits in a timetoken (fits in 64 bits). */
#define PN_TIMETOKEN_MAX_DIGITS 19

/**
 * @brief Validate that a timetoken is 1-19 decimal digits.
 *
 * Timetokens are copied verbatim into the request URL (path or query), so a
 * value carrying anything other than ASCII decimal digits would inject
 * unexpected characters into it. A valid PubNub timetoken is a decimal
 * integer that fits in 64 bits (at most 19 digits). Signs, whitespace and
 * non-ASCII bytes are rejected.
 *
 * @param tt NUL-terminated candidate timetoken (may be NULL).
 * @return `PUBNUB_OK` when valid, `PUBNUB_ERR_INVALID_ARGUMENT` for NULL,
 *         empty, longer than 19 bytes or containing a non-digit byte.
 */
pubnub_res_t pn_validate_timetoken(const char* tt);

#ifdef __cplusplus
// clang-format off
}
// clang-format on
#endif

#endif /* PN_TIMETOKEN_H */
