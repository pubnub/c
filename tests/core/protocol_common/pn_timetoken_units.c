/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file pn_timetoken_units.c
 * @brief Unit tests for pn_validate_timetoken().
 *
 * The validator is the only barrier between caller-supplied timetokens and
 * the request URL, so every boundary and rejected byte class is pinned.
 */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* cmocka must come after the std headers. */
#include <cmocka.h>

#include "core/protocol_common/pn_timetoken.h"

static void timetoken_should_reject_null(void** state)
{
    (void)state;
    assert_int_equal(pn_validate_timetoken(NULL), PUBNUB_ERR_INVALID_ARGUMENT);
}

static void timetoken_should_reject_empty(void** state)
{
    (void)state;
    assert_int_equal(pn_validate_timetoken(""), PUBNUB_ERR_INVALID_ARGUMENT);
}

static void timetoken_should_accept_single_digit(void** state)
{
    (void)state;
    assert_int_equal(pn_validate_timetoken("0"), PUBNUB_OK);
    assert_int_equal(pn_validate_timetoken("9"), PUBNUB_OK);
}

static void timetoken_should_accept_typical_17_digit_value(void** state)
{
    (void)state;
    assert_int_equal(pn_validate_timetoken("17234567890123456"), PUBNUB_OK);
}

static void timetoken_should_accept_exactly_19_digits(void** state)
{
    (void)state;
    assert_int_equal(pn_validate_timetoken("9223372036854775807"), PUBNUB_OK);
    assert_int_equal(pn_validate_timetoken("0000000000000000000"), PUBNUB_OK);
}

static void timetoken_should_reject_20_digits(void** state)
{
    (void)state;
    assert_int_equal(pn_validate_timetoken("12345678901234567890"),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("99999999999999999999999"),
                     PUBNUB_ERR_INVALID_ARGUMENT);
}

static void timetoken_should_reject_non_digit_bytes(void** state)
{
    (void)state;
    assert_int_equal(pn_validate_timetoken("abc"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("12a34"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("1.5"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("1,2"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("12&x=1"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("12%30"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("1/2"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("0x10"), PUBNUB_ERR_INVALID_ARGUMENT);
    /* Bytes adjacent to '0' and '9' in ASCII, and a high-bit byte. */
    assert_int_equal(pn_validate_timetoken("/"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken(":"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("1\xB2"), PUBNUB_ERR_INVALID_ARGUMENT);
}

static void timetoken_should_reject_whitespace(void** state)
{
    (void)state;
    assert_int_equal(pn_validate_timetoken(" 123"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("123 "), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("12 3"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("123\n"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("123\t"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken(" "), PUBNUB_ERR_INVALID_ARGUMENT);
}

static void timetoken_should_reject_signs(void** state)
{
    (void)state;
    assert_int_equal(pn_validate_timetoken("+123"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("-123"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("123-"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("+"), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("-"), PUBNUB_ERR_INVALID_ARGUMENT);
}

static void timetoken_should_stop_at_embedded_nul(void** state)
{
    /* The input is a C string: the bytes after the first NUL are never read. */
    static const char buf[] = {'1', '2', '3', '\0', 'x', 'y', '\0'};

    (void)state;
    assert_int_equal(pn_validate_timetoken(buf), PUBNUB_OK);
    assert_int_equal(pn_validate_timetoken(buf + 3), PUBNUB_ERR_INVALID_ARGUMENT);
}

static void timetoken_should_not_read_past_19_bytes_on_overlong_input(void** state)
{
    /* 19 digits then a non-digit: rejected at index 19 by the length cap. */
    (void)state;
    assert_int_equal(pn_validate_timetoken("1234567890123456789x"),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(pn_validate_timetoken("123456789012345678x"),
                     PUBNUB_ERR_INVALID_ARGUMENT);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(timetoken_should_reject_null),
        cmocka_unit_test(timetoken_should_reject_empty),
        cmocka_unit_test(timetoken_should_accept_single_digit),
        cmocka_unit_test(timetoken_should_accept_typical_17_digit_value),
        cmocka_unit_test(timetoken_should_accept_exactly_19_digits),
        cmocka_unit_test(timetoken_should_reject_20_digits),
        cmocka_unit_test(timetoken_should_reject_non_digit_bytes),
        cmocka_unit_test(timetoken_should_reject_whitespace),
        cmocka_unit_test(timetoken_should_reject_signs),
        cmocka_unit_test(timetoken_should_stop_at_embedded_nul),
        cmocka_unit_test(timetoken_should_not_read_past_19_bytes_on_overlong_input),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
