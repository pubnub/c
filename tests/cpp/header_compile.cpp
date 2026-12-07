/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Header-compile check: the umbrella header must compile as C++ on its own, in
 * every language level and exception mode the build registers.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <cstddef>
#include <cstdarg>
#include <csetjmp>

#include <cmocka.h>

static void umbrella_header_compiles(void** state)
{
    (void)state;
#if defined(PUBNUB_CPP_EXPECT_NO_EXCEPTIONS) && defined(__cpp_exceptions)
    fail_msg("exceptions are enabled in a no-exceptions configuration");
#endif
#ifdef PUBNUB_CPP_EXPECT_STANDARD
    assert_true(__cplusplus == PUBNUB_CPP_EXPECT_STANDARD);
#endif
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(umbrella_header_compiles),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
