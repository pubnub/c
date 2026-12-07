/*
 * PubNub C SDK
 * Copyright (c) 2026 PubNub Inc.
 * https://www.pubnub.com/
 *
 * SPDX-License-Identifier: PubNub-Software-Development-Agreement
 * For full license terms, see LICENSE.txt or https://www.pubnub.com/legal/
 */

/*
 * Exercises the configure-time generated CA loader (tls/certs/sources.cmake)
 * against a PEM fixture. PN_TEST_EXPECT_LOADER_OK selects the expectation:
 * 1 = loader succeeds and the chain holds certificates, 0 = loader fails.
 */

#include "tls/certs/pn_tls_cert_loader.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>

#include <cmocka.h>
#include <mbedtls/x509_crt.h>

#ifndef PN_TEST_EXPECT_LOADER_OK
#error "PN_TEST_EXPECT_LOADER_OK must be defined"
#endif

static void generated_loader_matches_fixture(void** state)
{
    (void)state;

    pn_tls_system_cert_fn_t loader = pn_tls_get_default_cert_loader();
    assert_non_null(loader);

    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);

    int rc = loader(&chain, NULL, NULL);

#if PN_TEST_EXPECT_LOADER_OK
    assert_int_equal(0, rc);
    assert_non_null(chain.raw.p);
#else
    assert_int_not_equal(0, rc);
#endif

    mbedtls_x509_crt_free(&chain);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(generated_loader_matches_fixture),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
