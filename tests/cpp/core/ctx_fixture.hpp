/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Shared fixture for wrapper tests that need a real serialization provider: a context created
 * with pubnub_create and the default (cJSON) provider. No network is touched.
 */

#ifndef PUBNUB_TESTS_CPP_CTX_FIXTURE_HPP
#define PUBNUB_TESTS_CPP_CTX_FIXTURE_HPP

/* Includers must have pulled in pubnub.hpp, the standard headers and cmocka.h, in that order. */
#include <pubnub/cpp/pubnub.hpp>

struct CtxFixture {
    pubnub_context_t* ctx = nullptr;
};

static CtxFixture g_fixture;

static int ctx_group_setup(void** state)
{
    pubnub_config_t cfg = pubnub_config_defaults();
    cfg.subscribe_key   = "demo";
    cfg.user_id         = "cpp-test-user";
    g_fixture.ctx       = pubnub_create(&cfg);
    *state              = &g_fixture;
    return g_fixture.ctx != nullptr ? 0 : -1;
}

static int ctx_group_teardown(void** state)
{
    (void)state;
    if (g_fixture.ctx != nullptr) {
        pubnub_destroy(g_fixture.ctx);
        g_fixture.ctx = nullptr;
    }
    return 0;
}

#endif /* PUBNUB_TESTS_CPP_CTX_FIXTURE_HPP */
