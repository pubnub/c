/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Ownership of custom_value trees. The C API takes ownership of every
 * custom_value tree at the call and frees it on every path (see the file
 * comment of features/app_context.hpp). These tests run the wrapper on a Client
 * whose serialization provider counts live nodes, so a tree that is leaked
 * (live > 0) or destroyed twice (ASan, or live < 0) is caught on:
 *  - the success path of all four set calls,
 *  - every failure the C layer reports after it took the tree (queue full, body
 * build failure, a null identifier found late, a failing object_set),
 *  - wrapper-side failures before the C call (tree conversion fails, a later
 * entry fails to convert while earlier trees exist, both custom forms given),
 *  - allocation failures (std::bad_alloc) injected at every global operator new
 * call in turn while the wrapper prepares the call, and inside the provider
 * while C builds the body.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/core/feature_fixture.hpp"
#include "cpp/features/app_context/app_context_fixture.hpp"
#include "cpp/providers/provider_fixture.hpp"

using pubnub::Client;
using pubnub::Json;
using pubnub::MemberInput;
using pubnub::MembershipInput;
using pubnub::Result;
using pubnub::SetChannelMembersOptions;
using pubnub::SetChannelMetadataOptions;
using pubnub::SetMembershipsOptions;
using pubnub::SetUuidMetadataOptions;
using pubnub::StringView;

#if PN_CPP_HAS_EXCEPTIONS
/*
 * Allocation failure injection: the Nth operator new call on the arming thread
 * throws. Only the arming thread counts, so the SDK thread is unaffected. The
 * replacements use malloc/free, which the sanitizers intercept.
 */
static thread_local long g_fail_after = -1;

static void* counted_alloc(std::size_t size)
{
    if (g_fail_after >= 0) {
        if (g_fail_after == 0) {
            g_fail_after = -1;
            throw std::bad_alloc();
        }
        --g_fail_after;
    }
    void* p = std::malloc(size != 0 ? size : 1);
    if (p == nullptr) {
        throw std::bad_alloc();
    }
    return p;
}

void* operator new(std::size_t size)
{
    return counted_alloc(size);
}

void* operator new[](std::size_t size)
{
    return counted_alloc(size);
}

void operator delete(void* p) noexcept
{
    std::free(p);
}

void operator delete[](void* p) noexcept
{
    std::free(p);
}

void operator delete(void* p, std::size_t) noexcept
{
    std::free(p);
}

void operator delete[](void* p, std::size_t) noexcept
{
    std::free(p);
}
#endif /* PN_CPP_HAS_EXCEPTIONS */

#if !PN_CPP_HAS_EXCEPTIONS
static long g_fail_after = -1; /* never armed without exceptions */
#endif

static pubnub_transport_handle_t* guarded_send(pubnub_transport_provider_t* self,
                                               pubnub_http_request_t*  request,
                                               pubnub_http_response_t* response)
{
    const long saved = g_fail_after;
    g_fail_after     = -1;
    pubnub_transport_handle_t* handle =
        mock_transport_send(self, request, response);
    g_fail_after = saved;
    return handle;
}

/* A client on the mock transport whose serialization provider counts live nodes. */
struct OwnedRig {
    MockTransportState st;
    MockTransport      tr;
    TestSerialization* json;
    Client             client;

    static Client make_client(OwnedRig* self)
    {
        mock_transport_init(&self->tr, &self->st);
        // The mock records requests with C++ containers on the calling thread, and an exception
        // must not unwind through the C frames above it: injected failures skip the transport.
        self->tr.vtable.send = &guarded_send;
        self->st.body        = "{\"status\":200,\"data\":{}}";
        self->json           = new TestSerialization(nullptr);
        pubnub::Config cfg   = mock_config(&self->tr);
        cfg.serialization(std::unique_ptr<pubnub::Serialization>(self->json));
        Result<Client> created = Client::create(std::move(cfg));
        assert_true(created.ok());
        return created.take();
    }

    OwnedRig() : json(nullptr), client(make_client(this)) {}
};

static Json custom_array()
{
    return Json::array({1, "two", true});
}

static Json custom_object()
{
    return Json{
        {"k", "v"},
        {"n", 5  }
    };
}

static SetUuidMetadataOptions uuid_opts(const Json* custom, const char* name)
{
    SetUuidMetadataOptions o;
    o.uuid         = "uu";
    o.name         = name;
    o.custom_value = custom;
    return o;
}

static SetChannelMetadataOptions channel_opts(const Json* custom, const char* name)
{
    SetChannelMetadataOptions o;
    o.channel      = "ch";
    o.name         = name;
    o.custom_value = custom;
    return o;
}

static SetMembershipsOptions memberships_opts(const Json* a,
                                              const Json* b,
                                              const Json* c)
{
    SetMembershipsOptions o;
    const Json*           customs[3] = {a, b, c};
    const char*           ids[3]     = {"ch-1", "ch-2", "ch-3"};
    for (int i = 0; i < 3; ++i) {
        MembershipInput m;
        m.channel_id   = ids[i];
        m.custom_value = customs[i];
        o.set.push_back(m);
    }
    o.remove.push_back("ch-gone");
    return o;
}

static SetChannelMembersOptions members_opts(const Json* a,
                                             const Json* b,
                                             const Json* c)
{
    SetChannelMembersOptions o;
    o.channel              = "ch";
    const Json* customs[3] = {a, b, c};
    const char* ids[3]     = {"uu-1", "uu-2", "uu-3"};
    for (int i = 0; i < 3; ++i) {
        MemberInput m;
        m.uuid_id      = ids[i];
        m.custom_value = customs[i];
        o.set.push_back(m);
    }
    o.remove.push_back("uu-gone");
    return o;
}

/* ---- success ---- */

static void success_hands_every_tree_to_the_sdk_exactly_once(void** state)
{
    (void)state;
    OwnedRig   rig;
    const Json arr = custom_array();
    const Json obj = custom_object();

    assert_true(rig.client.set_uuid_metadata(uuid_opts(&obj, "n")).await().ok());
    assert_int_equal(rig.json->live.load(), 0);
    assert_true(
        rig.client.set_channel_metadata(channel_opts(&arr, "n")).await().ok());
    assert_int_equal(rig.json->live.load(), 0);
    assert_true(
        rig.client.set_memberships(memberships_opts(&arr, nullptr, &obj))
            .await()
            .ok());
    assert_int_equal(rig.json->live.load(), 0);
    assert_true(
        rig.client.set_channel_members(members_opts(&obj, &arr, &obj)).await().ok());
    assert_int_equal(rig.json->live.load(), 0);
    assert_int_equal(rig.st.sends.load(), 4);
    assert_true(rig.json->creates.load() > 10);
    /* The trees really went out: they are in the request bodies. */
    assert_true(
        rig.st.request_at(0).body.find("\"custom\":{\"k\":\"v\",\"n\":5}")
        != std::string::npos);
    assert_true(rig.st.request_at(1).body.find("\"custom\":[1,\"two\",true]")
                != std::string::npos);
    assert_true(rig.st.request_at(2).body.find("[1,\"two\",true]")
                != std::string::npos);
    assert_true(rig.st.request_at(3).body.find("{\"k\":\"v\",\"n\":5}")
                != std::string::npos);
}

/* ---- failures after C took the trees ---- */

template <class Issue> static void expect_consumed_on_queue_full(Issue issue)
{
    OwnedRig rig;
    rig.st.set_hold(true);
    std::vector<pubnub::Future<pubnub::GetUuidMetadataResult>> held;
    for (;;) {
        pubnub::Future<pubnub::GetUuidMetadataResult> f =
            rig.client.get_uuid_metadata(pubnub::GetUuidMetadataOptions());
        if (f.status() == PUBNUB_ERR_QUEUE_FULL) {
            break;
        }
        held.push_back(std::move(f));
        assert_true(held.size() < 4096);
    }
    assert_int_equal(rig.json->live.load(), 0);
    const int sends = rig.st.sends.load();
    auto      full  = issue(rig.client);
    assert_true(full.ready());
    assert_int_equal(full.status(), PUBNUB_ERR_QUEUE_FULL);
    assert_int_equal(code_of(std::move(full).await()), PUBNUB_ERR_QUEUE_FULL);
    /* The tree C refused to send is destroyed, not leaked. */
    assert_int_equal(rig.json->live.load(), 0);
    assert_int_equal(rig.st.sends.load(), sends);
    rig.st.set_hold(false);
    for (auto& f : held) {
        (void)std::move(f).await();
    }
    assert_int_equal(rig.json->live.load(), 0);
}

static void queue_full_destroys_the_trees(void** state)
{
    (void)state;
    const Json arr = custom_array();
    const Json obj = custom_object();
    expect_consumed_on_queue_full(
        [&](Client& c) { return c.set_uuid_metadata(uuid_opts(&obj, "n")); });
    expect_consumed_on_queue_full([&](Client& c) {
        return c.set_channel_metadata(channel_opts(&arr, "n"));
    });
    expect_consumed_on_queue_full([&](Client& c) {
        return c.set_memberships(memberships_opts(&arr, &obj, &arr));
    });
    expect_consumed_on_queue_full([&](Client& c) {
        return c.set_channel_members(members_opts(&obj, &arr, &obj));
    });
}

static void body_build_failure_destroys_the_trees(void** state)
{
    (void)state;
    const Json arr =
        custom_array(); /* converts with value_create + array_append only */
    {
        /* The provider refuses object_set: the C body builder fails on "name" first. */
        OwnedRig rig;
        rig.json->fail_object_set = true;
        assert_false(
            rig.client.set_uuid_metadata(uuid_opts(&arr, "n")).await().ok());
        assert_int_equal(rig.json->live.load(), 0);
        assert_false(
            rig.client.set_channel_metadata(channel_opts(&arr, "n")).await().ok());
        assert_int_equal(rig.json->live.load(), 0);
        /* No other field: the refused object_set is the one that attaches the tree itself. */
        assert_false(
            rig.client.set_uuid_metadata(uuid_opts(&arr, nullptr)).await().ok());
        assert_int_equal(rig.json->live.load(), 0);
        assert_false(
            rig.client.set_channel_metadata(channel_opts(&arr, nullptr)).await().ok());
        assert_int_equal(rig.json->live.load(), 0);
        /* Every entry of a set list is consumed, also those the builder never reached. */
        assert_false(
            rig.client.set_memberships(memberships_opts(&arr, &arr, &arr))
                .await()
                .ok());
        assert_int_equal(rig.json->live.load(), 0);
        assert_false(
            rig.client.set_channel_members(members_opts(&arr, &arr, &arr))
                .await()
                .ok());
        assert_int_equal(rig.json->live.load(), 0);
        assert_int_equal(rig.st.sends.load(), 0);
    }
}

static void a_null_identifier_found_late_destroys_every_tree(void** state)
{
    (void)state;
    const Json arr = custom_array();
    const Json obj = custom_object();
    OwnedRig   rig;

    /* Entry 2 of 3 has no channel id: entry 1 was built and attached, entry 3 never reached. */
    SetMembershipsOptions m = memberships_opts(&arr, &obj, &arr);
    m.set[1].channel_id     = StringView();
    assert_int_equal(code_of(rig.client.set_memberships(m).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(rig.json->live.load(), 0);

    SetChannelMembersOptions u = members_opts(&arr, &obj, &arr);
    u.set[0].uuid_id           = StringView();
    assert_int_equal(code_of(rig.client.set_channel_members(u).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(rig.json->live.load(), 0);

    /* A null identifier among the removals: the set trees were attached to the body before. */
    SetMembershipsOptions r = memberships_opts(&arr, &obj, &arr);
    r.remove.push_back(StringView());
    assert_int_equal(code_of(rig.client.set_memberships(r).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(rig.json->live.load(), 0);
    SetChannelMembersOptions ru = members_opts(&arr, &obj, &arr);
    ru.remove.push_back(StringView());
    assert_int_equal(code_of(rig.client.set_channel_members(ru).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(rig.json->live.load(), 0);
    assert_int_equal(rig.st.sends.load(), 0);
}

/* ---- failures before the C call ---- */

static void conversion_failure_destroys_the_partial_trees(void** state)
{
    (void)state;
    const Json arr = custom_array();
    const Json obj = custom_object(); /* converting an object needs object_set */
    OwnedRig rig;
    rig.json->fail_object_set = true;

    assert_false(rig.client.set_uuid_metadata(uuid_opts(&obj, "n")).await().ok());
    assert_int_equal(rig.json->live.load(), 0);
    assert_false(
        rig.client.set_channel_metadata(channel_opts(&obj, "n")).await().ok());
    assert_int_equal(rig.json->live.load(), 0);
    /* Entries 1 and 2 convert (arrays), entry 3 does not: the first two are destroyed. */
    assert_false(
        rig.client.set_memberships(memberships_opts(&arr, &arr, &obj)).await().ok());
    assert_int_equal(rig.json->live.load(), 0);
    assert_false(
        rig.client.set_channel_members(members_opts(&arr, &arr, &obj)).await().ok());
    assert_int_equal(rig.json->live.load(), 0);
    assert_int_equal(rig.st.sends.load(), 0);
}

static void both_custom_forms_convert_nothing(void** state)
{
    (void)state;
    const Json             arr = custom_array();
    OwnedRig               rig;
    SetUuidMetadataOptions u    = uuid_opts(&arr, "n");
    u.custom                    = "[]";
    SetChannelMetadataOptions c = channel_opts(&arr, "n");
    c.custom                    = "[]";
    SetMembershipsOptions m     = memberships_opts(&arr, &arr, &arr);
    m.set[2].custom             = "[]";
    SetChannelMembersOptions mm = members_opts(&arr, &arr, &arr);
    mm.set[1].custom            = "[]";
    assert_int_equal(code_of(rig.client.set_uuid_metadata(u).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(code_of(rig.client.set_channel_metadata(c).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(code_of(rig.client.set_memberships(m).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(code_of(rig.client.set_channel_members(mm).await()),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    /* The wrapper rejected before any conversion: the provider never created a node. */
    assert_int_equal(rig.json->creates.load(), 0);
    assert_int_equal(rig.json->live.load(), 0);
    assert_int_equal(rig.st.sends.load(), 0);
}

static void a_moved_from_client_converts_nothing(void** state)
{
    (void)state;
    const Json arr = custom_array();
    OwnedRig   rig;
    Client     moved(std::move(rig.client));
    assert_int_equal(
        code_of(rig.client.set_uuid_metadata(uuid_opts(&arr, "n")).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(rig.client.set_memberships(memberships_opts(&arr, &arr, &arr)).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(rig.json->creates.load(), 0);
}

/* ---- allocation failures ---- */

#if PN_CPP_HAS_EXCEPTIONS
/*
 * Runs @p issue with the Nth allocation of this thread failing, for N = 0, 1,
 * 2, ... until a call completes without a throw. A call that throws must have
 * sent nothing and leaked nothing; a call that returns (also with an error code
 * from an allocation failure the provider hit while C built the body) must
 * leave no live node behind either.
 */
template <class Issue> static int sweep_allocation_failures(Issue issue)
{
    OwnedRig rig;
    int      threw      = 0;
    int      completed  = 0;
    long     iterations = 0;
    for (long n = 0; n < 4000; ++n) {
        ++iterations;
        const int sends  = rig.st.sends.load();
        bool      thrown = false;
        bool      armed  = false;
        g_fail_after     = n;
        try {
            auto f = issue(rig.client);
            /* Still armed here: the call made fewer than n allocations. */
            armed        = g_fail_after >= 0;
            g_fail_after = -1;
            (void)std::move(f).await();
            ++completed;
        } catch (const std::bad_alloc&) {
            thrown = true;
        }
        g_fail_after = -1;
        if (thrown) {
            ++threw;
            /* A throw happens before the C call: nothing was sent. */
            if (rig.st.sends.load() != sends) {
                print_error("sent after a throw at allocation %ld\n", n);
            }
            assert_int_equal(rig.st.sends.load(), sends);
        }
        if (rig.json->live.load() != 0) {
            print_error("live=%d thrown=%d at allocation %ld\n",
                        rig.json->live.load(),
                        thrown ? 1 : 0,
                        n);
        }
        assert_int_equal(rig.json->live.load(), 0);
        if (!thrown && armed) {
            /* The countdown was not reached: every allocation of the call has been covered. */
            break;
        }
    }
    /* Several allocations were failed in turn (provider ones come back as error codes). */
    assert_true(iterations > 5);
    assert_true(completed > 0);
    assert_int_equal(rig.json->live.load(), 0);
    return threw;
}
#endif

static void allocation_failures_leak_and_double_free_nothing(void** state)
{
    (void)state;
#if PN_CPP_HAS_EXCEPTIONS
    const Json arr = custom_array();
    const Json obj = custom_object();
    sweep_allocation_failures(
        [&](Client& c) { return c.set_uuid_metadata(uuid_opts(&obj, "n")); });
    sweep_allocation_failures([&](Client& c) {
        return c.set_channel_metadata(channel_opts(&arr, "n"));
    });
    /* The list calls allocate vectors in the wrapper, so some failures surface as throws. */
    assert_true(sweep_allocation_failures([&](Client& c) {
                    return c.set_memberships(memberships_opts(&arr, &obj, &arr));
                })
                > 0);
    assert_true(sweep_allocation_failures([&](Client& c) {
                    return c.set_channel_members(members_opts(&obj, &arr, &obj));
                })
                > 0);
#else
    skip();
#endif
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(success_hands_every_tree_to_the_sdk_exactly_once),
        cmocka_unit_test(queue_full_destroys_the_trees),
        cmocka_unit_test(body_build_failure_destroys_the_trees),
        cmocka_unit_test(a_null_identifier_found_late_destroys_every_tree),
        cmocka_unit_test(conversion_failure_destroys_the_partial_trees),
        cmocka_unit_test(both_custom_forms_convert_nothing),
        cmocka_unit_test(a_moved_from_client_converts_nothing),
        cmocka_unit_test(allocation_failures_leak_and_double_free_nothing),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
