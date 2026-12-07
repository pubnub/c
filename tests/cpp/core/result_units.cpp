/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Result, Error and StringView unit tests. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <cstddef>
#include <cstdarg>
#include <csetjmp>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

#include <cmocka.h>

#include <pubnub/cpp/pubnub.hpp>

static void result_ok_holds_value(void** state)
{
    (void)state;
    pubnub::Result<int> r(42);
    assert_true(r.ok());
    assert_int_equal(r.value(), 42);
    assert_int_equal(r.error().code(), PUBNUB_OK);
    assert_int_equal(r.take(), 42);
}

static void result_error_holds_error(void** state)
{
    (void)state;
    pubnub::Result<int> r{pubnub::Error(PUBNUB_ERR_TIMEOUT)};
    assert_false(r.ok());
    assert_int_equal(r.error().code(), PUBNUB_ERR_TIMEOUT);
    assert_string_equal(r.error().message(), pubnub_res_str(PUBNUB_ERR_TIMEOUT));
}

static void result_copy_and_move(void** state)
{
    (void)state;
    pubnub::Result<std::string> a(std::string("hello"));
    pubnub::Result<std::string> b(a);
    assert_string_equal(b.value().c_str(), "hello");
    pubnub::Result<std::string> c(std::move(a));
    assert_string_equal(c.value().c_str(), "hello");

    pubnub::Result<std::string> failed{pubnub::Error(PUBNUB_ERR_SERVER)};
    c = failed;
    assert_false(c.ok());
    assert_int_equal(c.error().code(), PUBNUB_ERR_SERVER);
    c = b;
    assert_true(c.ok());
    assert_string_equal(c.value().c_str(), "hello");
}

static void result_move_only_value(void** state)
{
    (void)state;
    pubnub::Result<std::unique_ptr<int>> r(std::unique_ptr<int>(new int(7)));
    assert_true(r.ok());
    std::unique_ptr<int> p = r.take();
    assert_int_equal(*p, 7);
}

static void result_void(void** state)
{
    (void)state;
    pubnub::Result<void> ok;
    assert_true(ok.ok());
    ok.value();
    pubnub::Result<void> bad{pubnub::Error(PUBNUB_ERR_QUEUE_FULL)};
    assert_false(bad.ok());
    assert_int_equal(bad.error().code(), PUBNUB_ERR_QUEUE_FULL);
}

/* The effective policy is the option AND the compiler: the CMake test target states what it built. */
#ifdef PUBNUB_CPP_TEST_EXPECT_THROWS
static_assert(
    PN_CPP_THROWS == PUBNUB_CPP_TEST_EXPECT_THROWS,
    "PN_CPP_THROWS must equal PUBNUB_CPP_EXCEPTIONS && PN_CPP_HAS_EXCEPTIONS");
#endif

#if PN_CPP_THROWS
static void result_value_on_error_throws(void** state)
{
    (void)state;
    pubnub::Result<int> r{pubnub::Error(PUBNUB_ERR_CANCELLED)};
    bool                caught = false;
    try {
        (void)r.value();
    } catch (const pubnub::Error& e) {
        caught = true;
        assert_int_equal(e.code(), PUBNUB_ERR_CANCELLED);
    }
    assert_true(caught);

    pubnub::Result<void> v{pubnub::Error(PUBNUB_ERR_INVALID_ARGUMENT)};
    caught = false;
    try {
        v.value();
    } catch (const std::exception& e) {
        caught = true;
        assert_string_equal(e.what(), pubnub_res_str(PUBNUB_ERR_INVALID_ARGUMENT));
    }
    assert_true(caught);
}

#endif /* PN_CPP_THROWS */

#if PN_CPP_HAS_EXCEPTIONS
/* Counts constructions and destructions; its move constructor can be made to throw. */
struct Tracked {
    static int  g_alive;
    static bool g_throw_on_move;
    int         id;

    explicit Tracked(int i) : id(i)
    {
        ++g_alive;
    }

    Tracked(const Tracked& other) : id(other.id)
    {
        ++g_alive;
    }

    // The throwing move is the point of this type: it exercises the strong-guarantee paths.
    // NOLINTNEXTLINE(performance-noexcept-move-constructor)
    Tracked(Tracked&& other) : id(other.id)
    {
        if (g_throw_on_move) {
            throw std::runtime_error("move failed");
        }
        ++g_alive;
    }

    Tracked& operator=(const Tracked&) = delete;

    ~Tracked()
    {
        --g_alive;
    }
};

int  Tracked::g_alive         = 0;
bool Tracked::g_throw_on_move = false;

static void result_move_assign_with_throwing_move_keeps_counts_exact(void** state)
{
    (void)state;
    Tracked::g_alive         = 0;
    Tracked::g_throw_on_move = false;
    {
        pubnub::Result<Tracked> target{Tracked(1)};
        pubnub::Result<Tracked> source{Tracked(2)};
        assert_int_equal(Tracked::g_alive, 2);

        Tracked::g_throw_on_move = true;
        bool caught              = false;
        try {
            target = std::move(source);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        Tracked::g_throw_on_move = false;
#if PN_CPP_THROWS
        assert_true(caught);
#else
        /* Option OFF: the throw is contained and the target is an honest failure. */
        assert_false(caught);
        assert_false(target.ok());
        assert_int_equal(target.error().code(), PUBNUB_ERR_INTERNAL);
#endif
        /* Never fewer than the live objects: no destructor ran for an unbuilt Tracked. */
        assert_true(Tracked::g_alive >= 1);
    }
    assert_int_equal(Tracked::g_alive, 0);
}

static void result_copy_assign_with_throwing_copy_keeps_counts_exact(void** state)
{
    (void)state;
    Tracked::g_alive         = 0;
    Tracked::g_throw_on_move = false;
    {
        pubnub::Result<Tracked>       target{Tracked(1)};
        const pubnub::Result<Tracked> source{Tracked(2)};
        Tracked::g_throw_on_move =
            true; /* copy-assign builds a temporary, then moves it in */
        bool caught = false;
        try {
            target = source;
        } catch (const std::runtime_error&) {
            caught = true;
        }
        Tracked::g_throw_on_move = false;
#if PN_CPP_THROWS
        assert_true(caught);
#else
        assert_false(caught);
        assert_false(target.ok());
#endif
    }
    assert_int_equal(Tracked::g_alive, 0);
}
#endif

static void error_custom_message_and_service(void** state)
{
    (void)state;
    pubnub::Error custom(PUBNUB_ERR_SERVER, std::string("custom"));
    assert_string_equal(custom.message(), "custom");
    assert_int_equal(custom.http_status(), 0);

    pubnub::ServiceError service;
    service.status  = 403;
    service.message = "Forbidden";
    service.details.push_back({"bad field", "a.b"});
    service.channels.push_back("ch1");
    pubnub::Error err(PUBNUB_ERR_SERVER, service);
    assert_int_equal(err.code(), PUBNUB_ERR_SERVER);
    assert_int_equal(err.http_status(), 403);
    assert_string_equal(err.message(), "Forbidden");
    assert_int_equal(err.service_error().detail_count(), 1);
    assert_string_equal(err.service_error().detail_at(0).location.c_str(), "a.b");
    assert_string_equal(err.service_error().channel_at(0).c_str(), "ch1");
    assert_true(err.service_error().channel_at(5).empty());
}

static void string_view_basics(void** state)
{
    (void)state;
    pubnub::StringView null_view;
    assert_true(null_view.is_null());
    assert_int_equal(null_view.size(), 0);
    pubnub::StringView from_null(static_cast<const char*>(nullptr));
    assert_true(from_null.is_null());
    pubnub::StringView empty("");
    assert_false(empty.is_null());
    assert_true(empty.empty());

    std::string        owned = "channel";
    pubnub::StringView a(owned);
    pubnub::StringView b("channel");
    assert_int_equal(a.size(), 7);
    assert_true(a == b);
    assert_true(a != pubnub::StringView("chan"));
    assert_true(pubnub::StringView("chan") < a);
    assert_string_equal(a.to_string().c_str(), "channel");
    assert_true(pubnub::StringView("a\0b", 3).size() == 3);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(result_ok_holds_value),
        cmocka_unit_test(result_error_holds_error),
        cmocka_unit_test(result_copy_and_move),
        cmocka_unit_test(result_move_only_value),
        cmocka_unit_test(result_void),
#if PN_CPP_THROWS
        cmocka_unit_test(result_value_on_error_throws),
#endif
#if PN_CPP_HAS_EXCEPTIONS
        cmocka_unit_test(result_move_assign_with_throwing_move_keeps_counts_exact),
        cmocka_unit_test(result_copy_assign_with_throwing_copy_keeps_counts_exact),
#endif
        cmocka_unit_test(error_custom_message_and_service),
        cmocka_unit_test(string_view_basics),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
