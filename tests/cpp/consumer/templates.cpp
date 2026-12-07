/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Instantiates every public template of the installed wrapper headers at the language level the
 * consumer project selects (11, 14 or 17): Result<T> and Result<void>, Future<T> with its
 * then() member template, and the constrained Json constructors. The wrapper's detail templates
 * (callback store, provider adapters, list helpers) are reached through then() and the feature
 * result types. A compile and link failure is the failure; the run checks a few values.
 */

#include <pubnub/cpp/pubnub.hpp>

#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

// Explicit instantiation: every non-template member compiles for these argument types.
template class pubnub::Result<int>;
template class pubnub::Result<std::string>;
template class pubnub::Result<std::vector<int>>;
template class pubnub::Future<int>;
template class pubnub::Future<std::string>;

namespace {

int g_failures = 0;

void check(bool condition, const char* what)
{
    if (!condition) {
        std::fprintf(stderr, "template check failed: %s\n", what);
        ++g_failures;
    }
}

template <class T> void exercise_result(const T& sample)
{
    pubnub::Result<T> value(sample);
    pubnub::Result<T> copy(value);
    pubnub::Result<T> moved(std::move(copy));
    check(value.ok() && moved.ok(), "Result<T> copy and move keep the value");
    pubnub::Result<T> assigned = pubnub::Error(PUBNUB_ERR_INTERNAL);
    assigned                   = value;
    check(assigned.ok(), "Result<T> assignment replaces an error");
}

template <class T> void exercise_future()
{
    pubnub::Future<T> empty;
    // then() on an empty future is refused without calling the callable.
    bool                 called = false;
    pubnub::Result<void> handed =
        std::move(empty).then([&called](pubnub::Result<T>) { called = true; });
    check(!handed.ok() && !called, "then() on an empty Future is refused");
    pubnub::Future<T> another;
    check(!std::move(another).await().ok(), "await() on an empty Future fails");
}

template <class I> void json_int()
{
    pubnub::Json value(static_cast<I>(7));
    check(value.is_int(), "integer Json constructor");
}

} // namespace

int main()
{
#ifdef PN_CONSUMER_EXPECT_STANDARD
    check(__cplusplus == PN_CONSUMER_EXPECT_STANDARD,
          "language standard was applied");
#endif

    exercise_result<int>(3);
    exercise_result<std::string>("text");
    exercise_result<std::vector<int>>(std::vector<int>(2, 1));

    pubnub::Result<void> ok_void;
    pubnub::Result<void> err_void = pubnub::Error(PUBNUB_ERR_INTERNAL);
    check(ok_void.ok() && !err_void.ok(), "Result<void>");

    exercise_future<int>();
    exercise_future<std::string>();

    json_int<signed char>();
    json_int<short>();
    json_int<int>();
    json_int<long>();
    json_int<long long>();
    json_int<unsigned char>();
    json_int<unsigned short>();
    json_int<std::uint32_t>();
    pubnub::Json flag(true);
    pubnub::Json real(1.5);
    pubnub::Json real_f(1.5f);
    pubnub::Json text("x");
    pubnub::Json list = {1, 2, 3};
    pubnub::Json map  = {
        {"a", 1     },
        {"b", {1, 2}}
    };
    check(flag.is_bool() && real.is_double() && real_f.is_double()
              && text.is_string(),
          "Json scalar constructors");
    check(list.is_array() && map.is_object(), "Json initializer-list constructors");

    // Feature result types hold the shared templates (items, pages); default values compile.
#if PUBNUB_ENABLE_APP_CONTEXT
    pubnub::GetUuidMetadataResult    uuid_one;
    pubnub::GetAllUuidMetadataResult uuid_many;
    check(uuid_many.size() == 0, "app context list result is empty by default");
    static_cast<void>(uuid_one);
#endif

    return g_failures == 0 ? 0 : 1;
}
