/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Installed-package consumer: includes only the installed umbrella header, links pubnub::cpp and
 * runs offline checks. It needs no network: requests it issues fail locally on invalid arguments.
 * Exit status 0 means every check passed.
 */

#include <pubnub/cpp/pubnub.hpp>

#include <cstdio>
#include <string>
#include <utility>

#ifndef PN_CONSUMER_EXPECT_THROWS
#define PN_CONSUMER_EXPECT_THROWS 0
#endif
static_assert(PN_CPP_THROWS == PN_CONSUMER_EXPECT_THROWS,
              "installed wrapper exception mode differs from the expected one");

namespace {

int g_failures = 0;

void check(bool condition, const char* what)
{
    if (!condition) {
        // A failed diagnostic write cannot be reported anywhere else; the failure counter still fails.
        (void)std::fprintf(stderr, "consumer check failed: %s\n", what);
        ++g_failures;
    }
}

/** 1 when the member function pointer @p member is non-null (its address needs the symbol). */
template <class Member> int declared(Member member)
{
    return member != nullptr ? 1 : 0;
}

} // namespace

int main()
{
#ifdef PN_CONSUMER_EXPECT_STANDARD
    check(__cplusplus == PN_CONSUMER_EXPECT_STANDARD,
          "language standard was applied");
#endif

    // Json value type.
    pubnub::Json doc = pubnub::Json::object();
    check(doc.set("answer", pubnub::Json(42)).ok(), "Json::set");
    check(doc.set("name", pubnub::Json("pubnub")).ok(), "Json::set string");
    check(doc.is_object() && doc.size() == 2, "Json object holds two members");

    // Result value type.
    pubnub::Result<std::string> text = std::string("value");
    check(text.ok() && text.value() == "value", "Result holds a value");
    pubnub::Result<std::string> failed = pubnub::Error(PUBNUB_ERR_INVALID_ARGUMENT);
    check(!failed.ok() && failed.error().code() == PUBNUB_ERR_INVALID_ARGUMENT,
          "Result holds an error");
#if PN_CPP_THROWS
    {
        bool caught = false;
        try {
            (void)failed.value();
        } catch (const pubnub::Error&) {
            caught = true;
        }
        check(caught, "value() on a failed Result throws pubnub::Error");
    }
#endif

    // An empty future reports a caller error without touching the C layer.
    pubnub::Future<int> empty;
    check(!empty.valid(), "default Future is empty");
    check(!std::move(empty).await().ok(), "awaiting an empty Future fails");

    // A client over the default providers; creating it issues no request.
    pubnub::Config config;
    config.subscribe_key = "sub-key";
    config.publish_key   = "pub-key";
    config.user_id       = "consumer-user";
    config.log_level     = PUBNUB_LOG_LEVEL_NONE;
    pubnub::Result<pubnub::Client> created =
        pubnub::Client::create(std::move(config));
    check(created.ok(), "Client::create");
    if (!created.ok()) {
        return 1;
    }
    pubnub::Client client = created.take();

#if PUBNUB_ENABLE_PUBLISH
    {
        // An empty channel is refused before any request is made.
        pubnub::PublishOptions options;
        options.message = "\"hello\"";
        pubnub::Result<pubnub::PublishResult> res =
            client.publish(options).await();
        check(!res.ok() && res.error().code() == PUBNUB_ERR_INVALID_ARGUMENT,
              "publish without a channel is refused");
    }
#endif
#if PUBNUB_ENABLE_SIGNAL
    {
        pubnub::SignalOptions options;
        pubnub::Result<pubnub::SignalResult> res = client.signal(options).await();
        check(!res.ok() && res.error().code() == PUBNUB_ERR_INVALID_ARGUMENT,
              "signal without a channel is refused");
    }
#endif

    // Feature entry points resolve and link in the installed layout. Taking the address of
    // each keeps the check offline while still compiling its declaration and definition.
    int present = 0;
    int enabled = 0;
#if PUBNUB_ENABLE_TIME
    ++enabled;
    present += declared(&pubnub::Client::time);
#endif
#if PUBNUB_ENABLE_PRESENCE
    ++enabled;
    present += declared(&pubnub::Client::here_now);
#endif
#if PUBNUB_ENABLE_HISTORY
    ++enabled;
    present += declared(&pubnub::Client::fetch_messages);
#endif
#if PUBNUB_ENABLE_PAM
    ++enabled;
    present += declared(&pubnub::Client::grant_token);
#endif
#if PUBNUB_ENABLE_FILES
    ++enabled;
    present += declared(&pubnub::Client::list_files);
#endif
#if PUBNUB_ENABLE_APP_CONTEXT
    ++enabled;
    present += declared(&pubnub::Client::get_uuid_metadata);
#endif
    check(present == enabled, "every enabled feature entry point is declared");

    return g_failures == 0 ? 0 : 1;
}
