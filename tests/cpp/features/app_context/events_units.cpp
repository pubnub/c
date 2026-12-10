/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * AppContextEvent::uuid_metadata / channel_metadata / membership: App Context
 * events delivered end to end through the mock transport and decoded into
 * owning values inside the callback, with literal values per field.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <condition_variable>
#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/subscribe/subscribe_fixture.hpp"

using pubnub::Client;
using pubnub::Entity;
using pubnub::Json;
using pubnub::Listener;
using pubnub::Subscription;

/* Everything the callback decoded, kept after the callback returned. */
struct Seen {
    pubnub::AppContextEventType  event;
    pubnub::AppContextObjectType object_type;
    pubnub::UuidMetadata         uuid;
    pubnub::ChannelMetadata      channel;
    pubnub::Membership           membership;
    pubnub_res_t                 uuid_code;
    pubnub_res_t                 channel_code;
    pubnub_res_t                 membership_code;
};

struct EventLog {
    std::mutex              mu;
    std::condition_variable cv;
    std::vector<Seen>       seen;

    bool wait_count(std::size_t n)
    {
        return wait_until(mu, cv, [this, n] { return seen.size() >= n; });
    }
};

static std::string event_payload(const char*        event,
                                 const char*        type,
                                 const std::string& data)
{
    return std::string(
               "{\"source\":\"objects\",\"version\":\"2.0\",\"event\":\"")
         + event + "\",\"type\":\"" + type + "\",\"data\":" + data + "}";
}

static void typed_decoders_copy_every_field(void** state)
{
    (void)state;
    SubFixture                fx;
    Client                    client = fx.make();
    EventLog                  log;
    pubnub::ListenerCallbacks cb;
    cb.on_app_context = [&log](const pubnub::AppContextEvent& e) {
        Seen s;
        s.event                                   = e.event;
        s.object_type                             = e.object_type;
        pubnub::Result<pubnub::UuidMetadata>    u = e.uuid_metadata();
        pubnub::Result<pubnub::ChannelMetadata> c = e.channel_metadata();
        pubnub::Result<pubnub::Membership>      m = e.membership();
        s.uuid_code       = u.ok() ? PUBNUB_OK : u.error().code();
        s.channel_code    = c.ok() ? PUBNUB_OK : c.error().code();
        s.membership_code = m.ok() ? PUBNUB_OK : m.error().code();
        if (u.ok()) {
            s.uuid = u.take();
        }
        if (c.ok()) {
            s.channel = c.take();
        }
        if (m.ok()) {
            s.membership = m.take();
        }
        std::lock_guard<std::mutex> lock(log.mu);
        log.seen.push_back(std::move(s));
        log.cv.notify_all();
    };
    Listener     listener = client.add_listener(cb).take();
    Entity       chat     = client.channel("chat").take();
    Subscription sub      = Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());

    const std::string uuid =
        "{\"id\":\"u-1\",\"name\":\"N1\",\"externalId\":\"X1\","
        "\"profileUrl\":\"http://p/1\",\"email\":\"e@1\",\"type\":\"T1\","
        "\"status\":\"S1\",\"custom\":{\"a\":1},"
        "\"updated\":\"2024-01-01T00:00:00Z\",\"eTag\":\"E1\"}";
    const std::string channel =
        "{\"id\":\"c-2\",\"name\":\"N2\",\"description\":\"D2\","
        "\"type\":\"T2\",\"status\":\"S2\",\"custom\":{\"b\":[2]},"
        "\"updated\":\"2025-02-02T00:00:00Z\",\"eTag\":\"E2\"}";
    const std::string membership = "{\"channel\":{\"id\":\"c-3\",\"name\":"
                                   "\"N3\"},\"status\":\"S3\",\"type\":\"T3\","
                                   "\"custom\":{\"c\":true},\"updated\":\"2026-"
                                   "03-03T00:00:00Z\",\"eTag\":\"E3\"}";
    fx.push({sub_message("chat", event_payload("set", "uuid", uuid), 2),
             sub_message("chat", event_payload("delete", "channel", channel), 2),
             sub_message("chat", event_payload("set", "membership", membership), 2)});
    assert_true(log.wait_count(3));

    std::lock_guard<std::mutex> lock(log.mu);
    const Seen&                 u = log.seen[0];
    assert_int_equal(u.event, PUBNUB_APP_CONTEXT_SET);
    assert_int_equal(u.object_type, PUBNUB_APP_CONTEXT_OBJECT_UUID);
    assert_int_equal(u.uuid_code, PUBNUB_OK);
    assert_string_equal(u.uuid.id.c_str(), "u-1");
    assert_string_equal(u.uuid.name.c_str(), "N1");
    assert_string_equal(u.uuid.external_id.c_str(), "X1");
    assert_string_equal(u.uuid.profile_url.c_str(), "http://p/1");
    assert_string_equal(u.uuid.email.c_str(), "e@1");
    assert_string_equal(u.uuid.type.c_str(), "T1");
    assert_string_equal(u.uuid.status.c_str(), "S1");
    assert_string_equal(u.uuid.updated.c_str(), "2024-01-01T00:00:00Z");
    assert_string_equal(u.uuid.etag.c_str(), "E1");
    assert_true(u.uuid.custom
                == (Json{
                    {"a", 1}
    }));

    const Seen& c = log.seen[1];
    assert_int_equal(c.event, PUBNUB_APP_CONTEXT_REMOVED);
    assert_int_equal(c.object_type, PUBNUB_APP_CONTEXT_OBJECT_CHANNEL);
    assert_string_equal(c.channel.id.c_str(), "c-2");
    assert_string_equal(c.channel.name.c_str(), "N2");
    assert_string_equal(c.channel.description.c_str(), "D2");
    assert_string_equal(c.channel.type.c_str(), "T2");
    assert_string_equal(c.channel.status.c_str(), "S2");
    assert_string_equal(c.channel.updated.c_str(), "2025-02-02T00:00:00Z");
    assert_string_equal(c.channel.etag.c_str(), "E2");
    assert_true(c.channel.custom
                == (Json{
                    {"b", Json::array({2})}
    }));

    const Seen& m = log.seen[2];
    assert_int_equal(m.object_type, PUBNUB_APP_CONTEXT_OBJECT_MEMBERSHIP);
    assert_int_equal(m.membership_code, PUBNUB_OK);
    assert_string_equal(m.membership.channel.id.c_str(), "c-3");
    assert_string_equal(m.membership.channel.name.c_str(), "N3");
    assert_string_equal(m.membership.status.c_str(), "S3");
    assert_string_equal(m.membership.type.c_str(), "T3");
    assert_string_equal(m.membership.updated.c_str(), "2026-03-03T00:00:00Z");
    assert_string_equal(m.membership.etag.c_str(), "E3");
    assert_true(m.membership.custom
                == (Json{
                    {"c", true}
    }));
    /* The decoders do not check the object type: the wrong one reads what it finds. */
    assert_string_equal(c.uuid.id.c_str(), "c-2");
    assert_string_equal(m.channel.id.c_str(), "");
}

static void absent_data_decodes_to_empty_values(void** state)
{
    (void)state;
    SubFixture                fx;
    Client                    client = fx.make();
    EventLog                  log;
    pubnub::ListenerCallbacks cb;
    cb.on_app_context = [&log](const pubnub::AppContextEvent& e) {
        Seen s;
        s.event                                = e.event;
        s.object_type                          = e.object_type;
        pubnub::Result<pubnub::UuidMetadata> u = e.uuid_metadata();
        pubnub::Result<pubnub::Membership>   m = e.membership();
        s.uuid_code       = u.ok() ? PUBNUB_OK : u.error().code();
        s.membership_code = m.ok() ? PUBNUB_OK : m.error().code();
        s.channel_code    = PUBNUB_OK;
        if (u.ok()) {
            s.uuid = u.take();
        }
        if (m.ok()) {
            s.membership = m.take();
        }
        std::lock_guard<std::mutex> lock(log.mu);
        log.seen.push_back(std::move(s));
        log.cv.notify_all();
    };
    Listener     listener = client.add_listener(cb).take();
    Entity       chat     = client.channel("chat").take();
    Subscription sub      = Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());
    fx.push({sub_message("chat", event_payload("set", "uuid", "5"), 2),
             sub_message("chat",
                         event_payload("set", "uuid", "{\"id\":7,\"custom\":null}"),
                         2)});
    assert_true(log.wait_count(2));
    std::lock_guard<std::mutex> lock(log.mu);
    for (std::size_t i = 0; i < 2; ++i) {
        assert_int_equal(log.seen[i].uuid_code, PUBNUB_OK);
        assert_int_equal(log.seen[i].membership_code, PUBNUB_OK);
        assert_string_equal(log.seen[i].uuid.id.c_str(), "");
        assert_string_equal(log.seen[i].membership.channel.id.c_str(), "");
        assert_true(log.seen[i].uuid.custom.is_null());
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(typed_decoders_copy_every_field),
        cmocka_unit_test(absent_data_decodes_to_empty_values),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
