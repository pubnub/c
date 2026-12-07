/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/* Entity unit tests: creation per kind, failures, exactly-once destroy and moved-from state. */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <string>
#include <thread>
#include <utility>

#include <cmocka.h>

#include "cpp/subscribe/subscribe_fixture.hpp"

using pubnub::Client;
using pubnub::Entity;
using pubnub::Result;
using pubnub::StringView;

static void entity_kinds_name_and_type(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();

    Result<Entity> ch = client.channel("chat");
    Result<Entity> gr = client.channel_group("group-1");
    Result<Entity> cm = client.channel_metadata_entity("meta-ch");
    Result<Entity> um = client.user_metadata_entity("meta-user");
    assert_true(ch.ok());
    assert_true(gr.ok());
    assert_true(cm.ok());
    assert_true(um.ok());

    assert_string_equal(ch.value().name().to_string().c_str(), "chat");
    assert_int_equal(ch.value().type(), PUBNUB_SUBSCRIBE_CHANNEL);
    assert_string_equal(gr.value().name().to_string().c_str(), "group-1");
    assert_int_equal(gr.value().type(), PUBNUB_SUBSCRIBE_CHANNEL_GROUP);
    assert_string_equal(cm.value().name().to_string().c_str(), "meta-ch");
    assert_int_equal(cm.value().type(), PUBNUB_SUBSCRIBE_CHANNEL_METADATA);
    assert_string_equal(um.value().name().to_string().c_str(), "meta-user");
    assert_int_equal(um.value().type(), PUBNUB_SUBSCRIBE_USER_METADATA);

    /* The wrapper handle is the C handle: C reads the same entry. */
    assert_string_equal(pubnub_entity_name(ch.value().native_handle()), "chat");
    assert_true(ch.value().valid());
}

static void entity_rejects_empty_and_null_names(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();

    Result<Entity> empty = client.channel(StringView("", 0));
    assert_false(empty.ok());
    assert_int_equal(empty.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);

    Result<Entity> null_view = client.channel_group(StringView());
    assert_false(null_view.ok());
    assert_int_equal(null_view.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
}

static void entity_from_moved_from_client_fails(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Client     other(std::move(client));

    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
    Result<Entity> e = client.channel("chat");
    assert_false(e.ok());
    assert_int_equal(e.error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_true(other.channel("chat").ok());
}

static void entity_destroyed_exactly_once(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();

    /* Two handles on one registry entry: the entry lives while either handle does. */
    Entity keeper = client.channel("shared").take();
    {
        Entity first = client.channel("shared").take();
        Entity moved(std::move(first));
        Entity assigned = client.channel("other").take();
        assigned = std::move(moved); /* destroys "other", takes "shared" */
        /* Moved-from: no name, default type, and destroying it is a no-op. */
        // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
        assert_false(first.valid());
        assert_true(first.name().is_null());
        assert_null(first.native_handle());
        assert_int_equal(first.type(), PUBNUB_SUBSCRIBE_CHANNEL);
        assert_false(moved.valid());
        // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
        assert_string_equal(assigned.name().to_string().c_str(), "shared");
    }
    /* A second destroy of the moved handle would have dropped the keeper's reference and
     * released the entry; C still resolves the name through the keeper. */
    assert_non_null(pubnub_entity_name(keeper.native_handle()));
    assert_string_equal(keeper.name().to_string().c_str(), "shared");
}

static void entity_self_move_is_safe(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Entity     e      = client.channel("chat").take();
    Entity&    alias  = e;
    e                 = std::move(alias);
    assert_true(e.valid());
    assert_string_equal(e.name().to_string().c_str(), "chat");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(entity_kinds_name_and_type),
        cmocka_unit_test(entity_rejects_empty_and_null_names),
        cmocka_unit_test(entity_from_moved_from_client_fails),
        cmocka_unit_test(entity_destroyed_exactly_once),
        cmocka_unit_test(entity_self_move_is_safe),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
