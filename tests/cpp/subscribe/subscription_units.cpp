/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Subscription and SubscriptionSet unit tests: the create factory and its failures, subscribe /
 * unsubscribe, set membership, exactly-once destroy, moved-from state and the non-owning
 * SubscriptionRef / SubscriptionSetRef values returned by the listing functions.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/subscribe/subscribe_fixture.hpp"

using pubnub::Client;
using pubnub::Entity;
using pubnub::Result;
using pubnub::StringView;
using pubnub::Subscription;
using pubnub::SubscriptionOptions;
using pubnub::SubscriptionRef;
using pubnub::SubscriptionSet;
using pubnub::SubscriptionSetRef;

static_assert(std::is_trivially_copyable<SubscriptionRef>::value,
              "SubscriptionRef is a plain value");
static_assert(std::is_trivially_destructible<SubscriptionRef>::value,
              "SubscriptionRef has no destructor action");
static_assert(std::is_trivially_copyable<SubscriptionSetRef>::value,
              "SubscriptionSetRef is a plain value");
static_assert(std::is_trivially_destructible<SubscriptionSetRef>::value,
              "SubscriptionSetRef has no destructor action");
static_assert(!std::is_copy_constructible<Subscription>::value, "move-only");
static_assert(!std::is_copy_constructible<SubscriptionSet>::value, "move-only");
static_assert(!std::is_copy_constructible<Entity>::value, "move-only");

/** Active subscriptions as C sees them (pubnub_subscriptions). */
static std::size_t c_active_count(Client& client)
{
    std::size_t           count = 0;
    pubnub_subscription_t out[PUBNUB_CFG_MAX_SUBSCRIPTIONS];
    assert_int_equal(
        pubnub_subscriptions(
            client.native_handle(), out, PUBNUB_CFG_MAX_SUBSCRIPTIONS, &count),
        PUBNUB_OK);
    return count;
}

static bool lists(const std::vector<SubscriptionRef>& refs, const Subscription& sub)
{
    for (const SubscriptionRef& r : refs) {
        if (r == sub.ref()) {
            return true;
        }
    }
    return false;
}

static void subscription_create_subscribe_unsubscribe(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Entity     chat   = client.channel("chat").take();

    SubscriptionOptions opts;
    opts.with_presence           = true;
    Result<Subscription> created = Subscription::create(chat, opts);
    assert_true(created.ok());
    Subscription sub = created.take();
    assert_true(sub.valid());
    assert_non_null(sub.native_handle());

    assert_true(sub.subscribe().ok());
    Result<std::vector<SubscriptionRef>> active = client.subscriptions();
    assert_true(active.ok());
    assert_int_equal(active.value().size(), 1);
    assert_true(lists(active.value(), sub));
    assert_int_equal(c_active_count(client), 1);

    assert_true(sub.unsubscribe().ok());
    assert_int_equal(client.subscriptions().value().size(), 0);
}

static void subscription_create_failures(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();

    /* Moved-from entity: the wrapper refuses it before C. */
    Entity               chat = client.channel("chat").take();
    Entity               taken(std::move(chat));
    Result<Subscription> invalid =
        Subscription::create(chat); // NOLINT(bugprone-use-after-move)
    assert_false(invalid.ok());
    assert_int_equal(invalid.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);

    /* Table full: PUBNUB_CFG_MAX_SUBSCRIPTIONS live handles, then the next create fails. */
    std::vector<Subscription> subs;
    for (int i = 0; i < PUBNUB_CFG_MAX_SUBSCRIPTIONS; ++i) {
        Result<Subscription> s = Subscription::create(taken);
        assert_true(s.ok());
        subs.push_back(s.take());
    }
    Result<Subscription> full = Subscription::create(taken);
    assert_false(full.ok());
    assert_int_equal(full.error().code(), PUBNUB_ERR_LIMIT_REACHED);

    /* Freeing one handle makes room again. */
    subs.pop_back();
    assert_true(Subscription::create(taken).ok());
}

static void subscription_keeps_entity_alive(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();

    Subscription first;
    Subscription second;
    {
        Entity chat = client.channel("chat").take();
        first       = Subscription::create(chat).take();
        second      = Subscription::create(chat).take();
    } /* entity destroyed: each subscription holds its own entry reference */
    first = Subscription();
    assert_true(second.subscribe().ok());
    assert_int_equal(c_active_count(client), 1);
    assert_true(lists(client.subscriptions().value(), second));
}

static void subscription_destroyed_exactly_once(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Entity     chat   = client.channel("chat").take();

    Subscription original = Subscription::create(chat).take();
    assert_true(original.subscribe().ok());
    {
        Subscription moved(std::move(original));
        /* Moved-from: every operation fails and destroying it releases nothing. */
        // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
        assert_false(original.valid());
        assert_null(original.native_handle());
        assert_int_equal(original.subscribe().error().code(),
                         PUBNUB_ERR_NOT_INITIALIZED);
        assert_int_equal(original.unsubscribe().error().code(),
                         PUBNUB_ERR_NOT_INITIALIZED);
        original =
            Subscription(); /* move-assign an empty value: still nothing released */
        assert_int_equal(c_active_count(client), 1);

        Subscription& alias = moved;
        moved               = std::move(alias); /* self-move keeps the handle */
        assert_true(moved.valid());
        assert_int_equal(c_active_count(client), 1);
    } /* the one real destroy unsubscribes and frees the handle */
    assert_int_equal(c_active_count(client), 0);
}

static void subscription_set_membership_and_activation(void** state)
{
    (void)state;
    SubFixture fx;
    Client     client = fx.make();
    Entity     chat   = client.channel("chat").take();
    Entity     news   = client.channel("news").take();

    Subscription a = Subscription::create(chat).take();
    Subscription b = Subscription::create(news).take();

    Result<SubscriptionSet> created = client.subscription_set();
    assert_true(created.ok());
    SubscriptionSet set = created.take();
    assert_true(set.add(a).ok());
    assert_true(set.add(b).ok());

    Result<std::vector<SubscriptionRef>> members = set.subscriptions();
    assert_true(members.ok());
    assert_int_equal(members.value().size(), 2);
    assert_true(lists(members.value(), a));
    assert_true(lists(members.value(), b));

    assert_true(set.subscribe().ok());
    Result<std::vector<SubscriptionSetRef>> sets = client.subscription_sets();
    assert_true(sets.ok());
    assert_int_equal(sets.value().size(), 1);
    assert_true(sets.value()[0] == set.ref());

    assert_true(set.remove(b).ok());
    assert_int_equal(set.subscriptions().value().size(), 1);
    assert_false(set.remove(b).ok()); /* not a member any more (C rejects) */

    /* Set-into-set merge and removal. */
    SubscriptionSet other = client.subscription_set().take();
    assert_true(other.add(b).ok());
    assert_true(set.add(other).ok());
    assert_int_equal(set.subscriptions().value().size(), 2);
    assert_true(set.remove(other).ok());
    assert_int_equal(set.subscriptions().value().size(), 1);

    assert_true(set.unsubscribe().ok());
}

static void subscription_set_moved_from_returns_errors(void** state)
{
    (void)state;
    SubFixture      fx;
    Client          client = fx.make();
    Entity          chat   = client.channel("chat").take();
    Subscription    a      = Subscription::create(chat).take();
    SubscriptionSet set    = client.subscription_set().take();
    SubscriptionSet moved(std::move(set));

    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
    assert_false(set.valid());
    assert_int_equal(set.add(a).error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(set.remove(a).error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(set.subscribe().error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(set.unsubscribe().error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(set.subscriptions().error().code(), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(moved.add(set).error().code(), PUBNUB_ERR_INVALID_ARGUMENT);

    SubscriptionSet& alias = moved;
    moved                  = std::move(alias);
    assert_true(moved.valid());
    assert_true(moved.add(a).ok());

    /* A moved-from subscription cannot join a set. */
    Subscription taken(std::move(a));
    assert_int_equal(moved.add(a).error().code(), // NOLINT(bugprone-use-after-move)
                     PUBNUB_ERR_INVALID_ARGUMENT);

    /* A moved-from Client (its own instance: children above must not outlive theirs). */
    Client other = fx.make();
    Client gone(std::move(other));
    assert_int_equal(other.subscription_set().error().code(), // NOLINT
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(other.subscriptions().error().code(),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(other.subscription_sets().error().code(),
                     PUBNUB_ERR_NOT_INITIALIZED);
}

static void refs_are_stack_values(void** state)
{
    (void)state;
    SubFixture   fx;
    Client       client = fx.make();
    Entity       chat   = client.channel("chat").take();
    Subscription sub    = Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());

    /* Copy the borrowed handle out of the listing into stack values. */
    SubscriptionRef ref = client.subscriptions().value().at(0);
    SubscriptionRef copy(ref);
    SubscriptionRef assigned;
    assert_false(assigned.valid());
    assigned = copy;
    assert_true(assigned == sub.ref());
    assert_true(assigned.native_handle() == sub.native_handle());

    /* A ref acts on the owner's handle. */
    assert_true(assigned.unsubscribe().ok());
    assert_int_equal(c_active_count(client), 0);
    assert_true(ref.subscribe().ok());
    assert_int_equal(c_active_count(client), 1);

    /* An empty ref fails instead of reaching C with a NULL handle. */
    SubscriptionRef empty;
    assert_int_equal(empty.subscribe().error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(empty.unsubscribe().error().code(),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_true(empty != ref);

    SubscriptionSet set = client.subscription_set().take();
    assert_true(set.add(sub).ok());
    SubscriptionSetRef set_ref = set.ref();
    SubscriptionSetRef set_copy;
    set_copy = set_ref;
    assert_true(set_copy.subscribe().ok());
    assert_int_equal(client.subscription_sets().value().size(), 1);
    assert_true(client.subscription_sets().value()[0] == set_copy);
    Result<std::vector<SubscriptionRef>> members = set_copy.subscriptions();
    assert_true(members.ok());
    assert_int_equal(members.value().size(), 1);
    assert_true(members.value()[0] == sub.ref());
    assert_true(set_copy.unsubscribe().ok());

    SubscriptionSetRef empty_set;
    assert_int_equal(empty_set.subscribe().error().code(),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(empty_set.subscriptions().error().code(),
                     PUBNUB_ERR_INVALID_ARGUMENT);

    /* Refs are only views: dropping every copy leaves the owners intact. */
    assert_true(sub.valid());
    assert_true(set.valid());
}

static void client_subscribe_controls(void** state)
{
    (void)state;
    SubFixture   fx;
    Client       client = fx.make();
    Entity       chat   = client.channel("chat").take();
    Subscription sub    = Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());
    assert_true(client.subscribe_disconnect().ok());
    assert_true(client.subscribe_restore("17000000000000000").ok());
    assert_true(client.subscribe_reconnect().ok());
    /* Queues the engine event; handles are unsubscribed asynchronously by the SDK thread. */
    assert_true(client.subscribe_unsubscribe_all().ok());

    Client other = fx.make();
    Client gone(std::move(other));
    assert_int_equal(other.subscribe_disconnect().error().code(), // NOLINT
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(other.subscribe_reconnect().error().code(),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(other.subscribe_restore(StringView()).error().code(),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(other.subscribe_unsubscribe_all().error().code(),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(other.subscribe_state(), PUBNUB_SUBSCRIBE_IDLE);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(subscription_create_subscribe_unsubscribe),
        cmocka_unit_test(subscription_create_failures),
        cmocka_unit_test(subscription_keeps_entity_alive),
        cmocka_unit_test(subscription_destroyed_exactly_once),
        cmocka_unit_test(subscription_set_membership_and_activation),
        cmocka_unit_test(subscription_set_moved_from_returns_errors),
        cmocka_unit_test(refs_are_stack_values),
        cmocka_unit_test(client_subscribe_controls),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
