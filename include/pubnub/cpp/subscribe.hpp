/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file subscribe.hpp
 * @brief Subscribe wrapper: @c Entity, @c Subscription, @c SubscriptionSet, the non-owning
 *        @c SubscriptionRef / @c SubscriptionSetRef and the subscribe @c Client entry points
 *        (@c PUBNUB_ENABLE_SUBSCRIBE).
 *
 * Ownership: @c Entity, @c Subscription and @c SubscriptionSet are move-only owners of one C
 * handle each and release it exactly once in their destructor. They are children of the
 * @c Client that created them and must be destroyed before it (the @c Client destructor frees
 * every C subscribe handle, so a later release would touch freed memory). They hold the raw
 * context, so moving the @c Client keeps them valid. Listeners added to a @c Subscription or
 * @c SubscriptionSet are its children in turn: destroy them first.
 *
 * C reference rules the types follow (src/features/subscribe/subscribe_api.c):
 *  - an entity and every subscription created from it hold separate references to one registry
 *    entry, so an @c Entity may be destroyed while its subscriptions live;
 *  - a set holds a reference on each member; destroying a @c Subscription that is still in a
 *    set invalidates its handle at once (C), even though the set keeps delivering the member's
 *    events, so remove it from the set or destroy the set when that matters;
 *  - destroying a subscribed @c Subscription that is in no set unsubscribes it first, and
 *    destroying a @c Subscription or @c SubscriptionSet detaches its listeners in C.
 *
 * Thread safety: as for the C handles (calls are serialized by the context lock); a wrapper
 * object itself is not synchronized. All operations are safe to call from a listener callback.
 */

#ifndef PUBNUB_CPP_SUBSCRIBE_HPP
#define PUBNUB_CPP_SUBSCRIBE_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_SUBSCRIBE

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/subscribe.h"
#include "pubnub/features/subscribe_types.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/listener.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/** Entity kind (@c PUBNUB_SUBSCRIBE_CHANNEL, @c _CHANNEL_GROUP, @c _CHANNEL_METADATA, ...). */
using EntityType = pubnub_subscribe_entity_type_t;

namespace detail {

/** What a subscribe child keeps of its @c Client: the raw context and the listener registry. */
struct ClientLink {
    ClientLink() noexcept : ctx(nullptr), listeners(nullptr) {}

    ClientLink(pubnub_context_t* c, ListenerRegistry* l) noexcept
        : ctx(c), listeners(l)
    {
    }

    pubnub_context_t* ctx;
    ListenerRegistry* listeners;
};

inline Result<void> subscribe_check(pubnub_res_t rc)
{
    if (rc == PUBNUB_OK) {
        return Result<void>();
    }
    return Error(rc);
}

inline Error subscribe_empty_error(const char* what)
{
    return detail::guard_alloc<Error>([what]() -> Error {
        return Error(PUBNUB_ERR_NOT_INITIALIZED,
                     std::string(what) + " holds no handle (moved from)");
    });
}

/**
 * @brief Calls a C listing function until the result fits (it may grow between calls).
 *
 * @param list  Fills up to @c max handles and reports the total in @c *count.
 * @param guess First capacity, the C table size, so one call normally suffices.
 */
template <class Handle, class List>
Result<std::vector<Handle>> list_handles(List list, std::size_t guess)
{
    return guard_alloc<Result<std::vector<Handle>>>(
        [&]() -> Result<std::vector<Handle>> {
            std::vector<Handle> out(guess != 0 ? guess : 1);
            for (int attempt = 0; attempt < 4; ++attempt) {
                std::size_t        count = 0;
                const pubnub_res_t rc    = list(out.data(), out.size(), &count);
                if (rc == PUBNUB_OK) {
                    out.resize(count < out.size() ? count : out.size());
                    return Result<std::vector<Handle>>(std::move(out));
                }
                if (rc != PUBNUB_ERR_BUFFER_TOO_SMALL) {
                    return Error(rc);
                }
                out.resize(count > out.size() ? count : out.size() * 2);
            }
            return Error(PUBNUB_ERR_BUFFER_TOO_SMALL);
        });
}

} // namespace detail

/** Options of @c Subscription::create; mirrors @c pubnub_subscription_opts_t (zero defaults). */
struct SubscriptionOptions {
    /** Also receive presence events (@c <channel>-pnpres); ignored for metadata entities. */
    bool with_presence = false;
};

/**
 * @brief Move-only owner of a @c pubnub_entity_t (channel, group or metadata object).
 *
 * Created by @c Client::channel, @c channel_group, @c channel_metadata_entity and
 * @c user_metadata_entity; @c pubnub_entity_destroy runs in the destructor. May be destroyed
 * while subscriptions created from it live. Child of its @c Client (destroy it first).
 *
 * Moved-from state: @c valid() is false, @c name() is a null view, @c type() is
 * @c PUBNUB_SUBSCRIBE_CHANNEL, @c Subscription::create rejects it and destruction is a no-op.
 */
class Entity {
  public:
    /** Empty entity (as moved from). */
    Entity() noexcept : entity_(nullptr) {}

    Entity(const Entity&)            = delete;
    Entity& operator=(const Entity&) = delete;

    Entity(Entity&& other) noexcept : entity_(other.entity_), link_(other.link_)
    {
        other.entity_ = nullptr;
        other.link_   = detail::ClientLink();
    }

    /** Destroys the held entity first. Self-move is a no-op. */
    Entity& operator=(Entity&& other) noexcept
    {
        if (this != &other) {
            reset();
            entity_       = other.entity_;
            link_         = other.link_;
            other.entity_ = nullptr;
            other.link_   = detail::ClientLink();
        }
        return *this;
    }

    ~Entity()
    {
        reset();
    }

    bool valid() const noexcept
    {
        return entity_ != nullptr;
    }

    /** @c pubnub_entity_name; borrowed until this @c Entity is destroyed. */
    StringView name() const noexcept
    {
        return entity_ != nullptr ? StringView(pubnub_entity_name(entity_))
                                  : StringView();
    }

    /** @c pubnub_entity_type. */
    EntityType type() const noexcept
    {
        return pubnub_entity_type(entity_);
    }

    /** Borrowed C handle for interop; @c nullptr when moved from. Do not destroy it. */
    pubnub_entity_t native_handle() const noexcept
    {
        return entity_;
    }

  private:
    friend class Client;
    friend class Subscription;

    Entity(pubnub_entity_t entity, detail::ClientLink link) noexcept
        : entity_(entity), link_(link)
    {
    }

    void reset() noexcept
    {
        if (entity_ != nullptr) {
            pubnub_entity_destroy(entity_);
            entity_ = nullptr;
        }
        link_ = detail::ClientLink();
    }

    pubnub_entity_t    entity_;
    detail::ClientLink link_;
};

/**
 * @brief Non-owning view of a C subscription handle (from the listing functions or
 *        @c Subscription::ref()).
 *
 * Trivially copyable and destructible; keep it on the stack or in containers freely. It is valid
 * only while the owning @c Subscription lives (C: "valid until the corresponding subscription is
 * destroyed", even when a set still holds the handle). Using a ref after that is undefined
 * behavior; an empty (default) ref is safe and its operations return
 * @c PUBNUB_ERR_INVALID_ARGUMENT.
 */
class SubscriptionRef {
  public:
    SubscriptionRef() = default;

    explicit SubscriptionRef(pubnub_subscription_t handle) noexcept
        : handle_(handle)
    {
    }

    bool valid() const noexcept
    {
        return handle_ != nullptr;
    }

    /** @c pubnub_subscription_subscribe on the viewed handle. */
    Result<void> subscribe() const
    {
        return detail::subscribe_check(pubnub_subscription_subscribe(handle_));
    }

    /** @c pubnub_subscription_unsubscribe on the viewed handle. */
    Result<void> unsubscribe() const
    {
        return detail::subscribe_check(pubnub_subscription_unsubscribe(handle_));
    }

    pubnub_subscription_t native_handle() const noexcept
    {
        return handle_;
    }

    friend bool operator==(SubscriptionRef a, SubscriptionRef b) noexcept
    {
        return a.handle_ == b.handle_;
    }

    friend bool operator!=(SubscriptionRef a, SubscriptionRef b) noexcept
    {
        return a.handle_ != b.handle_;
    }

  private:
    pubnub_subscription_t handle_ = nullptr;
};

namespace detail {

inline Result<std::vector<SubscriptionRef>> set_members(pubnub_subscription_set_t set)
{
    Result<std::vector<pubnub_subscription_t>> raw =
        list_handles<pubnub_subscription_t>(
            [set](pubnub_subscription_t* out, std::size_t max, std::size_t* count) {
                return pubnub_subscription_set_subscriptions(set, out, max, count);
            },
            PUBNUB_CFG_MAX_SUBSCRIPTIONS_PER_SET);
    if (!raw.ok()) {
        return raw.error();
    }
    return guard_alloc<Result<std::vector<SubscriptionRef>>>(
        [&]() -> Result<std::vector<SubscriptionRef>> {
            std::vector<SubscriptionRef> refs;
            refs.reserve(raw.value().size());
            for (pubnub_subscription_t h : raw.value()) {
                refs.push_back(SubscriptionRef(h));
            }
            return Result<std::vector<SubscriptionRef>>(std::move(refs));
        });
}

} // namespace detail

/**
 * @brief Non-owning view of a C subscription set handle (from @c Client::subscription_sets()
 *        or @c SubscriptionSet::ref()).
 *
 * Same rules as @c SubscriptionRef: trivially copyable and destructible, valid only while the
 * owning @c SubscriptionSet lives; an empty ref returns @c PUBNUB_ERR_INVALID_ARGUMENT.
 */
class SubscriptionSetRef {
  public:
    SubscriptionSetRef() = default;

    explicit SubscriptionSetRef(pubnub_subscription_set_t handle) noexcept
        : handle_(handle)
    {
    }

    bool valid() const noexcept
    {
        return handle_ != nullptr;
    }

    /** @c pubnub_subscription_set_subscribe on the viewed handle. */
    Result<void> subscribe() const
    {
        return detail::subscribe_check(pubnub_subscription_set_subscribe(handle_));
    }

    /** @c pubnub_subscription_set_unsubscribe on the viewed handle. */
    Result<void> unsubscribe() const
    {
        return detail::subscribe_check(pubnub_subscription_set_unsubscribe(handle_));
    }

    /** @c pubnub_subscription_set_subscriptions: borrowed views of the members. */
    Result<std::vector<SubscriptionRef>> subscriptions() const
    {
        if (handle_ == nullptr) {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT);
        }
        return detail::set_members(handle_);
    }

    pubnub_subscription_set_t native_handle() const noexcept
    {
        return handle_;
    }

    friend bool operator==(SubscriptionSetRef a, SubscriptionSetRef b) noexcept
    {
        return a.handle_ == b.handle_;
    }

    friend bool operator!=(SubscriptionSetRef a, SubscriptionSetRef b) noexcept
    {
        return a.handle_ != b.handle_;
    }

  private:
    pubnub_subscription_set_t handle_ = nullptr;
};

/**
 * @brief Move-only owner of a @c pubnub_subscription_t; @c
 * pubnub_subscription_destroy runs in the destructor.
 *
 * Created by @c create(). Child of its @c Client; listeners added with @c
 * add_listener are its children (destroy them before it). If subscribed and in
 * no set, destruction unsubscribes. Declaration order matters: a @c Listener
 * member or local declared before this @c Subscription is destroyed after it,
 * which is undefined behavior; declare listeners after their owner.
 *
 * Moved-from state: @c valid() is false, @c native_handle() is @c nullptr,
 * operations return
 * @c PUBNUB_ERR_NOT_INITIALIZED, a set refuses it with @c
 * PUBNUB_ERR_INVALID_ARGUMENT and destruction is a no-op.
 */
class Subscription {
  public:
    /** Empty subscription (as moved from). */
    Subscription() noexcept : sub_(nullptr) {}

    /**
     * @brief @c pubnub_subscription_create from @p entity (which may be destroyed afterwards).
     *
     * @retval PUBNUB_ERR_INVALID_ARGUMENT @p entity is empty or no longer names a live entry;
     * @retval PUBNUB_ERR_LIMIT_REACHED    C created no handle: the subscription table is full
     *         (@c PUBNUB_CFG_MAX_SUBSCRIPTIONS), the entry's reference count is saturated or
     *         allocation failed (C does not tell these apart; a full table is logged).
     */
    static Result<Subscription>
    create(const Entity&              entity,
           const SubscriptionOptions& options = SubscriptionOptions())
    {
        if (entity.entity_ == nullptr
            || pubnub_entity_name(entity.entity_) == nullptr) {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT,
                         "Subscription::create needs a live Entity");
        }
        pubnub_subscription_opts_t opts = PUBNUB_SUBSCRIPTION_OPTS_INIT;
        opts.with_presence              = options.with_presence ? 1 : 0;
        pubnub_subscription_t sub =
            pubnub_subscription_create(entity.entity_, &opts);
        if (sub == PUBNUB_SUBSCRIPTION_INVALID) {
            return Error(
                PUBNUB_ERR_LIMIT_REACHED,
                "pubnub_subscription_create failed: subscription table "
                "full (PUBNUB_CFG_MAX_SUBSCRIPTIONS), entity reference "
                "limit or allocation failure");
        }
        return Result<Subscription>(Subscription(sub, entity.link_));
    }

    Subscription(const Subscription&)            = delete;
    Subscription& operator=(const Subscription&) = delete;

    Subscription(Subscription&& other) noexcept
        : sub_(other.sub_), link_(other.link_)
    {
        other.sub_  = nullptr;
        other.link_ = detail::ClientLink();
    }

    /** Destroys the held subscription first. Self-move is a no-op. */
    Subscription& operator=(Subscription&& other) noexcept
    {
        if (this != &other) {
            reset();
            sub_        = other.sub_;
            link_       = other.link_;
            other.sub_  = nullptr;
            other.link_ = detail::ClientLink();
        }
        return *this;
    }

    ~Subscription()
    {
        reset();
    }

    bool valid() const noexcept
    {
        return sub_ != nullptr;
    }

    /** @c pubnub_subscription_subscribe. */
    Result<void> subscribe()
    {
        if (sub_ == nullptr) {
            return detail::subscribe_empty_error("Subscription");
        }
        return detail::subscribe_check(pubnub_subscription_subscribe(sub_));
    }

    /** @c pubnub_subscription_unsubscribe. */
    Result<void> unsubscribe()
    {
        if (sub_ == nullptr) {
            return detail::subscribe_empty_error("Subscription");
        }
        return detail::subscribe_check(pubnub_subscription_unsubscribe(sub_));
    }

    /**
     * @brief @c pubnub_subscription_add_listener: data events of this subscription, delivered
     *        while it is subscribed or a subscribed set contains it (never status events).
     *
     * The returned @c Listener is a child of this @c Subscription. Errors:
     * @c PUBNUB_ERR_NOT_INITIALIZED when moved from, @c PUBNUB_ERR_LIMIT_REACHED when C
     * registers nothing (see @c Client::add_listener).
     */
    Result<Listener> add_listener(ListenerCallbacks callbacks)
    {
        if (sub_ == nullptr) {
            return detail::subscribe_empty_error("Subscription");
        }
        return Listener::add(link_.listeners,
                             link_.ctx,
                             detail::ListenerLevel::Subscription,
                             sub_,
                             std::move(callbacks));
    }

    /** Non-owning view of this subscription (empty when moved from). */
    SubscriptionRef ref() const noexcept
    {
        return SubscriptionRef(sub_);
    }

    /** Borrowed C handle for interop; @c nullptr when moved from. Do not destroy it. */
    pubnub_subscription_t native_handle() const noexcept
    {
        return sub_;
    }

  private:
    friend class SubscriptionSet;

    Subscription(pubnub_subscription_t sub, detail::ClientLink link) noexcept
        : sub_(sub), link_(link)
    {
    }

    void reset() noexcept
    {
        if (sub_ != nullptr) {
            pubnub_subscription_destroy(sub_);
            sub_ = nullptr;
        }
        link_ = detail::ClientLink();
    }

    pubnub_subscription_t sub_;
    detail::ClientLink    link_;
};

/**
 * @brief Move-only owner of a @c pubnub_subscription_set_t;
 *        @c pubnub_subscription_set_destroy runs in the destructor.
 *
 * Created by @c Client::subscription_set(). Child of its @c Client; listeners added with
 * @c add_listener are its children. The set references its members in C, but a member
 * @c Subscription must still outlive its own wrapper use (see the file comment). Destruction
 * drops the set's member references and detaches its listeners. Declaration order matters: a
 * @c Listener member or local declared before this set is destroyed after it, which is
 * undefined behavior; declare listeners after their owner.
 *
 * Moved-from state: @c valid() is false, operations return @c PUBNUB_ERR_NOT_INITIALIZED,
 * another set refuses it with @c PUBNUB_ERR_INVALID_ARGUMENT and destruction is a no-op.
 */
class SubscriptionSet {
  public:
    /** Empty set (as moved from). */
    SubscriptionSet() noexcept : set_(nullptr) {}

    SubscriptionSet(const SubscriptionSet&)            = delete;
    SubscriptionSet& operator=(const SubscriptionSet&) = delete;

    SubscriptionSet(SubscriptionSet&& other) noexcept
        : set_(other.set_), link_(other.link_)
    {
        other.set_  = nullptr;
        other.link_ = detail::ClientLink();
    }

    /** Destroys the held set first. Self-move is a no-op. */
    SubscriptionSet& operator=(SubscriptionSet&& other) noexcept
    {
        if (this != &other) {
            reset();
            set_        = other.set_;
            link_       = other.link_;
            other.set_  = nullptr;
            other.link_ = detail::ClientLink();
        }
        return *this;
    }

    ~SubscriptionSet()
    {
        reset();
    }

    bool valid() const noexcept
    {
        return set_ != nullptr;
    }

    /** @c pubnub_subscription_set_add_subscription (OK when already a member). */
    Result<void> add(const Subscription& subscription)
    {
        if (set_ == nullptr) {
            return detail::subscribe_empty_error("SubscriptionSet");
        }
        if (subscription.sub_ == nullptr) {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT);
        }
        return detail::subscribe_check(
            pubnub_subscription_set_add_subscription(set_, subscription.sub_));
    }

    /** @c pubnub_subscription_set_add_subscription_set: merges @p other's members. */
    Result<void> add(const SubscriptionSet& other)
    {
        if (set_ == nullptr) {
            return detail::subscribe_empty_error("SubscriptionSet");
        }
        if (other.set_ == nullptr) {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT);
        }
        return detail::subscribe_check(
            pubnub_subscription_set_add_subscription_set(set_, other.set_));
    }

    /** @c pubnub_subscription_set_remove_subscription; not a member is an error. */
    Result<void> remove(const Subscription& subscription)
    {
        if (set_ == nullptr) {
            return detail::subscribe_empty_error("SubscriptionSet");
        }
        if (subscription.sub_ == nullptr) {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT);
        }
        return detail::subscribe_check(
            pubnub_subscription_set_remove_subscription(set_, subscription.sub_));
    }

    /** @c pubnub_subscription_set_remove_subscription_set: removes @p other's members. */
    Result<void> remove(const SubscriptionSet& other)
    {
        if (set_ == nullptr) {
            return detail::subscribe_empty_error("SubscriptionSet");
        }
        if (other.set_ == nullptr) {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT);
        }
        return detail::subscribe_check(
            pubnub_subscription_set_remove_subscription_set(set_, other.set_));
    }

    /** @c pubnub_subscription_set_subscribe. */
    Result<void> subscribe()
    {
        if (set_ == nullptr) {
            return detail::subscribe_empty_error("SubscriptionSet");
        }
        return detail::subscribe_check(pubnub_subscription_set_subscribe(set_));
    }

    /** @c pubnub_subscription_set_unsubscribe. */
    Result<void> unsubscribe()
    {
        if (set_ == nullptr) {
            return detail::subscribe_empty_error("SubscriptionSet");
        }
        return detail::subscribe_check(pubnub_subscription_set_unsubscribe(set_));
    }

    /** @c pubnub_subscription_set_subscriptions: borrowed views of the members. */
    Result<std::vector<SubscriptionRef>> subscriptions() const
    {
        if (set_ == nullptr) {
            return detail::subscribe_empty_error("SubscriptionSet");
        }
        return detail::set_members(set_);
    }

    /**
     * @brief @c pubnub_subscription_set_add_listener: data events of the
     * members while the set is subscribed (never status events).
     *
     * The returned @c Listener is a child of this set. Errors as for
     * @c Subscription::add_listener.
     */
    Result<Listener> add_listener(ListenerCallbacks callbacks)
    {
        if (set_ == nullptr) {
            return detail::subscribe_empty_error("SubscriptionSet");
        }
        return Listener::add(link_.listeners,
                             link_.ctx,
                             detail::ListenerLevel::Set,
                             set_,
                             std::move(callbacks));
    }

    /** Non-owning view of this set (empty when moved from). */
    SubscriptionSetRef ref() const noexcept
    {
        return SubscriptionSetRef(set_);
    }

    /** Borrowed C handle for interop; @c nullptr when moved from. Do not destroy it. */
    pubnub_subscription_set_t native_handle() const noexcept
    {
        return set_;
    }

  private:
    friend class Client;

    SubscriptionSet(pubnub_subscription_set_t set, detail::ClientLink link) noexcept
        : set_(set), link_(link)
    {
    }

    void reset() noexcept
    {
        if (set_ != nullptr) {
            pubnub_subscription_set_destroy(set_);
            set_ = nullptr;
        }
        link_ = detail::ClientLink();
    }

    pubnub_subscription_set_t set_;
    detail::ClientLink        link_;
};

namespace detail {

/** Shared body of the four entity factories. */
inline Result<Entity> make_entity(pubnub_entity_t (*factory)(pubnub_context_t*,
                                                             const char*),
                                  pubnub_context_t* ctx,
                                  StringView        name,
                                  Entity (*wrap)(pubnub_entity_t, ClientLink),
                                  ClientLink link)
{
    if (ctx == nullptr) {
        return subscribe_empty_error("Client");
    }
    if (name.data() == nullptr || name.size() == 0) {
        return Error(PUBNUB_ERR_INVALID_ARGUMENT, "entity name is empty");
    }
    pubnub_entity_t entity = factory(ctx, name.data());
    if (entity == nullptr) {
        return Error(PUBNUB_ERR_LIMIT_REACHED,
                     "entity not created: entity table full "
                     "(PUBNUB_CFG_MAX_SUBSCRIBE_CHANNELS), reference limit, "
                     "missing subscribe key or user id, name too long or "
                     "allocation failure");
    }
    return Result<Entity>(wrap(entity, link));
}

} // namespace detail

/*
 * Client subscribe entry points (declared in client.hpp). Entity names are passed as C strings:
 * a non-empty view must be NUL-terminated at data()[size()]; an empty or null view is rejected
 * with PUBNUB_ERR_INVALID_ARGUMENT before reaching C.
 */

inline Result<Entity> Client::channel(StringView name)
{
    return detail::make_entity(
        &pubnub_channel,
        ctx_,
        name,
        [](pubnub_entity_t e, detail::ClientLink l) { return Entity(e, l); },
        detail::ClientLink{ctx_, listeners_});
}

inline Result<Entity> Client::channel_group(StringView name)
{
    return detail::make_entity(
        &pubnub_channel_group,
        ctx_,
        name,
        [](pubnub_entity_t e, detail::ClientLink l) { return Entity(e, l); },
        detail::ClientLink{ctx_, listeners_});
}

inline Result<Entity> Client::channel_metadata_entity(StringView id)
{
    return detail::make_entity(
        &pubnub_channel_metadata,
        ctx_,
        id,
        [](pubnub_entity_t e, detail::ClientLink l) { return Entity(e, l); },
        detail::ClientLink{ctx_, listeners_});
}

inline Result<Entity> Client::user_metadata_entity(StringView id)
{
    return detail::make_entity(
        &pubnub_user_metadata,
        ctx_,
        id,
        [](pubnub_entity_t e, detail::ClientLink l) { return Entity(e, l); },
        detail::ClientLink{ctx_, listeners_});
}

/**
 * @c PUBNUB_ERR_NOT_INITIALIZED when moved from; @c PUBNUB_ERR_LIMIT_REACHED when C creates no
 * set (set table full, @c PUBNUB_CFG_MAX_SUBSCRIPTION_SETS, or allocation failure).
 */
inline Result<SubscriptionSet> Client::subscription_set()
{
    if (ctx_ == nullptr) {
        return detail::subscribe_empty_error("Client");
    }
    pubnub_subscription_set_t set = pubnub_subscription_set_create(ctx_);
    if (set == PUBNUB_SUBSCRIPTION_SET_INVALID) {
        return Error(
            PUBNUB_ERR_LIMIT_REACHED,
            "pubnub_subscription_set_create failed: set table full "
            "(PUBNUB_CFG_MAX_SUBSCRIPTION_SETS) or allocation failure");
    }
    return Result<SubscriptionSet>(
        SubscriptionSet(set, detail::ClientLink{ctx_, listeners_}));
}

/**
 * Context-global listener: every data event of every active subscription plus
 * status events. The returned @c Listener is a child of this @c Client. Errors:
 * @c PUBNUB_ERR_NOT_INITIALIZED when moved from; @c PUBNUB_ERR_LIMIT_REACHED
 * when C registers nothing (the listener registry, shared by all levels, holds
 * @c PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS registrations; C also fails on
 * allocation failure and does not tell the two apart); @c
 * PUBNUB_ERR_OUT_OF_MEMORY when the wrapper cannot allocate the control block.
 * No storage is kept for a failed registration.
 */
inline Result<Listener> Client::add_listener(ListenerCallbacks callbacks)
{
    if (ctx_ == nullptr) {
        return detail::subscribe_empty_error("Client");
    }
    return Listener::add(listeners_,
                         ctx_,
                         detail::ListenerLevel::Context,
                         nullptr,
                         std::move(callbacks));
}

inline Result<void> Client::subscribe_disconnect()
{
    return ctx_ ? check(pubnub_subscribe_disconnect(ctx_)) : empty_error();
}

inline Result<void> Client::subscribe_reconnect()
{
    return ctx_ ? check(pubnub_subscribe_reconnect(ctx_)) : empty_error();
}

inline Result<void> Client::subscribe_restore(StringView timetoken)
{
    if (ctx_ == nullptr) {
        return empty_error();
    }
    pubnub_timetoken_t tt;
    tt.ptr = timetoken.data();
    tt.len = timetoken.data() != nullptr ? timetoken.size() : 0;
    return check(pubnub_subscribe_restore(ctx_, tt));
}

inline Result<void> Client::subscribe_unsubscribe_all()
{
    return ctx_ ? check(pubnub_subscribe_unsubscribe_all(ctx_)) : empty_error();
}

inline ConnectionState Client::subscribe_state() const noexcept
{
    return pubnub_subscribe_state(ctx_);
}

inline Result<std::vector<SubscriptionRef>> Client::subscriptions()
{
    if (ctx_ == nullptr) {
        return empty_error();
    }
    pubnub_context_t*                          ctx = ctx_;
    Result<std::vector<pubnub_subscription_t>> raw =
        detail::list_handles<pubnub_subscription_t>(
            [ctx](pubnub_subscription_t* out, std::size_t max, std::size_t* count) {
                return pubnub_subscriptions(ctx, out, max, count);
            },
            PUBNUB_CFG_MAX_SUBSCRIPTIONS);
    if (!raw.ok()) {
        return raw.error();
    }
    return detail::guard_alloc<Result<std::vector<SubscriptionRef>>>(
        [&]() -> Result<std::vector<SubscriptionRef>> {
            std::vector<SubscriptionRef> refs;
            refs.reserve(raw.value().size());
            for (pubnub_subscription_t h : raw.value()) {
                refs.push_back(SubscriptionRef(h));
            }
            return Result<std::vector<SubscriptionRef>>(std::move(refs));
        });
}

inline Result<std::vector<SubscriptionSetRef>> Client::subscription_sets()
{
    if (ctx_ == nullptr) {
        return empty_error();
    }
    pubnub_context_t*                              ctx = ctx_;
    Result<std::vector<pubnub_subscription_set_t>> raw =
        detail::list_handles<pubnub_subscription_set_t>(
            [ctx](pubnub_subscription_set_t* out, std::size_t max, std::size_t* count) {
                return pubnub_subscription_sets(ctx, out, max, count);
            },
            PUBNUB_CFG_MAX_SUBSCRIPTION_SETS);
    if (!raw.ok()) {
        return raw.error();
    }
    return detail::guard_alloc<Result<std::vector<SubscriptionSetRef>>>(
        [&]() -> Result<std::vector<SubscriptionSetRef>> {
            std::vector<SubscriptionSetRef> refs;
            refs.reserve(raw.value().size());
            for (pubnub_subscription_set_t h : raw.value()) {
                refs.push_back(SubscriptionSetRef(h));
            }
            return Result<std::vector<SubscriptionSetRef>>(std::move(refs));
        });
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_SUBSCRIBE */

#endif /* PUBNUB_CPP_SUBSCRIBE_HPP */
