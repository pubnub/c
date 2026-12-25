/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file listener.hpp
 * @brief Subscribe listener events, @c ListenerCallbacks and the @c Listener
 * token
 *        (@c PUBNUB_ENABLE_SUBSCRIBE).
 *
 * Event views: every event struct passed to a callback borrows SDK memory. Its
 * @c StringView fields and @c JsonView payloads are valid only until the
 * callback returns; store nothing from them. Copy text with @c
 * StringView::to_string() and JSON with @c JsonView::copy(), which returns an
 * owning @c Json.
 *
 * Callback thread: on threaded builds every listener callback runs on the SDK
 * background thread, outside SDK locks, so it may call PubNub functions
 * (subscribe, unsubscribe, start a request with @c Future::then, destroy a @c
 * Listener, @c Subscription or @c SubscriptionSet). It must not block on the
 * SDK thread's own progress: @c Future::await() inside a listener callback is
 * refused with @c PUBNUB_ERR_INVALID_ARGUMENT. During @c Client destruction the
 * SDK drains queued subscribe events on the destroying thread, so a listener
 * still registered then (a destruction-order violation) could also run there.
 *
 * Exceptions: nothing a callback throws reaches the C caller. When exceptions
 * are enabled the wrapper catches and drops everything thrown by a callback
 * (the SDK thread keeps running and later events are delivered). This holds with
 * @c PUBNUB_CPP_EXCEPTIONS ON and OFF alike: the option only decides whether the wrapper's own
 * @c Result::value() throws, never whether a callback's throw is contained. In a @c
 * -fno-exceptions build nothing can throw.
 *
 * Removal guarantee. What the C layer gives (verified in
 * src/features/subscribe):
 * @c pubnub_remove_listener, @c pubnub_subscription_remove_listener and
 * @c pubnub_subscription_set_remove_listener only clear or mark the listener
 * slot under the context lock. They neither wait for a callback already running
 * on the SDK thread nor fully stop one that is about to start: the dispatch
 * loop checks the slot's removal flag and then calls the callback without a
 * lock, so a call can begin just after a remove has returned. What the wrapper
 * adds: @c Listener::remove() (and the destructor) first marks its own storage
 * removed so no new invocation can enter the callable, then waits until
 * invocations already inside it have returned, removes the C listener, then
 * destroys the callable before returning. After it returns the callable has been
 * destroyed (on the removing thread) and never runs again. The callable may hold
 * the last reference to the listener's owner: it is destroyed after the C call
 * that uses the owner's handle. Called from inside one of the
 * listener's own callbacks it does not wait for itself: the callable is
 * destroyed when that invocation returns. The small per-registration control
 * block (not the callable) is kept by the @c Client until the C side can no
 * longer reach it, see @c Listener.
 */

#ifndef PUBNUB_CPP_LISTENER_HPP
#define PUBNUB_CPP_LISTENER_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_SUBSCRIBE

#include <atomic>
#include <cassert>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/client.h"
#include "pubnub/error.h"
#include "pubnub/features/subscribe.h"
#include "pubnub/features/subscribe_types.h"

#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/detail/exceptions.hpp"
#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

#if PUBNUB_ENABLE_APP_CONTEXT
struct UuidMetadata;
struct ChannelMetadata;
struct Membership;
#endif

/** Subscribe connection state (@c PUBNUB_SUBSCRIBE_* values). */
using ConnectionState = pubnub_subscribe_connection_state_t;
/** Status category of a @c StatusEvent (@c PUBNUB_SUBSCRIBE_STATUS_* values). */
using SubscribeStatus = pubnub_subscribe_status_t;
/** Presence action (@c PUBNUB_PRESENCE_* values). */
using PresenceAction = pubnub_presence_action_t;
/** Message action added or removed (@c PUBNUB_MESSAGE_ACTION_* values). */
using MessageActionType = pubnub_message_action_type_t;
/** App Context event set or removed (@c PUBNUB_APP_CONTEXT_SET / @c _REMOVED). */
using AppContextEventType = pubnub_app_context_event_type_t;
/** App Context object kind (@c PUBNUB_APP_CONTEXT_OBJECT_* values). */
using AppContextObjectType = pubnub_app_context_object_type_t;

namespace detail {

/** Borrowed C view as a wrapper view (no copy). */
inline StringView event_view(pubnub_string_view_t view) noexcept
{
    return StringView(view.ptr, view.ptr != nullptr ? view.len : 0);
}

} // namespace detail

/**
 * @brief Subscribe status change; delivered only to context-global listeners
 *        (@c Client::add_listener).
 *
 * Borrowed: @c channels and @c groups are valid only inside the callback.
 */
struct StatusEvent {
    SubscribeStatus status = PUBNUB_SUBSCRIBE_STATUS_CONNECTED;
    /** Underlying error code; @c PUBNUB_OK for non-error statuses. */
    pubnub_res_t reason = PUBNUB_OK;
    /** HTTP status when @c reason is @c PUBNUB_ERR_SERVER; 0 otherwise. */
    std::uint16_t http_status_code = 0;
    /** Comma-separated active channels (CONNECTED and SUBSCRIPTION_CHANGED only). */
    StringView channels;
    /** Comma-separated active channel groups (CONNECTED and SUBSCRIPTION_CHANGED only). */
    StringView groups;
};

/**
 * @brief Published message (@c pubnub_subscribe_message_event_t).
 *
 * Borrowed: every field is valid only inside the callback. @c message and @c
 * user_metadata are invalid views (@c valid() false) when the field is absent.
 */
struct MessageEvent {
    StringView channel;
    StringView subscription;
    StringView publisher;
    StringView timetoken;
    StringView custom_message_type;
    JsonView   message;
    JsonView   user_metadata;
};

/** @brief Signal (@c pubnub_subscribe_signal_event_t); borrowed like @c MessageEvent. */
struct SignalEvent {
    StringView channel;
    StringView subscription;
    StringView publisher;
    StringView timetoken;
    StringView custom_message_type;
    JsonView   message;
    JsonView   user_metadata;
};

/**
 * @brief Presence event (@c pubnub_subscribe_presence_event_t).
 *
 * Borrowed: every field is valid only inside the callback. @c state, @c joined, @c left and
 * @c timed_out are invalid views when absent (see the C struct for when each is present).
 */
struct PresenceEvent {
    PresenceAction action = PUBNUB_PRESENCE_JOIN;
    StringView     uuid;
    StringView     channel;
    StringView     subscription;
    std::uint32_t  occupancy = 0;
    StringView     timetoken;
    JsonView       state;
    JsonView       joined;
    JsonView       left;
    JsonView       timed_out;
    /** True when the UUID arrays were omitted; call here_now for the full list. */
    bool here_now_refresh = false;
};

/** @brief Message action added or removed (@c pubnub_subscribe_message_action_event_t). */
struct MessageActionEvent {
    MessageActionType event = PUBNUB_MESSAGE_ACTION_ADDED;
    StringView        channel;
    StringView        subscription;
    StringView        publisher;
    StringView        message_timetoken;
    StringView        action_timetoken;
    StringView        type;
    StringView        value;
};

/**
 * @brief App Context change (@c pubnub_subscribe_app_context_event_t).
 *
 * Borrowed: @c data is valid only inside the callback.
 */
struct AppContextEvent {
    AppContextEventType  event       = PUBNUB_APP_CONTEXT_SET;
    AppContextObjectType object_type = PUBNUB_APP_CONTEXT_OBJECT_UNKNOWN;
    StringView           channel;
    StringView           subscription;
    JsonView             data;

#if PUBNUB_ENABLE_APP_CONTEXT
    /**
     * Owning copy of @c data read as UUID metadata; defined in
     * pubnub/cpp/features/app_context.hpp. Meant for @c object_type ==
     * @c PUBNUB_APP_CONTEXT_OBJECT_UUID; like the C decoder it does not check the type and
     * reads absent fields as empty. Usable only inside the callback (it reads the borrowed
     * @c data); the result outlives it.
     */
    Result<UuidMetadata> uuid_metadata() const;
    /** Same for channel metadata (@c PUBNUB_APP_CONTEXT_OBJECT_CHANNEL). */
    Result<ChannelMetadata> channel_metadata() const;
    /** Same for a membership (@c PUBNUB_APP_CONTEXT_OBJECT_MEMBERSHIP). */
    Result<Membership> membership() const;
#endif
};

/** @brief File shared on a channel (@c pubnub_subscribe_file_event_t); borrowed. */
struct FileEvent {
    StringView channel;
    StringView subscription;
    StringView publisher;
    StringView file_id;
    StringView file_name;
    JsonView   message;
    StringView timetoken;
};

/**
 * @brief Callables for one listener registration; an empty member means "not interested".
 *
 * Copied or moved into the wrapper at registration. Each member runs on the SDK background
 * thread (see the file comment) with an event that is valid only for the call. An event whose
 * C decoding fails (@c PUBNUB_ERR_SERIALIZATION) is not delivered.
 *
 * @c on_status runs only for context-global listeners; the subscription and set levels never
 * receive status events, so it is ignored there.
 */
struct ListenerCallbacks {
    std::function<void(const StatusEvent&)>        on_status;
    std::function<void(const MessageEvent&)>       on_message;
    std::function<void(const SignalEvent&)>        on_signal;
    std::function<void(const PresenceEvent&)>      on_presence;
    std::function<void(const MessageActionEvent&)> on_message_action;
    std::function<void(const AppContextEvent&)>    on_app_context;
    std::function<void(const FileEvent&)>          on_file;

    /** Exchanges every member with @p other without allocating or throwing. */
    void swap(ListenerCallbacks& other) noexcept
    {
        on_status.swap(other.on_status);
        on_message.swap(other.on_message);
        on_signal.swap(other.on_signal);
        on_presence.swap(other.on_presence);
        on_message_action.swap(other.on_message_action);
        on_app_context.swap(other.on_app_context);
        on_file.swap(other.on_file);
    }
};

#if defined(PUBNUB_CPP_TESTING)
/*
 * Internal test hooks, not part of the public contract and never set by the
 * exported pubnub_cpp target. Defined only when a test executable sets
 * PUBNUB_CPP_TESTING for all of its translation units.
 */
namespace testing {
/** Number of live listener control blocks. */
inline std::atomic<int>& listener_storage_count() noexcept
{
    static std::atomic<int> count(0);
    return count;
}

/** Called (with the block lock held) just before a remove blocks on an in-flight call. */
inline std::atomic<void (*)()>& listener_drain_hook() noexcept
{
    static std::atomic<void (*)()> hook(nullptr);
    return hook;
}

/** Called by remove() right after the C remove returned (the block may be freed from then on). */
inline std::atomic<void (*)()>& listener_after_c_remove_hook() noexcept
{
    static std::atomic<void (*)()> hook(nullptr);
    return hook;
}
} // namespace testing
#endif

namespace detail {

/** Which C add/remove pair a registration uses. */
enum class ListenerLevel { Context, Subscription, Set };

class ListenerBlock;

/** One active invocation of a listener on this thread (intrusive per-thread stack). */
struct ListenerFrame {
    const ListenerBlock* block;
    ListenerFrame*       previous;
};

/** Innermost active listener invocation on the calling thread. */
inline ListenerFrame*& listener_frames() noexcept
{
    static thread_local ListenerFrame* top = nullptr;
    return top;
}

/**
 * @brief Control block of one listener registration (internal).
 *
 * Its address is the @c user_data given to C. It holds the callables, an in-flight counter and
 * a removed flag behind one mutex (the trampoline never runs user code under it). The
 * @c ListenerRegistry of the @c Client owns every block from registration on; see
 * @c ListenerRegistry for when a block is freed.
 */
class ListenerBlock {
  public:
    ListenerBlock(ListenerCallbacks callbacks,
                  pubnub_context_t* ctx,
                  ListenerLevel     level,
                  void*             owner) noexcept
        : ctx_(ctx), serial_(pubnub_serialization(ctx)), level_(level),
          owner_(owner), handle_(PUBNUB_LISTENER_HANDLE_INVALID),
          removed_(false), released_(false), in_flight_(0), waiters_(0)
    {
        callbacks_.swap(callbacks);
#if defined(PUBNUB_CPP_TESTING)
        ++testing::listener_storage_count();
#endif
    }

    ListenerBlock(const ListenerBlock&)            = delete;
    ListenerBlock& operator=(const ListenerBlock&) = delete;

    ~ListenerBlock()
    {
#if defined(PUBNUB_CPP_TESTING)
        --testing::listener_storage_count();
#endif
    }

    /**
     * @brief Registers this block with C at its level.
     *
     * @return The C handle, or @c PUBNUB_LISTENER_HANDLE_INVALID (C keeps no reference then).
     */
    pubnub_listener_handle_t register_with_c() noexcept
    {
        pubnub_subscribe_listener_t c = pubnub_subscribe_listener_t();
        c.on_status   = callbacks_.on_status ? &on_status_c : nullptr;
        c.on_message  = callbacks_.on_message ? &on_message_c : nullptr;
        c.on_signal   = callbacks_.on_signal ? &on_signal_c : nullptr;
        c.on_presence = callbacks_.on_presence ? &on_presence_c : nullptr;
        c.on_message_action =
            callbacks_.on_message_action ? &on_message_action_c : nullptr;
        c.on_app_context = callbacks_.on_app_context ? &on_app_context_c : nullptr;
        c.on_file   = callbacks_.on_file ? &on_file_c : nullptr;
        c.user_data = this;
        switch (level_) {
        case ListenerLevel::Context:
            handle_ = pubnub_add_listener(ctx_, &c);
            break;
        case ListenerLevel::Subscription:
            handle_ = pubnub_subscription_add_listener(
                static_cast<pubnub_subscription_t>(owner_), &c);
            break;
        case ListenerLevel::Set:
            handle_ = pubnub_subscription_set_add_listener(
                static_cast<pubnub_subscription_set_t>(owner_), &c);
            break;
        }
        return handle_;
    }

    /**
     * @brief Stops new invocations, drains, swaps the callables out, removes
     * the C listener last, then destroys the callables before returning.
     *
     * Order: (1) set the removed flag under the block lock so no new invocation
     * enters; (2) wait for in-flight invocations except those of this listener
     * on the calling thread (removal from inside its own callback); (3) move
     * the callables into a local; (4) call the C remove; (5) destroy the local
     * callables on the calling thread. Nothing touches this block after step 4.
     * The callables are destroyed only after the C remove because they may hold
     * the last reference to the owner (a @c Client, @c Subscription or @c
     * SubscriptionSet) whose handle that call uses. On self-removal step 3
     * finds an invocation still running, and the last returning invocation
     * destroys the callables instead. Idempotent.
     */
    void remove() noexcept
    {
        // Everything the C call needs is copied first: once the C listener is
        // removed, C may hand the same handle to another registration, whose
        // adopt() frees this block. The C remove is therefore the last use of
        // this object. Until then the C slot stays registered, so the handle
        // cannot be reissued and the block stays alive.
        const ListenerLevel            level  = level_;
        void* const                    owner  = owner_;
        pubnub_context_t* const        ctx    = ctx_;
        const pubnub_listener_handle_t handle = handle_;

        // Stack local, not part of the block: destroyed at the end of this
        // function, after the C remove (see the function comment).
        ListenerCallbacks doomed;
        const unsigned    own = own_invocations();
        {
            std::unique_lock<std::mutex> lock(mu_);
            if (removed_) {
                return;
            }
            removed_ = true;
            if (in_flight_ > own) {
#if defined(PUBNUB_CPP_TESTING)
                void (*hook)() = testing::listener_drain_hook().load();
                if (hook != nullptr) {
                    hook();
                }
#endif
                // A waiting remover destroys the callables itself (see
                // invoke()), so they are gone before remove() returns.
                ++waiters_;
                cv_.wait(lock, [this, own] { return in_flight_ <= own; });
                --waiters_;
            }
            if (in_flight_ == 0 && !released_) {
                doomed.swap(callbacks_);
                released_ = true;
            }
        }

        switch (level) {
        case ListenerLevel::Context: pubnub_remove_listener(ctx, handle); break;
        case ListenerLevel::Subscription:
            pubnub_subscription_remove_listener(
                static_cast<pubnub_subscription_t>(owner), handle);
            break;
        case ListenerLevel::Set:
            pubnub_subscription_set_remove_listener(
                static_cast<pubnub_subscription_set_t>(owner), handle);
            break;
        }
#if defined(PUBNUB_CPP_TESTING)
        void (*after)() = testing::listener_after_c_remove_hook().load();
        if (after != nullptr) {
            after();
        }
#endif
        // doomed is destroyed here, outside any lock and after the last use of
        // this block: user destructors may run, and may even destroy the owner.
    }

  private:
    /** Invocations of this block on the calling thread (they cannot be waited for). */
    unsigned own_invocations() const noexcept
    {
        unsigned count = 0;
        for (const ListenerFrame* f = listener_frames(); f != nullptr;
             f                      = f->previous) {
            if (f->block == this) {
                ++count;
            }
        }
        return count;
    }

    /**
     * @brief Runs @p call with the callables unless removed; contains anything it throws.
     *
     * The callables are read only while @c in_flight_ counts this call, so @c remove() never
     * destroys them under a running invocation.
     */
    template <class Call> void invoke(Call call) noexcept
    {
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (removed_) {
                return;
            }
            ++in_flight_;
        }
        {
            ListenerFrame frame = {this, listener_frames()};
            listener_frames()   = &frame;
            const CallbackScope scope;
#if PN_CPP_HAS_EXCEPTIONS
            try {
                call(*this, callbacks_);
                // NOLINTNEXTLINE(bugprone-empty-catch): deliberate, see the comment inside.
            } catch (...) {
                // Nothing may unwind into the C dispatcher; there is no channel to report on.
            }
#else
            call(*this, callbacks_);
#endif
            listener_frames() = frame.previous;
        }
        ListenerCallbacks doomed;
        {
            std::lock_guard<std::mutex> lock(mu_);
            --in_flight_;
            // Only a removal made from inside a callback leaves the callables to the last
            // returning invocation. A remover waiting on another thread destroys them itself
            // before it returns, so they never outlive remove().
            if (removed_ && in_flight_ == 0 && !released_ && waiters_ == 0) {
                doomed.swap(callbacks_);
                released_ = true;
            }
            cv_.notify_all();
        }
    }

    static ListenerBlock* from(void* user_data) noexcept
    {
        return static_cast<ListenerBlock*>(user_data);
    }

    static void on_status_c(const pubnub_subscribe_status_event_t* event,
                            void* user_data) noexcept
    {
        ListenerBlock* block = from(user_data);
        if (block == nullptr || event == nullptr) {
            return;
        }
        block->invoke([event](ListenerBlock&, ListenerCallbacks& cb) {
            if (!cb.on_status) {
                return;
            }
            StatusEvent e;
            e.status           = event->status;
            e.reason           = event->reason;
            e.http_status_code = event->http_status_code;
            e.channels         = event_view(event->channels);
            e.groups           = event_view(event->groups);
            cb.on_status(e);
        });
    }

    static void on_message_c(const pubnub_subscribe_event_t* event,
                             void*                           user_data) noexcept
    {
        ListenerBlock* block = from(user_data);
        if (block == nullptr || event == nullptr) {
            return;
        }
        block->invoke([event](ListenerBlock& b, ListenerCallbacks& cb) {
            pubnub_subscribe_message_event_t raw =
                pubnub_subscribe_message_event_t();
            if (!cb.on_message
                || pubnub_subscribe_event_message(b.ctx_, event, &raw) != PUBNUB_OK) {
                return;
            }
            MessageEvent e;
            e.channel             = event_view(raw.channel);
            e.subscription        = event_view(raw.subscription);
            e.publisher           = event_view(raw.publisher);
            e.timetoken           = event_view(raw.timetoken);
            e.custom_message_type = event_view(raw.custom_message_type);
            e.message             = JsonView(b.serial_, raw.message);
            e.user_metadata       = JsonView(b.serial_, raw.user_metadata);
            cb.on_message(e);
        });
    }

    static void on_signal_c(const pubnub_subscribe_event_t* event,
                            void*                           user_data) noexcept
    {
        ListenerBlock* block = from(user_data);
        if (block == nullptr || event == nullptr) {
            return;
        }
        block->invoke([event](ListenerBlock& b, ListenerCallbacks& cb) {
            pubnub_subscribe_signal_event_t raw =
                pubnub_subscribe_signal_event_t();
            if (!cb.on_signal
                || pubnub_subscribe_event_signal(b.ctx_, event, &raw) != PUBNUB_OK) {
                return;
            }
            SignalEvent e;
            e.channel             = event_view(raw.channel);
            e.subscription        = event_view(raw.subscription);
            e.publisher           = event_view(raw.publisher);
            e.timetoken           = event_view(raw.timetoken);
            e.custom_message_type = event_view(raw.custom_message_type);
            e.message             = JsonView(b.serial_, raw.message);
            e.user_metadata       = JsonView(b.serial_, raw.user_metadata);
            cb.on_signal(e);
        });
    }

    static void on_presence_c(const pubnub_subscribe_event_t* event,
                              void* user_data) noexcept
    {
        ListenerBlock* block = from(user_data);
        if (block == nullptr || event == nullptr) {
            return;
        }
        block->invoke([event](ListenerBlock& b, ListenerCallbacks& cb) {
            pubnub_subscribe_presence_event_t raw =
                pubnub_subscribe_presence_event_t();
            if (!cb.on_presence
                || pubnub_subscribe_event_presence(b.ctx_, event, &raw) != PUBNUB_OK) {
                return;
            }
            PresenceEvent e;
            e.action           = raw.action;
            e.uuid             = event_view(raw.uuid);
            e.channel          = event_view(raw.channel);
            e.subscription     = event_view(raw.subscription);
            e.occupancy        = raw.occupancy;
            e.timetoken        = event_view(raw.timetoken);
            e.state            = JsonView(b.serial_, raw.state);
            e.joined           = JsonView(b.serial_, raw.joined);
            e.left             = JsonView(b.serial_, raw.left);
            e.timed_out        = JsonView(b.serial_, raw.timed_out);
            e.here_now_refresh = raw.here_now_refresh != 0;
            cb.on_presence(e);
        });
    }

    static void on_message_action_c(const pubnub_subscribe_event_t* event,
                                    void* user_data) noexcept
    {
        ListenerBlock* block = from(user_data);
        if (block == nullptr || event == nullptr) {
            return;
        }
        block->invoke([event](ListenerBlock& b, ListenerCallbacks& cb) {
            pubnub_subscribe_message_action_event_t raw =
                pubnub_subscribe_message_action_event_t();
            if (!cb.on_message_action
                || pubnub_subscribe_event_message_action(b.ctx_, event, &raw)
                       != PUBNUB_OK) {
                return;
            }
            MessageActionEvent e;
            e.event             = raw.event;
            e.channel           = event_view(raw.channel);
            e.subscription      = event_view(raw.subscription);
            e.publisher         = event_view(raw.publisher);
            e.message_timetoken = event_view(raw.message_timetoken);
            e.action_timetoken  = event_view(raw.action_timetoken);
            e.type              = event_view(raw.type);
            e.value             = event_view(raw.value);
            cb.on_message_action(e);
        });
    }

    static void on_app_context_c(const pubnub_subscribe_event_t* event,
                                 void* user_data) noexcept
    {
        ListenerBlock* block = from(user_data);
        if (block == nullptr || event == nullptr) {
            return;
        }
        block->invoke([event](ListenerBlock& b, ListenerCallbacks& cb) {
            pubnub_subscribe_app_context_event_t raw =
                pubnub_subscribe_app_context_event_t();
            if (!cb.on_app_context
                || pubnub_subscribe_event_app_context(b.ctx_, event, &raw)
                       != PUBNUB_OK) {
                return;
            }
            AppContextEvent e;
            e.event        = raw.event;
            e.object_type  = raw.object_type;
            e.channel      = event_view(raw.channel);
            e.subscription = event_view(raw.subscription);
            e.data         = JsonView(b.serial_, raw.data);
            cb.on_app_context(e);
        });
    }

    static void on_file_c(const pubnub_subscribe_event_t* event, void* user_data) noexcept
    {
        ListenerBlock* block = from(user_data);
        if (block == nullptr || event == nullptr) {
            return;
        }
        block->invoke([event](ListenerBlock& b, ListenerCallbacks& cb) {
            pubnub_subscribe_file_event_t raw = pubnub_subscribe_file_event_t();
            if (!cb.on_file
                || pubnub_subscribe_event_file(b.ctx_, event, &raw) != PUBNUB_OK) {
                return;
            }
            FileEvent e;
            e.channel      = event_view(raw.channel);
            e.subscription = event_view(raw.subscription);
            e.publisher    = event_view(raw.publisher);
            e.file_id      = event_view(raw.file_id);
            e.file_name    = event_view(raw.file_name);
            e.message      = JsonView(b.serial_, raw.message);
            e.timetoken    = event_view(raw.timetoken);
            cb.on_file(e);
        });
    }

    pubnub_context_t* const                ctx_;
    pubnub_serialization_provider_t* const serial_;
    const ListenerLevel                    level_;
    void* const                            owner_;
    pubnub_listener_handle_t               handle_;

    std::mutex              mu_;
    std::condition_variable cv_;
    bool                    removed_;
    bool                    released_;
    unsigned                in_flight_;
    /** Removers blocked in remove() waiting for in-flight invocations. */
    unsigned          waiters_;
    ListenerCallbacks callbacks_;
};

/**
 * @brief Owner of every listener control block of one @c Client (internal).
 *
 * Why the blocks live here and not in the @c Listener or its @c Subscription /
 * @c SubscriptionSet: the C remove and destroy calls do not wait for the
 * dispatch pass that may still hold the block's address (see the file comment),
 * so a block may be freed only when C provably cannot reach it any more. That
 * is when C hands the same listener handle to a new registration (C reuses a
 * handle only after it has cleared the slot, which a dispatch pass defers until
 * it ends), or when @c pubnub_destroy has returned. One entry per handle value
 * keeps the storage bounded by the C listener capacity.
 *
 * Freeing on reuse is sound because @c ListenerBlock::remove() calls the C
 * remove as its last use of the block. Until that call the slot is registered,
 * so C cannot reissue the handle while the gate and drain run. From the moment
 * the C remove returns, C may reissue the handle and @c adopt() may free the
 * block; the callable destruction that follows is still safe because it uses
 * only a stack local and nothing touches the block after the C remove. Any C
 * call into the block after the C remove (a dispatch pass that had already
 * selected it) finds it removed and returns, and that pass keeps the slot until
 * it ends.
 * A subscription or set destroy also clears its listeners' slots; using such a
 * token afterwards is the documented owner-order violation.
 */
class ListenerRegistry {
  public:
    /** Allocates a registry; @c nullptr when memory runs out. */
    static ListenerRegistry* create() noexcept
    {
        ListenerRegistry* registry = new (std::nothrow) ListenerRegistry();
        if (registry == nullptr) {
            return nullptr;
        }
#if PN_CPP_HAS_EXCEPTIONS
        try {
            registry->entries_.reserve(PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS);
        } catch (...) {
            delete registry;
            return nullptr;
        }
#else
        registry->entries_.reserve(PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS);
#endif
        return registry;
    }

    ListenerRegistry(const ListenerRegistry&)            = delete;
    ListenerRegistry& operator=(const ListenerRegistry&) = delete;

    /** Frees every block; call only after @c pubnub_destroy has returned. */
    ~ListenerRegistry()
    {
        for (const Entry& entry : entries_) {
            delete entry.block;
        }
    }

    /**
     * @brief Takes ownership of @p block, which C has just registered under @p handle.
     *
     * Frees the block previously registered under the same handle: C reused the handle, so it
     * no longer reaches that block.
     */
    void adopt(pubnub_listener_handle_t handle, ListenerBlock* block) noexcept
    {
        ListenerBlock* previous = nullptr;
        {
            std::lock_guard<std::mutex> lock(mu_);
            for (Entry& entry : entries_) {
                if (entry.handle == handle) {
                    previous    = entry.block;
                    entry.block = block;
                    break;
                }
            }
            if (previous == nullptr) {
                // Capacity is reserved for PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS handle values,
                // the most C hands out, so this does not allocate. adopt() is noexcept, so a
                // growth here would terminate: assert the reservation in debug builds.
                assert(entries_.size() < entries_.capacity() && "ListenerRegistry: C issued more distinct handles than reserved");
                entries_.push_back(Entry{handle, block});
            }
        }
        delete previous;
    }

  private:
    struct Entry {
        pubnub_listener_handle_t handle;
        ListenerBlock*           block;
    };

    ListenerRegistry() noexcept = default;

    std::mutex         mu_;
    std::vector<Entry> entries_;
};

} // namespace detail

class Client;
class Subscription;
class SubscriptionSet;

/**
 * @brief Move-only token of one listener registration; destroying it removes the listener.
 *
 * Created by @c Client::add_listener (context-global: data and status events),
 * @c Subscription::add_listener and @c SubscriptionSet::add_listener (data events only while
 * the subscription or set is subscribed; no status events).
 *
 * Removal (@c remove() or the destructor): stops new invocations, waits for callbacks of this
 * listener already running on another thread, removes the C listener, then destroys the
 * callables on the removing thread before returning; when it returns the callables are gone and
 * none of them runs again. A callable may own the listener's owner (for example capture the last
 * @c std::shared_ptr to the @c Client): removal from an application thread then destroys that
 * owner after the C call, safely. From inside one of its own callbacks it does not wait (no
 * deadlock) and the callables are destroyed on the SDK thread when that callback returns. More
 * generally, whenever removal runs on the SDK thread (inside any listener callback or
 * @c Future::then callable, of this listener or not) the callables are destroyed there, so they
 * must not own the @c Client (destroying a @c Client on its SDK thread is a contract
 * violation). Do not remove a listener while holding a lock its callbacks take: the wait would
 * deadlock.
 *
 * Destruction order contract: a @c Listener is a child of its owner (the @c Client, the
 * @c Subscription or the @c SubscriptionSet it was added to) and must be destroyed or removed
 * before it, and before the @c Client in every case. Its control block is owned by the
 * @c Client: dropping an owner with live tokens does not free a running callable, but using
 * such a token afterwards (including destroying it) is a contract violation. Members and locals
 * are destroyed in reverse declaration order, so declare a @c Listener after its owner (and
 * every subscribe object after its @c Client); a @c Listener declared before its
 * @c Subscription or @c SubscriptionSet is destroyed after it, which is undefined behavior.
 *
 * Concurrency: removing one listener while other threads (including SDK-thread callbacks) add
 * or remove other listeners of the same @c Client is safe for the wrapper's own state; see
 * @c Client for the C context rule.
 *
 * Moved-from state (also after @c remove()): @c valid() is false, @c remove() returns
 * @c PUBNUB_ERR_NOT_INITIALIZED and destruction is a no-op.
 *
 * Thread safety: a @c Listener object is not synchronized; remove it from one thread.
 */
class Listener {
  public:
    /** Empty token (as moved from). */
    Listener() noexcept : block_(nullptr) {}

    Listener(const Listener&)            = delete;
    Listener& operator=(const Listener&) = delete;

    Listener(Listener&& other) noexcept : block_(other.block_)
    {
        other.block_ = nullptr;
    }

    /** Removes the held listener first (as @c remove()). Self-move is a no-op. */
    Listener& operator=(Listener&& other) noexcept
    {
        if (this != &other) {
            release();
            block_       = other.block_;
            other.block_ = nullptr;
        }
        return *this;
    }

    ~Listener()
    {
        release();
    }

    /** True while the token holds a registration. */
    bool valid() const noexcept
    {
        return block_ != nullptr;
    }

    /** Removes the listener now (see the class comment); the token becomes empty. */
    Result<void> remove()
    {
        if (block_ == nullptr) {
            return Error(
                PUBNUB_ERR_NOT_INITIALIZED,
                "Listener holds no registration (moved from or removed)");
        }
        release();
        return Result<void>();
    }

  private:
    friend class Client;
    friend class Subscription;
    friend class SubscriptionSet;

    explicit Listener(detail::ListenerBlock* block) noexcept : block_(block) {}

    /**
     * @brief Registers @p callbacks at @p level and hands the block to @p registry.
     *
     * @param owner The @c pubnub_subscription_t or @c pubnub_subscription_set_t for the bound
     *              levels; @c nullptr for the context level.
     */
    static Result<Listener> add(detail::ListenerRegistry* registry,
                                pubnub_context_t*         ctx,
                                detail::ListenerLevel     level,
                                void*                     owner,
                                ListenerCallbacks         callbacks)
    {
        detail::ListenerBlock* block = new (std::nothrow)
            detail::ListenerBlock(std::move(callbacks), ctx, level, owner);
        if (block == nullptr) {
            return Error(PUBNUB_ERR_OUT_OF_MEMORY);
        }
        const pubnub_listener_handle_t handle = block->register_with_c();
        if (handle == PUBNUB_LISTENER_HANDLE_INVALID) {
            delete block; // C kept no reference to it
            return Error(PUBNUB_ERR_LIMIT_REACHED,
                         "listener not registered: listener registry full "
                         "(PUBNUB_CFG_MAX_SUBSCRIBE_LISTENERS), stale owner or "
                         "allocation failure (a full registry is logged)");
        }
        registry->adopt(handle, block);
        return Result<Listener>(Listener(block));
    }

    void release() noexcept
    {
        if (block_ != nullptr) {
            detail::ListenerBlock* block = block_;
            block_                       = nullptr;
            block->remove();
        }
    }

    detail::ListenerBlock* block_;
};

} // namespace pubnub

#endif /* PUBNUB_ENABLE_SUBSCRIBE */

#endif /* PUBNUB_CPP_LISTENER_HPP */
