/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file future.hpp
 * @brief Move-only owner of a @c pubnub_future_t with typed result extraction.
 */

#ifndef PUBNUB_CPP_FUTURE_HPP
#define PUBNUB_CPP_FUTURE_HPP

#include <memory>
#include <new>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>

#include "pubnub/error.h"
#include "pubnub/future.h"

#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/detail/keepalive.hpp"
#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/result.hpp"

namespace pubnub {
namespace detail {

/**
 * @brief Releases @p future; @p keepalive outlives the request.
 *
 * With nothing to keep, or a request that is settled (@c Keepalive::settled),
 * this is the plain release. Otherwise the request is cancelled and waited for
 * (@c pubnub_future_cancel, then
 * @c pubnub_await) until it is settled, so the C side no longer reads the
 * memory when
 * @p keepalive is freed.
 *
 * The C layer keeps a cancellation of a composed request across a step
 * boundary (a reply that arrives in the tick that services it, or a cancel made
 * while a step callback runs) and applies it to the next step, so the wait is
 * usually one transport round trip. The loop still asks again on every pass.
 *
 * On an SDK thread running a wrapper callable the wait cannot be done (that
 * thread must service the cancellation), so the cancellation is only requested
 * and @p keepalive is parked on purpose
 * (@c park): the C side may still read it, and a leak is safer than a use after
 * free. Parked copies are never reclaimed (not even at @c Client destruction),
 * so memory is not bounded under repeated drops of a pending composed Future
 * inside callables. Only wrapper callables (@c then() callables and listeners)
 * are detected; a raw @c pubnub_async callback or another thread that runs the
 * SDK is not, and a drop there can block like @c Future::await().
 */
inline void release_keeping(pubnub_future_t            future,
                            std::unique_ptr<Keepalive> keepalive) noexcept
{
    if (keepalive && !keepalive->settled(future)) {
        if (in_wrapper_callback()) {
            static_cast<void>(pubnub_future_cancel(future));
            park(std::move(keepalive));
        } else {
            do {
                static_cast<void>(pubnub_future_cancel(future));
                static_cast<void>(pubnub_await(future));
                if (keepalive->settled(future)) {
                    break;
                }
                std::this_thread::yield();
            } while (true);
        }
    }
    release_future(future);
}

} // namespace detail

/**
 * @brief Owns one issued SDK request and yields its result as a @c Result<T>.
 *
 * Every @c Future that holds a request releases it exactly once with @c pubnub_future_release:
 * @c await() and @c then() take over the release, and the destructor releases a future that was
 * neither awaited nor given a callback. Releasing a queued request cancels it; releasing an
 * in-flight request does not abort it (C rule). The exception is a composed request that owns a
 * copy of caller memory (@c Client::send_file): see the constructor taking a keepalive.
 *
 * Result data is copied into @c T by the feature's extractor before the release, so @c T never
 * refers to slot memory. The extractor runs only for @c PUBNUB_OK. A failure carries an @c Error
 * built from the C code plus the response and service-error accessors; a cancelled future
 * (@c PUBNUB_ERR_CANCELLED, including context teardown) carries only the code.
 *
 * Lifetime: a @c Future stores the raw @c pubnub_context_t* (not the @c Client), so moving the
 * @c Client keeps it valid. It must be destroyed before the @c Client that issued it; out-of-order
 * destruction is a contract violation, not detected.
 *
 * Moved-from and consumed state: holds no request; @c valid() is false, @c ready() is true,
 * @c status() is @c PUBNUB_ERR_INVALID_ARGUMENT (like a released C future), and @c await(),
 * @c then() and @c cancel() return a @c PUBNUB_ERR_INVALID_ARGUMENT error without touching C.
 *
 * Thread safety: one @c Future is used from one thread at a time.
 *
 * @tparam T Owning result type of the feature (movable).
 */
template <class T> class Future {
  public:
    /** Copies the feature result out of a @c PUBNUB_OK future; runs before the release. */
    using Extract = T (*)(pubnub_future_t);

    /** Empty future (the moved-from state). */
    Future() noexcept : future_(empty_future()), extract_(nullptr), owns_(false)
    {
    }

    /**
     * @brief Takes ownership of @p future, issued by a feature wrapper.
     *
     * An immediate-error future (no context, or a status other than @c PUBNUB_IN_PROGRESS) is
     * owned too, so it reports its code through @c await() / @c then(). A null @p extract turns
     * a successful completion into @c PUBNUB_ERR_INTERNAL.
     */
    Future(pubnub_future_t future, Extract extract) noexcept
        : future_(future), extract_(extract), owns_(true)
    {
    }

    /**
     * @brief Like the two-argument constructor, for a request that keeps reading memory
     * @p keepalive owns after the issuing call returned (internal; see @c detail::Keepalive).
     *
     * Such a request is composed of several steps driven by the SDK thread. The C readiness gate
     * and the @c pubnub_async completion belong to its last step only, so @c await() and
     * @c then() see the end of the whole chain; @c then() hands the memory to the callable's
     * block, which frees it after the callable ran. Destroying or overwriting the @c Future
     * before completion cancels the request and waits until the SDK is done with the memory
     * (see @c detail::release_keeping), instead of letting it run on unobserved.
     * An immediate-error future never reached the request pool, so @p keepalive is dropped at
     * once.
     */
    Future(pubnub_future_t                    future,
           Extract                            extract,
           std::unique_ptr<detail::Keepalive> keepalive) noexcept
        : future_(future), extract_(extract), owns_(true)
    {
        if (future.ctx != nullptr && future.status == PUBNUB_IN_PROGRESS) {
            keepalive_ = std::move(keepalive);
        }
    }

    /** Future that only carries @p code (no request was issued). */
    static Future failed(pubnub_res_t code, Extract extract) noexcept
    {
        pubnub_future_t future = empty_future();
        future.status          = code;
        return Future(future, extract);
    }

    Future(const Future&)            = delete;
    Future& operator=(const Future&) = delete;

    Future(Future&& other) noexcept
        : future_(other.future_), extract_(other.extract_), owns_(other.owns_),
          keepalive_(std::move(other.keepalive_))
    {
        other.disown();
    }

    /** Releases the request this future holds, then takes over @p other's. Self-move is a no-op. */
    Future& operator=(Future&& other) noexcept
    {
        if (this != &other) {
            release();
            future_    = other.future_;
            extract_   = other.extract_;
            owns_      = other.owns_;
            keepalive_ = std::move(other.keepalive_);
            other.disown();
        }
        return *this;
    }

    ~Future()
    {
        release();
    }

    /** True while this object holds a request (not moved from, awaited or given a callback). */
    bool valid() const noexcept
    {
        return owns_;
    }

    /** @c pubnub_future_is_ready; true for an empty future. */
    bool is_ready() const
    {
        return owns_ ? pubnub_future_is_ready(future_) : true;
    }

    /** Same as @c is_ready(). */
    bool ready() const
    {
        return is_ready();
    }

    /** @c pubnub_future_status; @c PUBNUB_ERR_INVALID_ARGUMENT for an empty future. */
    pubnub_res_t status() const
    {
        return owns_ ? pubnub_future_status(future_) : PUBNUB_ERR_INVALID_ARGUMENT;
    }

    /** The C future, still owned by this object; do not release it. */
    pubnub_future_t native_handle() const noexcept
    {
        return future_;
    }

    /**
     * @brief Blocks until completion (@c pubnub_await), copies the result and
     * releases.
     *
     * Consumes the future. Without the SDK background thread @c pubnub_await
     * drives the request on the calling thread. If the extractor throws, the
     * result is a @c PUBNUB_ERR_OUT_OF_MEMORY / @c PUBNUB_ERR_INTERNAL error
     * and the future is still released.
     *
     * Not allowed inside a @c then() callable (on any thread, including the
     * teardown callback): @c pubnub_await has no timeout of its own, and the
     * request's transaction timeout is enforced by the processing tick, which
     * runs on the SDK thread executing the callable, so neither completion nor
     * timeout could ever arrive and it would block forever. There the future is released without waiting
     * and the result is @c PUBNUB_ERR_INVALID_ARGUMENT (a caller-side misuse,
     * like awaiting an empty future). Start follow-up requests with @c then().
     * Only wrapper completions set the guard: calling @c await() from a raw C
     * @c pubnub_async callback on the SDK thread is not detected and still
     * blocks forever.
     */
    Result<T> await() &&
    {
        if (!owns_) {
            return empty_error();
        }
        const pubnub_future_t future = future_;
        disown();
        const detail::Keepalive* composed = keepalive_.get();
        ReleaseGuard             guard(future, std::move(keepalive_));
        if (detail::in_wrapper_callback()) {
            return Error(
                PUBNUB_ERR_INVALID_ARGUMENT,
                "Future::await() called inside a then() callback or a "
                "listener; it would block the SDK thread (use then())");
        }
        pubnub_res_t status = pubnub_await(future);
        if (composed != nullptr) {
            // The C gate goes up with the last step only; this re-checks it (defence in depth).
            while (!composed->settled(future)) {
                std::this_thread::yield();
                status = pubnub_await(future);
            }
            status = pubnub_future_status(future);
        }
        return detail::settle_nothrow<T>(future, status, extract_);
    }

    /**
     * @brief Registers @p f to run once with the result (@c pubnub_async); consumes the future.
     *
     * @p f must be callable as @c void(Result<T>); it is decay-copied or moved into a wrapper-owned
     * heap block (move-only callables work) and destroyed right after it returns.
     *
     * Thread of the call:
     *  - a pending request completes on the SDK background thread (started by @c pubnub_async),
     *    outside SDK locks, so @p f may call PubNub methods; it must not destroy the @c Client;
     *  - an already complete or immediate-error future runs @p f inline, on the calling thread,
     *    before @c then() returns;
     *  - @c Client destruction runs pending callables on the destroying thread with
     *    @c PUBNUB_ERR_CANCELLED and no result data.
     *
     * Inside @p f: starting new requests and registering them with @c then() is allowed, and so
     * is destroying the (consumed) @c Future object @c then() was called on. Calling
     * @c await() is refused with an error (see @c await()). With @c PUBNUB_ERR_CANCELLED from
     * @c Client destruction, and whenever the @c Client may be being destroyed, @p f must not
     * use the @c Client or anything derived from it (see @c Client). The guard covers only
     * wrapper completions: a raw C @c pubnub_async callback that calls @c await() on the SDK
     * thread is not detected and still blocks forever.
     *
     * An exception thrown by @p f is caught and dropped; it never reaches the SDK (in both
     * @c PUBNUB_CPP_EXCEPTIONS modes). Inside @p f, @c Result::value() throws only when that
     * option is ON, and the throw is then dropped here.
     *
     * @return Success once @p f is registered or has run (for a composed request such as
     *         @c Client::send_file it runs once, after the last step). @c
     *         PUBNUB_ERR_INVALID_ARGUMENT for an
     *         empty or already consumed future (then @p f is not stored or called);
     *         @c PUBNUB_ERR_OUT_OF_MEMORY if the callable block cannot be allocated (the future
     *         stays owned and is released by the destructor).
     */
    template <class F> Result<void> then(F&& f) &&
    {
        using Fn    = typename std::decay<F>::type;
        using Store = detail::CallbackStoreFor<T, Fn>;
        static_assert(
            detail::is_result_callback<Fn, T>::value, "Future<T>::then: the callable must be invocable as void(Result<T>)");
        if (!owns_) {
            return empty_error();
        }
        Store* store = new (std::nothrow) Store(extract_, std::forward<F>(f));
        if (store == nullptr) {
            return Error(PUBNUB_ERR_OUT_OF_MEMORY);
        }
        // A composed request keeps reading its copy until its last step, which is the one C
        // completion; the block frees the copy after the callable has run.
        store->keep(std::move(keepalive_));
        const pubnub_future_t future = future_;
        disown();
        if (future.ctx == nullptr) {
            // pubnub_async rejects a future without a context and would not call back, so deliver
            // its immediate status here, the same way C delivers it for other terminal futures.
            store->complete_immediately(future);
            delete store;
            return Result<void>();
        }
        const pubnub_res_t rc =
            pubnub_async(future, &detail::CallbackStore<T>::trampoline, store);
        if (rc != PUBNUB_OK) {
            // Only reachable for arguments pubnub_async rejects without calling back.
            delete store;
            detail::release_future(future);
            return Error(rc);
        }
        return Result<void>();
    }

    /**
     * @brief Requests cancellation (@c pubnub_future_cancel); the future stays owned.
     *
     * Completion then reports @c PUBNUB_ERR_CANCELLED through @c await() or @c then(). A future
     * that is already terminal needs no cancel and also returns success.
     */
    Result<void> cancel()
    {
        if (!owns_) {
            return empty_error();
        }
        const pubnub_res_t rc = pubnub_future_cancel(future_);
        if (rc == PUBNUB_OK || rc == PUBNUB_IN_PROGRESS) {
            return Result<void>();
        }
        return Error(rc);
    }

  private:
    /** Releases on scope exit, after the return value has been built from the slot. */
    class ReleaseGuard {
      public:
        ReleaseGuard(pubnub_future_t                    future,
                     std::unique_ptr<detail::Keepalive> keepalive) noexcept
            : future_(future), keepalive_(std::move(keepalive))
        {
        }

        ReleaseGuard(const ReleaseGuard&)            = delete;
        ReleaseGuard& operator=(const ReleaseGuard&) = delete;

        ~ReleaseGuard()
        {
            detail::release_keeping(future_, std::move(keepalive_));
        }

      private:
        pubnub_future_t                    future_;
        std::unique_ptr<detail::Keepalive> keepalive_;
    };

    static pubnub_future_t empty_future() noexcept
    {
        pubnub_future_t future;
        future.ctx        = nullptr;
        future.slot_id    = PUBNUB_SLOT_ID_INVALID;
        future.generation = 0;
        future.status     = PUBNUB_ERR_INVALID_ARGUMENT;
        return future;
    }

    static Error empty_error()
    {
        return Error(
            PUBNUB_ERR_INVALID_ARGUMENT,
            "Future holds no request (moved from or already consumed)");
    }

    void disown() noexcept
    {
        future_ = empty_future();
        owns_   = false;
    }

    void release() noexcept
    {
        if (owns_) {
            detail::release_keeping(future_, std::move(keepalive_));
            disown();
        }
    }

    pubnub_future_t                    future_;
    Extract                            extract_;
    bool                               owns_;
    std::unique_ptr<detail::Keepalive> keepalive_;
};

} // namespace pubnub

#endif /* PUBNUB_CPP_FUTURE_HPP */
