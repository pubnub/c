/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file detail/callback_store.hpp
 * @brief Heap block that carries a @c Future<T>::then callable through @c pubnub_async (internal).
 *
 * Ownership: @c Future<T>::then allocates one @c CallbackStore<T> per call and passes it as the
 * @c user_data of @c pubnub_async. From then on the C layer owns the pointer until it invokes
 * @c CallbackStore<T>::trampoline, which it does exactly once, including with
 * @c PUBNUB_ERR_CANCELLED during @c pubnub_destroy (see @c pubnub_async_cb_t in future.h). The
 * trampoline deletes the block before it returns, so the block is freed exactly once and never
 * after the context is gone.
 *
 * Trampoline order, which is the wrapper's completion contract (steps 1-3 run with the thread
 * marked as inside a wrapper callback, see @c in_wrapper_callback()):
 *  1. build the @c Result<T>: on @c PUBNUB_OK the extractor copies the result data into @c T;
 *     @c PUBNUB_ERR_CANCELLED reads nothing; any other code fills an @c Error from the response
 *     and service-error accessors;
 *  2. @c pubnub_future_release on the future the C layer passed in;
 *  3. invoke the user's callable with the result;
 *  4. delete the block (destroying the callable).
 *
 * No exception unwinds into C: the trampoline is @c noexcept and, when exceptions are enabled,
 * catches everything thrown by extraction (turned into an error result) and by the callable
 * (dropped). In a @c -fno-exceptions build nothing can throw, so no handler is compiled.
 */

#ifndef PUBNUB_CPP_DETAIL_CALLBACK_STORE_HPP
#define PUBNUB_CPP_DETAIL_CALLBACK_STORE_HPP

#include <cstddef>
#include <memory>
#include <new>
#include <string>
#include <type_traits>
#include <utility>

#include "pubnub/error.h"
#include "pubnub/future.h"
#include "pubnub/response.h"
#include "pubnub/service_error.h"

#include "pubnub/cpp/detail/exceptions.hpp"
#include "pubnub/cpp/detail/keepalive.hpp"
#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/result.hpp"

namespace pubnub {

#if defined(PUBNUB_CPP_TESTING)
/*
 * Internal test seam, not part of the public contract and never set by the
 * exported pubnub_cpp target. The wrapper test build defines PUBNUB_CPP_TESTING
 * for a whole test executable (a target-level definition, so every translation
 * unit agrees) and that executable defines this function, which must forward to
 * pubnub_future_release.
 */
namespace testing {
void on_future_release(pubnub_future_t future) noexcept;
} // namespace testing
#endif

namespace detail {

/** The single release point of every wrapper-held future. */
inline void release_future(pubnub_future_t future) noexcept
{
#if defined(PUBNUB_CPP_TESTING)
    testing::on_future_release(future);
#else
    pubnub_future_release(future);
#endif
}

/**
 * @brief Per-thread flag: true while this thread runs a wrapper callback (a @c
 * then callable or a listener callable, see listener.hpp).
 *
 * @c Future::await() reads it to refuse blocking inside a callback, where it
 * would stall the SDK thread that has to complete the awaited request.
 */
inline bool& in_wrapper_callback() noexcept
{
    static thread_local bool flag = false;
    return flag;
}

/**
 * @brief True when an lvalue @p Fn can be called with an rvalue @c Result<T>
 * (C++11 replacement for @c std::is_invocable). Any return value is discarded.
 */
template <class Fn, class T> struct is_result_callback {
  private:
    template <class G>
    static auto test(int)
        -> decltype(std::declval<G&>()(std::declval<Result<T>>()),
                    std::true_type());
    template <class> static std::false_type test(...);

  public:
    static constexpr bool value = decltype(test<Fn>(0))::value;
};

/** Sets @c in_wrapper_callback() for one scope and restores the previous value on exit. */
class CallbackScope {
  public:
    CallbackScope() noexcept : previous_(in_wrapper_callback())
    {
        in_wrapper_callback() = true;
    }

    CallbackScope(const CallbackScope&)            = delete;
    CallbackScope& operator=(const CallbackScope&) = delete;

    ~CallbackScope()
    {
        in_wrapper_callback() = previous_;
    }

  private:
    bool previous_;
};

/** Copies a C view (valid only until release) into an owning string. */
inline std::string copy_view(pubnub_string_view_t view)
{
    return (view.ptr != nullptr && view.len != 0) ? std::string(view.ptr, view.len)
                                                  : std::string();
}

/**
 * @brief Builds the richest @c Error for a failed future.
 *
 * Must run before @c pubnub_future_release. A cancelled future and an
 * immediate-error future (no context) carry no response, so only the code is
 * kept. Otherwise the normalized service-error envelope, its details and
 * channels and the HTTP status are copied; the message is the service message,
 * else the response error message (which includes the transport diagnostic
 * body), else the @c pubnub_res_str text.
 */
inline Error error_from_future(pubnub_future_t future, pubnub_res_t code)
{
    if (code == PUBNUB_ERR_CANCELLED || future.ctx == nullptr) {
        return Error(code);
    }

    ServiceError           service;
    pubnub_service_error_t raw = pubnub_service_error_t();
    if (pubnub_response_service_error(future, &raw) == PUBNUB_OK) {
        service.status     = raw.status;
        service.error_flag = raw.error_flag != 0;
        service.code       = raw.code;
        service.service    = copy_view(raw.service);
        service.message    = copy_view(raw.message);
        service.source     = copy_view(raw.source);
    }
    if (service.status == 0) {
        service.status = pubnub_response_status_code(future);
    }

    const std::size_t details = pubnub_service_error_detail_count(future);
    for (std::size_t i = 0; i < details; ++i) {
        pubnub_service_error_detail_t detail = pubnub_service_error_detail_t();
        if (pubnub_service_error_detail_at(future, i, &detail) == PUBNUB_OK) {
            ServiceErrorDetail copy;
            copy.message  = copy_view(detail.message);
            copy.location = copy_view(detail.location);
            service.details.push_back(std::move(copy));
        }
    }
    const std::size_t channels = pubnub_service_error_channel_count(future);
    for (std::size_t i = 0; i < channels; ++i) {
        service.channels.push_back(
            copy_view(pubnub_service_error_channel_at(future, i)));
    }

    std::string message = service.message;
    if (message.empty()) {
        message = copy_view(pubnub_response_error_message(future));
    }
    if (message.empty()) {
        return Error(code, std::move(service));
    }
    return Error(code, std::move(message), std::move(service));
}

/**
 * @brief Converts a terminal future into a @c Result<T>; must run before release.
 *
 * @param extract Feature extractor; called only for @c PUBNUB_OK, so it never sees a cancelled
 *                or failed slot. A null extractor yields @c PUBNUB_ERR_INTERNAL.
 */
template <class T>
Result<T> settle(pubnub_future_t future,
                 pubnub_res_t    status,
                 T (*extract)(pubnub_future_t))
{
    if (status == PUBNUB_OK) {
        if (extract == nullptr) {
            return Error(PUBNUB_ERR_INTERNAL, "future has no result extractor");
        }
        return Result<T>(extract(future));
    }
    if (status == PUBNUB_IN_PROGRESS) {
        // pubnub_await and pubnub_async only report terminal codes; keep the result honest anyway.
        return Error(PUBNUB_ERR_INTERNAL, "future completed without a final status");
    }
    return error_from_future(future, status);
}

/**
 * @brief @c settle that turns anything thrown by extraction into an error result.
 *
 * Used by both completion paths (@c Future::await and the trampoline), so a throwing extractor
 * never skips the release and never escapes towards C. Anything thrown becomes
 * @c PUBNUB_ERR_OUT_OF_MEMORY (for @c std::bad_alloc) or @c PUBNUB_ERR_INTERNAL. The fallback
 * error is built without allocating (empty message, empty service error), so a second
 * allocation failure cannot reach @c std::terminate through @c noexcept; such an error has an
 * empty @c message(). Without exceptions nothing can throw and no handler is compiled.
 */
template <class T>
Result<T> settle_nothrow(pubnub_future_t future,
                         pubnub_res_t    status,
                         T (*extract)(pubnub_future_t)) noexcept
{
#if PN_CPP_HAS_EXCEPTIONS
    pubnub_res_t failure = PUBNUB_ERR_INTERNAL;
    try {
        return settle<T>(future, status, extract);
    } catch (const std::bad_alloc&) {
        failure = PUBNUB_ERR_OUT_OF_MEMORY;
    } catch (...) {
        failure = PUBNUB_ERR_INTERNAL;
    }
    // Outside the handlers: an empty std::string and a default ServiceError do not allocate.
    return Result<T>(Error(failure, std::string()));
#else
    return settle<T>(future, status, extract);
#endif
}

/**
 * @brief Owns a @c then callable until its single C completion (see the file comment).
 *
 * Not copyable or movable: its address is the @c user_data registered with @c pubnub_async.
 */
template <class T> class CallbackStore {
  public:
    using Extract = T (*)(pubnub_future_t);

    CallbackStore(const CallbackStore&)            = delete;
    CallbackStore& operator=(const CallbackStore&) = delete;

    virtual ~CallbackStore() = default;

    /** @c pubnub_async_cb_t target. @p user_data is the @c CallbackStore<T> to consume. */
    static void trampoline(pubnub_future_t future,
                           pubnub_res_t    status,
                           void*           user_data) noexcept
    {
        CallbackStore* store = static_cast<CallbackStore*>(user_data);
        if (store == nullptr) {
            release_future(future);
            return;
        }
        store->complete(future, status);
        delete store;
    }

    /** Runs the completion now with an immediate status (no C callback will come). */
    void complete_immediately(pubnub_future_t future) noexcept
    {
        complete(future, future.status);
    }

    /**
     * Takes the memory a composed request keeps reading. It is freed with the
     * block, after the user's callable: the C completion of such a request is
     * its last step, so by then nothing reads it any more.
     */
    void keep(std::unique_ptr<Keepalive> keepalive) noexcept
    {
        keepalive_ = std::move(keepalive);
    }

  protected:
    explicit CallbackStore(Extract extract) noexcept : extract_(extract) {}

  private:
    /** Calls the user's callable; implementations swallow anything it throws. */
    virtual void invoke(Result<T>&& result) noexcept = 0;

    void complete(pubnub_future_t future, pubnub_res_t status) noexcept
    {
        const CallbackScope scope;
        Result<T> result = settle_nothrow<T>(future, status, extract_);
        release_future(future);
        invoke(std::move(result));
    }

    Extract                    extract_;
    std::unique_ptr<Keepalive> keepalive_;
};

/** Concrete store for one decayed callable type @p Fn. */
template <class T, class Fn>
class CallbackStoreFor final : public CallbackStore<T> {
  public:
    template <class F>
    CallbackStoreFor(typename CallbackStore<T>::Extract extract, F&& fn)
        : CallbackStore<T>(extract), fn_(std::forward<F>(fn))
    {
    }

  private:
    void invoke(Result<T>&& result) noexcept override
    {
#if PN_CPP_HAS_EXCEPTIONS
        try {
            fn_(std::move(result));
            // NOLINTNEXTLINE(bugprone-empty-catch): deliberate, see the comment inside.
        } catch (...) {
            // Nothing may unwind into the C caller; there is no channel to report this on.
        }
#else
        fn_(std::move(result));
#endif
    }

    Fn fn_;
};

} // namespace detail
} // namespace pubnub

#endif /* PUBNUB_CPP_DETAIL_CALLBACK_STORE_HPP */
