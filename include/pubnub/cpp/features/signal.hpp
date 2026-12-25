/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/signal.hpp
 * @brief @c Client::signal, @c SignalOptions and @c SignalResult (@c PUBNUB_ENABLE_SIGNAL).
 */

#ifndef PUBNUB_CPP_FEATURES_SIGNAL_HPP
#define PUBNUB_CPP_FEATURES_SIGNAL_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_SIGNAL

#include <cstdint>
#include <string>
#include <utility>

#include "pubnub/error.h"
#include "pubnub/features/signal.h"
#include "pubnub/future.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/detail/payload.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/**
 * @brief Mirror of @c pubnub_signal_opts_t with the same zero defaults.
 *
 * Borrowed for the @c Client::signal call only, with the same rules as @c
 * PublishOptions: exactly one of @c message (raw JSON text; a non-null empty view is
 * forwarded) and @c message_value (a @c Json converted for the call), a non-empty channel, and
 * the same text-view conventions (null view is @c NULL, a non-null empty view
 * is @c "", @c channel and @c custom_message_type need NUL termination when non-empty,
 * @c message is length-counted). A signal is always an HTTP GET and is not
 * stored; the server enforces a small payload limit.
 *
 * Threading: a plain value; use it from one thread at a time.
 */
struct SignalOptions {
    /** Target channel (required). */
    StringView channel;
    /** Raw JSON text payload; mutually exclusive with @c message_value. */
    StringView message;
    /** Payload as a @c Json value; mutually exclusive with @c message. Borrowed for the call. */
    const Json* message_value = nullptr;
    /** User-defined message type label (the C layer documents 3-50 characters). */
    StringView custom_message_type;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Result of a successful signal.
 *
 * Owning value with no tie to the @c Client or the request slot; the timetoken
 * is copied before the future is released.
 */
class SignalResult {
  public:
    explicit SignalResult(std::string timetoken)
        : timetoken_(std::move(timetoken))
    {
    }

    /** Server timetoken of the signal (decimal text). */
    const std::string& timetoken() const noexcept
    {
        return timetoken_;
    }

  private:
    std::string timetoken_;
};

namespace detail {

/** Extractor for @c Future<SignalResult>: copies the timetoken before release. */
inline SignalResult extract_signal_result(pubnub_future_t future)
{
    return SignalResult(copy_view(pubnub_signal_result_timetoken(future)));
}

} // namespace detail

/**
 * @brief Issues @c pubnub_signal; see @c Future for completion, release and threading.
 *
 * Failures that are known before sending come back as a future that is already complete and
 * takes no request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client,
 * @c PUBNUB_ERR_INVALID_ARGUMENT for an empty channel, no payload, or both payload forms
 * (nothing is converted or sent), @c Json conversion errors, and the errors of the C
 * call itself. Server and transport failures arrive through @c await() / @c then().
 */
inline Future<SignalResult> Client::signal(const SignalOptions& options)
{
    using F = Future<SignalResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED, &detail::extract_signal_result);
    }
    if (!detail::valid_payload_target(
            options.channel, options.message, options.message_value)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_signal_result);
    }

    Result<detail::JsonTree> tree =
        detail::optional_tree(options.message_value, pubnub_serialization(ctx_));
    if (!tree.ok()) {
        return F::failed(tree.error().code(), &detail::extract_signal_result);
    }

    pubnub_signal_opts_t c = pubnub_signal_opts_t();
    c.channel              = detail::c_text(options.channel);
    c.message              = detail::c_text(options.message);
    c.message_len          = options.message.size();
    c.message_value        = tree.value().get();
    c.custom_message_type  = detail::c_text(options.custom_message_type);
    c.timeout_ms           = options.timeout_ms;

    // The tree is borrowed by pubnub_signal and destroyed by its guard after it returns.
    return F(pubnub_signal(ctx_, &c), &detail::extract_signal_result);
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_SIGNAL */

#endif /* PUBNUB_CPP_FEATURES_SIGNAL_HPP */
