/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/time.hpp
 * @brief @c Client::time and @c TimeResult (@c PUBNUB_ENABLE_TIME).
 */

#ifndef PUBNUB_CPP_FEATURES_TIME_HPP
#define PUBNUB_CPP_FEATURES_TIME_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_TIME

#include <string>
#include <utility>

#include "pubnub/error.h"
#include "pubnub/features/time.h"
#include "pubnub/future.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/result.hpp"

namespace pubnub {

/**
 * @brief Result of a successful time request.
 *
 * Owning value with no tie to the @c Client or the request slot; the timetoken
 * is copied before the future is released.
 */
class TimeResult {
  public:
    explicit TimeResult(std::string timetoken)
        : timetoken_(std::move(timetoken))
    {
    }

    /** Current server timetoken (decimal text). */
    const std::string& timetoken() const noexcept
    {
        return timetoken_;
    }

  private:
    std::string timetoken_;
};

namespace detail {

/** Extractor for @c Future<TimeResult>: copies the timetoken before release. */
inline TimeResult extract_time_result(pubnub_future_t future)
{
    return TimeResult(copy_view(pubnub_time_result_timetoken(future)));
}

} // namespace detail

/**
 * @brief Issues @c pubnub_time; see @c Future for completion, release and threading.
 *
 * A moved-from @c Client returns a completed future carrying @c PUBNUB_ERR_NOT_INITIALIZED
 * without taking a request slot. A response whose body holds no timetoken is an error
 * (@c PUBNUB_ERR_SERIALIZATION), never an empty result.
 */
inline Future<TimeResult> Client::time()
{
    using F = Future<TimeResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED, &detail::extract_time_result);
    }
    return F(pubnub_time(ctx_), &detail::extract_time_result);
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_TIME */

#endif /* PUBNUB_CPP_FEATURES_TIME_HPP */
