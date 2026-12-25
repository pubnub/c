/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/push.hpp
 * @brief Mobile push registrations: @c Client::push_add_channels, @c push_remove_channels,
 *        @c push_list_channels and @c push_remove_device with their options and owning results
 *        (@c PUBNUB_ENABLE_PUSH_NOTIFICATIONS).
 *
 * The C API knows two gateways, APNs over HTTP/2 (@c PushGateway::Apns2) and Firebase Cloud
 * Messaging (@c PushGateway::Fcm); there is no other provider.
 *
 * Every result is an owning value copied out of the C future before it is released, so it has no
 * tie to the @c Client or the request slot and may outlive both. The add, remove-channels and
 * remove-device calls have no C result accessor: success carries no data and their results are
 * empty classes.
 *
 * The list reply must be a JSON array (the C layer reports anything else as
 * @c PUBNUB_ERR_SERVER); an entry that is no string reads as an empty name but still counts.
 *
 * Accessor lifetime follows the rule of the presence header: @c channel() / @c channels() return a
 * const reference on an lvalue and the element by value on an rvalue.
 */

/*
 * Lifetime and argument notes that go with the accessor rule above.
 *
 * A const rvalue (a function returning const PushListChannelsResult, or
 * std::move of a const object) binds the lvalue form, so a reference taken
 * from it dangles once that temporary ends; copy the result out of a const
 * temporary first.
 *
 * Moved-from Client: PUBNUB_ERR_NOT_INITIALIZED is reported before the
 * arguments are checked, so it wins over PUBNUB_ERR_INVALID_ARGUMENT.
 *
 * PushGateway is an enum class, so a value outside Apns2 / Fcm (for example a
 * cast integer) is possible. The wrapper forwards it as C does: the C layer
 * treats every value other than Apns2 as Firebase Cloud Messaging
 * (push_add_channels_wire.c, pn_push_add_gateway_params), so an out-of-range
 * value behaves as Fcm.
 */

#ifndef PUBNUB_CPP_FEATURES_PUSH_HPP
#define PUBNUB_CPP_FEATURES_PUSH_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_PUSH_NOTIFICATIONS

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/features/push.h"
#include "pubnub/future.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/** Push gateway of a registration (@c pubnub_push_gateway_t). */
enum class PushGateway {
    /** Apple Push Notification service over HTTP/2; requires a topic (the C zero value). */
    Apns2 = PUBNUB_PUSH_APNS2,
    /** Firebase Cloud Messaging. */
    Fcm = PUBNUB_PUSH_FCM
};

/** APNs environment (@c pubnub_push_environment_t); ignored for FCM. */
enum class PushEnvironment {
    /** Development / sandbox certificates (default). */
    Development = PUBNUB_PUSH_ENV_DEVELOPMENT,
    /** Production certificates. */
    Production = PUBNUB_PUSH_ENV_PRODUCTION
};

/**
 * @brief Options of @c Client::push_add_channels (mirror of @c pubnub_push_add_channels_opts_t).
 *
 * Borrowed for the call only; the C side copies what it keeps. The C layer reads every string as a
 * C string, so a non-empty view must be NUL-terminated and text after an embedded NUL is ignored.
 * @c device and @c channels are required and non-empty. For @c PushGateway::Apns2 (also the
 * default value) @c topic must be set (an empty one is forwarded, as in C); it is ignored for FCM.
 */
struct PushAddChannelsOptions {
    /** Device token (hex APNs token or FCM registration token). */
    StringView device;
    /** Gateway of the token. */
    PushGateway gateway = PushGateway::Apns2;
    /** Comma-separated channel names to register. */
    StringView channels;
    /** APNs topic (bundle id); required for APNs2, ignored for FCM. */
    StringView topic;
    /** APNs environment; ignored for FCM. */
    PushEnvironment environment = PushEnvironment::Development;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::push_remove_channels (mirror of
 *        @c pubnub_push_remove_channels_opts_t).
 *
 * Borrowed for the call only; fields follow the rules of @c PushAddChannelsOptions.
 */
struct PushRemoveChannelsOptions {
    /** Device token. */
    StringView device;
    /** Gateway of the token. */
    PushGateway gateway = PushGateway::Apns2;
    /** Comma-separated channel names to unregister. */
    StringView channels;
    /** APNs topic (bundle id); required for APNs2, ignored for FCM. */
    StringView topic;
    /** APNs environment; ignored for FCM. */
    PushEnvironment environment = PushEnvironment::Development;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::push_list_channels (mirror of
 *        @c pubnub_push_list_channels_opts_t).
 *
 * Borrowed for the call only; @c device and @c topic follow the rules of
 * @c PushAddChannelsOptions.
 */
struct PushListChannelsOptions {
    /** Device token. */
    StringView device;
    /** Gateway of the token. */
    PushGateway gateway = PushGateway::Apns2;
    /** APNs topic (bundle id); required for APNs2, ignored for FCM. */
    StringView topic;
    /** APNs environment; ignored for FCM. */
    PushEnvironment environment = PushEnvironment::Development;
    /** Pagination cursor; null or empty starts from the beginning (no parameter is sent). */
    StringView start;
    /** Maximum channels per page; 0 is the server default, values above 1000 are sent as 1000. */
    std::uint16_t count = 0;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Options of @c Client::push_remove_device (mirror of
 *        @c pubnub_push_remove_device_opts_t).
 *
 * Borrowed for the call only; fields follow the rules of @c PushAddChannelsOptions.
 */
struct PushRemoveDeviceOptions {
    /** Device token. */
    StringView device;
    /** Gateway of the token. */
    PushGateway gateway = PushGateway::Apns2;
    /** APNs topic (bundle id); required for APNs2, ignored for FCM. */
    StringView topic;
    /** APNs environment; ignored for FCM. */
    PushEnvironment environment = PushEnvironment::Development;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/** Result of @c Client::push_add_channels. The C API has no result accessor. */
class PushAddChannelsResult {};

/** Result of @c Client::push_remove_channels. The C API has no result accessor. */
class PushRemoveChannelsResult {};

/** Result of @c Client::push_remove_device. The C API has no result accessor. */
class PushRemoveDeviceResult {};

/** Result of @c Client::push_list_channels: the channels registered for the device. */
class PushListChannelsResult {
  public:
    /** An empty list (zero channels). */
    PushListChannelsResult() = default;

    /** A list holding @p channels, in order; built by the wrapper from the C accessors. */
    explicit PushListChannelsResult(std::vector<std::string> channels)
        : channels_(std::move(channels))
    {
    }

    /** Number of channels (entries that are no string count and read as empty names). */
    std::size_t channel_count() const noexcept
    {
        return channels_.size();
    }

    /** Channel name at @p index; empty when out of range or when the entry was no string. */
    const std::string& channel(std::size_t index) const& noexcept
    {
        static const std::string empty;
        return index < channels_.size() ? channels_[index] : empty;
    }

    /** Rvalue form: the name by value, so it does not dangle on a temporary. */
    std::string channel(std::size_t index) &&
    {
        return index < channels_.size() ? std::move(channels_[index])
                                        : std::string();
    }

    /** All channel names. */
    const std::vector<std::string>& channels() const& noexcept
    {
        return channels_;
    }

    /** Rvalue form: the vector by value, so a range-for over a temporary is safe. */
    std::vector<std::string> channels() &&
    {
        return std::move(channels_);
    }

  private:
    std::vector<std::string> channels_;
};

namespace detail {

/** Extractor for @c Future<PushAddChannelsResult>: there is nothing to copy. */
inline PushAddChannelsResult extract_push_add_channels_result(pubnub_future_t)
{
    return PushAddChannelsResult();
}

/** Extractor for @c Future<PushRemoveChannelsResult>: there is nothing to copy. */
inline PushRemoveChannelsResult extract_push_remove_channels_result(pubnub_future_t)
{
    return PushRemoveChannelsResult();
}

/** Extractor for @c Future<PushRemoveDeviceResult>: there is nothing to copy. */
inline PushRemoveDeviceResult extract_push_remove_device_result(pubnub_future_t)
{
    return PushRemoveDeviceResult();
}

/** Extractor for @c Future<PushListChannelsResult>; copies every name before the release. */
inline PushListChannelsResult extract_push_list_channels_result(pubnub_future_t future)
{
    const pubnub_push_list_channels_result_t raw =
        pubnub_push_list_channels_result(future);
    std::vector<std::string> channels;
    channels.reserve(raw.channel_count);
    for (std::size_t i = 0; i < raw.channel_count; ++i) {
        channels.push_back(
            copy_view(pubnub_push_list_channels_result_channel_at(future, i)));
    }
    return PushListChannelsResult(std::move(channels));
}

/** The C layer's check shared by all four calls: a non-empty device (push_api.c). */
inline bool valid_push_target(StringView  device,
                              PushGateway gateway,
                              StringView  topic) noexcept
{
    return has_c_text(device)
        && (gateway != PushGateway::Apns2 || c_text(topic) != nullptr);
}

} // namespace detail

/**
 * @brief Issues @c pubnub_push_add_channels; see @c Future for completion, release and threading.
 *
 * A failure known before sending comes back as a future that is already complete and takes no
 * request slot: @c PUBNUB_ERR_NOT_INITIALIZED for a moved-from @c Client and
 * @c PUBNUB_ERR_INVALID_ARGUMENT when @c device or @c channels is null or empty, or the gateway is
 * APNs2 and @c topic is null (the C layer rejects the same, see the checks at the top of
 * @c pubnub_push_add_channels in push_api.c), and the errors of the C call itself such as
 * @c PUBNUB_ERR_QUEUE_FULL.
 */
inline Future<PushAddChannelsResult>
Client::push_add_channels(const PushAddChannelsOptions& options)
{
    using F = Future<PushAddChannelsResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_push_add_channels_result);
    }
    if (!detail::valid_push_target(options.device, options.gateway, options.topic)
        || !detail::has_c_text(options.channels)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_push_add_channels_result);
    }

    pubnub_push_add_channels_opts_t c = pubnub_push_add_channels_opts_t();
    c.device                          = detail::c_text(options.device);
    c.gateway     = static_cast<pubnub_push_gateway_t>(options.gateway);
    c.channels    = detail::c_text(options.channels);
    c.topic       = detail::c_text(options.topic);
    c.environment = static_cast<pubnub_push_environment_t>(options.environment);
    c.timeout_ms  = options.timeout_ms;
    return F(pubnub_push_add_channels(ctx_, &c),
             &detail::extract_push_add_channels_result);
}

/**
 * @brief Issues @c pubnub_push_remove_channels; see @c Future for completion,
 * release and threading.
 *
 * Failures known before sending are the same as for @c push_add_channels.
 */
inline Future<PushRemoveChannelsResult>
Client::push_remove_channels(const PushRemoveChannelsOptions& options)
{
    using F = Future<PushRemoveChannelsResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_push_remove_channels_result);
    }
    if (!detail::valid_push_target(options.device, options.gateway, options.topic)
        || !detail::has_c_text(options.channels)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_push_remove_channels_result);
    }

    pubnub_push_remove_channels_opts_t c = pubnub_push_remove_channels_opts_t();
    c.device                             = detail::c_text(options.device);
    c.gateway     = static_cast<pubnub_push_gateway_t>(options.gateway);
    c.channels    = detail::c_text(options.channels);
    c.topic       = detail::c_text(options.topic);
    c.environment = static_cast<pubnub_push_environment_t>(options.environment);
    c.timeout_ms  = options.timeout_ms;
    return F(pubnub_push_remove_channels(ctx_, &c),
             &detail::extract_push_remove_channels_result);
}

/**
 * @brief Issues @c pubnub_push_list_channels; see @c Future for completion, release and
 *        threading.
 *
 * A moved-from @c Client returns an already complete future carrying
 * @c PUBNUB_ERR_NOT_INITIALIZED; a null or empty @c device, or APNs2 with a null @c topic, gives
 * @c PUBNUB_ERR_INVALID_ARGUMENT (the C layer rejects the same); neither takes a request slot.
 */
inline Future<PushListChannelsResult>
Client::push_list_channels(const PushListChannelsOptions& options)
{
    using F = Future<PushListChannelsResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_push_list_channels_result);
    }
    if (!detail::valid_push_target(options.device, options.gateway, options.topic)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_push_list_channels_result);
    }

    pubnub_push_list_channels_opts_t c = pubnub_push_list_channels_opts_t();
    c.device                           = detail::c_text(options.device);
    c.gateway     = static_cast<pubnub_push_gateway_t>(options.gateway);
    c.topic       = detail::c_text(options.topic);
    c.environment = static_cast<pubnub_push_environment_t>(options.environment);
    c.start       = detail::c_text(options.start);
    c.count       = options.count;
    c.timeout_ms  = options.timeout_ms;
    return F(pubnub_push_list_channels(ctx_, &c),
             &detail::extract_push_list_channels_result);
}

/**
 * @brief Issues @c pubnub_push_remove_device, which removes the device from
 * every registration; see @c Future for completion, release and threading.
 *
 * Failures known before sending are the same as for @c push_list_channels.
 */
inline Future<PushRemoveDeviceResult>
Client::push_remove_device(const PushRemoveDeviceOptions& options)
{
    using F = Future<PushRemoveDeviceResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_push_remove_device_result);
    }
    if (!detail::valid_push_target(options.device, options.gateway, options.topic)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_push_remove_device_result);
    }

    pubnub_push_remove_device_opts_t c = pubnub_push_remove_device_opts_t();
    c.device                           = detail::c_text(options.device);
    c.gateway     = static_cast<pubnub_push_gateway_t>(options.gateway);
    c.topic       = detail::c_text(options.topic);
    c.environment = static_cast<pubnub_push_environment_t>(options.environment);
    c.timeout_ms  = options.timeout_ms;
    return F(pubnub_push_remove_device(ctx_, &c),
             &detail::extract_push_remove_device_result);
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_PUSH_NOTIFICATIONS */

#endif /* PUBNUB_CPP_FEATURES_PUSH_HPP */
