/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file features/publish.hpp
 * @brief @c Client::publish, @c PublishOptions and @c PublishResult (@c PUBNUB_ENABLE_PUBLISH).
 */

#ifndef PUBNUB_CPP_FEATURES_PUBLISH_HPP
#define PUBNUB_CPP_FEATURES_PUBLISH_HPP

#include "pubnub/config.h"

#if PUBNUB_ENABLE_PUBLISH

#include <cstdint>
#include <string>
#include <utility>

#include "pubnub/error.h"
#include "pubnub/features/publish.h"
#include "pubnub/future.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/detail/callback_store.hpp"
#include "pubnub/cpp/detail/payload.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/** HTTP method of a publish request (@c pubnub_publish_method_t). */
enum class PublishMethod {
    /** Message in the URL path (default). */
    Get = PUBNUB_PUBLISH_METHOD_GET,
    /** Message in the request body. */
    Post = PUBNUB_PUBLISH_METHOD_POST
};

/** Message persistence of a publish request (@c pubnub_publish_store_t). */
enum class PublishStore {
    /** The keyset decides (default); no @c store parameter is sent. */
    AccountDefault = PUBNUB_PUBLISH_STORE_ACCOUNT_DEFAULT,
    /** Persist the message. */
    Yes = PUBNUB_PUBLISH_STORE_YES,
    /** Do not persist the message. */
    No = PUBNUB_PUBLISH_STORE_NO
};

/** Request-body compression preference (@c pubnub_publish_compress_t). */
enum class PublishCompress {
    /** Follow the build's @c PUBNUB_ENABLE_REQUEST_COMPRESSION setting (default). */
    Default = PUBNUB_PUBLISH_COMPRESS_DEFAULT,
    /** Compress the body (only a POST publish has one). */
    Yes = PUBNUB_PUBLISH_COMPRESS_YES,
    /** Send the body uncompressed. */
    No = PUBNUB_PUBLISH_COMPRESS_NO
};

/**
 * @brief Mirror of @c pubnub_publish_opts_t with the same zero defaults.
 *
 * A default-constructed value holds exactly @c PUBNUB_PUBLISH_OPTS_INIT; only
 * @c channel and one payload form must be set. Everything is borrowed for the
 * @c Client::publish call only: the C side serializes or copies what it keeps
 * before the call returns, so the strings, the @c Json values and the options
 * object itself may be destroyed while the returned @c Future is still pending.
 *
 * Payload: exactly one of @c message (raw JSON text) and @c message_value (a @c
 * Json) must be set. A null @c message view means "not set"; a non-null view,
 * even an empty one, is the text form and is forwarded as the C layer does
 * (an empty text is not valid JSON and the server rejects it). @c Json
 * is converted to a provider tree for the call and destroyed right after it;
 * the C side serializes the tree into the same bytes as the equivalent raw
 * text. The text is not parsed by the wrapper or by C: invalid JSON reaches the
 * server, which answers with a @c PUBNUB_ERR_SERVER error. @c meta and @c
 * meta_value follow the same pattern for the filter metadata, except that both
 * may be unset and a non-null empty @c meta is passed on as empty text.
 *
 * Text views: a null view passes @c NULL and a non-null empty view passes @c ""
 * (never read).
 * @c channel and @c custom_message_type reach C as C strings, so a non-empty
 * view must be NUL-terminated at @c data()[size()]. @c message and @c meta are
 * length-counted, so any non-empty view works, including a substring of a
 * larger buffer.
 *
 * Threading: a plain value; use it from one thread at a time.
 */
struct PublishOptions {
    /** Target channel (required). */
    StringView channel;
    /** Raw JSON text payload; mutually exclusive with @c message_value. */
    StringView message;
    /** Payload as a @c Json value; mutually exclusive with @c message. Borrowed for the call. */
    const Json*     message_value = nullptr;
    PublishMethod   method        = PublishMethod::Get;
    PublishCompress compress      = PublishCompress::Default;
    PublishStore    store         = PublishStore::AccountDefault;
    /** Hours to keep the message; 0 is the account default. Not sent with @c PublishStore::No. */
    unsigned int ttl = 0;
    /** Raw JSON text of the filter metadata; mutually exclusive with @c meta_value. */
    StringView meta;
    /** Filter metadata as a @c Json value; mutually exclusive with @c meta. Borrowed. */
    const Json* meta_value = nullptr;
    /** User-defined message type label (the C layer documents 3-50 characters). */
    StringView custom_message_type;
    /** Per-request timeout in milliseconds; 0 uses the context transaction timeout. */
    std::uint32_t timeout_ms = 0;
};

/**
 * @brief Result of a successful publish.
 *
 * Owning value: the timetoken is copied out of the C future before it is released, so a
 * @c PublishResult has no tie to the @c Client or the request slot and may outlive both.
 * Timetokens are opaque decimal text everywhere in the wrapper (@c PublishResult, @c SignalResult,
 * @c TimeResult), the same form @c Client::subscribe_restore takes. A plain value; copies are
 * independent.
 */
class PublishResult {
  public:
    explicit PublishResult(std::string timetoken)
        : timetoken_(std::move(timetoken))
    {
    }

    /** 17-digit server timetoken of the published message (decimal text). */
    const std::string& timetoken() const noexcept
    {
        return timetoken_;
    }

  private:
    std::string timetoken_;
};

namespace detail {

/** Extractor for @c Future<PublishResult>: copies the timetoken before release. */
inline PublishResult extract_publish_result(pubnub_future_t future)
{
    return PublishResult(copy_view(pubnub_publish_result_timetoken(future)));
}

/** Converts a typed enum to its C value; false when it holds none of the declared values. */
inline bool to_c(PublishMethod value, pubnub_publish_method_t* out) noexcept
{
    switch (value) {
    case PublishMethod::Get:
    case PublishMethod::Post:
        *out = static_cast<pubnub_publish_method_t>(value);
        return true;
    }
    return false;
}

inline bool to_c(PublishStore value, pubnub_publish_store_t* out) noexcept
{
    switch (value) {
    case PublishStore::AccountDefault:
    case PublishStore::Yes:
    case PublishStore::No:
        *out = static_cast<pubnub_publish_store_t>(value);
        return true;
    }
    return false;
}

inline bool to_c(PublishCompress value, pubnub_publish_compress_t* out) noexcept
{
    switch (value) {
    case PublishCompress::Default:
    case PublishCompress::Yes:
    case PublishCompress::No:
        *out = static_cast<pubnub_publish_compress_t>(value);
        return true;
    }
    return false;
}

} // namespace detail

/**
 * @brief Issues @c pubnub_publish; see @c Future for completion, release and threading.
 *
 * Every failure comes back as a future that is already complete and carries the error; no
 * request slot is taken for it:
 * - @c PUBNUB_ERR_NOT_INITIALIZED: this @c Client was moved from.
 * - @c PUBNUB_ERR_INVALID_ARGUMENT: empty channel, no payload or both payload forms, both
 *   @c meta forms, or an enum value outside its declared values. Nothing was
 *   converted or sent.
 * - @c PUBNUB_ERR_SERIALIZATION and other @c Json conversion errors (see @c Json).
 * - Errors of the C call itself (missing publish key, queue full, ...), unchanged.
 * A server or transport failure arrives later through @c await() / @c then() with the details
 * of @c Error.
 */
inline Future<PublishResult> Client::publish(const PublishOptions& options)
{
    using F = Future<PublishResult>;
    if (ctx_ == nullptr) {
        return F::failed(PUBNUB_ERR_NOT_INITIALIZED,
                         &detail::extract_publish_result);
    }

    pubnub_publish_opts_t c = pubnub_publish_opts_t();
    if (!detail::valid_payload_target(
            options.channel, options.message, options.message_value)
        || (!options.meta.is_null() && options.meta_value != nullptr)
        || !detail::to_c(options.method, &c.method)
        || !detail::to_c(options.store, &c.store)
        || !detail::to_c(options.compress, &c.compress)) {
        return F::failed(PUBNUB_ERR_INVALID_ARGUMENT,
                         &detail::extract_publish_result);
    }

    pubnub_serialization_provider_t* serial = pubnub_serialization(ctx_);
    Result<detail::JsonTree>         message_tree =
        detail::optional_tree(options.message_value, serial);
    if (!message_tree.ok()) {
        return F::failed(message_tree.error().code(),
                         &detail::extract_publish_result);
    }
    Result<detail::JsonTree> meta_tree =
        detail::optional_tree(options.meta_value, serial);
    if (!meta_tree.ok()) {
        return F::failed(meta_tree.error().code(), &detail::extract_publish_result);
    }

    c.channel             = detail::c_text(options.channel);
    c.message             = detail::c_text(options.message);
    c.message_len         = options.message.size();
    c.message_value       = message_tree.value().get();
    c.ttl                 = options.ttl;
    c.meta                = detail::c_text(options.meta);
    c.meta_len            = options.meta.size();
    c.meta_value          = meta_tree.value().get();
    c.custom_message_type = detail::c_text(options.custom_message_type);
    c.timeout_ms          = options.timeout_ms;

    // The trees are borrowed by pubnub_publish and destroyed by their guards after it returns.
    return F(pubnub_publish(ctx_, &c), &detail::extract_publish_result);
}

} // namespace pubnub

#endif /* PUBNUB_ENABLE_PUBLISH */

#endif /* PUBNUB_CPP_FEATURES_PUBLISH_HPP */
