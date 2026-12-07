/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file detail/payload.hpp
 * @brief Shared argument checks and @c Json conversion for the publish-like features (internal).
 */

#ifndef PUBNUB_CPP_DETAIL_PAYLOAD_HPP
#define PUBNUB_CPP_DETAIL_PAYLOAD_HPP

#include "pubnub/providers/serialization.h"

#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {
namespace detail {

/**
 * @brief Checks the arguments every publish-like call needs before any C call is made.
 *
 * Valid means: a non-empty channel, and exactly one payload form. A null view means "not set";
 * a non-null view, including an empty one, is the text form and is forwarded as the C layer
 * treats it (the C layer checks only null versus non-null, so an empty text reaches the server).
 * The C layer rejects an empty channel and a missing or doubled payload with the same code;
 * checking here as well avoids converting a @c Json first.
 */
inline bool valid_payload_target(StringView  channel,
                                 StringView  message,
                                 const Json* message_value) noexcept
{
    if (channel.empty()) {
        return false;
    }
    const bool text_set = !message.is_null();
    const bool tree_set = message_value != nullptr;
    return text_set != tree_set;
}

/**
 * @brief Converts an optional @c Json into a provider tree for one C call.
 *
 * A null @p value yields an empty guard (the C field stays @c NULL). The guard destroys the tree
 * when it goes out of scope, which is after the C call returned: the tree is borrowed by the
 * call and the C side serializes it before returning.
 */
inline Result<JsonTree> optional_tree(const Json*                      value,
                                      pubnub_serialization_provider_t* serial)
{
    if (value == nullptr) {
        return JsonTree();
    }
    return value->to_tree(serial);
}

} // namespace detail
} // namespace pubnub

#endif /* PUBNUB_CPP_DETAIL_PAYLOAD_HPP */
