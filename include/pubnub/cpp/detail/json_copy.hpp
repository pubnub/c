/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file detail/json_copy.hpp
 * @brief Copies provider JSON owned by a C result into owning @c Json (internal).
 */

#ifndef PUBNUB_CPP_DETAIL_JSON_COPY_HPP
#define PUBNUB_CPP_DETAIL_JSON_COPY_HPP

#include <cstdint>

#include "pubnub/providers/serialization.h"
#include "pubnub/types.h"

#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/result.hpp"

namespace pubnub {
namespace detail {

/**
 * Copies a borrowed provider node into @p out. Returns false and leaves @p out untouched when the
 * node is missing, is a raw node, or nests deeper than @c kJsonMaxDepth. A node that is a JSON
 * null copies fine (true, @p out null), so callers can tell it from a failed copy.
 */
inline bool copy_json_node(pubnub_serialization_provider_t* serial,
                           const pubnub_json_value_t*       node,
                           Json*                            out)
{
    if (serial == nullptr || node == nullptr) {
        return false;
    }
    Result<Json> copied = JsonView(serial, node).try_copy();
    if (!copied.ok()) {
        return false;
    }
    *out = copied.take();
    return true;
}

/**
 * Parses JSON text (a view valid until the result is released) and copies it into @p out. Returns
 * false and leaves @p out untouched when the provider cannot parse it or the tree cannot be
 * copied; a text that parses to JSON null returns true with a null @p out.
 */
inline bool parse_json_text(pubnub_serialization_provider_t* serial,
                            pubnub_string_view_t             text,
                            Json*                            out)
{
    if (serial == nullptr || serial->parse == nullptr || text.ptr == nullptr) {
        return false;
    }
    JsonTree tree(serial,
                  serial->parse(serial,
                                reinterpret_cast<const std::uint8_t*>(text.ptr),
                                text.len));
    return tree.get() != nullptr && copy_json_node(serial, tree.get(), out);
}

} // namespace detail
} // namespace pubnub

#endif /* PUBNUB_CPP_DETAIL_JSON_COPY_HPP */
