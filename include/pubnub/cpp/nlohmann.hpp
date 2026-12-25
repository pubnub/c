/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file nlohmann.hpp
 * @brief Optional conversions between @c nlohmann::json and the wrapper's @c Json / @c JsonView.
 *
 * Available only when the build sets @c PUBNUB_CPP_NLOHMANN_JSON=ON and the consumer links
 * @c pubnub::cpp_nlohmann (which brings @c nlohmann_json::nlohmann_json); @c pubnub/cpp/pubnub.hpp
 * never includes it. Every function here works with nlohmann built with @c JSON_NOEXCEPTION and
 * with exceptions disabled: nothing throws, and invalid input is reported as an @c Error or, in
 * the plain forms, as a JSON null.
 *
 * Decisions (same in both directions unless stated):
 *  - Numbers: a signed integer maps to @c Json int. An unsigned integer above @c INT64_MAX has no
 *    @c Json integer form and becomes a double (lossy above 2^53); a smaller one stays an
 *    integer. A double maps to a double. Reading a view, a 64-bit integer the provider keeps as
 *    raw number text arrives as the matching nlohmann integer, so no precision is lost for such
 *    nodes. A number the provider already stored as a double (the default cJSON provider does
 *    this for parsed integers beyond @c int) has lost any precision above 2^53 before the adapter
 *    sees it.
 *  - NaN and infinity are not JSON. @c from_nlohmann() turns them into null, as
 *    @c nlohmann::json::dump() does; the @c Json double type never carries them.
 *  - Nesting deeper than @c kJsonMaxDepth (128 levels) fails with @c PUBNUB_ERR_SERIALIZATION when
 *    reading nlohmann, like @c JsonView::try_copy(). Reading a view is bounded by the provider's
 *    serializer.
 *  - Strings and object keys are copied by length, so an embedded NUL survives
 *    @c nlohmann::json to @c Json. A provider that stores NUL-terminated text (the default cJSON
 *    one) cannot hold such a string, so the reverse direction ends the string at the NUL there.
 *  - nlohmann binary values and the discarded value have no JSON form: the @c try_ form fails
 *    with @c PUBNUB_ERR_NOT_SUPPORTED / @c PUBNUB_ERR_INVALID_ARGUMENT, the plain form yields null
 *    (a binary or discarded member inside a container makes the whole conversion fail, never a
 *    partial result).
 *  - An invalid (default-constructed or missing-member) @c JsonView reads as JSON null, like its
 *    own accessors.
 *  - Object member order is not preserved: @c nlohmann::json is a sorted map. @c Json keeps the
 *    order members are visited in; a duplicate key keeps the last value.
 *  - A view stays borrowed: the result is an independent copy and outlives the view's tree.
 */

#ifndef PUBNUB_CPP_NLOHMANN_HPP
#define PUBNUB_CPP_NLOHMANN_HPP

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

#include "pubnub/error.h"

#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/result.hpp"

namespace pubnub {

namespace detail {

/** Recursive worker of @c try_from_nlohmann(); @p depth is the nesting level of @p value. */
inline Result<Json> nlohmann_to_json(const nlohmann::json& value, unsigned depth)
{
    if (depth > kJsonMaxDepth) {
        return Error(PUBNUB_ERR_SERIALIZATION, "JSON nesting exceeds kJsonMaxDepth");
    }
    if (value.is_null()) {
        return Json();
    }
    if (value.is_boolean()) {
        return Json(value.get<bool>());
    }
    if (value.is_number_unsigned()) {
        const nlohmann::json::number_unsigned_t number =
            value.get<nlohmann::json::number_unsigned_t>();
        if (number > static_cast<nlohmann::json::number_unsigned_t>(INT64_MAX)) {
            return Json(static_cast<double>(number));
        }
        return Json(static_cast<std::int64_t>(number));
    }
    if (value.is_number_integer()) {
        return Json(static_cast<std::int64_t>(
            value.get<nlohmann::json::number_integer_t>()));
    }
    if (value.is_number_float()) {
        const double number =
            static_cast<double>(value.get<nlohmann::json::number_float_t>());
        if (!std::isfinite(number)) {
            return Json();
        }
        return Json(number);
    }
    if (value.is_string()) {
        return Json(value.get_ref<const nlohmann::json::string_t&>());
    }
    if (value.is_array()) {
        Json out = Json::array();
        for (const nlohmann::json& item : value) {
            Result<Json> converted = nlohmann_to_json(item, depth + 1);
            if (!converted.ok()) {
                return converted;
            }
            const Result<void> pushed = out.push_back(converted.take());
            if (!pushed.ok()) {
                return pushed.error();
            }
        }
        return out;
    }
    if (value.is_object()) {
        Json out = Json::object();
        for (nlohmann::json::const_iterator it = value.begin(); it != value.end();
             ++it) {
            Result<Json> converted = nlohmann_to_json(it.value(), depth + 1);
            if (!converted.ok()) {
                return converted;
            }
            const std::string& key = it.key();
            const Result<void> stored =
                out.set(StringView(key.data(), key.size()), converted.take());
            if (!stored.ok()) {
                return stored.error();
            }
        }
        return out;
    }
    if (value.is_binary()) {
        return Error(PUBNUB_ERR_NOT_SUPPORTED,
                     "nlohmann binary values have no JSON form");
    }
    return Error(PUBNUB_ERR_INVALID_ARGUMENT,
                 "nlohmann discarded value has no JSON form");
}

} // namespace detail

/**
 * @brief Converts @p value into an owning @c Json.
 *
 * @param value Any nlohmann value; only read.
 * @return The copy, or an error for a binary or discarded value anywhere in the tree
 *         (@c PUBNUB_ERR_NOT_SUPPORTED / @c PUBNUB_ERR_INVALID_ARGUMENT) or nesting beyond
 *         @c kJsonMaxDepth (@c PUBNUB_ERR_SERIALIZATION).
 */
inline Result<Json> try_from_nlohmann(const nlohmann::json& value)
{
    return detail::guard_alloc<Result<Json>>(
        [&]() -> Result<Json> { return detail::nlohmann_to_json(value, 0); });
}

/** Like @c try_from_nlohmann(), but yields null @c Json on failure. */
inline Json from_nlohmann(const nlohmann::json& value)
{
    Result<Json> converted = try_from_nlohmann(value);
    return converted.ok() ? converted.take() : Json();
}

/**
 * @brief Converts the tree behind @p view into an independent @c nlohmann::json.
 *
 * The view is serialized with its own provider and the text is parsed back without exceptions, so
 * every node kind the provider can print (including raw number text) is covered.
 *
 * @param view Borrowed view; an invalid one yields JSON null.
 * @return The copy, or @c PUBNUB_ERR_SERIALIZATION when the provider cannot serialize the tree or
 *         the text is not valid JSON.
 */
inline Result<nlohmann::json> try_to_nlohmann(JsonView view)
{
    if (!view.valid()) {
        return nlohmann::json(nullptr);
    }
    return detail::guard_alloc<Result<nlohmann::json>>(
        [&]() -> Result<nlohmann::json> {
            const std::string text = view.to_string();
            if (text.empty()) {
                return Error(PUBNUB_ERR_SERIALIZATION,
                             "the provider could not serialize the JSON tree");
            }
            nlohmann::json parsed = nlohmann::json::parse(text, nullptr, false);
            if (parsed.is_discarded()) {
                return Error(PUBNUB_ERR_SERIALIZATION,
                             "the serialized JSON tree is not valid JSON");
            }
            return Result<nlohmann::json>(std::move(parsed));
        });
}

/** Like @c try_to_nlohmann(), but yields JSON null on failure. */
inline nlohmann::json to_nlohmann(JsonView view)
{
    Result<nlohmann::json> converted = try_to_nlohmann(view);
    return converted.ok() ? converted.take() : nlohmann::json(nullptr);
}

} // namespace pubnub

#endif /* PUBNUB_CPP_NLOHMANN_HPP */
