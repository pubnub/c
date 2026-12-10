/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file json.hpp
 * @brief Owning @c Json value, borrowed @c JsonView and the C-tree conversion between them.
 *
 * @c Json is plain C++ data (standard containers; the wrapper is hosted-only). It reaches the C
 * side only through @c Json::to_tree(), which builds a tree with a serialization provider;
 * @c detail::JsonTree destroys that tree unless ownership is handed to the C API.
 *
 * Limits:
 *  - Nesting deeper than @c kJsonMaxDepth (128 levels) fails conversion with
 *    @c PUBNUB_ERR_SERIALIZATION; conversion and copy recurse, so the bound keeps stack use fixed.
 *    Destroying a deeper user-built @c Json still recurses through the standard containers, so do
 *    not build such values.
 *  - Integers outside the provider's @c int range are emitted as verbatim raw number text, which
 *    needs the provider's @c value_create_raw; without it the conversion fails with
 *    @c PUBNUB_ERR_NOT_SUPPORTED.
 *  - NaN and infinity are not JSON; converting them fails with @c PUBNUB_ERR_SERIALIZATION.
 *  - Construction rules are decided by type width, never by platform typedef luck: unsigned
 *    integers of 64 bits or more are deleted (the value may not fit int64; cast explicitly), so
 *    @c std::size_t works only where it is narrower than 64 bits; @c char, @c wchar_t,
 *    @c char16_t and @c char32_t are deleted (text or number is ambiguous); @c bool is accepted
 *    only as exactly @c bool; pointers other than @c const char* / @c char* are deleted.
 */

#ifndef PUBNUB_CPP_JSON_HPP
#define PUBNUB_CPP_JSON_HPP

#include <climits>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "pubnub/error.h"
#include "pubnub/json.h"
#include "pubnub/providers/serialization.h"

#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/** Maximum nesting depth accepted by tree conversion and view copying. */
constexpr unsigned kJsonMaxDepth = 128;

/** Upper bound for the serialized text produced by the growing-buffer serialize step. */
constexpr std::size_t kJsonMaxSerializedBytes =
    static_cast<std::size_t>(64) * 1024 * 1024;

enum class JsonType { Null, Bool, Int, Double, String, Array, Object, Raw };

namespace detail {

/**
 * @brief Owns a provider-built JSON tree and destroys it with @c pubnub_json_destroy.
 *
 * Call @c release() when ownership moves to the C API (for example after a successful
 * @c pubnub_json_object_set or when a feature consumes the tree).
 */
class JsonTree {
  public:
    JsonTree() noexcept : serial_(nullptr), root_(nullptr) {}

    JsonTree(pubnub_serialization_provider_t* serial, pubnub_json_value_t* root) noexcept
        : serial_(serial), root_(root)
    {
    }

    JsonTree(const JsonTree&)            = delete;
    JsonTree& operator=(const JsonTree&) = delete;

    JsonTree(JsonTree&& other) noexcept
        : serial_(other.serial_), root_(other.release())
    {
    }

    JsonTree& operator=(JsonTree&& other) noexcept
    {
        if (this != &other) {
            reset();
            serial_ = other.serial_;
            root_   = other.release();
        }
        return *this;
    }

    ~JsonTree()
    {
        reset();
    }

    pubnub_json_value_t* get() const noexcept
    {
        return root_;
    }

    pubnub_serialization_provider_t* serial() const noexcept
    {
        return serial_;
    }

    /** Gives up ownership without destroying the tree. */
    pubnub_json_value_t* release() noexcept
    {
        pubnub_json_value_t* root = root_;
        root_                     = nullptr;
        return root;
    }

    void reset() noexcept
    {
        pubnub_json_destroy(serial_, root_);
        root_ = nullptr;
    }

  private:
    pubnub_serialization_provider_t* serial_;
    pubnub_json_value_t*             root_;
};

/**
 * @brief Serializes @p value into text, growing the buffer until it fits.
 *
 * The provider reports an undersized buffer as @c PUBNUB_ERR_BUFFER_TOO_SMALL;
 * any other error is returned unchanged.
 */
inline Result<std::string> serialize_tree(pubnub_serialization_provider_t* serial,
                                          const pubnub_json_value_t* value)
{
    if (serial == nullptr || serial->serialize == nullptr || value == nullptr) {
        return Error(PUBNUB_ERR_INVALID_ARGUMENT);
    }
    return guard_alloc<Result<std::string>>([&]() -> Result<std::string> {
        std::string buffer(256, '\0');
        for (;;) {
            std::size_t  written = 0;
            pubnub_res_t res =
                serial->serialize(serial,
                                  value,
                                  reinterpret_cast<std::uint8_t*>(&buffer[0]),
                                  buffer.size(),
                                  &written);
            if (res == PUBNUB_OK) {
                buffer.resize(written);
                return Result<std::string>(std::move(buffer));
            }
            if (res != PUBNUB_ERR_BUFFER_TOO_SMALL
                || buffer.size() >= kJsonMaxSerializedBytes) {
                return Error(res);
            }
            buffer.assign(buffer.size() * 2, '\0');
        }
    });
}

} // namespace detail

class Json;

namespace detail {

template <class T>
struct is_char_type
    : std::integral_constant<bool,
                             std::is_same<T, char>::value || std::is_same<T, wchar_t>::value
                                 || std::is_same<T, char16_t>::value
                                 || std::is_same<T, char32_t>::value> {};

/** Integral types @c Json accepts: not bool, not a character type, not unsigned 64-bit+. */
template <class I>
struct is_json_int
    : std::integral_constant<bool,
                             std::is_integral<I>::value && !std::is_same<I, bool>::value
                                 && !is_char_type<I>::value
                                 && !(std::is_unsigned<I>::value && sizeof(I) >= 8)> {
};

/** Integral types that are rejected on purpose (deleted constructor). */
template <class I>
struct is_json_rejected_int
    : std::integral_constant<bool,
                             std::is_integral<I>::value && !std::is_same<I, bool>::value
                                 && !is_json_int<I>::value> {};

inline Result<JsonTree> build_tree(pubnub_serialization_provider_t* serial,
                                   const Json&                      json,
                                   unsigned                         depth);
} // namespace detail

/**
 * @brief Owning JSON value: null, bool, int64, double, string, array or object.
 *
 * Objects keep insertion order and unique keys. Initializer lists follow the nlohmann rule: a
 * list whose every element is a two-element array with a string first element is an object,
 * anything else is an array, so @c Json{{"a",1},{"b",{1,2}}} is the object {"a":1,"b":[1,2]}.
 * Use @c Json::object() and @c Json::array() for the empty containers. Braces with a single
 * @c Json element wrap it in an array; use parentheses to copy.
 */
class Json {
  public:
    Json() noexcept : type_(JsonType::Null)
    {
        scalar_.i = 0;
    }

    Json(std::nullptr_t) noexcept : Json() {}

    /** Exactly @c bool: no pointer or other implicit conversion becomes a JSON boolean. */
    template <class B, typename std::enable_if<std::is_same<B, bool>::value, int>::type = 0>
    Json(B value) noexcept : type_(JsonType::Bool)
    {
        scalar_.b = value;
    }

    /** Integers that fit int64 for every value (see @c detail::is_json_int). */
    template <class I, typename std::enable_if<detail::is_json_int<I>::value, int>::type = 0>
    Json(I value) noexcept : type_(JsonType::Int)
    {
        scalar_.i = static_cast<std::int64_t>(value);
    }

    /**
     * Rejected: character types (text or number is ambiguous; build a string or
     * cast to a numeric type) and unsigned integers of 64 bits or more (the
     * value may not fit int64; cast explicitly). The rule depends only on the
     * type's width, so @c std::size_t is accepted exactly on platforms where it
     * is narrower than 64 bits.
     */
    template <class I,
              typename std::enable_if<detail::is_json_rejected_int<I>::value, int>::type = 0>
    Json(I) = delete;

    /** Rejects every pointer except the character pointers handled below. */
    template <class P,
              typename std::enable_if<!detail::is_char_type<typename std::remove_cv<P>::type>::value,
                                      int>::type = 0>
    Json(P*) = delete;

    template <class F, typename std::enable_if<std::is_floating_point<F>::value, int>::type = 0>
    Json(F value) noexcept : type_(JsonType::Double)
    {
        scalar_.d = static_cast<double>(value);
    }

    Json(const char* text)
        : type_(JsonType::String), string_(text != nullptr ? text : "")
    {
        scalar_.i = 0;
    }

    Json(const std::string& text) : type_(JsonType::String), string_(text)
    {
        scalar_.i = 0;
    }

    Json(StringView text) : type_(JsonType::String), string_(text.to_string())
    {
        scalar_.i = 0;
    }

    Json(std::initializer_list<Json> init) : type_(JsonType::Array)
    {
        scalar_.i  = 0;
        bool pairs = init.size() > 0;
        for (const Json& item : init) {
            if (item.type_ != JsonType::Array || item.items_.size() != 2
                || item.items_[0].type_ != JsonType::String) {
                pairs = false;
                break;
            }
        }
        if (pairs) {
            type_ = JsonType::Object;
            for (const Json& item : init) {
                store(item.items_[0].string_, item.items_[1]);
            }
        } else {
            items_.assign(init.begin(), init.end());
        }
    }

    static Json array()
    {
        Json json;
        json.type_ = JsonType::Array;
        return json;
    }

    static Json array(std::initializer_list<Json> items)
    {
        Json json = array();
        json.items_.assign(items.begin(), items.end());
        return json;
    }

    static Json object()
    {
        Json json;
        json.type_ = JsonType::Object;
        return json;
    }

    JsonType type() const noexcept
    {
        return type_;
    }

    bool is_null() const noexcept
    {
        return type_ == JsonType::Null;
    }

    bool is_bool() const noexcept
    {
        return type_ == JsonType::Bool;
    }

    bool is_int() const noexcept
    {
        return type_ == JsonType::Int;
    }

    bool is_double() const noexcept
    {
        return type_ == JsonType::Double;
    }

    bool is_string() const noexcept
    {
        return type_ == JsonType::String;
    }

    bool is_array() const noexcept
    {
        return type_ == JsonType::Array;
    }

    bool is_object() const noexcept
    {
        return type_ == JsonType::Object;
    }

    /** Element count of an array or object; 0 for scalars. */
    std::size_t size() const noexcept
    {
        return (type_ == JsonType::Array || type_ == JsonType::Object)
                 ? items_.size()
                 : 0;
    }

    Result<bool> as_bool() const
    {
        if (type_ != JsonType::Bool) {
            return mismatch("bool");
        }
        return scalar_.b;
    }

    Result<std::int64_t> as_int() const
    {
        if (type_ != JsonType::Int) {
            return mismatch("integer");
        }
        return scalar_.i;
    }

    /** Integers convert to double. */
    Result<double> as_double() const
    {
        if (type_ == JsonType::Int) {
            return static_cast<double>(scalar_.i);
        }
        if (type_ != JsonType::Double) {
            return mismatch("number");
        }
        return scalar_.d;
    }

    /** The string; an allocation failure is @c PUBNUB_ERR_OUT_OF_MEMORY (see result.hpp). */
    Result<std::string> as_string() const
    {
        if (type_ != JsonType::String) {
            return mismatch("string");
        }
        return detail::guard_alloc<Result<std::string>>(
            [this]() -> Result<std::string> {
                return Result<std::string>(string_);
            });
    }

    /**
     * Appends to an array; a null value becomes an array first. Fails on other types. An
     * allocation failure is @c PUBNUB_ERR_OUT_OF_MEMORY and adds nothing.
     */
    Result<void> push_back(Json value)
    {
        if (type_ == JsonType::Null) {
            type_ = JsonType::Array;
        }
        if (type_ != JsonType::Array) {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT, "JSON value is not an array");
        }
        return detail::guard_alloc<Result<void>>([&]() -> Result<void> {
            items_.push_back(std::move(value));
            return Result<void>();
        });
    }

    /**
     * Sets a key of an object (replacing an existing one); null becomes an object first. An
     * allocation failure is @c PUBNUB_ERR_OUT_OF_MEMORY and adds nothing.
     */
    Result<void> set(StringView key, Json value)
    {
        if (type_ == JsonType::Null) {
            type_ = JsonType::Object;
        }
        if (type_ != JsonType::Object) {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT, "JSON value is not an object");
        }
        return detail::guard_alloc<Result<void>>([&]() -> Result<void> {
            store(key.to_string(), std::move(value));
            return Result<void>();
        });
    }

    /** Element of an array, or null @c Json when out of range or not an array. */
    const Json& operator[](std::size_t index) const noexcept
    {
        return (type_ == JsonType::Array && index < items_.size()) ? items_[index]
                                                                   : null_json();
    }

    /** Value of an object key, or null @c Json when absent or not an object. */
    const Json& operator[](StringView key) const noexcept
    {
        const Json* found = find(key);
        return found != nullptr ? *found : null_json();
    }

    /** Pointer to an object member, or @c nullptr. */
    const Json* find(StringView key) const noexcept
    {
        if (type_ != JsonType::Object) {
            return nullptr;
        }
        for (std::size_t i = 0; i < keys_.size(); ++i) {
            if (StringView(keys_[i]) == key) {
                return &items_[i];
            }
        }
        return nullptr;
    }

    /** Builds a C tree with @p serial. See the file comment for limits and error cases. */
    Result<detail::JsonTree> to_tree(pubnub_serialization_provider_t* serial) const
    {
        // False positive: Result keeps the JsonTree in placement-new storage and the tree is freed
        // through the provider's function pointer; the analyzer follows neither (the mock_serial
        // tests assert zero outstanding nodes).
        // NOLINTNEXTLINE(clang-analyzer-cplusplus.NewDeleteLeaks)
        return detail::build_tree(serial, *this, 0);
    }

    /** Converts to a C tree, then serializes it with the same provider. */
    Result<std::string> serialize(pubnub_serialization_provider_t* serial) const
    {
        Result<detail::JsonTree> tree = to_tree(serial);
        if (!tree.ok()) {
            return tree.error();
        }
        return detail::serialize_tree(serial, tree.value().get());
    }

    friend bool operator==(const Json& a, const Json& b)
    {
        if (a.type_ != b.type_) {
            return false;
        }
        switch (a.type_) {
        case JsonType::Bool: return a.scalar_.b == b.scalar_.b;
        case JsonType::Int: return a.scalar_.i == b.scalar_.i;
        case JsonType::Double: return a.scalar_.d == b.scalar_.d;
        case JsonType::String: return a.string_ == b.string_;
        case JsonType::Array: return a.items_ == b.items_;
        case JsonType::Object:
            return a.keys_ == b.keys_ && a.items_ == b.items_;
        case JsonType::Null:
        case JsonType::Raw: break;
        }
        return true;
    }

    friend bool operator!=(const Json& a, const Json& b)
    {
        return !(a == b);
    }

    // Accessors for tree conversion.
    const std::string& string_value() const noexcept
    {
        return string_;
    }

    const std::vector<std::string>& keys() const noexcept
    {
        return keys_;
    }

    const std::vector<Json>& items() const noexcept
    {
        return items_;
    }

    std::int64_t int_value() const noexcept
    {
        return scalar_.i;
    }

    double double_value() const noexcept
    {
        return scalar_.d;
    }

    bool bool_value() const noexcept
    {
        return scalar_.b;
    }

  private:
    static Error mismatch(const char* wanted)
    {
        return detail::guard_alloc<Error>([wanted]() -> Error {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT,
                         std::string("JSON value is not a ") + wanted);
        });
    }

    static const Json& null_json() noexcept
    {
        static const Json instance;
        return instance;
    }

    void store(std::string key, Json value)
    {
        for (std::size_t i = 0; i < keys_.size(); ++i) {
            if (keys_[i] == key) {
                items_[i] = std::move(value);
                return;
            }
        }
        keys_.push_back(std::move(key));
#if PN_CPP_HAS_EXCEPTIONS
        try {
            items_.push_back(std::move(value));
        } catch (...) {
            keys_.pop_back(); // keys_ and items_ stay parallel
            throw;
        }
#else
        items_.push_back(std::move(value));
#endif
    }

    JsonType type_;

    union Scalar {
        bool         b;
        std::int64_t i;
        double       d;
    } scalar_;

    std::string              string_;
    std::vector<std::string> keys_;  // object keys, parallel to items_
    std::vector<Json>        items_; // array elements or object values
};

namespace detail {

inline Error tree_error(pubnub_res_t code, const char* text)
{
    return Error(code, text);
}

inline Result<JsonTree> adopt(pubnub_serialization_provider_t* serial,
                              pubnub_json_value_t*             node)
{
    if (node == nullptr) {
        return Error(PUBNUB_ERR_OUT_OF_MEMORY);
    }
    return JsonTree(serial, node);
}

inline Result<JsonTree> build_tree(pubnub_serialization_provider_t* serial,
                                   const Json&                      json,
                                   unsigned                         depth)
{
    if (serial == nullptr) {
        return Error(PUBNUB_ERR_INVALID_ARGUMENT, "serialization provider is null");
    }
    if (depth > kJsonMaxDepth) {
        return tree_error(PUBNUB_ERR_SERIALIZATION,
                          "JSON nesting exceeds kJsonMaxDepth");
    }
    switch (json.type()) {
    case JsonType::Null:
    case JsonType::Raw:
        return serial->value_create_null != nullptr
                 ? adopt(serial, serial->value_create_null(serial))
                 : Result<JsonTree>(Error(PUBNUB_ERR_NOT_SUPPORTED));
    case JsonType::Bool:
        return serial->value_create_bool != nullptr
                 ? adopt(serial,
                         serial->value_create_bool(serial, json.bool_value() ? 1 : 0))
                 : Result<JsonTree>(Error(PUBNUB_ERR_NOT_SUPPORTED));
    case JsonType::Int: {
        const std::int64_t value = json.int_value();
        if (value >= INT_MIN && value <= INT_MAX) {
            return serial->value_create_int != nullptr
                     ? adopt(serial,
                             serial->value_create_int(serial,
                                                      static_cast<int>(value)))
                     : Result<JsonTree>(Error(PUBNUB_ERR_NOT_SUPPORTED));
        }
        if (serial->value_create_raw == nullptr) {
            return tree_error(
                PUBNUB_ERR_NOT_SUPPORTED,
                "provider cannot represent integers outside int range");
        }
        return guard_alloc<Result<JsonTree>>([&]() -> Result<JsonTree> {
            const std::string text = std::to_string(static_cast<long long>(value));
            return adopt(serial,
                         serial->value_create_raw(
                             serial,
                             reinterpret_cast<const std::uint8_t*>(text.data()),
                             text.size()));
        });
    }
    case JsonType::Double:
        if (!std::isfinite(json.double_value())) {
            return tree_error(PUBNUB_ERR_SERIALIZATION,
                              "NaN and infinity are not valid JSON");
        }
        return serial->value_create_double != nullptr
                 ? adopt(serial,
                         serial->value_create_double(serial, json.double_value()))
                 : Result<JsonTree>(Error(PUBNUB_ERR_NOT_SUPPORTED));
    case JsonType::String:
        return serial->value_create_string != nullptr
                 ? adopt(serial,
                         serial->value_create_string(serial,
                                                     json.string_value().data(),
                                                     json.string_value().size()))
                 : Result<JsonTree>(Error(PUBNUB_ERR_NOT_SUPPORTED));
    case JsonType::Array: {
        if (serial->value_create_array == nullptr
            || serial->array_append == nullptr) {
            return Error(PUBNUB_ERR_NOT_SUPPORTED);
        }
        Result<JsonTree> array = adopt(serial, serial->value_create_array(serial));
        if (!array.ok()) {
            return array;
        }
        for (const Json& item : json.items()) {
            Result<JsonTree> child = build_tree(serial, item, depth + 1);
            if (!child.ok()) {
                return child;
            }
            pubnub_res_t res = pubnub_json_array_append(
                serial, array.value().get(), child.value().get());
            if (res != PUBNUB_OK) {
                return Error(res);
            }
            child.value().release();
        }
        return array;
    }
    case JsonType::Object: {
        if (serial->value_create_object == nullptr || serial->object_set == nullptr) {
            return Error(PUBNUB_ERR_NOT_SUPPORTED);
        }
        Result<JsonTree> object =
            adopt(serial, serial->value_create_object(serial));
        if (!object.ok()) {
            return object;
        }
        for (std::size_t i = 0; i < json.items().size(); ++i) {
            Result<JsonTree> child = build_tree(serial, json.items()[i], depth + 1);
            if (!child.ok()) {
                return child;
            }
            const std::string& key = json.keys()[i];
            pubnub_res_t       res = serial->object_set(serial,
                                                        object.value().get(),
                                                        key.data(),
                                                        key.size(),
                                                        child.value().get());
            if (res != PUBNUB_OK) {
                return Error(res);
            }
            child.value().release();
        }
        return object;
    }
    }
    return Error(PUBNUB_ERR_INTERNAL);
}

} // namespace detail

/**
 * @brief Borrowed read-only view of a provider-owned JSON tree.
 *
 * Holds the tree pointer and the provider that understands it; neither is
 * owned. The view is valid only while the tree lives (for example inside the
 * callback or event accessor scope that produced it). A view that is invalid
 * (default-constructed, or from a missing key/index) reads as null: @c type()
 * is @c Null, accessors fail, @c size() is 0 and subscripting yields another
 * invalid view.
 */
class JsonView {
  public:
    JsonView() noexcept : serial_(nullptr), value_(nullptr) {}

    JsonView(pubnub_serialization_provider_t* serial,
             const pubnub_json_value_t*       value) noexcept
        : serial_(serial), value_(value)
    {
    }

    bool valid() const noexcept
    {
        return serial_ != nullptr && value_ != nullptr;
    }

    explicit operator bool() const noexcept
    {
        return valid();
    }

    const pubnub_json_value_t* native_handle() const noexcept
    {
        return value_;
    }

    JsonType type() const noexcept
    {
        if (!valid() || serial_->value_type == nullptr) {
            return JsonType::Null;
        }
        switch (serial_->value_type(value_)) {
        case PUBNUB_JSON_BOOL: return JsonType::Bool;
        case PUBNUB_JSON_INT: return JsonType::Int;
        case PUBNUB_JSON_DOUBLE: return JsonType::Double;
        case PUBNUB_JSON_STRING: return JsonType::String;
        case PUBNUB_JSON_ARRAY: return JsonType::Array;
        case PUBNUB_JSON_OBJECT: return JsonType::Object;
        case PUBNUB_JSON_RAW: return JsonType::Raw;
        case PUBNUB_JSON_NULL: break;
        }
        return JsonType::Null;
    }

    bool is_null() const noexcept
    {
        return type() == JsonType::Null;
    }

    /** Element count of an array or object; 0 otherwise. */
    std::size_t size() const noexcept
    {
        if (!valid()) {
            return 0;
        }
        switch (type()) {
        case JsonType::Array:
            return serial_->array_size != nullptr ? serial_->array_size(value_) : 0;
        case JsonType::Object:
            return serial_->object_size != nullptr ? serial_->object_size(value_)
                                                   : 0;
        default: return 0;
        }
    }

    JsonView operator[](StringView key) const noexcept
    {
        if (!valid() || serial_->object_get == nullptr || key.is_null()) {
            return JsonView();
        }
        return JsonView(serial_,
                        serial_->object_get(value_, key.data(), key.size()));
    }

    JsonView operator[](std::size_t index) const noexcept
    {
        if (!valid() || serial_->array_get == nullptr) {
            return JsonView();
        }
        return JsonView(serial_, serial_->array_get(value_, index));
    }

    Result<bool> as_bool() const
    {
        int truthy = 0;
        if (!valid() || serial_->value_as_bool == nullptr) {
            return mismatch("bool");
        }
        pubnub_res_t res = serial_->value_as_bool(value_, &truthy);
        if (res != PUBNUB_OK) {
            return Error(res, "JSON value is not a bool");
        }
        return truthy != 0;
    }

    /** Limited to the provider's @c int range. */
    Result<std::int64_t> as_int() const
    {
        int value = 0;
        if (!valid() || serial_->value_as_int == nullptr) {
            return mismatch("integer");
        }
        pubnub_res_t res = serial_->value_as_int(value_, &value);
        if (res != PUBNUB_OK) {
            return Error(res, "JSON value is not an integer");
        }
        return static_cast<std::int64_t>(value);
    }

    Result<double> as_double() const
    {
        double value = 0;
        if (!valid() || serial_->value_as_double == nullptr) {
            return mismatch("number");
        }
        pubnub_res_t res = serial_->value_as_double(value_, &value);
        if (res != PUBNUB_OK) {
            return Error(res, "JSON value is not a number");
        }
        return value;
    }

    Result<std::string> as_string() const
    {
        std::size_t length = 0;
        if (!valid() || serial_->value_as_string == nullptr) {
            return mismatch("string");
        }
        const char* text = serial_->value_as_string(value_, &length);
        if (text == nullptr) {
            return mismatch("string");
        }
        return detail::guard_alloc<Result<std::string>>(
            [text, length]() -> Result<std::string> {
                return Result<std::string>(std::string(text, length));
            });
    }

    /** JSON text of the viewed value; empty if the view is invalid or serialization fails. */
    std::string to_string() const
    {
        if (!valid()) {
            return std::string();
        }
        Result<std::string> text = detail::serialize_tree(serial_, value_);
        return text.ok() ? text.take() : std::string();
    }

    /** Deep copy into an owning @c Json; fails past @c kJsonMaxDepth or on raw nodes. */
    Result<Json> try_copy() const
    {
        // One handler for the whole recursive copy; the partial Json is released on unwind.
        return detail::guard_alloc<Result<Json>>(
            [this]() -> Result<Json> { return copy_node(0); });
    }

    /** Like @c try_copy(), but yields null @c Json on failure. */
    Json copy() const
    {
        Result<Json> copied = try_copy();
        return copied.ok() ? copied.take() : Json();
    }

  private:
    static Error mismatch(const char* wanted)
    {
        return detail::guard_alloc<Error>([wanted]() -> Error {
            return Error(PUBNUB_ERR_INVALID_ARGUMENT,
                         std::string("JSON value is not a ") + wanted);
        });
    }

    Result<Json> copy_node(unsigned depth) const
    {
        if (!valid()) {
            return Json();
        }
        if (depth > kJsonMaxDepth) {
            return Error(PUBNUB_ERR_SERIALIZATION,
                         "JSON nesting exceeds kJsonMaxDepth");
        }
        switch (type()) {
        case JsonType::Null: return Json();
        case JsonType::Bool: {
            Result<bool> value = as_bool();
            if (!value.ok()) {
                return value.error();
            }
            return Json(value.value());
        }
        case JsonType::Int: {
            Result<std::int64_t> value = as_int();
            if (!value.ok()) {
                return value.error();
            }
            return Json(value.value());
        }
        case JsonType::Double: {
            Result<double> value = as_double();
            if (!value.ok()) {
                return value.error();
            }
            return Json(value.value());
        }
        case JsonType::String: {
            Result<std::string> value = as_string();
            if (!value.ok()) {
                return value.error();
            }
            return Json(value.value());
        }
        case JsonType::Array: {
            Json out = Json::array();
            for (std::size_t i = 0, count = size(); i < count; ++i) {
                Result<Json> item = (*this)[i].copy_node(depth + 1);
                if (!item.ok()) {
                    return item;
                }
                const Result<void> pushed = out.push_back(item.take());
                if (!pushed.ok()) {
                    return pushed.error();
                }
            }
            return out;
        }
        case JsonType::Object: return copy_object(depth);
        case JsonType::Raw: break;
        }
        return Error(PUBNUB_ERR_NOT_SUPPORTED, "raw JSON nodes cannot be copied");
    }

    Result<Json> copy_object(unsigned depth) const
    {
        Json out = Json::object();
        if (serial_->object_iter_init == nullptr
            || serial_->object_iter_next == nullptr) {
            return Error(PUBNUB_ERR_NOT_SUPPORTED,
                         "provider has no object iteration");
        }
        pubnub_json_iter_t iter;
        if (serial_->object_iter_init(value_, &iter) == 0) {
            return out;
        }
        const char*          key     = nullptr;
        std::size_t          key_len = 0;
        pubnub_json_value_t* child   = nullptr;
        while (serial_->object_iter_next(&iter, &key, &key_len, &child) != 0) {
            Result<Json> item = JsonView(serial_, child).copy_node(depth + 1);
            if (!item.ok()) {
                return item;
            }
            const Result<void> stored =
                out.set(StringView(key, key_len), item.take());
            if (!stored.ok()) {
                return stored.error();
            }
        }
        return out;
    }

    pubnub_serialization_provider_t* serial_;
    const pubnub_json_value_t*       value_;
};

} // namespace pubnub

#endif /* PUBNUB_CPP_JSON_HPP */
