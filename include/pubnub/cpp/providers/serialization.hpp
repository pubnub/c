/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file providers/serialization.hpp
 * @brief C++ JSON serialization provider interface, adapted to
 *        @c pubnub_serialization_provider_t.
 */

#ifndef PUBNUB_CPP_PROVIDERS_SERIALIZATION_HPP
#define PUBNUB_CPP_PROVIDERS_SERIALIZATION_HPP

#include <cstddef>
#include <cstdint>

#include "pubnub/error.h"
#include "pubnub/providers/provider_deps.h"
#include "pubnub/providers/serialization.h"

#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {

/** Shared providers handed to per-context @c init (@c pubnub_provider_deps_t), borrowed. */
using ProviderDeps = pubnub_provider_deps_t;

class Serialization;

namespace detail {
struct SerializationAdapter;
} // namespace detail

/**
 * @brief Base of every value node a C++ @c Serialization creates.
 *
 * The SDK sees a node as an opaque @c pubnub_json_value_t* (the address of this
 * base). Several C accessors (@c value_type, @c object_get, the iterators, ...)
 * receive only the node, not the provider, so each node records the provider
 * that created it and the adapter dispatches through @c owner(): the owner
 * wins, whichever provider's C vtable the call came through. Derive your node
 * types from @c JsonNode and pass the creating @c Serialization to its
 * constructor.
 *
 * Foreign nodes: handing a node that is not a @c JsonNode (for example one made
 * by a C provider) to a C++ provider's vtable is a contract violation. The
 * adapter detects it on a best-effort basis through a tag word at the start of
 * the base (a live @c JsonNode always carries it, a destroyed one never does):
 * such a node is treated like @c NULL (accessors answer @c PUBNUB_JSON_NULL,
 * @c NULL or 0; entries taking the provider return
 * @c PUBNUB_ERR_INVALID_ARGUMENT; @c value_destroy does nothing). The check
 * reads the node's first four bytes, so a foreign node smaller than that is
 * still undefined behavior.
 *
 * The destructor is protected and not virtual: nodes are destroyed only by
 * @c Serialization::value_destroy, which knows the concrete type.
 */
class JsonNode {
  public:
    /** Provider that created this node (and serves the accessors for it). */
    Serialization& owner() const noexcept
    {
        return *owner_;
    }

  protected:
    /** @param owner Provider that creates the node; it must outlive the node. */
    explicit JsonNode(Serialization& owner) noexcept
        : tag_(kTag), owner_(&owner)
    {
    }

    JsonNode(const JsonNode& other) noexcept : tag_(kTag), owner_(other.owner_)
    {
    }

    // Self-assignment is harmless: the only copied member is a non-owning pointer.
    // NOLINTNEXTLINE(bugprone-unhandled-self-assignment,cert-oop54-cpp)
    JsonNode& operator=(const JsonNode& other) noexcept
    {
        owner_ = other.owner_;
        return *this;
    }

    ~JsonNode()
    {
        tag_ = 0U;
    }

  private:
    friend struct detail::SerializationAdapter;

    /** "PNJN": marks a live wrapper node (see "Foreign nodes"). */
    enum : std::uint32_t { kTag = 0x504E4A4EU };

    std::uint32_t  tag_;
    Serialization* owner_;
};

/**
 * @brief Per-context JSON backend: parses responses, builds and reads value
 * trees, serializes.
 *
 * Given to @c Config::serialization as a @c std::unique_ptr: the @c Client owns
 * it, uses it for its one context only and destroys it after @c pubnub_destroy
 * has returned (every node it created is gone by then). The wrapper's own @c
 * Json / @c JsonView conversions go through it too.
 *
 * Threads: entries run on application threads (building a request payload,
 * releasing a result) and on the SDK background thread (parsing a response,
 * reading events), concurrently, but never on the same tree at once.
 * Implementations must be safe for concurrent use on distinct trees (for
 * example no unsynchronized shared scratch state). No entry may call PubNub
 * functions.
 *
 * Ownership, as in the C contract: nodes returned by @c parse and the @c
 * create_* entries are owned by the caller until @c value_destroy of the root.
 * @c object_set and @c array_append take ownership of the child only when they
 * return @c PUBNUB_OK; on any failure (including a throw) the caller still owns
 * it, so an implementation must not have attached it. Nodes returned by
 * @c object_get, @c array_get and the iterators, and views returned by @c
 * value_as_string, are borrowed from their tree until @c value_destroy of its
 * root. Any mutation of a container invalidates its iterators.
 *
 * Required entries: @c parse, @c serialize and @c value_destroy. The other
 * entries are optional in C and declared here in groups with @c capabilities();
 * an undeclared group leaves its C slots
 * @c NULL, and SDK code that needs them then reports the operation as
 * unsupported. A node handed to an entry always comes from this provider: the
 * accessors dispatch to the node's @c owner(), and the entries reached through
 * a provider's own vtable (@c serialize, @c value_destroy, the mutators and
 * reserves) reject a node of another provider (@c PUBNUB_ERR_INVALID_ARGUMENT,
 * or no call for @c value_destroy), so @c object_set / @c array_append leave a
 * foreign child with the caller. A @c NULL or foreign C node (see @c JsonNode)
 * is answered by the adapter (@c PUBNUB_JSON_NULL type, @c NULL / 0 results)
 * without calling you.
 *
 * Entries are never called from interrupt context and may block, but must not
 * call PubNub functions.
 *
 * Errors: a throw from an entry returning @c pubnub_res_t becomes @c
 * PUBNUB_ERR_SERIALIZATION, from one returning a node or view @c NULL, from @c
 * value_type @c JsonType::Null, from a size query 0, from an iterator step "no
 * more entries", from @c init init failure; a throw from
 * @c value_destroy or @c deinit is swallowed.
 */
class Serialization {
  public:
    /** Optional C entry groups this provider implements (bit flags for @c capabilities()). */
    enum Capability : unsigned {
        /** @c init / @c deinit. */
        cap_lifecycle = 1U << 0U,
        /** @c create_object, @c create_array, @c create_null, @c create_bool, @c create_int,
         *  @c create_string. */
        cap_create = 1U << 1U,
        /** @c create_double. */
        cap_create_double = 1U << 2U,
        /** @c create_string_view. */
        cap_create_string_view = 1U << 3U,
        /** @c create_raw. */
        cap_create_raw = 1U << 4U,
        /** @c object_set, @c array_append, @c object_remove, @c array_remove. */
        cap_mutate = 1U << 5U,
        /** @c object_reserve, @c array_reserve. */
        cap_reserve = 1U << 6U,
        /** @c value_type, @c value_as_string, @c value_as_int, @c value_as_bool,
         *  @c object_get, @c object_size, @c array_get, @c array_size, @c object_iter_init,
         *  @c object_iter_next. */
        cap_read = 1U << 7U,
        /** @c value_as_double. */
        cap_read_double = 1U << 8U,
        /** @c array_iter_init, @c array_iter_next. */
        cap_array_iter = 1U << 9U
    };

    virtual ~Serialization() = default;

    /**
     * @brief Optional entry groups implemented by this provider.
     *
     * Read once when the @c Client is created; must return the same value for
     * the provider's life.
     */
    virtual unsigned capabilities() const noexcept
    {
        return 0U;
    }

    /** @brief Parses @p text (not NUL-terminated); @return owned root, or @c nullptr on error. */
    virtual JsonNode* parse(StringView text) = 0;

    /**
     * @brief Writes @p value as JSON into @p buf (C @c serialize).
     *
     * Raw nodes are written verbatim. @return @c PUBNUB_OK with @p out_len set,
     * or a payload error such as @c PUBNUB_ERR_BUFFER_TOO_SMALL.
     */
    virtual pubnub_res_t serialize(const JsonNode& value,
                                   std::uint8_t*   buf,
                                   std::size_t     buf_len,
                                   std::size_t&    out_len) = 0;

    /** @brief Frees the tree rooted at @p value (C @c value_destroy); never @c nullptr. */
    virtual void value_destroy(JsonNode* value) = 0;

    /** @brief Per-context setup (needs @c cap_lifecycle); @return @c false to fail creation. */
    virtual bool init(const ProviderDeps& deps)
    {
        (void)deps;
        return true;
    }

    /** @brief Per-context teardown (needs @c cap_lifecycle). */
    virtual void deinit() {}

    /** @brief New empty object (needs @c cap_create); @c nullptr on failure. */
    virtual JsonNode* create_object()
    {
        return nullptr;
    }

    /** @brief New empty array (needs @c cap_create); @c nullptr on failure. */
    virtual JsonNode* create_array()
    {
        return nullptr;
    }

    /** @brief New null literal (needs @c cap_create); @c nullptr on failure. */
    virtual JsonNode* create_null()
    {
        return nullptr;
    }

    /** @brief New boolean (needs @c cap_create); @c nullptr on failure. */
    virtual JsonNode* create_bool(bool value)
    {
        (void)value;
        return nullptr;
    }

    /** @brief New integer (needs @c cap_create); @c nullptr on failure. */
    virtual JsonNode* create_int(int value)
    {
        (void)value;
        return nullptr;
    }

    /** @brief New double (needs @c cap_create_double); @c nullptr on failure. */
    virtual JsonNode* create_double(double value)
    {
        (void)value;
        return nullptr;
    }

    /** @brief New string holding a copy of @p text (needs @c cap_create); @c nullptr on failure. */
    virtual JsonNode* create_string(StringView text)
    {
        (void)text;
        return nullptr;
    }

    /**
     * @brief New string that aliases @p text without copying (needs @c cap_create_string_view).
     *
     * @p text outlives the tree (the caller's promise). The C "length 0 means NUL-terminated"
     * form arrives with its measured length. @c nullptr means "use @c create_string instead".
     */
    virtual JsonNode* create_string_view(StringView text)
    {
        (void)text;
        return nullptr;
    }

    /** @brief New node of pre-formatted JSON @p json, copied (needs @c cap_create_raw). */
    virtual JsonNode* create_raw(StringView json)
    {
        (void)json;
        return nullptr;
    }

    /**
     * @brief Inserts or replaces @p key in @p obj with @p child (needs @c cap_mutate).
     *
     * Copy @p key. Takes @p child (never @c nullptr) only on @c PUBNUB_OK; a replaced child is
     * destroyed.
     */
    virtual pubnub_res_t object_set(JsonNode& obj, StringView key, JsonNode* child)
    {
        (void)obj;
        (void)key;
        (void)child;
        return PUBNUB_ERR_NOT_SUPPORTED;
    }

    /** @brief Appends @p item (never @c nullptr) to @p arr; takes it only on @c PUBNUB_OK. */
    virtual pubnub_res_t array_append(JsonNode& arr, JsonNode* item)
    {
        (void)arr;
        (void)item;
        return PUBNUB_ERR_NOT_SUPPORTED;
    }

    /** @brief Removes and destroys @p key of @p obj; @c PUBNUB_ERR_INVALID_ARGUMENT if absent. */
    virtual pubnub_res_t object_remove(JsonNode& obj, StringView key)
    {
        (void)obj;
        (void)key;
        return PUBNUB_ERR_NOT_SUPPORTED;
    }

    /** @brief Removes and destroys element @p index of @p arr; later elements shift down. */
    virtual pubnub_res_t array_remove(JsonNode& arr, std::size_t index)
    {
        (void)arr;
        (void)index;
        return PUBNUB_ERR_NOT_SUPPORTED;
    }

    /** @brief Capacity hint for @p n more keys (needs @c cap_reserve). */
    virtual pubnub_res_t object_reserve(JsonNode& obj, std::size_t n)
    {
        (void)obj;
        (void)n;
        return PUBNUB_ERR_NOT_SUPPORTED;
    }

    /** @brief Capacity hint for @p n more elements (needs @c cap_reserve). */
    virtual pubnub_res_t array_reserve(JsonNode& arr, std::size_t n)
    {
        (void)arr;
        (void)n;
        return PUBNUB_ERR_NOT_SUPPORTED;
    }

    /** @brief Type of @p value (needs @c cap_read). */
    virtual JsonType value_type(const JsonNode& value)
    {
        (void)value;
        return JsonType::Null;
    }

    /**
     * @brief Bytes of a string node (needs @c cap_read).
     *
     * @return A view borrowed from the tree (an empty string has non-null
     * data), or a null view when @p value is not a string.
     */
    virtual StringView value_as_string(const JsonNode& value)
    {
        (void)value;
        return StringView();
    }

    /** @brief Integer of an int node into @p out (needs @c cap_read); else INVALID_ARGUMENT. */
    virtual pubnub_res_t value_as_int(const JsonNode& value, int& out)
    {
        (void)value;
        (void)out;
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    /** @brief Double of a double node into @p out (needs @c cap_read_double). */
    virtual pubnub_res_t value_as_double(const JsonNode& value, double& out)
    {
        (void)value;
        (void)out;
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    /** @brief Boolean of a bool node into @p out (needs @c cap_read); else INVALID_ARGUMENT. */
    virtual pubnub_res_t value_as_bool(const JsonNode& value, bool& out)
    {
        (void)value;
        (void)out;
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    /** @brief Borrowed value of @p key in @p obj, or @c nullptr (needs @c cap_read). */
    virtual JsonNode* object_get(const JsonNode& obj, StringView key)
    {
        (void)obj;
        (void)key;
        return nullptr;
    }

    /** @brief Number of keys of @p obj, 0 when not an object (needs @c cap_read). */
    virtual std::size_t object_size(const JsonNode& obj)
    {
        (void)obj;
        return 0U;
    }

    /** @brief Borrowed element @p index of @p arr, or @c nullptr (needs @c cap_read). */
    virtual JsonNode* array_get(const JsonNode& arr, std::size_t index)
    {
        (void)arr;
        (void)index;
        return nullptr;
    }

    /** @brief Number of elements of @p arr, 0 when not an array (needs @c cap_read). */
    virtual std::size_t array_size(const JsonNode& arr)
    {
        (void)arr;
        return 0U;
    }

    /**
     * @brief Starts a key walk over @p obj (needs @c cap_read).
     *
     * The adapter keeps @p obj and @p cursor in the C iterator; @p cursor is yours (an index or a
     * pointer to the current entry). @return @c true when @p obj is a non-empty object.
     */
    virtual bool object_iter_init(const JsonNode& obj, std::uintptr_t& cursor)
    {
        (void)obj;
        (void)cursor;
        return false;
    }

    /**
     * @brief Next key/value of a walk over @p obj (needs @c cap_read).
     *
     * @return @c true with @p key and @p value set (both borrowed), @c false when exhausted.
     */
    virtual bool object_iter_next(const JsonNode& obj,
                                  std::uintptr_t& cursor,
                                  StringView&     key,
                                  JsonNode*&      value)
    {
        (void)obj;
        (void)cursor;
        (void)key;
        (void)value;
        return false;
    }

    /** @brief Starts an element walk over @p arr (needs @c cap_array_iter); see the key walk. */
    virtual bool array_iter_init(const JsonNode& arr, std::uintptr_t& cursor)
    {
        (void)arr;
        (void)cursor;
        return false;
    }

    /** @brief Next element of a walk over @p arr (needs @c cap_array_iter); borrowed. */
    virtual bool array_iter_next(const JsonNode& arr,
                                 std::uintptr_t& cursor,
                                 JsonNode*&      value)
    {
        (void)arr;
        (void)cursor;
        (void)value;
        return false;
    }

  protected:
    Serialization()                                = default;
    Serialization(const Serialization&)            = default;
    Serialization& operator=(const Serialization&) = default;
};

} // namespace pubnub

#endif /* PUBNUB_CPP_PROVIDERS_SERIALIZATION_HPP */
