/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file detail/provider_adapter.hpp
 * @brief Adapters from the C++ provider interfaces to the C provider vtables (internal).
 *
 * Each adapter is a standard-layout struct whose first member is the C vtable and whose second
 * member points to the user's C++ object. The SDK passes the vtable address as @c self, so a
 * static trampoline recovers the adapter by casting @c self back and calls the virtual. The
 * user's class never serves as the vtable: a class with virtual functions is not standard-layout.
 *
 * @c bind() fills the vtable once from the object's @c capabilities(): an optional entry the
 * object does not declare leaves its C slot @c NULL, because @c NULL is part of the C protocol.
 *
 * Every trampoline is @c noexcept and contains whatever the virtual throws, so no exception
 * unwinds into a C frame. The fallback value is the family's error convention documented on each
 * interface; entries with no safe fallback let the throw reach @c noexcept, which terminates.
 *
 * @c ProviderBlock holds the adapters of one @c Client and the provider objects they point to in
 * a single heap block, so moving the @c Client keeps every address the SDK stored valid.
 */

#ifndef PUBNUB_CPP_DETAIL_PROVIDER_ADAPTER_HPP
#define PUBNUB_CPP_DETAIL_PROVIDER_ADAPTER_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>
#include <vector>

#include "pubnub/config.h"
#include "pubnub/error.h"
#include "pubnub/providers/allocator.h"
#include "pubnub/providers/crypto.h"
#include "pubnub/providers/logger.h"
#include "pubnub/providers/platform.h"
#include "pubnub/providers/serialization.h"
#include "pubnub/providers/transport.h"

#if PUBNUB_ENABLE_CRYPTO
#include "pubnub/features/crypto.h"
#endif

#include "pubnub/cpp/detail/exceptions.hpp"
#include "pubnub/cpp/providers/allocator.hpp"
#include "pubnub/cpp/providers/crypto.hpp"
#include "pubnub/cpp/providers/logger.hpp"
#include "pubnub/cpp/providers/platform.hpp"
#include "pubnub/cpp/providers/serialization.hpp"
#include "pubnub/cpp/providers/transport.hpp"
#include "pubnub/cpp/string_view.hpp"

namespace pubnub {
namespace detail {

/**
 * Runs @p body; returns @p fallback if it throws (exception builds). Containment follows
 * PN_CPP_HAS_EXCEPTIONS, not PUBNUB_CPP_EXCEPTIONS: a user provider's throw never unwinds through
 * a C frame in either mode. Each provider header lists the per-virtual fallback.
 */
template <class R, class F> R guarded(R fallback, F&& body) noexcept
{
#if PN_CPP_HAS_EXCEPTIONS
    try {
        return std::forward<F>(body)();
    } catch (...) {
        return fallback;
    }
#else
    (void)fallback;
    return std::forward<F>(body)();
#endif
}

/** Runs @p body and swallows anything it throws (exception builds). */
template <class F> void guarded_void(F&& body) noexcept
{
#if PN_CPP_HAS_EXCEPTIONS
    try {
        std::forward<F>(body)();
    } catch (...) {
        return;
    }
#else
    std::forward<F>(body)();
#endif
}

/** View of a C string; @c NULL becomes a null view. */
inline StringView c_view(const char* text) noexcept
{
    return text != nullptr ? StringView(text, std::strlen(text)) : StringView();
}

inline bool has_cap(unsigned caps, unsigned cap) noexcept
{
    return (caps & cap) != 0U;
}

/** Adapter of a @c Logger to @c pubnub_logger_provider_t. */
struct LoggerAdapter {
    pubnub_logger_provider_t c;
    Logger*                  obj;

    void bind(Logger& object) noexcept
    {
        c     = pubnub_logger_provider_t();
        obj   = &object;
        c.log = &log;
        if (has_cap(object.capabilities(), Logger::cap_set_level)) {
            c.set_level = &set_level;
        }
    }

    static Logger* self(pubnub_logger_provider_t* s) noexcept
    {
        return reinterpret_cast<LoggerAdapter*>(s)->obj;
    }

    static void log(pubnub_logger_provider_t* s, const pubnub_log_entry_t* entry) noexcept
    {
        if (entry == nullptr) {
            return;
        }
        guarded_void([&] { self(s)->log(*entry); });
    }

    static void set_level(pubnub_logger_provider_t* s, pubnub_log_level_t level) noexcept
    {
        guarded_void([&] { self(s)->set_level(level); });
    }
};

static_assert(std::is_standard_layout<LoggerAdapter>::value,
              "the SDK casts self back to the adapter");

/** Adapter of a @c Platform to @c pubnub_platform_provider_t. */
struct PlatformAdapter {
    pubnub_platform_provider_t c;
    Platform*                  obj;

    void bind(Platform& object) noexcept
    {
        const unsigned caps = object.capabilities();
        c                   = pubnub_platform_provider_t();
        obj                 = &object;
        c.monotonic_ms      = &monotonic_ms;
        c.wall_clock_ms     = &wall_clock_ms;
        c.sleep_ms          = &sleep_ms;
        c.random_bytes      = &random_bytes;
        if (has_cap(caps, Platform::cap_secure_zero)) {
            c.secure_zero = &secure_zero;
        }
        if (has_cap(caps, Platform::cap_locks)) {
            c.lock_size    = &lock_size;
            c.lock_init    = &lock_init;
            c.lock_destroy = &lock_destroy;
            c.lock_acquire = &lock_acquire;
            c.lock_release = &lock_release;
        }
        if (has_cap(caps, Platform::cap_threads)) {
            c.thread_create = &thread_create;
            c.thread_join   = &thread_join;
        }
        if (has_cap(caps, Platform::cap_thread_is_current)) {
            c.thread_is_current = &thread_is_current;
        }
        if (has_cap(caps, Platform::cap_file_load)) {
            c.file_load = &file_load;
        }
    }

    static Platform* self(pubnub_platform_provider_t* s) noexcept
    {
        return reinterpret_cast<PlatformAdapter*>(s)->obj;
    }

    /* SDK lock storage holds one pointer to the Lock object (see Platform::Lock). */
    static Platform::Lock* lock_of(pubnub_lock_t* lock) noexcept
    {
        Platform::Lock* object = nullptr;
        std::memcpy(static_cast<void*>(&object),
                    static_cast<void*>(lock),
                    sizeof(Platform::Lock*));
        return object;
    }

    /* Throws terminate here: no time value keeps the SDK's deadlines correct. */
    static pubnub_milliseconds_t monotonic_ms(pubnub_platform_provider_t* s) noexcept
    {
        return self(s)->monotonic_ms();
    }

    static pubnub_milliseconds_t wall_clock_ms(pubnub_platform_provider_t* s) noexcept
    {
        return guarded(static_cast<pubnub_milliseconds_t>(0),
                       [&] { return self(s)->wall_clock_ms(); });
    }

    static void sleep_ms(pubnub_platform_provider_t* s, std::uint32_t ms) noexcept
    {
        guarded_void([&] { self(s)->sleep_ms(ms); });
    }

    static int random_bytes(pubnub_platform_provider_t* s,
                            std::uint8_t*               buf,
                            std::size_t                 len) noexcept
    {
        return guarded(-1,
                       [&] { return self(s)->random_bytes(buf, len) ? 0 : -1; });
    }

    static void secure_zero(pubnub_platform_provider_t* s,
                            void*                       buf,
                            std::size_t                 len) noexcept
    {
        const bool done = guarded(false, [&] {
            self(s)->secure_zero(buf, len);
            return true;
        });
        if (!done) {
            volatile unsigned char* p = static_cast<volatile unsigned char*>(buf);
            for (std::size_t i = 0; i < len; ++i) {
                p[i] = 0;
            }
        }
    }

    static std::size_t lock_size(pubnub_platform_provider_t* s) noexcept
    {
        (void)s;
        return sizeof(Platform::Lock*);
    }

    static int lock_init(pubnub_platform_provider_t* s, pubnub_lock_t* lock) noexcept
    {
        Platform::Lock* object =
            guarded(static_cast<Platform::Lock*>(nullptr),
                    [&] { return self(s)->create_lock().release(); });
        if (object == nullptr) {
            return -1;
        }
        std::memcpy(static_cast<void*>(lock),
                    static_cast<const void*>(&object),
                    sizeof(Platform::Lock*));
        return 0;
    }

    static void lock_destroy(pubnub_platform_provider_t* s, pubnub_lock_t* lock) noexcept
    {
        (void)s;
        delete lock_of(lock);
    }

    /* Throws terminate here: the SDK cannot continue without mutual exclusion. */
    static void lock_acquire(pubnub_platform_provider_t* s, pubnub_lock_t* lock) noexcept
    {
        (void)s;
        lock_of(lock)->acquire();
    }

    static void lock_release(pubnub_platform_provider_t* s, pubnub_lock_t* lock) noexcept
    {
        (void)s;
        lock_of(lock)->release();
    }

    static void* thread_create(pubnub_platform_provider_t*  s,
                               pubnub_allocator_provider_t* allocator,
                               void (*fn)(void*),
                               void* arg) noexcept
    {
        (void)allocator;
        return guarded(static_cast<void*>(nullptr),
                       [&] { return self(s)->thread_create(fn, arg); });
    }

    /* Throws terminate here: the SDK would free memory the thread still uses. */
    static void thread_join(pubnub_platform_provider_t*  s,
                            pubnub_allocator_provider_t* allocator,
                            void*                        handle) noexcept
    {
        (void)allocator;
        self(s)->thread_join(handle);
    }

    static int thread_is_current(pubnub_platform_provider_t* s, void* handle) noexcept
    {
        if (handle == nullptr) {
            return 0;
        }
        return guarded(
            0, [&] { return self(s)->thread_is_current(handle) ? 1 : 0; });
    }

    static pubnub_res_t file_load(pubnub_platform_provider_t*  s,
                                  const char*                  path,
                                  pubnub_allocator_provider_t* allocator,
                                  std::uint8_t**               out_data,
                                  std::size_t*                 out_len) noexcept
    {
        if (out_data == nullptr || out_len == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        *out_data = nullptr;
        *out_len  = 0;
        if (path == nullptr || allocator == nullptr || allocator->alloc == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        return guarded(PUBNUB_ERR_INTERNAL, [&]() -> pubnub_res_t {
            Result<std::vector<std::uint8_t>> loaded =
                self(s)->file_load(c_view(path));
            if (!loaded.ok()) {
                return loaded.error().code();
            }
            const std::vector<std::uint8_t>& bytes = loaded.value();
            // One byte at least, so an empty file still yields a buffer the caller frees.
            std::uint8_t* data = static_cast<std::uint8_t*>(allocator->alloc(
                allocator, bytes.empty() ? 1U : bytes.size(), 1U));
            if (data == nullptr) {
                return PUBNUB_ERR_OUT_OF_MEMORY;
            }
            if (!bytes.empty()) {
                std::memcpy(data, bytes.data(), bytes.size());
            }
            *out_data = data;
            *out_len  = bytes.size();
            return PUBNUB_OK;
        });
    }
};

static_assert(std::is_standard_layout<PlatformAdapter>::value,
              "the SDK casts self back to the adapter");

/** Adapter of an @c Allocator to @c pubnub_allocator_provider_t; @c init / @c deinit stay NULL. */
struct AllocatorAdapter {
    pubnub_allocator_provider_t c;
    Allocator*                  obj;

    void bind(Allocator& object) noexcept
    {
        const unsigned caps = object.capabilities();
        c                   = pubnub_allocator_provider_t();
        obj                 = &object;
        c.alloc             = &alloc;
        c.free              = &free;
        c.buf_acquire       = &buf_acquire;
        c.buf_release       = &buf_release;
        if (has_cap(caps, Allocator::cap_realloc)) {
            c.realloc = &realloc;
        }
        if (has_cap(caps, Allocator::cap_buf_grow)) {
            c.buf_grow = &buf_grow;
        }
    }

    static Allocator* self(pubnub_allocator_provider_t* s) noexcept
    {
        return reinterpret_cast<AllocatorAdapter*>(s)->obj;
    }

    static void* alloc(pubnub_allocator_provider_t* s,
                       std::size_t                  size,
                       std::size_t                  align) noexcept
    {
        return guarded(static_cast<void*>(nullptr),
                       [&] { return self(s)->alloc(size, align); });
    }

    static void* realloc(pubnub_allocator_provider_t* s,
                         void*                        ptr,
                         std::size_t                  old_size,
                         std::size_t                  new_size,
                         std::size_t                  align) noexcept
    {
        return guarded(static_cast<void*>(nullptr), [&] {
            return self(s)->realloc(ptr, old_size, new_size, align);
        });
    }

    static void free(pubnub_allocator_provider_t* s, void* ptr) noexcept
    {
        if (ptr == nullptr) {
            return;
        }
        guarded_void([&] { self(s)->free(ptr); });
    }

    static pubnub_buffer_t buf_acquire(pubnub_allocator_provider_t* s,
                                       pubnub_buf_purpose_t purpose) noexcept
    {
        pubnub_buffer_t empty = pubnub_buffer_t();
        empty.purpose         = purpose;
        return guarded(empty, [&] { return self(s)->buf_acquire(purpose); });
    }

    static void buf_release(pubnub_allocator_provider_t* s, pubnub_buffer_t* buf) noexcept
    {
        if (buf == nullptr) {
            return;
        }
        guarded_void([&] { self(s)->buf_release(*buf); });
    }

    static int buf_grow(pubnub_allocator_provider_t* s,
                        pubnub_buffer_t*             buf,
                        std::size_t                  new_cap) noexcept
    {
        if (buf == nullptr) {
            return -1;
        }
        return guarded(-1,
                       [&] { return self(s)->buf_grow(*buf, new_cap) ? 0 : -1; });
    }
};

static_assert(std::is_standard_layout<AllocatorAdapter>::value,
              "the SDK casts self back to the adapter");

/** Adapter of a @c Transport to @c pubnub_transport_provider_t. */
struct TransportAdapter {
    pubnub_transport_provider_t c;
    Transport*                  obj;

    void bind(Transport& object) noexcept
    {
        const unsigned caps = object.capabilities();
        c                   = pubnub_transport_provider_t();
        obj                 = &object;
        c.send              = &send;
        c.poll              = &poll;
        c.cancel            = &cancel;
        if (has_cap(caps, Transport::cap_wake)) {
            c.wake = &wake;
        }
        if (has_cap(caps, Transport::cap_lifecycle)) {
            c.init   = &init;
            c.deinit = &deinit;
        }
        if (has_cap(caps, Transport::cap_dns_servers)) {
            c.set_dns_servers = &set_dns_servers;
        }
        if (has_cap(caps, Transport::cap_tls_ca_bundle)) {
            c.set_tls_ca_bundle = &set_tls_ca_bundle;
        }
        if (has_cap(caps, Transport::cap_tls_verify)) {
            c.set_tls_verify = &set_tls_verify;
        }
    }

    static Transport* self(pubnub_transport_provider_t* s) noexcept
    {
        return reinterpret_cast<TransportAdapter*>(s)->obj;
    }

    static pubnub_transport_handle_t* send(pubnub_transport_provider_t* s,
                                           pubnub_http_request_t*       request,
                                           pubnub_http_response_t* response) noexcept
    {
        if (request == nullptr || response == nullptr) {
            return nullptr;
        }
        void* handle = guarded(static_cast<void*>(nullptr), [&] {
            return self(s)->send(*request, *response);
        });
        // The C contract requires an immediate failure to be reported in the response; a
        // throw, or an implementation that forgot, still reports one.
        if (handle == nullptr && response->completion == PUBNUB_HTTP_PENDING) {
            response->completion      = PUBNUB_HTTP_ERROR;
            response->transport_error = PUBNUB_ERR_TRANSPORT;
        }
        return handle;
    }

    static int poll(pubnub_transport_provider_t* s, unsigned int timeout_ms) noexcept
    {
        return guarded(-1, [&] { return self(s)->poll(timeout_ms); });
    }

    static void cancel(pubnub_transport_provider_t* s,
                       pubnub_transport_handle_t*   handle) noexcept
    {
        guarded_void([&] { self(s)->cancel(handle); });
    }

    static void wake(pubnub_transport_provider_t* s) noexcept
    {
        guarded_void([&] { self(s)->wake(); });
    }

    static int init(pubnub_transport_provider_t*  s,
                    const pubnub_provider_deps_t* deps) noexcept
    {
        if (deps == nullptr) {
            return -1;
        }
        return guarded(-1, [&] { return self(s)->init(*deps) ? 0 : -1; });
    }

    static void deinit(pubnub_transport_provider_t* s) noexcept
    {
        guarded_void([&] { self(s)->deinit(); });
    }

    static pubnub_res_t set_dns_servers(pubnub_transport_provider_t* s,
                                        const char*                  primary,
                                        const char* secondary) noexcept
    {
        return guarded(PUBNUB_ERR_INTERNAL, [&] {
            return self(s)->set_dns_servers(c_view(primary), c_view(secondary));
        });
    }

    static void set_tls_ca_bundle(pubnub_transport_provider_t* s,
                                  const char*                  ca_pem) noexcept
    {
        guarded_void([&] { self(s)->set_tls_ca_bundle(c_view(ca_pem)); });
    }

    static void set_tls_verify(pubnub_transport_provider_t* s,
                               std::uint8_t skip_verify) noexcept
    {
        guarded_void([&] { self(s)->set_tls_verify(skip_verify != 0U); });
    }
};

static_assert(std::is_standard_layout<TransportAdapter>::value,
              "the SDK casts self back to the adapter");

/**
 * Wrapper-owned layout of the C iterator storage: the container (to reach its
 * provider) and the provider's cursor.
 */
struct JsonIterState {
    const JsonNode* container;
    std::uintptr_t  cursor;
};

static_assert(sizeof(JsonIterState) <= sizeof(pubnub_json_iter_t),
              "iterator state must fit the C object iterator");
static_assert(sizeof(JsonIterState) <= sizeof(pubnub_json_array_iter_t),
              "iterator state must fit the C array iterator");

/**
 * Adapter of a @c Serialization to @c pubnub_serialization_provider_t.
 *
 * The C accessors without a provider argument dispatch through @c JsonNode::owner(). The C node
 * pointer is the address of the @c JsonNode base (round trip through @c reinterpret_cast).
 */
struct SerializationAdapter {
    pubnub_serialization_provider_t c;
    Serialization*                  obj;

    void bind(Serialization& object) noexcept
    {
        const unsigned caps = object.capabilities();
        c                   = pubnub_serialization_provider_t();
        obj                 = &object;
        c.parse             = &parse;
        c.serialize         = &serialize;
        c.value_destroy     = &value_destroy;
        if (has_cap(caps, Serialization::cap_lifecycle)) {
            c.init   = &init;
            c.deinit = &deinit;
        }
        if (has_cap(caps, Serialization::cap_create)) {
            c.value_create_object = &create_object;
            c.value_create_array  = &create_array;
            c.value_create_null   = &create_null;
            c.value_create_bool   = &create_bool;
            c.value_create_int    = &create_int;
            c.value_create_string = &create_string;
        }
        if (has_cap(caps, Serialization::cap_create_double)) {
            c.value_create_double = &create_double;
        }
        if (has_cap(caps, Serialization::cap_create_string_view)) {
            c.value_create_string_view = &create_string_view;
        }
        if (has_cap(caps, Serialization::cap_create_raw)) {
            c.value_create_raw = &create_raw;
        }
        if (has_cap(caps, Serialization::cap_mutate)) {
            c.object_set    = &object_set;
            c.array_append  = &array_append;
            c.object_remove = &object_remove;
            c.array_remove  = &array_remove;
        }
        if (has_cap(caps, Serialization::cap_reserve)) {
            c.object_reserve = &object_reserve;
            c.array_reserve  = &array_reserve;
        }
        if (has_cap(caps, Serialization::cap_read)) {
            c.value_type       = &value_type;
            c.value_as_string  = &value_as_string;
            c.value_as_int     = &value_as_int;
            c.value_as_bool    = &value_as_bool;
            c.object_get       = &object_get;
            c.object_size      = &object_size;
            c.array_get        = &array_get;
            c.array_size       = &array_size;
            c.object_iter_init = &object_iter_init;
            c.object_iter_next = &object_iter_next;
        }
        if (has_cap(caps, Serialization::cap_read_double)) {
            c.value_as_double = &value_as_double;
        }
        if (has_cap(caps, Serialization::cap_array_iter)) {
            c.array_iter_init = &array_iter_init;
            c.array_iter_next = &array_iter_next;
        }
    }

    static Serialization* self(pubnub_serialization_provider_t* s) noexcept
    {
        return reinterpret_cast<SerializationAdapter*>(s)->obj;
    }

    static pubnub_json_value_t* to_c(JsonNode* node) noexcept
    {
        return reinterpret_cast<pubnub_json_value_t*>(node);
    }

    /* JsonNode is standard-layout with the tag first, so the tag sits at the node address. The
     * bytes are copied rather than read through a JsonNode lvalue because a foreign node is not
     * one (best-effort check, see JsonNode). */
    static bool is_node(const pubnub_json_value_t* value) noexcept
    {
        if (value == nullptr) {
            return false;
        }
        std::uint32_t tag = 0U;
        std::memcpy(&tag, static_cast<const void*>(value), sizeof tag);
        return tag == static_cast<std::uint32_t>(JsonNode::kTag);
    }

    /** The C++ node behind @p value, or @c nullptr for @c NULL or a foreign node. */
    static JsonNode* node(pubnub_json_value_t* value) noexcept
    {
        return is_node(value) ? reinterpret_cast<JsonNode*>(value) : nullptr;
    }

    static const JsonNode* node(const pubnub_json_value_t* value) noexcept
    {
        return is_node(value) ? reinterpret_cast<const JsonNode*>(value) : nullptr;
    }

    /** As @c node(), but also @c nullptr when the node belongs to another provider than @p s. */
    template <class Value>
    static auto own(pubnub_serialization_provider_t* s, Value* value) noexcept
        -> decltype(node(value))
    {
        auto n = node(value);
        return (n != nullptr && &n->owner() == self(s)) ? n : nullptr;
    }

    static StringView bytes_view(const void* data, std::size_t len) noexcept
    {
        return data != nullptr ? StringView(static_cast<const char*>(data), len)
                               : StringView();
    }

    template <class F> static pubnub_json_value_t* make(F&& body) noexcept
    {
        return to_c(guarded(static_cast<JsonNode*>(nullptr), std::forward<F>(body)));
    }

    static pubnub_json_value_t* parse(pubnub_serialization_provider_t* s,
                                      const std::uint8_t*              data,
                                      std::size_t len) noexcept
    {
        return make([&] { return self(s)->parse(bytes_view(data, len)); });
    }

    static pubnub_res_t serialize(pubnub_serialization_provider_t* s,
                                  const pubnub_json_value_t*       value,
                                  std::uint8_t*                    buf,
                                  std::size_t                      buf_len,
                                  std::size_t* out_len) noexcept
    {
        const JsonNode* n = own(s, value);
        if (n == nullptr || out_len == nullptr
            || (buf == nullptr && buf_len != 0U)) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        return guarded(PUBNUB_ERR_SERIALIZATION, [&] {
            return self(s)->serialize(*n, buf, buf_len, *out_len);
        });
    }

    static void value_destroy(pubnub_serialization_provider_t* s,
                              pubnub_json_value_t*             value) noexcept
    {
        // NULL is a C no-op; a foreign node is not ours to free.
        JsonNode* n = own(s, value);
        if (n == nullptr) {
            return;
        }
        guarded_void([&] { self(s)->value_destroy(n); });
    }

    static int init(pubnub_serialization_provider_t* s,
                    const pubnub_provider_deps_t*    deps) noexcept
    {
        if (deps == nullptr) {
            return -1;
        }
        return guarded(-1, [&] { return self(s)->init(*deps) ? 0 : -1; });
    }

    static void deinit(pubnub_serialization_provider_t* s) noexcept
    {
        guarded_void([&] { self(s)->deinit(); });
    }

    static pubnub_json_value_t* create_object(pubnub_serialization_provider_t* s) noexcept
    {
        return make([&] { return self(s)->create_object(); });
    }

    static pubnub_json_value_t* create_array(pubnub_serialization_provider_t* s) noexcept
    {
        return make([&] { return self(s)->create_array(); });
    }

    static pubnub_json_value_t* create_null(pubnub_serialization_provider_t* s) noexcept
    {
        return make([&] { return self(s)->create_null(); });
    }

    static pubnub_json_value_t* create_bool(pubnub_serialization_provider_t* s,
                                            int truthy) noexcept
    {
        return make([&] { return self(s)->create_bool(truthy != 0); });
    }

    static pubnub_json_value_t* create_int(pubnub_serialization_provider_t* s,
                                           int v) noexcept
    {
        return make([&] { return self(s)->create_int(v); });
    }

    static pubnub_json_value_t* create_double(pubnub_serialization_provider_t* s,
                                              double v) noexcept
    {
        return make([&] { return self(s)->create_double(v); });
    }

    static pubnub_json_value_t* create_string(pubnub_serialization_provider_t* s,
                                              const char* str,
                                              std::size_t len) noexcept
    {
        if (str == nullptr && len != 0U) {
            return nullptr;
        }
        // An empty string still needs non-null data to read as "" rather than "absent".
        const char* text = str != nullptr ? str : "";
        return make([&] { return self(s)->create_string(StringView(text, len)); });
    }

    static pubnub_json_value_t* create_string_view(pubnub_serialization_provider_t* s,
                                                   const char* str,
                                                   std::size_t len) noexcept
    {
        if (str == nullptr) {
            return nullptr;
        }
        // C: length 0 means the caller asserts a NUL-terminated string.
        const std::size_t size = len != 0U ? len : std::strlen(str);
        return make(
            [&] { return self(s)->create_string_view(StringView(str, size)); });
    }

    static pubnub_json_value_t* create_raw(pubnub_serialization_provider_t* s,
                                           const std::uint8_t* bytes,
                                           std::size_t         len) noexcept
    {
        if (bytes == nullptr || len == 0U) {
            return nullptr;
        }
        return make([&] { return self(s)->create_raw(bytes_view(bytes, len)); });
    }

    static pubnub_res_t object_set(pubnub_serialization_provider_t* s,
                                   pubnub_json_value_t*             obj,
                                   const char*                      key,
                                   std::size_t                      key_len,
                                   pubnub_json_value_t* child) noexcept
    {
        // A child of another provider stays with the caller: this provider could not free it.
        JsonNode* o = own(s, obj);
        JsonNode* c = own(s, child);
        if (o == nullptr || c == nullptr || (key == nullptr && key_len != 0U)) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        const char* k = key != nullptr ? key : "";
        return guarded(PUBNUB_ERR_SERIALIZATION, [&] {
            return self(s)->object_set(*o, StringView(k, key_len), c);
        });
    }

    static pubnub_res_t array_append(pubnub_serialization_provider_t* s,
                                     pubnub_json_value_t*             arr,
                                     pubnub_json_value_t* item) noexcept
    {
        JsonNode* a = own(s, arr);
        JsonNode* i = own(s, item);
        if (a == nullptr || i == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        return guarded(PUBNUB_ERR_SERIALIZATION,
                       [&] { return self(s)->array_append(*a, i); });
    }

    static pubnub_res_t object_remove(pubnub_serialization_provider_t* s,
                                      pubnub_json_value_t*             obj,
                                      const char*                      key,
                                      std::size_t key_len) noexcept
    {
        JsonNode* o = own(s, obj);
        if (o == nullptr || (key == nullptr && key_len != 0U)) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        const char* k = key != nullptr ? key : "";
        return guarded(PUBNUB_ERR_SERIALIZATION, [&] {
            return self(s)->object_remove(*o, StringView(k, key_len));
        });
    }

    static pubnub_res_t array_remove(pubnub_serialization_provider_t* s,
                                     pubnub_json_value_t*             arr,
                                     std::size_t index) noexcept
    {
        JsonNode* a = own(s, arr);
        if (a == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        return guarded(PUBNUB_ERR_SERIALIZATION,
                       [&] { return self(s)->array_remove(*a, index); });
    }

    static pubnub_res_t object_reserve(pubnub_serialization_provider_t* s,
                                       pubnub_json_value_t*             obj,
                                       std::size_t n) noexcept
    {
        JsonNode* o = own(s, obj);
        if (o == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        return guarded(PUBNUB_ERR_SERIALIZATION,
                       [&] { return self(s)->object_reserve(*o, n); });
    }

    static pubnub_res_t array_reserve(pubnub_serialization_provider_t* s,
                                      pubnub_json_value_t*             arr,
                                      std::size_t n) noexcept
    {
        JsonNode* a = own(s, arr);
        if (a == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        return guarded(PUBNUB_ERR_SERIALIZATION,
                       [&] { return self(s)->array_reserve(*a, n); });
    }

    static pubnub_json_type_t value_type(const pubnub_json_value_t* value) noexcept
    {
        const JsonNode* n = node(value);
        if (n == nullptr) {
            return PUBNUB_JSON_NULL;
        }
        return static_cast<pubnub_json_type_t>(
            guarded(JsonType::Null, [&] { return n->owner().value_type(*n); }));
    }

    static const char* value_as_string(const pubnub_json_value_t* value,
                                       std::size_t* out_len) noexcept
    {
        const JsonNode* n = node(value);
        if (n == nullptr || out_len == nullptr) {
            return nullptr;
        }
        const StringView text =
            guarded(StringView(), [&] { return n->owner().value_as_string(*n); });
        if (text.is_null()) {
            return nullptr;
        }
        *out_len = text.size();
        return text.data();
    }

    static pubnub_res_t value_as_int(const pubnub_json_value_t* value, int* out) noexcept
    {
        const JsonNode* n = node(value);
        if (n == nullptr || out == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        int                v  = 0;
        const pubnub_res_t rc = guarded(PUBNUB_ERR_SERIALIZATION, [&] {
            return n->owner().value_as_int(*n, v);
        });
        if (rc == PUBNUB_OK) {
            *out = v;
        }
        return rc;
    }

    static pubnub_res_t value_as_double(const pubnub_json_value_t* value,
                                        double*                    out) noexcept
    {
        const JsonNode* n = node(value);
        if (n == nullptr || out == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        double             v  = 0.0;
        const pubnub_res_t rc = guarded(PUBNUB_ERR_SERIALIZATION, [&] {
            return n->owner().value_as_double(*n, v);
        });
        if (rc == PUBNUB_OK) {
            *out = v;
        }
        return rc;
    }

    static pubnub_res_t value_as_bool(const pubnub_json_value_t* value,
                                      int* out_truthy) noexcept
    {
        const JsonNode* n = node(value);
        if (n == nullptr || out_truthy == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        bool               v  = false;
        const pubnub_res_t rc = guarded(PUBNUB_ERR_SERIALIZATION, [&] {
            return n->owner().value_as_bool(*n, v);
        });
        if (rc == PUBNUB_OK) {
            *out_truthy = v ? 1 : 0;
        }
        return rc;
    }

    static pubnub_json_value_t* object_get(const pubnub_json_value_t* obj,
                                           const char*                key,
                                           std::size_t key_len) noexcept
    {
        const JsonNode* n = node(obj);
        if (n == nullptr || (key == nullptr && key_len != 0U)) {
            return nullptr;
        }
        const char* k = key != nullptr ? key : "";
        return make(
            [&] { return n->owner().object_get(*n, StringView(k, key_len)); });
    }

    static std::size_t object_size(const pubnub_json_value_t* obj) noexcept
    {
        const JsonNode* n = node(obj);
        if (n == nullptr) {
            return 0U;
        }
        return guarded(static_cast<std::size_t>(0),
                       [&] { return n->owner().object_size(*n); });
    }

    static pubnub_json_value_t* array_get(const pubnub_json_value_t* arr,
                                          std::size_t index) noexcept
    {
        const JsonNode* n = node(arr);
        if (n == nullptr) {
            return nullptr;
        }
        return make([&] { return n->owner().array_get(*n, index); });
    }

    static std::size_t array_size(const pubnub_json_value_t* arr) noexcept
    {
        const JsonNode* n = node(arr);
        if (n == nullptr) {
            return 0U;
        }
        return guarded(static_cast<std::size_t>(0),
                       [&] { return n->owner().array_size(*n); });
    }

    /* The C iterators are byte arrays (alignment 1), so the state is copied in and out. */
    template <class Iter> static JsonIterState load(const Iter* iter) noexcept
    {
        JsonIterState state;
        std::memcpy(&state, iter->opaque, sizeof state);
        return state;
    }

    template <class Iter>
    static void store(Iter* iter, const JsonIterState& state) noexcept
    {
        std::memcpy(iter->opaque, &state, sizeof state);
    }

    static int object_iter_init(const pubnub_json_value_t* obj,
                                pubnub_json_iter_t*        iter) noexcept
    {
        if (iter == nullptr) {
            return 0;
        }
        JsonIterState   state = {nullptr, 0U};
        const JsonNode* n     = node(obj);
        if (n != nullptr) {
            if (guarded(false, [&] {
                    return n->owner().object_iter_init(*n, state.cursor);
                })) {
                state.container = n;
            }
        }
        store(iter, state);
        return state.container != nullptr ? 1 : 0;
    }

    static int object_iter_next(pubnub_json_iter_t*   iter,
                                const char**          out_key,
                                std::size_t*          out_key_len,
                                pubnub_json_value_t** out_value) noexcept
    {
        if (iter == nullptr) {
            return 0;
        }
        JsonIterState state = load(iter);
        if (state.container == nullptr) {
            return 0;
        }
        StringView      key;
        JsonNode*       value = nullptr;
        const JsonNode* n     = state.container;
        const bool      step  = guarded(false, [&] {
            return n->owner().object_iter_next(*n, state.cursor, key, value);
        });
        store(iter, state);
        if (!step) {
            return 0;
        }
        if (out_key != nullptr) {
            *out_key = key.data();
        }
        if (out_key_len != nullptr) {
            *out_key_len = key.size();
        }
        if (out_value != nullptr) {
            *out_value = to_c(value);
        }
        return 1;
    }

    static int array_iter_init(const pubnub_json_value_t* arr,
                               pubnub_json_array_iter_t*  iter) noexcept
    {
        if (iter == nullptr) {
            return 0;
        }
        JsonIterState   state = {nullptr, 0U};
        const JsonNode* n     = node(arr);
        if (n != nullptr) {
            if (guarded(false, [&] {
                    return n->owner().array_iter_init(*n, state.cursor);
                })) {
                state.container = n;
            }
        }
        store(iter, state);
        return state.container != nullptr ? 1 : 0;
    }

    static int array_iter_next(pubnub_json_array_iter_t* iter,
                               pubnub_json_value_t**     out_value) noexcept
    {
        if (iter == nullptr) {
            return 0;
        }
        JsonIterState state = load(iter);
        if (state.container == nullptr) {
            return 0;
        }
        JsonNode*       value = nullptr;
        const JsonNode* n     = state.container;
        const bool      step  = guarded(false, [&] {
            return n->owner().array_iter_next(*n, state.cursor, value);
        });
        store(iter, state);
        if (!step) {
            return 0;
        }
        if (out_value != nullptr) {
            *out_value = to_c(value);
        }
        return 1;
    }
};

static_assert(std::is_standard_layout<JsonNode>::value,
              "the foreign-node check reads the tag at the node address");
static_assert(std::is_standard_layout<SerializationAdapter>::value,
              "the SDK casts self back to the adapter");

/** Adapter of a @c Crypto to @c pubnub_crypto_provider_t; the identifier is copied once. */
struct CryptoAdapter {
    pubnub_crypto_provider_t c;
    Crypto*                  obj;

    void bind(Crypto& object) noexcept
    {
        const unsigned                    caps = object.capabilities();
        const std::array<std::uint8_t, 4> id   = object.identifier();
        c                                      = pubnub_crypto_provider_t();
        obj                                    = &object;
        std::memcpy(c.identifier, id.data(), sizeof c.identifier);
        c.encrypt_size = &encrypt_size;
        c.encrypt      = &encrypt;
        c.decrypt      = &decrypt;
        if (has_cap(caps, Crypto::cap_hmac_sha256)) {
            c.hmac_sha256 = &hmac_sha256;
        }
        if (has_cap(caps, Crypto::cap_lifecycle)) {
            c.init   = &init;
            c.deinit = &deinit;
        }
    }

    static Crypto* self(pubnub_crypto_provider_t* s) noexcept
    {
        return reinterpret_cast<CryptoAdapter*>(s)->obj;
    }

    static std::size_t encrypt_size(pubnub_crypto_provider_t* s,
                                    std::size_t plaintext_len) noexcept
    {
        return guarded(static_cast<std::size_t>(0),
                       [&] { return self(s)->encrypt_size(plaintext_len); });
    }

    static pubnub_res_t encrypt(pubnub_crypto_provider_t* s,
                                const std::uint8_t*       input,
                                std::size_t               input_len,
                                pubnub_encrypted_data_t*  output) noexcept
    {
        if (output == nullptr || (input == nullptr && input_len != 0U)) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        return guarded(PUBNUB_ERR_CRYPTO, [&] {
            return self(s)->encrypt(input, input_len, *output);
        });
    }

    static pubnub_res_t decrypt(pubnub_crypto_provider_t*      s,
                                const pubnub_encrypted_data_t* input,
                                std::uint8_t*                  output,
                                std::size_t* output_len) noexcept
    {
        if (input == nullptr || output_len == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        return guarded(PUBNUB_ERR_CRYPTO, [&] {
            return self(s)->decrypt(*input, output, *output_len);
        });
    }

    static pubnub_res_t hmac_sha256(pubnub_crypto_provider_t* s,
                                    const std::uint8_t*       key,
                                    std::size_t               key_len,
                                    const std::uint8_t*       data,
                                    std::size_t               data_len,
                                    std::uint8_t*             output,
                                    std::size_t* output_len) noexcept
    {
        if (output == nullptr || output_len == nullptr) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        return guarded(PUBNUB_ERR_CRYPTO, [&] {
            return self(s)->hmac_sha256(
                key, key_len, data, data_len, output, *output_len);
        });
    }

    static int init(pubnub_crypto_provider_t*     s,
                    const pubnub_provider_deps_t* deps) noexcept
    {
        if (deps == nullptr) {
            return -1;
        }
        return guarded(-1, [&] { return self(s)->init(*deps) ? 0 : -1; });
    }

    static void deinit(pubnub_crypto_provider_t* s) noexcept
    {
        guarded_void([&] { self(s)->deinit(); });
    }
};

static_assert(std::is_standard_layout<CryptoAdapter>::value,
              "the SDK casts self back to the adapter");

/**
 * @brief Adapters and C++ provider objects of one @c Client, in one heap block.
 *
 * Created only when the @c Config carries a C++ provider. Destroyed by the @c Client after
 * @c pubnub_destroy has returned: the crypto module first (it is freed through the allocator,
 * which is still alive), then the provider references. A shared provider may live on in other
 * clients; a per-context provider is destroyed here.
 */
class ProviderBlock {
  public:
    ProviderBlock() noexcept
        : logger(), platform(), allocator(), transport(), serialization(),
          crypto()
    {
    }

    ProviderBlock(const ProviderBlock&)            = delete;
    ProviderBlock& operator=(const ProviderBlock&) = delete;

    ~ProviderBlock()
    {
#if PUBNUB_ENABLE_CRYPTO
        pubnub_crypto_module_destroy(crypto_module);
#endif
    }

    LoggerAdapter        logger;
    PlatformAdapter      platform;
    AllocatorAdapter     allocator;
    TransportAdapter     transport;
    SerializationAdapter serialization;
    CryptoAdapter        crypto;

    std::shared_ptr<Logger>        logger_object;
    std::shared_ptr<Platform>      platform_object;
    std::shared_ptr<Allocator>     allocator_object;
    std::unique_ptr<Transport>     transport_object;
    std::unique_ptr<Serialization> serialization_object;
    std::unique_ptr<Crypto>        crypto_object;

    /** Module built around @c crypto (crypto builds); @c nullptr without a C++ cryptor. */
    pubnub_crypto_module_t* crypto_module = nullptr;
};

} // namespace detail
} // namespace pubnub

#endif /* PUBNUB_CPP_DETAIL_PROVIDER_ADAPTER_HPP */
