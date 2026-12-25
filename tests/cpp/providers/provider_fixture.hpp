/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Recording C++ providers for the provider adapter tests, one per family, built only on the
 * wrapper's public interfaces:
 *  - TestLogger keeps the text of every entry.
 *  - TestPlatform runs on std:: clocks, std::mutex locks and std::thread.
 *  - CountingAllocator counts live blocks and buffers (malloc based, alignment by header) and can
 *    mark the moment one watched block (the context) is freed.
 *  - CppTransport forwards to the C mock transport of tests/cpp/core and records poll threads.
 *  - TestSerialization is a small JSON tree with a parser and a serializer; it records the name
 *    of every entry it serves, so a test can tell which virtual a C slot reached.
 *  - XorCrypto is a toy cryptor (XOR with one byte) with a configurable identifier.
 * Every entry counts its calls; `throw_*` flags make entries throw (exception builds only), so the
 * tests can check the family's error convention at the C boundary. Destructors and lifecycle
 * entries append to an EventLog so tests can check the order against pubnub_destroy.
 *
 * Executables built with PUBNUB_CPP_TESTING (they read the Client's adapter block) get the
 * required future-release seam from here.
 *
 * Includers must have pulled in pubnub.hpp, the standard headers and cmocka.h, in that order.
 */

#ifndef PUBNUB_TESTS_CPP_PROVIDER_FIXTURE_HPP
#define PUBNUB_TESTS_CPP_PROVIDER_FIXTURE_HPP

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "../core/mock_transport.hpp"

#if defined(PUBNUB_CPP_TESTING)
namespace pubnub {
namespace testing {
// Each test executable includes this fixture in one translation unit, so there
// is no ODR risk. NOLINTNEXTLINE(misc-definitions-in-headers)
void on_future_release(pubnub_future_t future) noexcept
{
    pubnub_future_release(future);
}
} // namespace testing
} // namespace pubnub
#endif

/* Throws from a provider entry when the flag is set; compiled out without exceptions. */
#if PN_CPP_HAS_EXCEPTIONS
#define PN_TEST_MAYBE_THROW(flag)                         \
    do {                                                  \
        if (flag) {                                       \
            throw std::runtime_error("provider failure"); \
        }                                                 \
    } while (0)
#else
#define PN_TEST_MAYBE_THROW(flag) ((void)(flag))
#endif

/** Ordered record of lifecycle and destructor events. */
struct EventLog {
    std::mutex               mu;
    std::vector<std::string> events;

    void add(const std::string& event)
    {
        std::lock_guard<std::mutex> lock(mu);
        events.push_back(event);
    }

    std::vector<std::string> snapshot()
    {
        std::lock_guard<std::mutex> lock(mu);
        return events;
    }

    /** Index of the first @p event, or -1. */
    int index_of(const std::string& event)
    {
        std::lock_guard<std::mutex> lock(mu);
        for (std::size_t i = 0; i < events.size(); ++i) {
            if (events[i] == event) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }
};

class TestLogger : public pubnub::Logger {
  public:
    explicit TestLogger(EventLog* log = nullptr, unsigned caps = 0U)
        : log_(log), caps_(caps)
    {
    }

    ~TestLogger() override
    {
        if (log_ != nullptr) {
            log_->add("logger.dtor");
        }
    }

    unsigned capabilities() const noexcept override
    {
        return caps_;
    }

    void log(const pubnub::LogEntry& entry) override
    {
        ++logs;
        PN_TEST_MAYBE_THROW(throw_log.load());
        if (entry.type == PUBNUB_LOG_ENTRY_TEXT) {
            const pubnub_log_entry_text_t& text =
                reinterpret_cast<const pubnub_log_entry_text_t&>(entry);
            std::lock_guard<std::mutex> lock(mu_);
            texts_.push_back(text.message != nullptr ? text.message : "");
        }
    }

    void set_level(pubnub::LogLevel min_level) override
    {
        ++set_levels;
        last_level = min_level;
        PN_TEST_MAYBE_THROW(throw_set_level.load());
    }

    bool saw(const std::string& text)
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (const std::string& t : texts_) {
            if (t == text) {
                return true;
            }
        }
        return false;
    }

    std::atomic<int>              logs{0};
    std::atomic<int>              set_levels{0};
    std::atomic<pubnub::LogLevel> last_level{PUBNUB_LOG_LEVEL_NONE};
    std::atomic<bool>             throw_log{false};
    std::atomic<bool>             throw_set_level{false};

  private:
    EventLog*                log_;
    unsigned                 caps_;
    std::mutex               mu_;
    std::vector<std::string> texts_;
};

class TestPlatform : public pubnub::Platform {
  public:
    static const unsigned kAll = cap_secure_zero | cap_locks | cap_threads
                               | cap_thread_is_current | cap_file_load;

    explicit TestPlatform(EventLog* log = nullptr, unsigned caps = kAll)
        : log_(log), caps_(caps)
    {
    }

    ~TestPlatform() override
    {
        if (log_ != nullptr) {
            log_->add("platform.dtor");
        }
    }

    unsigned capabilities() const noexcept override
    {
        return caps_;
    }

    pubnub_milliseconds_t monotonic_ms() noexcept override
    {
        ++monotonic;
        return static_cast<pubnub_milliseconds_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    pubnub_milliseconds_t wall_clock_ms() override
    {
        ++wall_clock;
        PN_TEST_MAYBE_THROW(throw_all.load());
        return static_cast<pubnub_milliseconds_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());
    }

    void sleep_ms(std::uint32_t ms) override
    {
        ++sleeps;
        PN_TEST_MAYBE_THROW(throw_all.load());
        std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    }

    bool random_bytes(std::uint8_t* buf, std::size_t len) override
    {
        ++randoms;
        PN_TEST_MAYBE_THROW(throw_all.load());
        for (std::size_t i = 0; i < len; ++i) {
            buf[i] = static_cast<std::uint8_t>(i * 31U + 7U);
        }
        return true;
    }

    void secure_zero(void* buf, std::size_t len) override
    {
        ++secure_zeros;
        PN_TEST_MAYBE_THROW(throw_all.load());
        pubnub::Platform::secure_zero(buf, len);
    }

    class StdLock : public Lock {
      public:
        explicit StdLock(TestPlatform* owner) : owner_(owner)
        {
            ++owner_->locks_constructed;
        }

        ~StdLock() override
        {
            ++owner_->locks_destroyed;
            if (owner_->log_ != nullptr) {
                owner_->log_->add("lock.destroy");
            }
        }

        void acquire() noexcept override
        {
            mu_.lock();
            ++owner_->acquires;
        }

        void release() noexcept override
        {
            ++owner_->releases;
            mu_.unlock();
        }

      private:
        TestPlatform* owner_;
        std::mutex    mu_;
    };

    std::unique_ptr<Lock> create_lock() override
    {
        ++create_lock_calls;
        PN_TEST_MAYBE_THROW(throw_all.load() || throw_create_lock.load());
        if (fail_create_lock.load()) {
            return std::unique_ptr<Lock>();
        }
        return std::unique_ptr<Lock>(new StdLock(this));
    }

    struct Thread {
        std::thread thread;
    };

    void* thread_create(ThreadEntry entry, void* arg) override
    {
        ++threads_created;
        PN_TEST_MAYBE_THROW(throw_all.load());
        Thread* handle = new Thread();
        handle->thread = std::thread([entry, arg] { entry(arg); });
        return handle;
    }

    void thread_join(void* handle) noexcept override
    {
        Thread* thread = static_cast<Thread*>(handle);
        thread->thread.join();
        delete thread;
        ++threads_joined;
        if (log_ != nullptr) {
            log_->add("platform.thread_join");
        }
    }

    bool thread_is_current(void* handle) override
    {
        ++is_current_calls;
        PN_TEST_MAYBE_THROW(throw_all.load());
        return static_cast<Thread*>(handle)->thread.get_id()
            == std::this_thread::get_id();
    }

    pubnub::Result<std::vector<std::uint8_t>> file_load(pubnub::StringView path) override
    {
        ++file_loads;
        PN_TEST_MAYBE_THROW(throw_all.load());
        if (path.to_string() != "/virtual/file") {
            return pubnub::Error(PUBNUB_ERR_INVALID_ARGUMENT);
        }
        return std::vector<std::uint8_t>{'d', 'a', 't', 'a'};
    }

    std::atomic<int>  monotonic{0};
    std::atomic<int>  wall_clock{0};
    std::atomic<int>  sleeps{0};
    std::atomic<int>  randoms{0};
    std::atomic<int>  secure_zeros{0};
    std::atomic<int>  create_lock_calls{0};
    std::atomic<int>  locks_constructed{0};
    std::atomic<int>  locks_destroyed{0};
    std::atomic<int>  acquires{0};
    std::atomic<int>  releases{0};
    std::atomic<int>  threads_created{0};
    std::atomic<int>  threads_joined{0};
    std::atomic<int>  is_current_calls{0};
    std::atomic<int>  file_loads{0};
    std::atomic<bool> throw_all{false};
    std::atomic<bool> throw_create_lock{false};
    std::atomic<bool> fail_create_lock{false};

  private:
    EventLog* log_;
    unsigned  caps_;
};

class CountingAllocator : public pubnub::Allocator {
  public:
    explicit CountingAllocator(EventLog* log  = nullptr,
                               unsigned  caps = cap_realloc | cap_buf_grow)
        : log_(log), caps_(caps)
    {
    }

    ~CountingAllocator() override
    {
        if (log_ != nullptr) {
            log_->add("allocator.dtor live=" + std::to_string(live_blocks.load())
                      + " buffers=" + std::to_string(live_buffers.load()));
        }
    }

    unsigned capabilities() const noexcept override
    {
        return caps_;
    }

    /** Logs "context.destroyed" when @p block (the context from pubnub_create) is freed. */
    void watch(const void* block)
    {
        watched_.store(block);
    }

    void* alloc(std::size_t size, std::size_t align) override
    {
        ++allocs;
        PN_TEST_MAYBE_THROW(throw_all.load());
        if (fail_alloc.load()) {
            return nullptr;
        }
        return raw_alloc(size, align);
    }

    void* realloc(void*       ptr,
                  std::size_t old_size,
                  std::size_t new_size,
                  std::size_t align) override
    {
        ++reallocs;
        PN_TEST_MAYBE_THROW(throw_all.load());
        void* fresh = raw_alloc(new_size, align);
        if (fresh == nullptr) {
            return nullptr;
        }
        if (ptr != nullptr) {
            std::memcpy(fresh, ptr, old_size < new_size ? old_size : new_size);
            raw_free(ptr);
        }
        return fresh;
    }

    void free(void* ptr) override
    {
        ++frees;
        PN_TEST_MAYBE_THROW(throw_all.load());
        if (ptr == watched_.load() && log_ != nullptr) {
            log_->add("context.destroyed");
        }
        raw_free(ptr);
    }

    pubnub::Buffer buf_acquire(pubnub::BufferPurpose purpose) override
    {
        ++buf_acquires;
        PN_TEST_MAYBE_THROW(throw_all.load());
        pubnub::Buffer buf = pubnub::Buffer();
        buf.purpose        = purpose;
        std::size_t cap    = 0;
        switch (purpose) {
        case PUBNUB_BUF_RX: cap = PUBNUB_CFG_RESPONSE_BUFFER_SIZE; break;
        case PUBNUB_BUF_OBJ: cap = PUBNUB_CFG_OBJECT_BUFFER_SIZE; break;
        case PUBNUB_BUF_SCRATCH: cap = PUBNUB_CFG_SCRATCH_BUFFER_SIZE; break;
        }
        buf.data = static_cast<std::uint8_t*>(std::malloc(cap));
        if (buf.data != nullptr) {
            buf.cap = cap;
            ++live_buffers;
        }
        return buf;
    }

    void buf_release(pubnub::Buffer& buf) override
    {
        ++buf_releases;
        if (buf.data != nullptr) {
            std::free(buf.data);
            --live_buffers;
        }
        buf.data = nullptr;
        buf.len  = 0;
        buf.cap  = 0;
    }

    bool buf_grow(pubnub::Buffer& buf, std::size_t new_cap) override
    {
        ++buf_grows;
        PN_TEST_MAYBE_THROW(throw_all.load());
        if (new_cap <= buf.cap) {
            return true;
        }
        void* grown = std::realloc(buf.data, new_cap);
        if (grown == nullptr) {
            return false;
        }
        buf.data = static_cast<std::uint8_t*>(grown);
        buf.cap  = new_cap;
        return true;
    }

    std::atomic<int>  allocs{0};
    std::atomic<int>  reallocs{0};
    std::atomic<int>  frees{0};
    std::atomic<int>  buf_acquires{0};
    std::atomic<int>  buf_releases{0};
    std::atomic<int>  buf_grows{0};
    std::atomic<int>  live_blocks{0};
    std::atomic<int>  live_buffers{0};
    std::atomic<bool> throw_all{false};
    std::atomic<bool> fail_alloc{false};

  private:
    /* The pointer handed out sits after a header that holds the malloc result. 0 and 1 mean the
     * fundamental alignment, as the Allocator contract says. */
    void* raw_alloc(std::size_t size, std::size_t align)
    {
        const std::size_t fundamental = alignof(std::max_align_t);
        const std::size_t a = align < fundamental ? fundamental : align;
        char* base = static_cast<char*>(std::malloc(size + a + sizeof(void*)));
        if (base == nullptr) {
            return nullptr;
        }
        std::uintptr_t user =
            reinterpret_cast<std::uintptr_t>(base + sizeof(void*));
        user = (user + a - 1U) & ~(static_cast<std::uintptr_t>(a) - 1U);
        std::memcpy(reinterpret_cast<char*>(user) - sizeof(void*),
                    static_cast<const void*>(&base),
                    sizeof(void*));
        ++live_blocks;
        return reinterpret_cast<void*>(user);
    }

    void raw_free(void* ptr)
    {
        void* base = nullptr;
        std::memcpy(static_cast<void*>(&base),
                    static_cast<char*>(ptr) - sizeof(void*),
                    sizeof(void*));
        std::free(base);
        --live_blocks;
    }

    EventLog*                log_;
    unsigned                 caps_;
    std::atomic<const void*> watched_{nullptr};
};

class CppTransport : public pubnub::Transport {
  public:
    static const unsigned kAll = cap_wake | cap_lifecycle | cap_dns_servers
                               | cap_tls_ca_bundle | cap_tls_verify;

    explicit CppTransport(MockTransportState* state,
                          EventLog*           log  = nullptr,
                          unsigned            caps = cap_wake)
        : log_(log), caps_(caps)
    {
        mock_transport_init(&inner_, state);
    }

    ~CppTransport() override
    {
        if (log_ != nullptr) {
            log_->add("transport.dtor");
        }
    }

    unsigned capabilities() const noexcept override
    {
        return caps_;
    }

    void* send(pubnub::HttpRequest& request, pubnub::HttpResponse& response) override
    {
        ++sends;
        PN_TEST_MAYBE_THROW(throw_send.load());
        if (fail_send.load()) {
            return nullptr;
        }
        return mock_transport_send(&inner_.vtable, &request, &response);
    }

    int poll(unsigned int timeout_ms) override
    {
        ++polls;
        note_thread();
        PN_TEST_MAYBE_THROW(throw_poll.load());
        return mock_transport_poll(&inner_.vtable, timeout_ms);
    }

    /* The inner mock counts cancels and wakes in MockTransportState too, which outlives this
     * object, so tests can check them after the Client (and this transport) is gone. */
    void cancel(void* handle) override
    {
        ++cancels;
        PN_TEST_MAYBE_THROW(throw_cancel.load());
        mock_transport_cancel(&inner_.vtable, handle);
    }

    void wake() override
    {
        ++wakes;
        mock_transport_wake(&inner_.vtable);
    }

    bool init(const pubnub::ProviderDeps& deps) override
    {
        ++inits;
        has_deps = deps.allocator != nullptr && deps.platform != nullptr;
        if (log_ != nullptr) {
            log_->add("transport.init");
        }
        PN_TEST_MAYBE_THROW(throw_init.load());
        return !fail_init.load();
    }

    void deinit() override
    {
        ++deinits;
        if (log_ != nullptr) {
            log_->add("transport.deinit");
        }
    }

    pubnub_res_t set_dns_servers(pubnub::StringView primary,
                                 pubnub::StringView secondary) override
    {
        ++dns_calls;
        last_dns = primary.is_null() ? "<null>" : primary.to_string();
        (void)secondary;
        return PUBNUB_OK;
    }

    void set_tls_ca_bundle(pubnub::StringView ca_pem) override
    {
        ++ca_calls;
        (void)ca_pem;
    }

    void set_tls_verify(bool skip_verify) override
    {
        ++verify_calls;
        last_skip_verify = skip_verify;
    }

    /** Whether polls ran and none of them on @p thread (a first send may run on the caller). */
    bool never_polled_on(std::thread::id thread)
    {
        std::lock_guard<std::mutex> lock(mu_);
        return threads_.count(thread) == 0 && !threads_.empty();
    }

    std::atomic<int>  sends{0};
    std::atomic<int>  polls{0};
    std::atomic<int>  cancels{0};
    std::atomic<int>  wakes{0};
    std::atomic<int>  inits{0};
    std::atomic<int>  deinits{0};
    std::atomic<int>  dns_calls{0};
    std::atomic<int>  ca_calls{0};
    std::atomic<int>  verify_calls{0};
    std::atomic<bool> last_skip_verify{false};
    std::atomic<bool> has_deps{false};
    std::atomic<bool> throw_send{false};
    std::atomic<bool> throw_poll{false};
    std::atomic<bool> throw_cancel{false};
    std::atomic<bool> throw_init{false};
    std::atomic<bool> fail_send{false};
    std::atomic<bool> fail_init{false};
    std::string       last_dns;

  private:
    void note_thread()
    {
        std::lock_guard<std::mutex> lock(mu_);
        threads_.insert(std::this_thread::get_id());
    }

    EventLog*                 log_;
    unsigned                  caps_;
    MockTransport             inner_;
    std::mutex                mu_;
    std::set<std::thread::id> threads_;
};

/* ---- Serialization: a small JSON tree ---- */

struct TestNode : public pubnub::JsonNode {
    TestNode(pubnub::Serialization& owner, pubnub::JsonType t)
        : pubnub::JsonNode(owner), type(t)
    {
    }

    pubnub::JsonType                               type;
    bool                                           boolean = false;
    int                                            integer = 0;
    double                                         number  = 0.0;
    std::string                                    text;
    std::vector<TestNode*>                         items;
    std::vector<std::pair<std::string, TestNode*>> members;
};

class TestSerialization : public pubnub::Serialization {
  public:
    static const unsigned kAll = cap_lifecycle | cap_create | cap_create_double
                               | cap_create_raw | cap_mutate | cap_reserve
                               | cap_read | cap_read_double | cap_array_iter;

    explicit TestSerialization(EventLog* log = nullptr, unsigned caps = kAll)
        : log_(log), caps_(caps)
    {
    }

    ~TestSerialization() override
    {
        if (log_ != nullptr) {
            log_->add("serialization.dtor live=" + std::to_string(live.load()));
        }
    }

    unsigned capabilities() const noexcept override
    {
        return caps_;
    }

    pubnub::JsonNode* parse(pubnub::StringView text) override
    {
        ++parses;
        record("parse");
        PN_TEST_MAYBE_THROW(throw_all.load());
        const char* p   = text.data();
        const char* end = text.data() + text.size();
        TestNode*   n   = parse_value(p, end);
        skip_ws(p, end);
        if (n != nullptr && p != end) {
            destroy(n);
            return nullptr;
        }
        return n;
    }

    pubnub_res_t serialize(const pubnub::JsonNode& value,
                           std::uint8_t*           buf,
                           std::size_t             buf_len,
                           std::size_t&            out_len) override
    {
        ++serializes;
        record("serialize");
        PN_TEST_MAYBE_THROW(throw_all.load());
        std::string out;
        write(static_cast<const TestNode&>(value), out);
        if (out.size() > buf_len) {
            return PUBNUB_ERR_BUFFER_TOO_SMALL;
        }
        // The C contract returns bytes plus a length, not a C string: no terminator is wanted.
        // NOLINTNEXTLINE(bugprone-not-null-terminated-result)
        std::memcpy(buf, out.data(), out.size());
        out_len = out.size();
        return PUBNUB_OK;
    }

    void value_destroy(pubnub::JsonNode* value) override
    {
        ++destroys;
        record("value_destroy");
        destroy(static_cast<TestNode*>(value));
    }

    bool init(const pubnub::ProviderDeps& deps) override
    {
        (void)deps;
        ++inits;
        if (log_ != nullptr) {
            log_->add("serialization.init");
        }
        return true;
    }

    void deinit() override
    {
        ++deinits;
        if (log_ != nullptr) {
            log_->add("serialization.deinit");
        }
    }

    pubnub::JsonNode* create_object() override
    {
        ++creates;
        record("create_object");
        PN_TEST_MAYBE_THROW(throw_all.load());
        return make(pubnub::JsonType::Object);
    }

    pubnub::JsonNode* create_array() override
    {
        ++creates;
        record("create_array");
        return make(pubnub::JsonType::Array);
    }

    pubnub::JsonNode* create_null() override
    {
        ++creates;
        record("create_null");
        return make(pubnub::JsonType::Null);
    }

    pubnub::JsonNode* create_bool(bool value) override
    {
        ++creates;
        record("create_bool");
        TestNode* n = make(pubnub::JsonType::Bool);
        n->boolean  = value;
        return n;
    }

    pubnub::JsonNode* create_int(int value) override
    {
        ++creates;
        record("create_int");
        TestNode* n = make(pubnub::JsonType::Int);
        n->integer  = value;
        return n;
    }

    pubnub::JsonNode* create_double(double value) override
    {
        ++creates;
        record("create_double");
        TestNode* n = make(pubnub::JsonType::Double);
        n->number   = value;
        return n;
    }

    pubnub::JsonNode* create_string(pubnub::StringView text) override
    {
        ++creates;
        record("create_string");
        TestNode* n = make(pubnub::JsonType::String);
        n->text     = text.to_string();
        return n;
    }

    pubnub::JsonNode* create_raw(pubnub::StringView json) override
    {
        ++creates;
        record("create_raw");
        TestNode* n = make(pubnub::JsonType::Raw);
        n->text     = json.to_string();
        return n;
    }

    pubnub_res_t object_set(pubnub::JsonNode&  obj,
                            pubnub::StringView key,
                            pubnub::JsonNode*  child) override
    {
        ++object_sets;
        record("object_set");
        PN_TEST_MAYBE_THROW(throw_object_set.load());
        if (fail_object_set.load()) {
            return PUBNUB_ERR_OUT_OF_MEMORY;
        }
        TestNode&         o = static_cast<TestNode&>(obj);
        const std::string k = key.to_string();
        for (auto& member : o.members) {
            if (member.first == k) {
                destroy(member.second);
                member.second = static_cast<TestNode*>(child);
                return PUBNUB_OK;
            }
        }
        o.members.emplace_back(k, static_cast<TestNode*>(child));
        return PUBNUB_OK;
    }

    pubnub_res_t array_append(pubnub::JsonNode& arr, pubnub::JsonNode* item) override
    {
        record("array_append");
        static_cast<TestNode&>(arr).items.push_back(static_cast<TestNode*>(item));
        return PUBNUB_OK;
    }

    pubnub_res_t object_remove(pubnub::JsonNode& obj, pubnub::StringView key) override
    {
        record("object_remove");
        TestNode& o = static_cast<TestNode&>(obj);
        for (auto it = o.members.begin(); it != o.members.end(); ++it) {
            if (it->first == key.to_string()) {
                destroy(it->second);
                o.members.erase(it);
                return PUBNUB_OK;
            }
        }
        return PUBNUB_ERR_INVALID_ARGUMENT;
    }

    pubnub_res_t array_remove(pubnub::JsonNode& arr, std::size_t index) override
    {
        record("array_remove");
        TestNode& a = static_cast<TestNode&>(arr);
        if (index >= a.items.size()) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        destroy(a.items[index]);
        a.items.erase(a.items.begin() + static_cast<std::ptrdiff_t>(index));
        return PUBNUB_OK;
    }

    pubnub_res_t object_reserve(pubnub::JsonNode& obj, std::size_t n) override
    {
        record("object_reserve");
        static_cast<TestNode&>(obj).members.reserve(n);
        return PUBNUB_OK;
    }

    pubnub_res_t array_reserve(pubnub::JsonNode& arr, std::size_t n) override
    {
        record("array_reserve");
        static_cast<TestNode&>(arr).items.reserve(n);
        return PUBNUB_OK;
    }

    pubnub::JsonType value_type(const pubnub::JsonNode& value) override
    {
        ++reads;
        record("value_type");
        PN_TEST_MAYBE_THROW(throw_all.load());
        return static_cast<const TestNode&>(value).type;
    }

    pubnub::StringView value_as_string(const pubnub::JsonNode& value) override
    {
        ++reads;
        record("value_as_string");
        const TestNode& n = static_cast<const TestNode&>(value);
        if (n.type != pubnub::JsonType::String) {
            return pubnub::StringView();
        }
        return pubnub::StringView(n.text.data(), n.text.size());
    }

    pubnub_res_t value_as_int(const pubnub::JsonNode& value, int& out) override
    {
        ++reads;
        record("value_as_int");
        PN_TEST_MAYBE_THROW(throw_all.load());
        const TestNode& n = static_cast<const TestNode&>(value);
        if (n.type != pubnub::JsonType::Int) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        out = n.integer;
        return PUBNUB_OK;
    }

    pubnub_res_t value_as_double(const pubnub::JsonNode& value, double& out) override
    {
        ++reads;
        record("value_as_double");
        const TestNode& n = static_cast<const TestNode&>(value);
        if (n.type != pubnub::JsonType::Double) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        out = n.number;
        return PUBNUB_OK;
    }

    pubnub_res_t value_as_bool(const pubnub::JsonNode& value, bool& out) override
    {
        ++reads;
        record("value_as_bool");
        const TestNode& n = static_cast<const TestNode&>(value);
        if (n.type != pubnub::JsonType::Bool) {
            return PUBNUB_ERR_INVALID_ARGUMENT;
        }
        out = n.boolean;
        return PUBNUB_OK;
    }

    pubnub::JsonNode* object_get(const pubnub::JsonNode& obj,
                                 pubnub::StringView      key) override
    {
        ++reads;
        record("object_get");
        for (const auto& member : static_cast<const TestNode&>(obj).members) {
            if (member.first == key.to_string()) {
                return member.second;
            }
        }
        return nullptr;
    }

    std::size_t object_size(const pubnub::JsonNode& obj) override
    {
        ++reads;
        record("object_size");
        return static_cast<const TestNode&>(obj).members.size();
    }

    pubnub::JsonNode* array_get(const pubnub::JsonNode& arr, std::size_t index) override
    {
        ++reads;
        record("array_get");
        const TestNode& a = static_cast<const TestNode&>(arr);
        return index < a.items.size() ? a.items[index] : nullptr;
    }

    std::size_t array_size(const pubnub::JsonNode& arr) override
    {
        ++reads;
        record("array_size");
        return static_cast<const TestNode&>(arr).items.size();
    }

    bool object_iter_init(const pubnub::JsonNode& obj, std::uintptr_t& cursor) override
    {
        ++iters;
        record("object_iter_init");
        cursor            = 0;
        const TestNode& o = static_cast<const TestNode&>(obj);
        return o.type == pubnub::JsonType::Object && !o.members.empty();
    }

    bool object_iter_next(const pubnub::JsonNode& obj,
                          std::uintptr_t&         cursor,
                          pubnub::StringView&     key,
                          pubnub::JsonNode*&      value) override
    {
        ++iters;
        record("object_iter_next");
        PN_TEST_MAYBE_THROW(throw_all.load());
        const TestNode& o = static_cast<const TestNode&>(obj);
        if (cursor >= o.members.size()) {
            return false;
        }
        const auto& member = o.members[cursor++];
        key   = pubnub::StringView(member.first.data(), member.first.size());
        value = member.second;
        return true;
    }

    bool array_iter_init(const pubnub::JsonNode& arr, std::uintptr_t& cursor) override
    {
        ++iters;
        record("array_iter_init");
        cursor            = 0;
        const TestNode& a = static_cast<const TestNode&>(arr);
        return a.type == pubnub::JsonType::Array && !a.items.empty();
    }

    bool array_iter_next(const pubnub::JsonNode& arr,
                         std::uintptr_t&         cursor,
                         pubnub::JsonNode*&      value) override
    {
        ++iters;
        record("array_iter_next");
        const TestNode& a = static_cast<const TestNode&>(arr);
        if (cursor >= a.items.size()) {
            return false;
        }
        value = a.items[cursor++];
        return true;
    }

    /** Names of the entries served since the last call (and clears the record). */
    std::vector<std::string> take_calls()
    {
        std::lock_guard<std::mutex> lock(calls_mu_);
        std::vector<std::string>    out;
        out.swap(calls_);
        return out;
    }

    std::atomic<int>  parses{0};
    std::atomic<int>  serializes{0};
    std::atomic<int>  destroys{0};
    std::atomic<int>  creates{0};
    std::atomic<int>  object_sets{0};
    std::atomic<int>  reads{0};
    std::atomic<int>  iters{0};
    std::atomic<int>  inits{0};
    std::atomic<int>  deinits{0};
    std::atomic<int>  live{0};
    std::atomic<bool> throw_all{false};
    std::atomic<bool> throw_object_set{false};
    std::atomic<bool> fail_object_set{false};

  protected:
    void record(const char* entry)
    {
        std::lock_guard<std::mutex> lock(calls_mu_);
        calls_.push_back(entry);
    }

  private:
    TestNode* make(pubnub::JsonType type)
    {
        // Count only after the node exists: a throwing allocation must not leave a phantom node.
        TestNode* node = new TestNode(*this, type);
        ++live;
        return node;
    }

    void destroy(TestNode* n)
    {
        if (n == nullptr) {
            return;
        }
        for (TestNode* item : n->items) {
            destroy(item);
        }
        for (auto& member : n->members) {
            destroy(member.second);
        }
        --live;
        delete n;
    }

    static void skip_ws(const char*& p, const char* end)
    {
        while (p != end && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) {
            ++p;
        }
    }

    static bool parse_string(const char*& p, const char* end, std::string& out)
    {
        if (p == end || *p != '"') {
            return false;
        }
        ++p;
        while (p != end && *p != '"') {
            if (*p == '\\' && p + 1 != end) {
                ++p;
                out += (*p == 'n') ? '\n' : *p;
            } else {
                out += *p;
            }
            ++p;
        }
        if (p == end) {
            return false;
        }
        ++p;
        return true;
    }

    TestNode* parse_value(const char*& p, const char* end)
    {
        skip_ws(p, end);
        if (p == end) {
            return nullptr;
        }
        if (*p == '"') {
            TestNode* n = make(pubnub::JsonType::String);
            if (!parse_string(p, end, n->text)) {
                destroy(n);
                return nullptr;
            }
            return n;
        }
        if (*p == '[' || *p == '{') {
            const bool object = *p == '{';
            TestNode*  n =
                make(object ? pubnub::JsonType::Object : pubnub::JsonType::Array);
            ++p;
            skip_ws(p, end);
            if (p != end && *p == (object ? '}' : ']')) {
                ++p;
                return n;
            }
            for (;;) {
                std::string key;
                if (object) {
                    skip_ws(p, end);
                    if (!parse_string(p, end, key)) {
                        destroy(n);
                        return nullptr;
                    }
                    skip_ws(p, end);
                    if (p == end || *p != ':') {
                        destroy(n);
                        return nullptr;
                    }
                    ++p;
                }
                TestNode* child = parse_value(p, end);
                if (child == nullptr) {
                    destroy(n);
                    return nullptr;
                }
                if (object) {
                    n->members.emplace_back(key, child);
                } else {
                    n->items.push_back(child);
                }
                skip_ws(p, end);
                if (p != end && *p == ',') {
                    ++p;
                    continue;
                }
                if (p != end && *p == (object ? '}' : ']')) {
                    ++p;
                    return n;
                }
                destroy(n);
                return nullptr;
            }
        }
        static const char* const kLiterals[] = {"true", "false", "null"};
        for (const char* literal : kLiterals) {
            const std::size_t len = std::strlen(literal);
            if (static_cast<std::size_t>(end - p) >= len
                && std::strncmp(p, literal, len) == 0) {
                p += len;
                if (literal[0] == 'n') {
                    return make(pubnub::JsonType::Null);
                }
                TestNode* n = make(pubnub::JsonType::Bool);
                n->boolean  = literal[0] == 't';
                return n;
            }
        }
        std::string digits;
        while (p != end && (*p == '-' || (*p >= '0' && *p <= '9'))) {
            digits += *p++;
        }
        if (digits.empty()) {
            return nullptr;
        }
        TestNode* n = make(pubnub::JsonType::Int);
        n->integer  = std::atoi(digits.c_str());
        return n;
    }

    static void write(const TestNode& n, std::string& out)
    {
        switch (n.type) {
        case pubnub::JsonType::Null: out += "null"; break;
        case pubnub::JsonType::Bool: out += n.boolean ? "true" : "false"; break;
        case pubnub::JsonType::Int: out += std::to_string(n.integer); break;
        case pubnub::JsonType::Double: out += std::to_string(n.number); break;
        case pubnub::JsonType::String:
            out += '"';
            out += n.text;
            out += '"';
            break;
        case pubnub::JsonType::Raw: out += n.text; break;
        case pubnub::JsonType::Array:
            out += '[';
            for (std::size_t i = 0; i < n.items.size(); ++i) {
                if (i != 0) {
                    out += ',';
                }
                write(*n.items[i], out);
            }
            out += ']';
            break;
        case pubnub::JsonType::Object:
            out += '{';
            for (std::size_t i = 0; i < n.members.size(); ++i) {
                if (i != 0) {
                    out += ',';
                }
                out += '"';
                out += n.members[i].first;
                out += "\":";
                write(*n.members[i].second, out);
            }
            out += '}';
            break;
        }
    }

    EventLog*                log_;
    unsigned                 caps_;
    std::mutex               calls_mu_;
    std::vector<std::string> calls_;
};

/**
 * Toy cryptor: XOR with 0x5A, ciphertext as long as the plaintext. With a non-legacy identifier
 * the SDK passes a metadata buffer (the IV slot of the PNED header), which is filled with 0x11.
 */
class XorCrypto : public pubnub::Crypto {
  public:
    explicit XorCrypto(EventLog*                   log  = nullptr,
                       unsigned                    caps = cap_lifecycle,
                       std::array<std::uint8_t, 4> id =
                           std::array<std::uint8_t, 4>{{0, 0, 0, 0}})
        : log_(log), caps_(caps), id_(id)
    {
    }

    ~XorCrypto() override
    {
        if (log_ != nullptr) {
            log_->add("crypto.dtor");
        }
    }

    unsigned capabilities() const noexcept override
    {
        return caps_;
    }

    std::array<std::uint8_t, 4> identifier() const noexcept override
    {
        return id_;
    }

    std::size_t encrypt_size(std::size_t plaintext_len) override
    {
        ++sizes;
        PN_TEST_MAYBE_THROW(throw_size.load());
        return plaintext_len;
    }

    pubnub_res_t encrypt(const std::uint8_t*    input,
                         std::size_t            input_len,
                         pubnub::EncryptedData& output) override
    {
        ++encrypts;
        PN_TEST_MAYBE_THROW(throw_encrypt.load());
        if (output.data_len < input_len) {
            return PUBNUB_ERR_BUFFER_TOO_SMALL;
        }
        {
            std::lock_guard<std::mutex> lock(mu_);
            last_plaintext_.assign(reinterpret_cast<const char*>(input), input_len);
        }
        for (std::size_t i = 0; i < input_len; ++i) {
            output.data[i] = static_cast<std::uint8_t>(input[i] ^ 0x5AU);
        }
        output.data_len = input_len;
        if (output.metadata != nullptr) {
            std::memset(output.metadata, 0x11, output.metadata_len);
        }
        return PUBNUB_OK;
    }

    pubnub_res_t decrypt(const pubnub::EncryptedData& input,
                         std::uint8_t*                output,
                         std::size_t&                 output_len) override
    {
        ++decrypts;
        PN_TEST_MAYBE_THROW(throw_decrypt.load());
        if (output_len < input.data_len) {
            return PUBNUB_ERR_BUFFER_TOO_SMALL;
        }
        for (std::size_t i = 0; i < input.data_len; ++i) {
            output[i] = static_cast<std::uint8_t>(input.data[i] ^ 0x5AU);
        }
        output_len = input.data_len;
        return PUBNUB_OK;
    }

    bool init(const pubnub::ProviderDeps& deps) override
    {
        (void)deps;
        ++inits;
        if (log_ != nullptr) {
            log_->add("crypto.init");
        }
        return true;
    }

    void deinit() override
    {
        ++deinits;
        if (log_ != nullptr) {
            log_->add("crypto.deinit");
        }
    }

    std::string last_plaintext()
    {
        std::lock_guard<std::mutex> lock(mu_);
        return last_plaintext_;
    }

    std::atomic<int>  sizes{0};
    std::atomic<int>  encrypts{0};
    std::atomic<int>  decrypts{0};
    std::atomic<int>  inits{0};
    std::atomic<int>  deinits{0};
    std::atomic<bool> throw_size{false};
    std::atomic<bool> throw_encrypt{false};
    std::atomic<bool> throw_decrypt{false};

  private:
    EventLog*                   log_;
    unsigned                    caps_;
    std::array<std::uint8_t, 4> id_;
    std::mutex                  mu_;
    std::string                 last_plaintext_;
};

/** Config with keys and a user id; no provider set. */
inline pubnub::Config provider_config()
{
    pubnub::Config cfg;
    cfg.subscribe_key = "sub-key";
    cfg.publish_key   = "pub-key";
    cfg.user_id       = "cpp-test-user";
    cfg.log_level     = PUBNUB_LOG_LEVEL_NONE;
    return cfg;
}

/**
 * Publishes @p message on "ch" through Future::then, which starts the SDK
 * background thread (an await without a running SDK thread drives the request
 * on the calling thread instead), and waits for the result.
 */
inline pubnub::Result<pubnub::PublishResult>
publish_and_wait(pubnub::Client& client, pubnub::StringView message)
{
    struct Wait {
        std::mutex                            mu;
        std::condition_variable               cv;
        bool                                  done = false;
        pubnub::Result<pubnub::PublishResult> result{
            pubnub::Error(PUBNUB_ERR_TIMEOUT)};
    };

    std::shared_ptr<Wait>  wait = std::make_shared<Wait>();
    pubnub::PublishOptions opts;
    opts.channel = "ch";
    opts.message = message;
    pubnub::Result<void> registered =
        client.publish(opts).then([wait](pubnub::Result<pubnub::PublishResult> r) {
            std::lock_guard<std::mutex> lock(wait->mu);
            wait->result = std::move(r);
            wait->done   = true;
            wait->cv.notify_all();
        });
    if (!registered.ok()) {
        return registered.error();
    }
    std::unique_lock<std::mutex> lock(wait->mu);
    if (!wait->cv.wait_for(
            lock, std::chrono::seconds(10), [&wait] { return wait->done; })) {
        return pubnub::Error(PUBNUB_ERR_TIMEOUT);
    }
    return std::move(wait->result);
}

/** Publishes @p message on "ch" with Future::await (no SDK thread is started by it). */
inline pubnub::Result<pubnub::PublishResult> publish_await(pubnub::Client& client,
                                                           pubnub::StringView message)
{
    pubnub::PublishOptions opts;
    opts.channel = "ch";
    opts.message = message;
    return client.publish(opts).await();
}

/** The first member of each adapter is its C vtable, at the adapter's own address. */
template <class Adapter> inline bool vtable_is_first(const Adapter& adapter)
{
    return static_cast<const void*>(&adapter)
        == static_cast<const void*>(&adapter.c);
}

#endif /* PUBNUB_TESTS_CPP_PROVIDER_FIXTURE_HPP */
