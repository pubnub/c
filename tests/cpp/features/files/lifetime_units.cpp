/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Lifetime of the bytes of Client::send_file. The C layer keeps the caller's
 * pointer and reads it in the callback of the first step (see the verification
 * note in features/files.hpp), so the wrapper copies the bytes and the Future
 * owns the copy until the operation ends, also when the Future is moved or
 * destroyed first. Every test overwrites and frees the caller's buffer while the
 * first step is held in the mock transport; a wrapper that kept the caller's
 * pointer sends the overwritten bytes (and is a use after free under cpp-asan).
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

/* The throw mode this target claims (see tests/cpp/CMakeLists.txt). */
#ifdef PUBNUB_CPP_TEST_EXPECT_THROWS
static_assert(PN_CPP_THROWS == PUBNUB_CPP_TEST_EXPECT_THROWS,
              "PN_CPP_THROWS must match the mode this target claims");
#endif

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <cmocka.h>

/*
 * Each scenario runs twice: cooperatively, and with the SDK background thread
 * running, where the C future is read (status, cancel) while the file state
 * machine rewrites the slot from its callbacks. Both variants run under
 * ThreadSanitizer too.
 */
static const int kBackgroundVariants = 2;

#include "cpp/features/files/files_fixture.hpp"

using pubnub::Client;
using pubnub::Future;
using pubnub::Result;
using pubnub::SendFileOptions;
using pubnub::SendFileResult;

#if PN_CPP_HAS_EXCEPTIONS
/*
 * Allocation failure injection: the Nth operator new call on the arming thread
 * throws. Only the arming thread counts, so the SDK thread is unaffected.
 */
static thread_local long g_fail_after = -1;

static void* counted_alloc(std::size_t size)
{
    if (g_fail_after >= 0) {
        if (g_fail_after == 0) {
            g_fail_after = -1;
            throw std::bad_alloc();
        }
        --g_fail_after;
    }
    void* p = std::malloc(size != 0 ? size : 1);
    if (p == nullptr) {
        throw std::bad_alloc();
    }
    return p;
}

void* operator new(std::size_t size)
{
    return counted_alloc(size);
}

void* operator new[](std::size_t size)
{
    return counted_alloc(size);
}

/* Sanitizer runtimes intercept the nothrow forms themselves, so count them here as well. */
void* operator new(std::size_t size, const std::nothrow_t&) noexcept
{
    try {
        return counted_alloc(size);
    } catch (...) {
        return nullptr;
    }
}

void* operator new[](std::size_t size, const std::nothrow_t&) noexcept
{
    try {
        return counted_alloc(size);
    } catch (...) {
        return nullptr;
    }
}

void operator delete(void* p) noexcept
{
    std::free(p);
}

void operator delete[](void* p) noexcept
{
    std::free(p);
}

void operator delete(void* p, std::size_t) noexcept
{
    std::free(p);
}

void operator delete[](void* p, std::size_t) noexcept
{
    std::free(p);
}
#endif /* PN_CPP_HAS_EXCEPTIONS */

#if PN_CPP_HAS_EXCEPTIONS
/* The mock records requests with C++ containers: injected failures must not unwind through C. */
static pubnub_transport_handle_t* guarded_send(pubnub_transport_provider_t* self,
                                               pubnub_http_request_t*  request,
                                               pubnub_http_response_t* response)
{
    const long saved = g_fail_after;
    g_fail_after     = -1;
    pubnub_transport_handle_t* handle =
        mock_transport_send(self, request, response);
    g_fail_after = saved;
    return handle;
}
#endif

static bool wait_requests(FilesFixture& fx, std::size_t count)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (fx.state.request_count() < count) {
        if (std::chrono::steady_clock::now() > deadline) {
            return false;
        }
        std::this_thread::yield();
    }
    return true;
}

static const char kPayload[] = "PAYLOAD-\0-bytes-0123456789";

/** The caller's buffer: filled with kPayload, destroyed by wipe(). */
struct CallerBuffer {
    std::uint8_t* data;
    std::size_t   size;

    CallerBuffer() : size(sizeof(kPayload))
    {
        data = new std::uint8_t[size];
        std::memcpy(data, kPayload, size);
    }

    void wipe()
    {
        std::memset(data, 'Z', size);
        delete[] data;
        data = nullptr;
    }
};

static SendFileOptions options_for(const CallerBuffer& buffer)
{
    SendFileOptions o;
    o.channel   = "ch";
    o.file_name = "doc.bin";
    o.data      = buffer.data;
    o.data_size = buffer.size;
    return o;
}

/* The bytes of the file part inside the upload request (the third request). */
static void assert_uploaded_payload(FilesFixture& fx)
{
    assert_true(wait_requests(fx, 3));
    const MockRequestRecord upload = fx.state.request_at(1);
    assert_string_equal(upload.path.c_str(), "/bucket/key");
    const std::string expected(kPayload, sizeof(kPayload));
    assert_true(upload.body.find(expected) != std::string::npos);
    assert_true(upload.body.find("ZZZZZZZZ") == std::string::npos);
}

static void caller_buffer_may_die_right_after_send_file_returns(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    CallerBuffer buffer;
    fx.state.set_hold(true);
    Future<SendFileResult> f = client.send_file(options_for(buffer));
    assert_int_equal(f.status(), PUBNUB_IN_PROGRESS);
    buffer.wipe();
    fx.state.set_hold(false);
    Result<SendFileResult> r = std::move(f).await();
    assert_true(r.ok());
    assert_string_equal(r.value().id().c_str(), "file-id-1");
    assert_uploaded_payload(fx);
}

static void moved_future_keeps_the_copy(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    CallerBuffer buffer;
    fx.state.set_hold(true);

    std::vector<Future<SendFileResult>> futures;
    futures.push_back(client.send_file(options_for(buffer)));
    for (int i = 0; i < 20; ++i) {
        /* Growth moves the first future several times. */
        futures.push_back(Future<SendFileResult>());
    }
    Future<SendFileResult> target;
    target = std::move(futures[0]);
    futures.clear();
    buffer.wipe();
    fx.state.set_hold(false);
    assert_true(std::move(target).await().ok());
    assert_uploaded_payload(fx);
}

static void dropped_future_cancels_and_waits_so_the_copy_is_never_read_late(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    CallerBuffer buffer;
    fx.state.set_hold(true);
    {
        Future<SendFileResult> f = client.send_file(options_for(buffer));
        assert_int_equal(f.status(), PUBNUB_IN_PROGRESS);
    } /* destroyed with the first step in flight: cancelled, and the copy freed afterwards */
    buffer.wipe();
    fx.state.set_hold(false);
    /* The cancelled operation never reaches the upload step, so it never reads the copy. */
    assert_true(fx.state.request_count() <= 1);
    /* The slot came back: the client serves a new send_file. */
    CallerBuffer second;
    assert_true(std::move(client.send_file(options_for(second))).await().ok());
    second.wipe();
}

static void dropped_future_after_completion_is_a_plain_release(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    CallerBuffer buffer;
    {
        Future<SendFileResult> f = client.send_file(options_for(buffer));
        /* Nothing drives a context without awaiting; the raw await drives all three steps. */
        assert_int_equal(pubnub_await(f.native_handle()), PUBNUB_OK);
        assert_true(f.ready());
    }
    buffer.wipe();
    assert_int_equal(fx.state.request_count(), 3);
    assert_int_equal(fx.state.cancels.load(), 3);
}

static void dropped_future_with_the_client_still_pending_does_not_hang(void** state)
{
    (void)state;
    FilesFixture fx;
    {
        Client       client = fx.make();
        CallerBuffer buffer;
        fx.state.set_hold(true);
        {
            Future<SendFileResult> f = client.send_file(options_for(buffer));
            assert_int_equal(f.status(), PUBNUB_IN_PROGRESS);
        }
        buffer.wipe();
    }
    fx.state.set_hold(false);
    /* cpp-asan reports a leak of the copy or a read of freed bytes. */
    assert_int_equal(fx.state.request_count(), 1);
}

static void dropped_queued_send_file_is_cancelled_and_frees_the_copy(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    CallerBuffer buffer;
    fx.state.set_hold(true);
    std::vector<Future<SendFileResult>> held;
    for (;;) {
        Future<SendFileResult> f = client.send_file(options_for(buffer));
        if (f.status() == PUBNUB_ERR_QUEUE_FULL) {
            break;
        }
        held.push_back(std::move(f));
        assert_true(held.size() < 4096);
    }
    assert_true(held.size() > 1);
    const std::size_t accepted = held.size();
    /* The last accepted one waits in the pending queue: dropping it cancels it. */
    held.pop_back();
    buffer.wipe();
    fx.state.set_hold(false);
    for (Future<SendFileResult>& f : held) {
        assert_true(std::move(f).await().ok());
    }
    held.clear();
    /* Exactly the surviving operations ran: 3 requests each, none for the cancelled one. */
    assert_true(wait_requests(fx, 3 * (accepted - 1)));
    assert_int_equal(fx.state.request_count(), 3 * (accepted - 1));
}

static void then_on_a_pending_send_file_runs_once_after_the_last_step(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    CallerBuffer buffer;
    fx.state.set_hold(true);

    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    std::string             id;
    std::string             name;
    bool                    ok = false;

    Future<SendFileResult> f = client.send_file(options_for(buffer));
    Result<void> reg         = std::move(f).then([&](Result<SendFileResult> r) {
        std::lock_guard<std::mutex> lock(mu);
        ++calls;
        ok = r.ok();
        if (r.ok()) {
            id   = r.value().id();
            name = r.value().name();
        }
        cv.notify_all();
    });
    assert_true(reg.ok());
    assert_false(f.valid());
    /* The caller's bytes may go while the steps run: the block owns the copy. */
    buffer.wipe();
    fx.state.set_hold(false);

    assert_true(wait_until(mu, cv, [&] { return calls > 0; }));
    {
        std::lock_guard<std::mutex> lock(mu);
        assert_int_equal(calls, 1);
        assert_true(ok);
        assert_string_equal(id.c_str(), "file-id-1");
        assert_string_equal(name.c_str(), "srv-name.txt");
    }
    /* Not after the first reply: the upload and the publish both ran. */
    assert_true(wait_requests(fx, 3));
    assert_uploaded_payload(fx);
}

static void then_on_an_immediate_send_file_error_still_delivers_inline(void** state)
{
    (void)state;
    FilesFixture    fx;
    Client          client = fx.make();
    SendFileOptions bad;
    bad.channel        = "";
    pubnub_res_t code  = PUBNUB_OK;
    int          calls = 0;
    Result<void> reg = client.send_file(bad).then([&](Result<SendFileResult> r) {
        ++calls;
        code = code_of(r);
    });
    assert_true(reg.ok());
    assert_int_equal(calls, 1);
    assert_int_equal(code, PUBNUB_ERR_INVALID_ARGUMENT);
}

/*
 * Starts the SDK background thread (pubnub_async does it) with one list_files().then(), the state
 * in which the C readiness gate can be seen up between the steps of a send_file.
 */
static void start_background_thread(Client& client)
{
    std::mutex               mu;
    std::condition_variable  cv;
    bool                     done = false;
    pubnub::ListFilesOptions l;
    l.channel = "ch";
    Result<void> reg =
        client.list_files(l).then([&](Result<pubnub::ListFilesResult>) {
            std::lock_guard<std::mutex> lock(mu);
            done = true;
            cv.notify_all();
        });
    assert_true(reg.ok());
    assert_true(wait_until(mu, cv, [&] { return done; }));
}

static bool wait_no_pending(FilesFixture& fx)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    for (;;) {
        {
            std::lock_guard<std::mutex> lock(fx.state.mu);
            if (fx.state.pending.empty()) {
                return true;
            }
        }
        if (std::chrono::steady_clock::now() > deadline) {
            return false;
        }
        std::this_thread::yield();
    }
}

static void drop_in_each_phase_stops_the_chain_and_frees_the_slot(void** state)
{
    (void)state;
    for (int background = 0; background < kBackgroundVariants; ++background) {
        for (int step = 1; step <= 3; ++step) {
            FilesFixture fx;
            Client       client = fx.make();
            if (background != 0) {
                start_background_thread(client);
            }
            const std::size_t base = fx.state.request_count();
            CallerBuffer      buffer;
            fx.stall_step = step;
            {
                Future<SendFileResult> f = client.send_file(options_for(buffer));
                /* The mock holds the answer of `step`: the chain waits in that step. */
                const auto deadline =
                    std::chrono::steady_clock::now() + std::chrono::seconds(10);
                while (fx.state.request_count() < base + step) {
                    /* Without the SDK thread the test thread drives the chain. */
                    if (background == 0) {
                        (void)pubnub_process(client.native_handle());
                    }
                    assert_true(std::chrono::steady_clock::now() < deadline);
                    std::this_thread::yield();
                }
            } /* a lost cancel is asked again; the destructor returns once the chain is over */
            buffer.wipe();
            /* The stalled step never answers, so the cancel is what ended the chain. */
            assert_int_equal(fx.state.request_count(), base + step);
            assert_true(wait_no_pending(fx));
            fx.stall_step = 0;
            CallerBuffer second;
            assert_true(
                std::move(client.send_file(options_for(second))).await().ok());
            second.wipe();
            assert_int_equal(fx.state.request_count(), base + step + 3);
        }
    }
}

static void drop_racing_a_response_never_hangs_or_reads_freed_bytes(void** state)
{
    (void)state;
    for (int background = 0; background < kBackgroundVariants; ++background) {
        FilesFixture fx;
        Client       client = fx.make();
        if (background != 0) {
            start_background_thread(client);
        }
        for (int i = 0; i < 60; ++i) {
            CallerBuffer buffer;
            fx.state.set_hold(true);
            std::thread releaser([&fx] {
                std::this_thread::yield();
                fx.state.set_hold(false);
            });
            {
                Future<SendFileResult> f = client.send_file(options_for(buffer));
                assert_int_equal(f.status(), PUBNUB_IN_PROGRESS);
            }
            releaser.join();
            buffer.wipe();
        }
        fx.state.set_hold(false);
        CallerBuffer last;
        assert_true(std::move(client.send_file(options_for(last))).await().ok());
        last.wipe();
    }
}

#if PUBNUB_ENABLE_CRYPTO
/*
 * A cryptor whose first encrypt() (the file bytes, in the callback of step 1)
 * signals that it is inside and then blocks until the test releases it. It is
 * an identity cipher with the legacy identifier, so the module adds no header.
 * This holds the C callback inside the window in which the readiness gate is up
 * and the callback still reads the wrapper's copy: the deterministic guard of
 * FileBytes::settled.
 */
struct BlockingCryptor {
    pubnub_crypto_provider_t provider; /* first member: cast back from `self` */
    std::mutex               mu;
    std::condition_variable  cv;
    int                      calls    = 0;
    bool                     entered  = false;
    bool                     released = false;

    BlockingCryptor();

    void release()
    {
        std::lock_guard<std::mutex> lock(mu);
        released = true;
        cv.notify_all();
    }
};

static size_t blocking_encrypt_size(pubnub_crypto_provider_t*, size_t len)
{
    return len;
}

static pubnub_res_t blocking_encrypt(pubnub_crypto_provider_t* self,
                                     const std::uint8_t*       input,
                                     size_t                    len,
                                     pubnub_encrypted_data_t*  out)
{
    BlockingCryptor* b = reinterpret_cast<BlockingCryptor*>(self);
    {
        std::unique_lock<std::mutex> lock(b->mu);
        if (b->calls++ == 0) {
            b->entered = true;
            b->cv.notify_all();
            b->cv.wait_for(
                lock, std::chrono::seconds(20), [b] { return b->released; });
        }
    }
    if (len > out->data_len) {
        return PUBNUB_ERR_BUFFER_TOO_SMALL;
    }
    std::memcpy(out->data, input, len); /* a freed copy is a use after free here */
    out->data_len = len;
    return PUBNUB_OK;
}

BlockingCryptor::BlockingCryptor() : provider(pubnub_crypto_provider_t())
{
    provider.encrypt_size = &blocking_encrypt_size;
    provider.encrypt      = &blocking_encrypt;
}

/**
 * Holds step 1 inside the cryptor with the SDK thread running, checks the C gate is up, and that
 * neither the destructor nor await() returns while the callback still reads the copy.
 */
static void run_blocked_callback_scenario(bool use_await)
{
    BlockingCryptor         cryptor;
    pubnub_crypto_module_t* module =
        pubnub_crypto_module_create(&cryptor.provider, nullptr, 0, nullptr);
    assert_non_null(module);
    {
        FilesFixture fx;
        Client       client = fx.make(module);
        start_background_thread(client);

        CallerBuffer buffer;
        auto         f = std::make_shared<Future<SendFileResult>>(
            client.send_file(options_for(buffer)));
        assert_true(
            wait_until(cryptor.mu, cryptor.cv, [&] { return cryptor.entered; }));
        buffer.wipe();

        /* The premise: the gate stays down while the callback is still inside
         * encrypt(), because it belongs to the last step of the chain. */
        assert_false(pubnub_future_is_ready(f->native_handle()));
        assert_false(f->ready());

        std::atomic<bool>      finished(false);
        Result<SendFileResult> awaited = pubnub::Error(PUBNUB_ERR_INTERNAL);
        std::thread            worker([&] {
            if (use_await) {
                awaited = std::move(*f).await();
            } else {
                f.reset(); /* the destructor runs here */
            }
            finished = true;
        });
        /* A negative check needs time to be meaningful; a premature return is far quicker. */
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        assert_false(finished.load());

        cryptor.release();
        worker.join();
        assert_true(finished.load());
        if (use_await) {
            assert_true(awaited.ok());
            assert_string_equal(awaited.value().id().c_str(), "file-id-1");
            assert_string_equal(awaited.value().name().c_str(), "srv-name.txt");
        }
        f.reset();
        /* The callback read the copy after the release: nothing was freed under it (cpp-asan). */
        assert_true(fx.state.request_count() >= 1);
    }
    pubnub_crypto_module_destroy(module);
}

static void drop_waits_while_the_first_callback_still_reads(void** state)
{
    (void)state;
    run_blocked_callback_scenario(false);
}

static void await_waits_while_the_first_callback_still_reads(void** state)
{
    (void)state;
    run_blocked_callback_scenario(true);
}
#endif

static void drop_while_the_first_callback_encodes_a_large_file_waits_for_it(void** state)
{
    (void)state;
    /*
     * With the SDK thread running, the first callback copies the bytes into the
     * multipart body (milliseconds for megabytes). The drop must not free its
     * copy in that window: under cpp-asan a premature free is a use after free.
     */
    FilesFixture fx;
    /* Encryption makes the window long enough to hit reliably (software AES over megabytes). */
    pubnub_crypto_module_t* module = nullptr;
#if PUBNUB_ENABLE_CRYPTO
    module = pubnub_crypto_module_legacy("secret-key", 0, nullptr);
    assert_non_null(module);
#endif
    {
        Client client = fx.make(module);
        start_background_thread(client);
        const std::size_t kSize = static_cast<std::size_t>(4U) * 1024U * 1024U;
        std::vector<std::uint8_t> big(kSize, 0x5a);
        for (int i = 0; i < 12; ++i) {
            SendFileOptions o;
            o.channel   = "ch";
            o.file_name = "big.bin";
            o.data      = big.data();
            o.data_size = big.size();
            fx.state.set_hold(true);
            {
                Future<SendFileResult> f = client.send_file(o);
                assert_int_equal(f.status(), PUBNUB_IN_PROGRESS);
                const int answered = fx.state.completions.load();
                fx.state.set_hold(false);
                /* The reply is with the SDK: its tick now completes step 1 and runs the callback. */
                const auto deadline =
                    std::chrono::steady_clock::now() + std::chrono::seconds(10);
                while (fx.state.completions.load() == answered) {
                    assert_true(std::chrono::steady_clock::now() < deadline);
                    std::this_thread::yield();
                }
            }
        }
        fx.state.set_hold(false);
        SendFileOptions o;
        o.channel   = "ch";
        o.file_name = "big.bin";
        o.data      = big.data();
        o.data_size = big.size();
        assert_true(std::move(client.send_file(o)).await().ok());
    }
#if PUBNUB_ENABLE_CRYPTO
    pubnub_crypto_module_destroy(module);
#endif
}

static void then_after_completion_delivers_inline(void** state)
{
    (void)state;
    FilesFixture           fx;
    Client                 client = fx.make();
    CallerBuffer           buffer;
    Future<SendFileResult> f = client.send_file(options_for(buffer));
    /* Raw await: the future is complete but was not consumed by the wrapper. */
    assert_int_equal(pubnub_await(f.native_handle()), PUBNUB_OK);
    std::string  id;
    int          calls = 0;
    Result<void> reg   = std::move(f).then([&](Result<SendFileResult> r) {
        ++calls;
        if (r.ok()) {
            id = r.value().id();
        }
    });
    assert_true(reg.ok());
    assert_int_equal(calls, 1);
    assert_string_equal(id.c_str(), "file-id-1");
    buffer.wipe();
}

static void drop_inside_a_then_callback_cancels_and_parks_the_copy(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    CallerBuffer buffer;
    fx.stall_step = 1;

    std::mutex               mu;
    std::condition_variable  cv;
    bool                     done        = false;
    std::size_t              parked_then = 0;
    std::size_t              parked_now  = 0;
    pubnub::ListFilesOptions l;
    l.channel = "ch";
    Result<void> reg =
        client.list_files(l).then([&](Result<pubnub::ListFilesResult>) {
            parked_now = pubnub::detail::parked_count();
            {
                Future<SendFileResult> g = client.send_file(options_for(buffer));
                /* Destroyed here, on the SDK thread, with the first step in flight. */
            }
            parked_then = pubnub::detail::parked_count();
            std::lock_guard<std::mutex> lock(mu);
            done = true;
            cv.notify_all();
        });
    assert_true(reg.ok());
    assert_true(wait_until(mu, cv, [&] { return done; }));
    assert_int_equal(parked_then, parked_now + 1);
    /* The cancellation was requested and serviced although nothing waited for it. */
    assert_true(wait_no_pending(fx));
    buffer.wipe();
    fx.stall_step = 0;
    CallerBuffer second;
    assert_true(std::move(client.send_file(options_for(second))).await().ok());
    second.wipe();
}

static void copy_failure_is_an_immediate_error_and_sends_nothing(void** state)
{
    (void)state;
#if PN_CPP_HAS_EXCEPTIONS
    FilesFixture fx;
    fx.transport.vtable.send = &guarded_send;
    Client       client      = fx.make();
    CallerBuffer buffer;
    int          failed_copies = 0;
    int          iterations    = 0;
    for (long n = 0; n < 64; ++n) {
        ++iterations;
        const std::size_t sent       = fx.state.request_count();
        g_fail_after                 = n;
        Future<SendFileResult> f     = client.send_file(options_for(buffer));
        const bool             armed = g_fail_after >= 0;
        g_fail_after                 = -1;
        if (f.status() == PUBNUB_ERR_OUT_OF_MEMORY) {
            ++failed_copies;
            assert_true(f.ready());
            assert_int_equal(code_of(std::move(f).await()),
                             PUBNUB_ERR_OUT_OF_MEMORY);
            assert_int_equal(fx.state.request_count(), sent);
        } else {
            assert_true(std::move(f).await().ok());
        }
        if (armed) {
            break;
        }
    }
    /* Both nothrow allocations of the copy were failed in turn, nothing leaked or was sent. */
    assert_int_equal(failed_copies, 2);
    assert_true(iterations >= 3);
    buffer.wipe();
#else
    skip();
#endif
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(caller_buffer_may_die_right_after_send_file_returns),
        cmocka_unit_test(moved_future_keeps_the_copy),
        cmocka_unit_test(
            dropped_future_cancels_and_waits_so_the_copy_is_never_read_late),
        cmocka_unit_test(dropped_future_after_completion_is_a_plain_release),
        cmocka_unit_test(dropped_future_with_the_client_still_pending_does_not_hang),
        cmocka_unit_test(dropped_queued_send_file_is_cancelled_and_frees_the_copy),
        cmocka_unit_test(then_on_a_pending_send_file_runs_once_after_the_last_step),
        cmocka_unit_test(then_on_an_immediate_send_file_error_still_delivers_inline),
        cmocka_unit_test(drop_in_each_phase_stops_the_chain_and_frees_the_slot),
        cmocka_unit_test(drop_racing_a_response_never_hangs_or_reads_freed_bytes),
#if PUBNUB_ENABLE_CRYPTO
        cmocka_unit_test(drop_waits_while_the_first_callback_still_reads),
        cmocka_unit_test(await_waits_while_the_first_callback_still_reads),
#endif
        cmocka_unit_test(
            drop_while_the_first_callback_encodes_a_large_file_waits_for_it),
        cmocka_unit_test(then_after_completion_delivers_inline),
        cmocka_unit_test(drop_inside_a_then_callback_cancels_and_parks_the_copy),
        cmocka_unit_test(copy_failure_is_an_immediate_error_and_sends_nothing),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
