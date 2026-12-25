/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Controllable mock transport for wrapper Client/Future tests, passed through
 * Config::c_transport (the raw C provider slot).
 *
 * The C mock transports under tests/ include src/ headers or start the
 * background thread through internal calls, and the wrapper tests may only see
 * public headers, so this one is self-contained.
 *
 * Behaviour:
 *  - send: records the request (path segments joined with '/', query as
 * k=v&k=v) and keeps it pending.
 *  - poll: completes every pending request with `status_code` and `body` unless
 * `hold` is set; with nothing to complete it waits on a condition variable for
 * at most min(timeout_ms, 20) ms, so the SDK background thread does not spin.
 *    When `responder` is set it decides per request instead (subscribe tests):
 * it returns whether to complete the request now and with which status and
 * body; a request it declines stays pending (a held long-poll) and is asked
 * again on the next poll. `responder` runs on the SDK thread with `mu` held, so
 * it must not call back into this state.
 *  - cancel: frees the handle; `cancels` counts it. A completed request keeps
 * its handle until its future is released (or the context is destroyed), so
 * after a release `cancels == sends` proves pubnub_future_release reached the
 * slot.
 *  - wake: ends a waiting poll; `wakes` counts it.
 *
 * All state lives in MockTransportState behind one mutex; the counters are
 * atomics so the test thread can read them while the SDK thread runs.
 * MockTransport itself is standard-layout with the vtable first, which is what
 * makes the cast back from `self` valid.
 *
 * Includers must have pulled in pubnub.hpp, the standard headers and cmocka.h,
 * in that order.
 */

#ifndef PUBNUB_TESTS_CPP_MOCK_TRANSPORT_HPP
#define PUBNUB_TESTS_CPP_MOCK_TRANSPORT_HPP

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

/** Decision of MockTransportState::responder for one pending request. */
struct MockReply {
    bool        respond     = false;
    int         status_code = 200;
    std::string body;
};

/**
 * Everything the SDK put on the wire for one request, copied at send() time
 * (the SDK's views are only valid while the request is live). Feature tests
 * assert on these and compare a wrapper call with the equivalent direct C call.
 */
struct MockRequestRecord {
    int                                              method = 0;
    std::string                                      path;
    std::string                                      query;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string                                      body;
    bool                                             has_body      = false;
    unsigned                                         compress_body = 0;
    std::uint32_t                                    timeout_ms    = 0;

    /** Value of query parameter @p key, or an empty string (see has_param to tell apart). */
    std::string param(const std::string& key) const
    {
        std::size_t pos = 0;
        while (pos <= query.size()) {
            std::size_t end = query.find('&', pos);
            if (end == std::string::npos) {
                end = query.size();
            }
            const std::string pair = query.substr(pos, end - pos);
            if (pair.compare(0, key.size() + 1, key + "=") == 0) {
                return pair.substr(key.size() + 1);
            }
            pos = end + 1;
        }
        return std::string();
    }

    bool has_param(const std::string& key) const
    {
        std::size_t pos = 0;
        while (pos <= query.size()) {
            std::size_t end = query.find('&', pos);
            if (end == std::string::npos) {
                end = query.size();
            }
            const std::string pair = query.substr(pos, end - pos);
            if (pair == key || pair.compare(0, key.size() + 1, key + "=") == 0) {
                return true;
            }
            pos = end + 1;
        }
        return false;
    }

    bool has_header(const std::string& key) const
    {
        for (const std::pair<std::string, std::string>& h : headers) {
            if (h.first == key) {
                return true;
            }
        }
        return false;
    }
};

/** One request the SDK handed to send() that has not completed yet. */
struct MockPendingRequest {
    pubnub_http_response_t* response;
    std::string             path;
    std::string             query;
};

struct MockTransportState {
    std::mutex              mu;
    std::condition_variable cv;
    bool                    hold        = false;
    bool                    woken       = false;
    int                     status_code = 200;
    /** Must not change while requests are live: responses point into it. */
    std::string body = "[1,\"Sent\",\"17000000000000000\"]";
    /** Optional per-request decision (see the file comment); set before the Client exists. */
    std::function<MockReply(const std::string& path, const std::string& query)> responder;
    /** Bodies handed out by `responder` replies; a deque keeps every element in place. */
    std::deque<std::string>         reply_bodies;
    std::vector<MockPendingRequest> pending;
    std::vector<std::string>        paths;
    /** Every request in send order (never trimmed). */
    std::vector<MockRequestRecord> requests;

    std::atomic<int> sends{0};
    std::atomic<int> cancels{0};
    std::atomic<int> completions{0};
    /** wake() calls; pubnub_destroy wakes the SDK thread before joining it.
     * Guarded by mu for waiters on cv, atomic for plain reads. */
    std::atomic<int> wakes{0};

    /** Releases (false) or holds (true) completions and wakes a waiting poll. */
    void set_hold(bool value)
    {
        std::lock_guard<std::mutex> lock(mu);
        hold  = value;
        woken = true;
        cv.notify_all();
    }

    std::string last_path()
    {
        std::lock_guard<std::mutex> lock(mu);
        return paths.empty() ? std::string() : paths.back();
    }

    std::size_t request_count()
    {
        std::lock_guard<std::mutex> lock(mu);
        return requests.size();
    }

    /** Copy of the @p index-th request; the caller asserts the index exists first. */
    MockRequestRecord request_at(std::size_t index)
    {
        std::lock_guard<std::mutex> lock(mu);
        return index < requests.size() ? requests[index] : MockRequestRecord();
    }

    MockRequestRecord last_request()
    {
        std::lock_guard<std::mutex> lock(mu);
        return requests.empty() ? MockRequestRecord() : requests.back();
    }
};

struct MockTransportHandle {
    pubnub_http_response_t* response;
};

struct MockTransport {
    pubnub_transport_provider_t vtable;
    MockTransportState*         state;
};

static_assert(std::is_standard_layout<MockTransport>::value,
              "MockTransport is cast back from its first member");

static inline MockTransportState* mock_transport_state(pubnub_transport_provider_t* self)
{
    return reinterpret_cast<MockTransport*>(self)->state;
}

static pubnub_transport_handle_t*
mock_transport_send(pubnub_transport_provider_t* self,
                    pubnub_http_request_t*       request,
                    pubnub_http_response_t*      response)
{
    MockTransportState* s = mock_transport_state(self);
    std::string         path;
    for (unsigned int i = 0; i < request->path_segment_count; ++i) {
        path += '/';
        path.append(request->path_segments[i].ptr, request->path_segments[i].len);
    }
    std::string query;
    for (unsigned int i = 0; i < request->query_param_count; ++i) {
        if (i != 0) {
            query += '&';
        }
        query.append(request->query_params[i].key.ptr,
                     request->query_params[i].key.len);
        query += '=';
        query.append(request->query_params[i].value.ptr,
                     request->query_params[i].value.len);
    }
    MockRequestRecord record;
    record.method = static_cast<int>(request->method);
    record.path   = path;
    record.query  = query;
    for (unsigned int i = 0; i < request->header_count; ++i) {
        record.headers.push_back(std::make_pair(
            std::string(request->headers[i].key.ptr, request->headers[i].key.len),
            std::string(request->headers[i].value.ptr,
                        request->headers[i].value.len)));
    }
    if (request->body != nullptr && request->body_len != 0) {
        record.body.assign(reinterpret_cast<const char*>(request->body),
                           request->body_len);
    }
    record.has_body      = request->body != nullptr;
    record.compress_body = request->compress_body;
    record.timeout_ms    = request->timeout_ms;

    MockTransportHandle* handle = new MockTransportHandle();
    handle->response            = response;
    {
        std::lock_guard<std::mutex> lock(s->mu);
        s->requests.push_back(record);
        s->paths.push_back(path);
        s->pending.push_back(MockPendingRequest{response, path, query});
    }
    ++s->sends;
    return handle;
}

static int mock_transport_poll(pubnub_transport_provider_t* self,
                               unsigned int                 timeout_ms)
{
    MockTransportState*          s = mock_transport_state(self);
    std::unique_lock<std::mutex> lock(s->mu);
    int                          completed = 0;
    if (!s->hold && s->responder) {
        std::vector<MockPendingRequest> still_pending;
        for (const MockPendingRequest& request : s->pending) {
            MockReply reply = s->responder(request.path, request.query);
            if (!reply.respond) {
                still_pending.push_back(request);
                continue;
            }
            s->reply_bodies.push_back(std::move(reply.body));
            const std::string& stored     = s->reply_bodies.back();
            request.response->status_code = reply.status_code;
            request.response->body =
                reinterpret_cast<const std::uint8_t*>(stored.data());
            request.response->body_len   = stored.size();
            request.response->completion = PUBNUB_HTTP_COMPLETE;
            ++completed;
        }
        s->pending.swap(still_pending);
    } else if (!s->hold) {
        for (const MockPendingRequest& request : s->pending) {
            pubnub_http_response_t* response = request.response;
            response->status_code            = s->status_code;
            response->body = reinterpret_cast<const std::uint8_t*>(s->body.data());
            response->body_len   = s->body.size();
            response->completion = PUBNUB_HTTP_COMPLETE;
            ++completed;
        }
        s->pending.clear();
    }
    if (completed == 0 && !s->woken) {
        const unsigned int wait_ms = std::min(timeout_ms, 20U);
        s->cv.wait_for(
            lock, std::chrono::milliseconds(wait_ms), [s] { return s->woken; });
    }
    s->woken = false;
    s->completions += completed;
    return completed;
}

static void mock_transport_cancel(pubnub_transport_provider_t* self,
                                  pubnub_transport_handle_t*   transport_handle)
{
    MockTransportState*  s = mock_transport_state(self);
    MockTransportHandle* handle =
        static_cast<MockTransportHandle*>(transport_handle);
    if (handle == nullptr) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(s->mu);
        pubnub_http_response_t*     response = handle->response;
        s->pending.erase(std::remove_if(s->pending.begin(),
                                        s->pending.end(),
                                        [response](const MockPendingRequest& r) {
                                            return r.response == response;
                                        }),
                         s->pending.end());
    }
    delete handle;
    ++s->cancels;
}

static void mock_transport_wake(pubnub_transport_provider_t* self)
{
    MockTransportState*         s = mock_transport_state(self);
    std::lock_guard<std::mutex> lock(s->mu);
    s->woken = true;
    ++s->wakes;
    s->cv.notify_all();
}

static void mock_transport_init(MockTransport* t, MockTransportState* state)
{
    t->vtable        = pubnub_transport_provider_t();
    t->vtable.send   = mock_transport_send;
    t->vtable.poll   = mock_transport_poll;
    t->vtable.cancel = mock_transport_cancel;
    t->vtable.wake   = mock_transport_wake;
    t->state         = state;
}

/** Config with publish/subscribe keys, a user id and the mock transport. */
inline pubnub::Config mock_config(MockTransport* t)
{
    pubnub::Config cfg;
    cfg.subscribe_key = "sub-key";
    cfg.publish_key   = "pub-key";
    cfg.user_id       = "cpp-test-user";
    cfg.c_transport   = &t->vtable;
    cfg.log_level     = PUBNUB_LOG_LEVEL_NONE;
    return cfg;
}

/** Bounded wait for a predicate signalled through @p cv (no sleeps used for ordering). */
template <class Pred>
inline bool wait_until(std::mutex& mu, std::condition_variable& cv, Pred pred)
{
    std::unique_lock<std::mutex> lock(mu);
    return cv.wait_for(lock, std::chrono::seconds(10), pred);
}

/**
 * Bounded wait for a counter that no condition variable signals (SDK-internal progress such as a
 * deferred slot reclaim). Yields between reads; the deadline only bounds a failing test.
 */
inline bool wait_counter(const std::atomic<int>& counter, int expected)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (counter.load() != expected) {
        if (std::chrono::steady_clock::now() > deadline) {
            return false;
        }
        std::this_thread::yield();
    }
    return true;
}

#endif /* PUBNUB_TESTS_CPP_MOCK_TRANSPORT_HPP */
