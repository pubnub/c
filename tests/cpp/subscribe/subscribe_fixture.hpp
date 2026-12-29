/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Subscribe test fixture: a Client on the mock transport whose responder plays the subscribe
 * server, so events travel through the real subscribe engine and the SDK background thread.
 *
 * Responder rules (SubscribeScript::reply):
 *  - /v2/subscribe/... with tt=0 (handshake): completes at once with cursor 100 and no messages;
 *  - /v2/subscribe/... with another tt (long-poll): completes with the next queued batch, or
 *    stays pending (a held long-poll) while the queue is empty;
 *  - anything else (presence heartbeat/leave): completes at once with a 200 presence body.
 *
 * Tests queue batches with push(); push() wakes the transport so the held long-poll is answered
 * on the next poll. No sleeps: tests wait on condition variables with a bounded deadline.
 *
 * Includers must have pulled in pubnub.hpp, the standard headers and cmocka.h, in that order.
 */

#ifndef PUBNUB_TESTS_CPP_SUBSCRIBE_FIXTURE_HPP
#define PUBNUB_TESTS_CPP_SUBSCRIBE_FIXTURE_HPP

#include <condition_variable>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

#include "cpp/core/mock_transport.hpp"

/** Value of query parameter @p key in @p query ("k=v&k=v"), or an empty string. */
inline std::string query_value(const std::string& query, const std::string& key)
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

/** One subscribe message element ("m" entry); @p payload_json is the raw "d" value. */
inline std::string sub_message(const std::string& channel,
                               const std::string& payload_json,
                               int                type      = 0,
                               const std::string& publisher = "publisher-1")
{
    return "{\"e\":" + std::to_string(type) + ",\"c\":\"" + channel + "\",\"b\":\""
         + channel + "\",\"i\":\"" + publisher + "\",\"d\":" + payload_json
         + ",\"p\":{\"t\":\"17000000000000001\",\"r\":1}}";
}

/** Presence join on @p channel (delivered on the -pnpres channel). */
inline std::string sub_presence_join(const std::string& channel,
                                     const std::string& uuid)
{
    return "{\"c\":\"" + channel + "-pnpres\",\"b\":\"" + channel
         + "-pnpres\",\"d\":{\"action\":\"join\",\"uuid\":\"" + uuid
         + "\",\"occupancy\":3,\"timestamp\":1700000000},"
           "\"p\":{\"t\":\"17000000000000002\",\"r\":1}}";
}

struct SubscribeScript {
    std::mutex              mu;
    std::deque<std::string> batches;
    int                     next_cursor = 101;
    int                     handshakes  = 0;
    int                     long_polls  = 0;

    MockReply reply(const std::string& path, const std::string& query)
    {
        MockReply r;
        r.respond = true;
        if (path.compare(0, 14, "/v2/subscribe/") != 0) {
            r.body =
                "{\"status\":200,\"message\":\"OK\",\"service\":\"Presence\"}";
            return r;
        }
        std::lock_guard<std::mutex> lock(mu);
        if (query_value(query, "tt") == "0") {
            ++handshakes;
            r.body = "{\"t\":{\"t\":\"100\",\"r\":1},\"m\":[]}";
            return r;
        }
        ++long_polls;
        if (batches.empty()) {
            r.respond = false;
            return r;
        }
        r.body = batches.front();
        batches.pop_front();
        return r;
    }

    /** Wraps message elements into a long-poll response with a fresh cursor. */
    std::string batch(const std::vector<std::string>& messages)
    {
        std::lock_guard<std::mutex> lock(mu);
        std::string body = "{\"t\":{\"t\":\"" + std::to_string(next_cursor++)
                         + "\",\"r\":1},\"m\":[";
        for (std::size_t i = 0; i < messages.size(); ++i) {
            body += (i == 0 ? "" : ",") + messages[i];
        }
        return body + "]}";
    }
};

struct SubFixture {
    MockTransportState state;
    MockTransport      transport;
    SubscribeScript    script;

    SubFixture()
    {
        mock_transport_init(&transport, &state);
        state.responder = [this](const std::string& path, const std::string& query) {
            return script.reply(path, query);
        };
    }

    pubnub::Client make()
    {
        pubnub::Result<pubnub::Client> created =
            pubnub::Client::create(mock_config(&transport));
        assert_true(created.ok());
        return created.take();
    }

    /** Queues one long-poll response carrying @p messages and wakes the transport. */
    void push(const std::vector<std::string>& messages)
    {
        const std::string body = script.batch(messages);
        {
            std::lock_guard<std::mutex> lock(script.mu);
            script.batches.push_back(body);
        }
        state.set_hold(false);
    }
};

/** Thread-safe record of what a listener saw, with bounded waits. */
struct Recorder {
    std::mutex                             mu;
    std::condition_variable                cv;
    std::vector<std::string>               messages;
    std::vector<std::string>               signals;
    std::vector<std::string>               presence;
    std::vector<pubnub_subscribe_status_t> statuses;
    std::vector<std::thread::id>           threads;

    void add(std::vector<std::string>& into, const std::string& value)
    {
        std::lock_guard<std::mutex> lock(mu);
        into.push_back(value);
        threads.push_back(std::this_thread::get_id());
        cv.notify_all();
    }

    void add_status(pubnub_subscribe_status_t status)
    {
        std::lock_guard<std::mutex> lock(mu);
        statuses.push_back(status);
        threads.push_back(std::this_thread::get_id());
        cv.notify_all();
    }

    bool wait_messages(std::size_t count)
    {
        return wait_until(
            mu, cv, [this, count] { return messages.size() >= count; });
    }

    bool wait_status(pubnub_subscribe_status_t status)
    {
        return wait_until(mu, cv, [this, status] {
            for (pubnub_subscribe_status_t s : statuses) {
                if (s == status) {
                    return true;
                }
            }
            return false;
        });
    }

    std::size_t message_count()
    {
        std::lock_guard<std::mutex> lock(mu);
        return messages.size();
    }

    std::size_t status_count()
    {
        std::lock_guard<std::mutex> lock(mu);
        return statuses.size();
    }
};

/** Callbacks that record message text (the raw payload JSON), signals, presence and status. */
inline pubnub::ListenerCallbacks recording_callbacks(Recorder& rec)
{
    pubnub::ListenerCallbacks cb;
    cb.on_message = [&rec](const pubnub::MessageEvent& e) {
        rec.add(rec.messages, e.channel.to_string() + ":" + e.message.to_string());
    };
    cb.on_signal = [&rec](const pubnub::SignalEvent& e) {
        rec.add(rec.signals, e.channel.to_string() + ":" + e.message.to_string());
    };
    cb.on_presence = [&rec](const pubnub::PresenceEvent& e) {
        rec.add(rec.presence, e.channel.to_string() + ":" + e.uuid.to_string());
    };
    cb.on_status = [&rec](const pubnub::StatusEvent& e) {
        rec.add_status(e.status);
    };
    return cb;
}

#endif /* PUBNUB_TESTS_CPP_SUBSCRIBE_FIXTURE_HPP */
