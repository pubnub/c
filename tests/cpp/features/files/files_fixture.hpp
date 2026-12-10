/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Shared pieces of the Files wrapper tests: a mock transport that answers the three steps of
 * send_file (generate upload URL, S3 upload, publish file message) and the single-step calls from
 * a per-fixture script, and a rig of two contexts for wrapper-versus-C parity.
 *
 * The multipart boundary of the upload is random per request, so wire comparisons run on records
 * normalized by normalized(). The responder runs on the SDK thread with the mock mutex held; a
 * test changes the script only while no request is live.
 *
 * Includers must have pulled in pubnub.hpp, the standard headers and cmocka.h, in that order.
 */

#ifndef PUBNUB_TESTS_CPP_FILES_FIXTURE_HPP
#define PUBNUB_TESTS_CPP_FILES_FIXTURE_HPP

#include <atomic>
#include <string>
#include <vector>

#include "cpp/core/feature_fixture.hpp"

static const char* const kGenerateReply =
    "{\"status\":200,\"data\":{\"id\":\"file-id-1\",\"name\":\"srv-name.txt\"},"
    "\"file_upload_request\":{\"url\":\"https://upload.example.com/bucket/"
    "key\","
    "\"method\":\"POST\",\"expiration_date\":\"2030-01-01T00:00:00Z\","
    "\"form_fields\":[{\"key\":\"key\",\"value\":\"k-val\"},"
    "{\"key\":\"Policy\",\"value\":\"p-val\"}]}}";

static const char* const kPublishReply = "[1,\"Sent\",\"17000000000000001\"]";

static const char* const kListReply =
    "{\"status\":200,\"data\":[{\"id\":\"id-a\",\"name\":\"a.txt\",\"size\":11,"
    "\"created\":\"2026-01-02T03:04:05Z\"},{\"id\":\"id-b\",\"name\":\"b.bin\","
    "\"size\":2222,\"created\":\"2027-06-07T08:09:10Z\"}],\"next\":\"tok-"
    "next\","
    "\"count\":2}";

/** What the mock answers per step. */
struct FileScript {
    int         generate_status = 200;
    std::string generate_body   = kGenerateReply;
    int         upload_status   = 204;
    std::string upload_body;
    int         publish_status = 200;
    std::string publish_body   = kPublishReply;
    int         list_status    = 200;
    std::string list_body      = kListReply;
    /** Answer of delete and download (they share one URL shape). */
    int         item_status = 200;
    std::string item_body   = "{\"status\":200}";
};

inline bool path_ends_with(const std::string& s, const char* suffix)
{
    const std::string t(suffix);
    return s.size() >= t.size() && s.compare(s.size() - t.size(), t.size(), t) == 0;
}

struct FilesFixture : FeatureFixture {
    FileScript script;
    /**
     * Step of send_file the mock never answers (1 generate, 2 upload, 3 publish; 0 none). Atomic:
     * the responder reads it on the SDK thread while a test changes it.
     */
    std::atomic<int> stall_step{0};

    FilesFixture()
    {
        state.responder = [this](const std::string& path, const std::string&) {
            MockReply r;
            r.respond = true;
            if (path_ends_with(path, "/generate-upload-url")) {
                r.respond     = stall_step.load() != 1;
                r.status_code = script.generate_status;
                r.body        = script.generate_body;
            } else if (path == "/bucket/key") {
                r.respond     = stall_step.load() != 2;
                r.status_code = script.upload_status;
                r.body        = script.upload_body;
            } else if (path.compare(0, 23, "/v1/files/publish-file/") == 0) {
                r.respond     = stall_step.load() != 3;
                r.status_code = script.publish_status;
                r.body        = script.publish_body;
            } else if (path_ends_with(path, "/files")) {
                r.status_code = script.list_status;
                r.body        = script.list_body;
            } else {
                r.status_code = script.item_status;
                r.body        = script.item_body;
            }
            return r;
        };
    }
};

/** Two contexts with the same configuration and script: wrapper on one, direct C on the other. */
struct FilesRig {
    FilesFixture   wrapper_fx;
    FilesFixture   c_fx;
    pubnub::Client wrapper;
    pubnub::Client c;

    explicit FilesRig(pubnub_crypto_module_t* crypto_module    = nullptr,
                      bool                    with_publish_key = true)
        : wrapper(wrapper_fx.make(crypto_module, nullptr, with_publish_key)),
          c(c_fx.make(crypto_module, nullptr, with_publish_key))
    {
    }

    void script_both(const FileScript& s)
    {
        wrapper_fx.script = s;
        c_fx.script       = s;
    }
};

/** Replaces the random multipart boundary of an upload record with a fixed text. */
inline MockRequestRecord normalized(MockRequestRecord r)
{
    const std::string prefix = "multipart/form-data; boundary=";
    for (std::size_t i = 0; i < r.headers.size(); ++i) {
        std::string& value = r.headers[i].second;
        if (value.compare(0, prefix.size(), prefix) != 0) {
            continue;
        }
        const std::string boundary = value.substr(prefix.size());
        value                      = prefix + "BOUNDARY";
        std::size_t pos            = 0;
        while ((pos = r.body.find(boundary, pos)) != std::string::npos) {
            r.body.replace(pos, boundary.size(), "BOUNDARY");
            pos += 8;
        }
    }
    return r;
}

/** Compares the @p count requests of both sides in order, boundary-normalized. */
inline void assert_same_requests(FilesRig& rig, std::size_t count)
{
    assert_int_equal(rig.wrapper_fx.state.request_count(), count);
    assert_int_equal(rig.c_fx.state.request_count(), count);
    for (std::size_t i = 0; i < count; ++i) {
        assert_same_wire(normalized(rig.wrapper_fx.state.request_at(i)),
                         normalized(rig.c_fx.state.request_at(i)));
    }
}

inline std::vector<std::uint8_t> bytes_of(const std::string& s)
{
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

inline std::string text_of(const std::vector<std::uint8_t>& v)
{
    return std::string(v.begin(), v.end());
}

inline std::string view_text(pubnub_string_view_t v)
{
    return v.ptr != nullptr ? std::string(v.ptr, v.len) : std::string();
}

#endif /* PUBNUB_TESTS_CPP_FILES_FIXTURE_HPP */
