/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::send_file through the real SDK on the mock transport, with wire
 * parity against the direct C call on a second context (all three requests:
 * generate upload URL, S3 upload, publish file message) and result parity
 * against the C accessor. Literal values are asserted as well, so a test cannot
 * pass by comparing a wrong value with itself. The lifetime of the data buffer
 * is covered in lifetime_units.cpp.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <unistd.h>
#endif

#include <cmocka.h>

#include "cpp/features/files/files_fixture.hpp"

using pubnub::Client;
using pubnub::Future;
using pubnub::Result;
using pubnub::SendFileOptions;
using pubnub::SendFileResult;
using pubnub::StringView;

/* The data is deliberately not text: an embedded NUL and bytes above 0x7f. */
static std::vector<std::uint8_t> sample_data()
{
    const std::uint8_t raw[] = {'a', 'b', 0, 'c', 0xff, 0x80, 'd'};
    return std::vector<std::uint8_t>(raw, raw + sizeof(raw));
}

static SendFileOptions all_fields(const std::vector<std::uint8_t>& data)
{
    SendFileOptions o;
    o.channel             = "ch";
    o.file_name           = "doc.txt";
    o.data                = data.data();
    o.data_size           = data.size();
    o.content_type        = "text/plain";
    o.message             = "{\"cap\":\"x\"}";
    o.meta                = "{\"m\":1}";
    o.custom_message_type = "my-type";
    o.store               = true;
    o.ttl                 = 7;
    o.upload_timeout_ms   = 8765;
    o.timeout_ms          = 4321;
    return o;
}

static pubnub_send_file_opts_t c_all_fields(const std::vector<std::uint8_t>& data)
{
    pubnub_send_file_opts_t c = pubnub_send_file_opts_t();
    c.channel                 = "ch";
    c.file_name               = "doc.txt";
    c.data                    = data.data();
    c.data_len                = data.size();
    c.content_type            = "text/plain";
    c.message                 = "{\"cap\":\"x\"}";
    c.meta                    = "{\"m\":1}";
    c.custom_message_type     = "my-type";
    c.store                   = 1;
    c.ttl                     = 7;
    c.upload_timeout_ms       = 8765;
    c.timeout_ms              = 4321;
    return c;
}

struct CSendOutcome {
    pubnub_res_t code = PUBNUB_OK;
    std::string  id;
    std::string  name;
    std::string  timetoken;
};

static CSendOutcome c_send(Client& c, const pubnub_send_file_opts_t& opts)
{
    CSendOutcome    out;
    pubnub_future_t f = pubnub_send_file(c.native_handle(), &opts);
    out.code          = pubnub_await(f);
    const pubnub_send_file_result_t r = pubnub_send_file_result(f);
    out.id                            = view_text(r.id);
    out.name                          = view_text(r.name);
    out.timetoken                     = view_text(r.timetoken);
    pubnub_future_release(f);
    return out;
}

static void assert_same_outcome(const Result<SendFileResult>& w,
                                const CSendOutcome&           c)
{
    assert_int_equal(code_of(w), c.code);
    if (w.ok()) {
        assert_string_equal(w.value().id().c_str(), c.id.c_str());
        assert_string_equal(w.value().name().c_str(), c.name.c_str());
        assert_string_equal(w.value().timetoken().c_str(), c.timetoken.c_str());
    }
}

/* ---- three-step flow ---- */

static void three_steps_match_c_on_the_wire_and_in_the_result(void** state)
{
    (void)state;
    FilesRig                        rig;
    const std::vector<std::uint8_t> data = sample_data();
    Result<SendFileResult> w = rig.wrapper.send_file(all_fields(data)).await();
    const CSendOutcome     c = c_send(rig.c, c_all_fields(data));
    assert_true(w.ok());
    assert_same_outcome(w, c);
    assert_same_requests(rig, 3);

    /* Literal values (distinct per field, so a swap is caught). */
    assert_string_equal(w.value().id().c_str(), "file-id-1");
    assert_string_equal(w.value().name().c_str(), "srv-name.txt");
    assert_string_equal(w.value().timetoken().c_str(), "17000000000000001");

    const MockRequestRecord gen = rig.wrapper_fx.state.request_at(0);
    assert_string_equal(gen.path.c_str(),
                        "/v1/files/sub-key/channels/ch/generate-upload-url");
    assert_string_equal(gen.body.c_str(), "{\"name\":\"doc.txt\"}");
    assert_int_equal(gen.timeout_ms, 4321);

    const MockRequestRecord up = normalized(rig.wrapper_fx.state.request_at(1));
    assert_string_equal(up.path.c_str(), "/bucket/key");
    assert_int_equal(up.timeout_ms, 8765);
    const std::string expected =
        "--BOUNDARY\r\nContent-Disposition: form-data; "
        "name=\"key\"\r\n\r\nk-val\r\n"
        "--BOUNDARY\r\nContent-Disposition: form-data; "
        "name=\"Policy\"\r\n\r\np-val\r\n"
        "--BOUNDARY\r\nContent-Disposition: form-data; name=\"file\"; "
        "filename=\"srv-name.txt\"\r\nContent-Type: text/plain\r\n\r\n"
        + std::string(data.begin(), data.end()) + "\r\n--BOUNDARY--\r\n";
    assert_true(up.body == expected);

    const MockRequestRecord pub = rig.wrapper_fx.state.request_at(2);
    assert_true(pub.path.compare(0, 36, "/v1/files/publish-file/pub-key/sub-k")
                == 0);
    assert_true(pub.path.find("/0/ch/0/") != std::string::npos);
    assert_string_equal(pub.param("ttl").c_str(), "7");
    assert_string_equal(pub.param("custom_message_type").c_str(), "my-type");
    assert_true(pub.has_param("meta"));
    assert_false(pub.has_param("store"));
    assert_int_equal(pub.timeout_ms, 4321);
}

static void store_false_sends_store_0_and_no_ttl(void** state)
{
    (void)state;
    FilesRig                        rig;
    const std::vector<std::uint8_t> data = sample_data();
    SendFileOptions                 w    = all_fields(data);
    w.store                              = false;
    pubnub_send_file_opts_t c            = c_all_fields(data);
    c.store                              = 0;
    Result<SendFileResult> r             = rig.wrapper.send_file(w).await();
    const CSendOutcome     co            = c_send(rig.c, c);
    assert_same_outcome(r, co);
    assert_same_requests(rig, 3);
    const MockRequestRecord pub = rig.wrapper_fx.state.request_at(2);
    assert_string_equal(pub.param("store").c_str(), "0");
    assert_false(pub.has_param("ttl"));
}

static void defaults_match_c(void** state)
{
    (void)state;
    FilesRig                        rig;
    const std::vector<std::uint8_t> data = sample_data();
    SendFileOptions                 w;
    w.channel                 = "ch";
    w.file_name               = "doc.txt";
    w.data                    = data.data();
    w.data_size               = data.size();
    pubnub_send_file_opts_t c = pubnub_send_file_opts_t();
    c.channel                 = "ch";
    c.file_name               = "doc.txt";
    c.data                    = data.data();
    c.data_len                = data.size();
    c.store                   = 1;
    Result<SendFileResult> r  = rig.wrapper.send_file(w).await();
    const CSendOutcome     co = c_send(rig.c, c);
    assert_same_outcome(r, co);
    assert_same_requests(rig, 3);
    const MockRequestRecord up = rig.wrapper_fx.state.request_at(1);
    assert_true(up.body.find("Content-Type: application/octet-stream\r\n")
                != std::string::npos);
    const MockRequestRecord pub = rig.wrapper_fx.state.request_at(2);
    assert_false(pub.has_param("store"));
    assert_false(pub.has_param("ttl"));
}

static void empty_non_null_data_sends_an_empty_file_like_c(void** state)
{
    (void)state;
    FilesRig           rig;
    const std::uint8_t one = 0;
    SendFileOptions    w;
    w.channel                 = "ch";
    w.file_name               = "doc.txt";
    w.data                    = &one;
    w.data_size               = 0;
    pubnub_send_file_opts_t c = pubnub_send_file_opts_t();
    c.channel                 = "ch";
    c.file_name               = "doc.txt";
    c.data                    = &one;
    c.data_len                = 0;
    c.store                   = 1;
    Result<SendFileResult> r  = rig.wrapper.send_file(w).await();
    const CSendOutcome     co = c_send(rig.c, c);
    assert_true(r.ok());
    assert_same_outcome(r, co);
    assert_same_requests(rig, 3);
    const MockRequestRecord up = normalized(rig.wrapper_fx.state.request_at(1));
    assert_true(up.body.find("\r\n\r\n\r\n--BOUNDARY--\r\n") != std::string::npos);
}

static void null_data_with_zero_size_and_a_name_matches_c(void** state)
{
    (void)state;
    FilesRig        rig;
    SendFileOptions w;
    w.channel                 = "ch";
    w.file_name               = "doc.txt";
    pubnub_send_file_opts_t c = pubnub_send_file_opts_t();
    c.channel                 = "ch";
    c.file_name               = "doc.txt";
    c.store                   = 1;
    Result<SendFileResult> r  = rig.wrapper.send_file(w).await();
    const CSendOutcome     co = c_send(rig.c, c);
    assert_same_outcome(r, co);
    assert_same_requests(rig, 3);
}

static void embedded_nul_in_text_cuts_it_like_c(void** state)
{
    (void)state;
    FilesRig                        rig;
    const std::vector<std::uint8_t> data = sample_data();
    SendFileOptions                 w    = all_fields(data);
    w.file_name                          = StringView("cut\0hidden", 10);
    pubnub_send_file_opts_t c            = c_all_fields(data);
    c.file_name                          = "cut\0hidden";
    Result<SendFileResult> r             = rig.wrapper.send_file(w).await();
    const CSendOutcome     co            = c_send(rig.c, c);
    assert_same_outcome(r, co);
    assert_same_requests(rig, 3);
    assert_string_equal(rig.wrapper_fx.state.request_at(0).body.c_str(),
                        "{\"name\":\"cut\"}");
}

/* ---- failures reported by the server ---- */

static void generate_failure_matches_c(void** state)
{
    (void)state;
    FilesRig   rig;
    FileScript s;
    s.generate_status = 403;
    s.generate_body   = "{\"status\":403,\"error\":{\"message\":\"Forbidden\","
                        "\"source\":\"files\"}}";
    rig.script_both(s);
    const std::vector<std::uint8_t> data = sample_data();
    Result<SendFileResult> w = rig.wrapper.send_file(all_fields(data)).await();
    const CSendOutcome     c = c_send(rig.c, c_all_fields(data));
    assert_false(w.ok());
    assert_same_outcome(w, c);
    assert_int_equal(w.error().http_status(), 403);
    assert_same_requests(rig, 1);
}

static void malformed_generate_replies_fail_like_c(void** state)
{
    (void)state;

    struct Case {
        const char* name;
        const char* body;
    };

    const Case cases[] = {
        {"not json",         "<html>"                                },
        {"empty object",     "{}"                                    },
        {"no data",
         "{\"file_upload_request\":{\"url\":\"https://u.example.com/b\","
         "\"form_fields\":[]}}"                                      },
        {"empty id",
         "{\"data\":{\"id\":\"\",\"name\":\"n\"},\"file_upload_request\":"
         "{\"url\":\"https://u.example.com/b\",\"form_fields\":[]}}" },
        {"no url",
         "{\"data\":{\"id\":\"i\",\"name\":\"n\"},\"file_upload_request\":"
         "{\"form_fields\":[]}}"                                     },
        {"field not object",
         "{\"data\":{\"id\":\"i\",\"name\":\"n\"},\"file_upload_request\":"
         "{\"url\":\"https://u.example.com/b\",\"form_fields\":[1]}}"},
    };
    const std::vector<std::uint8_t> data = sample_data();
    for (std::size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        FilesRig   rig;
        FileScript s;
        s.generate_body = cases[i].body;
        rig.script_both(s);
        Result<SendFileResult> w = rig.wrapper.send_file(all_fields(data)).await();
        const CSendOutcome c = c_send(rig.c, c_all_fields(data));
        if (w.ok() || code_of(w) != c.code) {
            print_error("case: %s\n", cases[i].name);
        }
        assert_false(w.ok());
        assert_int_equal(code_of(w), c.code);
        /* Nothing was uploaded after a bad first reply. */
        assert_int_equal(rig.wrapper_fx.state.request_count(), 1);
        assert_int_equal(rig.c_fx.state.request_count(), 1);
    }
}

static void upload_failures_match_c(void** state)
{
    (void)state;
    const std::vector<std::uint8_t> data = sample_data();

    {
        FilesRig   rig;
        FileScript s;
        s.upload_status =
            200; /* any status but 204 is classified from the XML body */
        s.upload_body = "<Error><Code>EntityTooLarge</Code></Error>";
        rig.script_both(s);
        Result<SendFileResult> w = rig.wrapper.send_file(all_fields(data)).await();
        const CSendOutcome c = c_send(rig.c, c_all_fields(data));
        assert_same_outcome(w, c);
        assert_int_equal(code_of(w), PUBNUB_ERR_INVALID_ARGUMENT);
        assert_same_requests(rig, 2);
    }
    {
        FilesRig   rig;
        FileScript s;
        s.upload_status = 200;
        s.upload_body = "<Error><Code>AccessDenied</Code><Message>Request has "
                        "expired</Message></Error>";
        rig.script_both(s);
        Result<SendFileResult> w = rig.wrapper.send_file(all_fields(data)).await();
        const CSendOutcome c = c_send(rig.c, c_all_fields(data));
        assert_same_outcome(w, c);
        assert_int_equal(code_of(w), PUBNUB_ERR_TIMEOUT);
    }
    {
        FilesRig   rig;
        FileScript s;
        s.upload_status = 200; /* no XML body to classify */
        rig.script_both(s);
        Result<SendFileResult> w = rig.wrapper.send_file(all_fields(data)).await();
        const CSendOutcome c = c_send(rig.c, c_all_fields(data));
        assert_same_outcome(w, c);
        assert_int_equal(code_of(w), PUBNUB_ERR_TRANSPORT);
    }
    {
        FilesRig   rig;
        FileScript s;
        s.upload_status =
            403; /* an HTTP error status fails before the classification */
        s.upload_body = "<Error><Code>AccessDenied</Code></Error>";
        rig.script_both(s);
        Result<SendFileResult> w = rig.wrapper.send_file(all_fields(data)).await();
        const CSendOutcome c = c_send(rig.c, c_all_fields(data));
        assert_false(w.ok());
        assert_same_outcome(w, c);
        assert_same_requests(rig, 2);
    }
}

static void publish_failure_keeps_id_and_name_reachable_through_the_handle(void** state)
{
    (void)state;
    FilesRig   rig;
    FileScript s;
    s.publish_status = 403;
    s.publish_body   = "[0,\"Invalid Key\",\"0\"]";
    rig.script_both(s);
    const std::vector<std::uint8_t> data = sample_data();

    Future<SendFileResult> f      = rig.wrapper.send_file(all_fields(data));
    const pubnub_res_t     status = pubnub_await(f.native_handle());
    assert_true(status != PUBNUB_OK);
    /* The partial-success recovery path documented on SendFileResult. */
    const pubnub_send_file_result_t partial =
        pubnub_send_file_result(f.native_handle());
    assert_string_equal(view_text(partial.id).c_str(), "file-id-1");
    assert_string_equal(view_text(partial.name).c_str(), "srv-name.txt");
    assert_int_equal(partial.timetoken.len, 0);
    Result<SendFileResult> w = std::move(f).await();
    const CSendOutcome     c = c_send(rig.c, c_all_fields(data));
    assert_false(w.ok());
    assert_same_outcome(w, c);
    assert_same_requests(rig, 3);

    /* The published-message retry the C header recommends. */
    FileScript ok;
    rig.wrapper_fx.script = ok;
    pubnub::PublishFileMessageOptions retry;
    retry.channel   = "ch";
    retry.file_id   = "file-id-1";
    retry.file_name = "srv-name.txt";
    Result<pubnub::PublishFileMessageResult> p =
        rig.wrapper.publish_file_message(retry).await();
    assert_true(p.ok());
    assert_string_equal(p.value().timetoken().c_str(), "17000000000000001");
}

/* ---- arguments ---- */

static void rejected_input_matches_c_and_sends_nothing(void** state)
{
    (void)state;
    FilesRig                        rig;
    const std::vector<std::uint8_t> data = sample_data();

    struct Case {
        const char*             name;
        SendFileOptions         w;
        pubnub_send_file_opts_t c;
    };

    std::vector<Case> cases;
    {
        Case k;
        k.name      = "empty channel";
        k.w         = all_fields(data);
        k.w.channel = "";
        k.c         = c_all_fields(data);
        k.c.channel = "";
        cases.push_back(k);
    }
    {
        Case k;
        k.name      = "null channel";
        k.w         = all_fields(data);
        k.w.channel = StringView();
        k.c         = c_all_fields(data);
        k.c.channel = nullptr;
        cases.push_back(k);
    }
    {
        Case k;
        k.name        = "no name and no path";
        k.w           = all_fields(data);
        k.w.file_name = StringView();
        k.c           = c_all_fields(data);
        k.c.file_name = nullptr;
        cases.push_back(k);
    }
    {
        Case k;
        k.name   = "size without data";
        k.w      = all_fields(data);
        k.w.data = nullptr;
        k.c      = c_all_fields(data);
        k.c.data = nullptr;
        cases.push_back(k);
    }
    {
        Case k;
        k.name        = "empty name";
        k.w           = all_fields(data);
        k.w.file_name = "";
        k.c           = c_all_fields(data);
        k.c.file_name = "";
        cases.push_back(k);
    }
    for (std::size_t i = 0; i < cases.size(); ++i) {
        const std::size_t      w_sent = rig.wrapper_fx.state.request_count();
        const std::size_t      c_sent = rig.c_fx.state.request_count();
        Future<SendFileResult> f      = rig.wrapper.send_file(cases[i].w);
        const bool             ready  = f.ready();
        const CSendOutcome     c      = c_send(rig.c, cases[i].c);
        Result<SendFileResult> w      = std::move(f).await();
        if (code_of(w) != PUBNUB_ERR_INVALID_ARGUMENT
            || c.code != PUBNUB_ERR_INVALID_ARGUMENT) {
            print_error(
                "case: %s wrapper=%d c=%d\n", cases[i].name, code_of(w), c.code);
        }
        assert_true(ready);
        assert_int_equal(code_of(w), PUBNUB_ERR_INVALID_ARGUMENT);
        assert_int_equal(c.code, PUBNUB_ERR_INVALID_ARGUMENT);
        assert_int_equal(rig.wrapper_fx.state.request_count(), w_sent);
        assert_int_equal(rig.c_fx.state.request_count(), c_sent);
    }
}

static void missing_publish_key_is_invalid_argument_like_c(void** state)
{
    (void)state;
    FilesRig                        rig(nullptr, false);
    const std::vector<std::uint8_t> data = sample_data();
    Result<SendFileResult> w = rig.wrapper.send_file(all_fields(data)).await();
    const CSendOutcome     c = c_send(rig.c, c_all_fields(data));
    assert_int_equal(code_of(w), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(c.code, PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(rig.wrapper_fx.state.request_count(), 0);
}

static void rejected_calls_do_not_leak_a_request_slot(void** state)
{
    (void)state;
    FilesFixture                    fx;
    Client                          client = fx.make();
    const std::vector<std::uint8_t> data   = sample_data();
    auto      issue  = [&]() { return client.send_file(all_fields(data)); };
    const int before = measure_capacity(fx.state, issue);
    for (int i = 0; i < before + 5; ++i) {
        SendFileOptions bad = all_fields(data);
        bad.channel         = "";
        assert_int_equal(code_of(client.send_file(bad).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
    assert_int_equal(measure_capacity(fx.state, issue), before);
}

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    FilesFixture                    fx;
    Client                          client = fx.make();
    const std::vector<std::uint8_t> data   = sample_data();
    assert_queue_full_then_recovers(
        fx.state, [&]() { return client.send_file(all_fields(data)); });
}

static void moved_from_client_wins_over_invalid_arguments(void** state)
{
    (void)state;
    FilesFixture    fx;
    Client          client = fx.make();
    Client          other  = std::move(client);
    SendFileOptions bad;
    bad.channel = "";
    // NOLINTNEXTLINE(clang-analyzer-cplusplus.Move): moved-from contract
    Future<SendFileResult> f = client.send_file(bad);
    assert_true(f.ready());
    assert_int_equal(code_of(std::move(f).await()), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(fx.state.request_count(), 0);
}

/* ---- file_path and encryption ---- */

#if !defined(_WIN32)
static void file_path_is_loaded_by_c_or_refused_like_c(void** state)
{
    (void)state;
    char      path[] = "/tmp/pubnub_cpp_send_XXXXXX";
    const int fd     = mkstemp(path);
    assert_true(fd >= 0);
    const char content[] = "from-disk\0tail";
    assert_int_equal(write(fd, content, sizeof(content)), sizeof(content));
    close(fd);

    FilesRig        rig;
    SendFileOptions w;
    w.channel                 = "ch";
    w.file_path               = path;
    pubnub_send_file_opts_t c = pubnub_send_file_opts_t();
    c.channel                 = "ch";
    c.file_path               = path;
    c.store                   = 1;
    Result<SendFileResult> r  = rig.wrapper.send_file(w).await();
    const CSendOutcome     co = c_send(rig.c, c);
    unlink(path);
    assert_same_outcome(r, co);
    if (co.code == PUBNUB_OK) {
        assert_same_requests(rig, 3);
        const std::string base(std::strrchr(path, '/') + 1);
        assert_string_equal(rig.wrapper_fx.state.request_at(0).body.c_str(),
                            ("{\"name\":\"" + base + "\"}").c_str());
        assert_true(rig.wrapper_fx.state.request_at(1).body.find(
                        std::string(content, sizeof(content)))
                    != std::string::npos);
    } else {
        /* A platform without a file loader reports it like C and sends nothing. */
        assert_int_equal(co.code, PUBNUB_ERR_NOT_SUPPORTED);
        assert_int_equal(rig.wrapper_fx.state.request_count(), 0);
    }
}
#endif

#if PUBNUB_ENABLE_CRYPTO
static void encrypted_upload_and_message_match_c(void** state)
{
    (void)state;
    pubnub_crypto_module_t* module =
        pubnub_crypto_module_legacy("secret-key", 0, nullptr);
    assert_non_null(module);
    {
        FilesRig                        rig(module);
        const std::string               plain = "SECRET-PLAIN-TEXT";
        const std::vector<std::uint8_t> data  = bytes_of(plain);
        Result<SendFileResult> w = rig.wrapper.send_file(all_fields(data)).await();
        const CSendOutcome c = c_send(rig.c, c_all_fields(data));
        assert_true(w.ok());
        assert_same_outcome(w, c);
        /* A fixed IV makes the ciphertext identical on both sides. */
        assert_same_requests(rig, 3);
        const MockRequestRecord up = rig.wrapper_fx.state.request_at(1);
        assert_true(up.body.find(plain) == std::string::npos);
        const MockRequestRecord pub = rig.wrapper_fx.state.request_at(2);
        assert_true(pub.path.find("cap") == std::string::npos);
    }
    pubnub_crypto_module_destroy(module);
}
#endif

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(three_steps_match_c_on_the_wire_and_in_the_result),
        cmocka_unit_test(store_false_sends_store_0_and_no_ttl),
        cmocka_unit_test(defaults_match_c),
        cmocka_unit_test(empty_non_null_data_sends_an_empty_file_like_c),
        cmocka_unit_test(null_data_with_zero_size_and_a_name_matches_c),
        cmocka_unit_test(embedded_nul_in_text_cuts_it_like_c),
        cmocka_unit_test(generate_failure_matches_c),
        cmocka_unit_test(malformed_generate_replies_fail_like_c),
        cmocka_unit_test(upload_failures_match_c),
        cmocka_unit_test(
            publish_failure_keeps_id_and_name_reachable_through_the_handle),
        cmocka_unit_test(rejected_input_matches_c_and_sends_nothing),
        cmocka_unit_test(missing_publish_key_is_invalid_argument_like_c),
        cmocka_unit_test(rejected_calls_do_not_leak_a_request_slot),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
        cmocka_unit_test(moved_from_client_wins_over_invalid_arguments),
#if !defined(_WIN32)
        cmocka_unit_test(file_path_is_loaded_by_c_or_refused_like_c),
#endif
#if PUBNUB_ENABLE_CRYPTO
        cmocka_unit_test(encrypted_upload_and_message_match_c),
#endif
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
