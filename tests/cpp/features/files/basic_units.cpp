/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Client::list_files / delete_file / download_file / publish_file_message /
 * get_file_url through the real SDK on the mock transport, with wire parity
 * against the direct C call on a second context and result parity against the C
 * accessors (the three-step send_file is in send_units.cpp). Literal values are
 * asserted as well, so a test cannot pass by comparing a wrong value with
 * itself.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <condition_variable>
#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/features/files/files_fixture.hpp"

using pubnub::Client;
using pubnub::DeleteFileOptions;
using pubnub::DownloadFileOptions;
using pubnub::DownloadFileResult;
using pubnub::FileInfo;
using pubnub::Future;
using pubnub::GetFileUrlOptions;
using pubnub::ListFilesOptions;
using pubnub::ListFilesResult;
using pubnub::PublishFileMessageOptions;
using pubnub::PublishFileMessageResult;
using pubnub::Result;
using pubnub::StringView;

static pubnub_res_t c_code(pubnub_future_t future)
{
    const pubnub_res_t code = pubnub_await(future);
    pubnub_future_release(future);
    return code;
}

/* ---- list ---- */

static ListFilesOptions list_opts()
{
    ListFilesOptions o;
    o.channel    = "ch";
    o.limit      = 25;
    o.next       = "tok in";
    o.timeout_ms = 3210;
    return o;
}

static pubnub_list_files_opts_t list_c()
{
    pubnub_list_files_opts_t c = pubnub_list_files_opts_t();
    c.channel                  = "ch";
    c.limit                    = 25;
    c.next                     = "tok in";
    c.timeout_ms               = 3210;
    return c;
}

static std::string dump(const ListFilesResult& r)
{
    std::string out = std::to_string(r.file_count()) + "|" + r.next();
    for (std::size_t i = 0; i < r.file_count(); ++i) {
        const FileInfo& f = r.file(i);
        out += ";" + f.id + "," + f.name + "," + std::to_string(f.size) + ","
             + f.created;
    }
    return out;
}

static std::string dump_c_list(pubnub_future_t fut)
{
    const pubnub_list_files_result_t r = pubnub_list_files_result(fut);
    std::string out = std::to_string(r.count) + "|" + view_text(r.next);
    for (std::size_t i = 0; i < r.count; ++i) {
        const pubnub_file_info_t f = pubnub_list_files_result_file_at(fut, i);
        out += ";" + view_text(f.id) + "," + view_text(f.name) + ","
             + std::to_string(f.size) + "," + view_text(f.created);
    }
    return out;
}

/** Runs list on both sides against @p script and returns the wrapper result. */
static Result<ListFilesResult> run_list(const FileScript& script,
                                        std::string*      c_dump,
                                        pubnub_res_t*     c_code_out)
{
    FilesRig rig;
    rig.script_both(script);
    Result<ListFilesResult> w = rig.wrapper.list_files(list_opts()).await();
    const pubnub_list_files_opts_t c = list_c();
    pubnub_future_t f = pubnub_list_files(rig.c.native_handle(), &c);
    *c_code_out       = pubnub_await(f);
    if (*c_code_out == PUBNUB_OK) {
        *c_dump = dump_c_list(f);
    }
    pubnub_future_release(f);
    assert_same_requests(rig, 1);
    return w;
}

static void list_wire_and_result(void** state)
{
    (void)state;
    FilesRig                rig;
    Result<ListFilesResult> w = rig.wrapper.list_files(list_opts()).await();
    const pubnub_list_files_opts_t c = list_c();
    pubnub_future_t f = pubnub_list_files(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_dump = dump_c_list(f);
    pubnub_future_release(f);
    assert_same_requests(rig, 1);

    const MockRequestRecord r = rig.wrapper_fx.state.request_at(0);
    assert_string_equal(r.path.c_str(), "/v1/files/sub-key/channels/ch/files");
    assert_string_equal(r.param("limit").c_str(), "25");
    assert_string_equal(r.param("next").c_str(), "tok%20in");
    assert_int_equal(r.timeout_ms, 3210);

    assert_true(w.ok());
    assert_string_equal(dump(w.value()).c_str(), c_dump.c_str());
    assert_string_equal(dump(w.value()).c_str(),
                        "2|tok-next;id-a,a.txt,11,2026-01-02T03:04:05Z;"
                        "id-b,b.bin,2222,2027-06-07T08:09:10Z");
    assert_string_equal(w.value().file(0).id.c_str(), "id-a");
    assert_string_equal(w.value().file(1).name.c_str(), "b.bin");
    assert_int_equal(w.value().file(1).size, 2222);
    assert_string_equal(w.value().file(0).created.c_str(), "2026-01-02T03:04:05Z");
    assert_string_equal(w.value().next().c_str(), "tok-next");
}

static void list_defaults_send_no_optional_parameters(void** state)
{
    (void)state;
    FilesRig         rig;
    ListFilesOptions w;
    w.channel                  = "ch";
    pubnub_list_files_opts_t c = pubnub_list_files_opts_t();
    c.channel                  = "ch";
    (void)rig.wrapper.list_files(w).await();
    (void)c_code(pubnub_list_files(rig.c.native_handle(), &c));
    assert_same_requests(rig, 1);
    const MockRequestRecord r = rig.wrapper_fx.state.request_at(0);
    assert_false(r.has_param("limit"));
    assert_false(r.has_param("next"));
}

static void list_malformed_replies_read_like_c(void** state)
{
    (void)state;

    struct Case {
        const char* name;
        const char* body;
        const char* expected;
    };

    const Case cases[] = {
        {"empty object",                "{}",                                                                            "0|"           },
        {"not json",                    "<html>",                                                                        "0|"           },
        {"top level array",             "[1,2]",                                                                         "0|"           },
        {"no next",                     "{\"data\":[{\"id\":\"i\",\"name\":\"n\",\"size\":5,\"created\":\"c\"}]}",       "1|;i,n,5,c"   },
        {"empty next is the last page", "{\"data\":[],\"next\":\"\"}",                                                   "0|"           },
        {"entries that are no objects",
         "{\"data\":[1,\"x\"],\"next\":\"t\"}",                                                                          "2|t;,,0,;,,0,"},
        {"negative size reads as 0",    "{\"data\":[{\"id\":\"i\",\"name\":\"n\",\"size\":-5,\"created\":\"c\"}]}",      "1|;i,n,0,c"   },
        {"size that is no number",      "{\"data\":[{\"id\":\"i\",\"name\":\"n\",\"size\":\"big\",\"created\":\"c\"}]}", "1|;i,n,0,c"   },
        {"fields of the wrong type",    "{\"data\":[{\"id\":7,\"name\":null,\"size\":1,\"created\":[]}],\"next\":9}",    "1|;,,1,"      },
    };
    for (std::size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        FileScript s;
        s.list_body = cases[i].body;
        std::string             c_dump;
        pubnub_res_t            c_res = PUBNUB_OK;
        Result<ListFilesResult> w     = run_list(s, &c_dump, &c_res);
        if (!w.ok() || c_res != PUBNUB_OK || dump(w.value()) != cases[i].expected
            || c_dump != cases[i].expected) {
            print_error("case: %s wrapper=%s c=%s\n",
                        cases[i].name,
                        w.ok() ? dump(w.value()).c_str() : "error",
                        c_dump.c_str());
        }
        assert_true(w.ok());
        assert_int_equal(c_res, PUBNUB_OK);
        assert_string_equal(dump(w.value()).c_str(), cases[i].expected);
        assert_string_equal(c_dump.c_str(), cases[i].expected);
    }
}

static void list_server_error_fills_the_error(void** state)
{
    (void)state;
    FileScript s;
    s.list_status = 403;
    s.list_body   = "{\"status\":403,\"error\":{\"message\":\"Forbidden\","
                    "\"source\":\"files\"}}";
    std::string             c_dump;
    pubnub_res_t            c_res = PUBNUB_OK;
    Result<ListFilesResult> w     = run_list(s, &c_dump, &c_res);
    assert_false(w.ok());
    assert_int_equal(code_of(w), c_res);
    assert_int_equal(w.error().http_status(), 403);
}

/* ---- delete ---- */

static void delete_wire_and_result(void** state)
{
    (void)state;
    FilesRig          rig;
    DeleteFileOptions w;
    w.channel                          = "ch";
    w.file_id                          = "id/1";
    w.file_name                        = "n ame.txt";
    w.timeout_ms                       = 2345;
    pubnub_delete_file_opts_t c        = pubnub_delete_file_opts_t();
    c.channel                          = "ch";
    c.file_id                          = "id/1";
    c.file_name                        = "n ame.txt";
    c.timeout_ms                       = 2345;
    Result<pubnub::DeleteFileResult> r = rig.wrapper.delete_file(w).await();
    assert_true(r.ok());
    assert_int_equal(c_code(pubnub_delete_file(rig.c.native_handle(), &c)),
                     PUBNUB_OK);
    assert_same_requests(rig, 1);
    const MockRequestRecord rec = rig.wrapper_fx.state.request_at(0);
    assert_string_equal(
        rec.path.c_str(), "/v1/files/sub-key/channels/ch/files/id%2F1/n%20ame.txt");
    assert_int_equal(rec.method, PUBNUB_HTTP_DELETE);
    assert_int_equal(rec.timeout_ms, 2345);
}

static void delete_server_error_matches_c(void** state)
{
    (void)state;
    FilesRig   rig;
    FileScript s;
    s.item_status = 404;
    s.item_body   = "{\"status\":404,\"error\":{\"message\":\"No such file\","
                    "\"source\":\"files\"}}";
    rig.script_both(s);
    DeleteFileOptions w;
    w.channel                          = "ch";
    w.file_id                          = "i";
    w.file_name                        = "n";
    pubnub_delete_file_opts_t c        = pubnub_delete_file_opts_t();
    c.channel                          = "ch";
    c.file_id                          = "i";
    c.file_name                        = "n";
    Result<pubnub::DeleteFileResult> r = rig.wrapper.delete_file(w).await();
    const pubnub_res_t               c_res =
        c_code(pubnub_delete_file(rig.c.native_handle(), &c));
    assert_false(r.ok());
    assert_int_equal(code_of(r), c_res);
    assert_int_equal(r.error().http_status(), 404);
    assert_string_equal(r.error().message(), "No such file");
}

/* ---- download ---- */

static DownloadFileOptions download_opts()
{
    DownloadFileOptions o;
    o.channel    = "ch";
    o.file_id    = "id-a";
    o.file_name  = "a.bin";
    o.timeout_ms = 1111;
    return o;
}

static pubnub_download_file_opts_t download_c()
{
    pubnub_download_file_opts_t c = pubnub_download_file_opts_t();
    c.channel                     = "ch";
    c.file_id                     = "id-a";
    c.file_name                   = "a.bin";
    c.timeout_ms                  = 1111;
    return c;
}

static std::string binary_body()
{
    const char raw[] = {'a', 0, 'b', '\xff', '\x80', 0, 'c'};
    return std::string(raw, sizeof(raw));
}

static void download_wire_and_bytes(void** state)
{
    (void)state;
    FilesRig   rig;
    FileScript s;
    s.item_body = binary_body();
    rig.script_both(s);
    Result<DownloadFileResult> w =
        rig.wrapper.download_file(download_opts()).await();
    const pubnub_download_file_opts_t c = download_c();
    pubnub_future_t f = pubnub_download_file(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const pubnub_download_file_result_t cr = pubnub_download_file_result(f);
    const std::string c_bytes(reinterpret_cast<const char*>(cr.data), cr.data_len);
    const int c_decrypted = cr.decrypted;
    pubnub_future_release(f);
    assert_same_requests(rig, 1);

    const MockRequestRecord rec = rig.wrapper_fx.state.request_at(0);
    assert_string_equal(rec.path.c_str(),
                        "/v1/files/sub-key/channels/ch/files/id-a/a.bin");
    assert_int_equal(rec.method, PUBNUB_HTTP_GET);
    assert_int_equal(rec.timeout_ms, 1111);

    assert_true(w.ok());
    assert_true(text_of(w.value().data()) == binary_body());
    assert_true(c_bytes == binary_body());
    assert_int_equal(w.value().size(), 7);
    assert_false(w.value().decrypted());
    assert_int_equal(c_decrypted, 0);
}

static void download_empty_body_is_an_empty_file(void** state)
{
    (void)state;
    FilesRig   rig;
    FileScript s;
    s.item_body = "";
    rig.script_both(s);
    Result<DownloadFileResult> w =
        rig.wrapper.download_file(download_opts()).await();
    const pubnub_download_file_opts_t c = download_c();
    assert_int_equal(c_code(pubnub_download_file(rig.c.native_handle(), &c)),
                     PUBNUB_OK);
    assert_true(w.ok());
    assert_int_equal(w.value().size(), 0);
    assert_false(w.value().decrypted());
}

static void download_server_error_matches_c(void** state)
{
    (void)state;
    FilesRig   rig;
    FileScript s;
    s.item_status = 404;
    s.item_body =
        "{\"status\":404,\"error\":{\"message\":\"gone\",\"source\":\"f\"}}";
    rig.script_both(s);
    Result<DownloadFileResult> w =
        rig.wrapper.download_file(download_opts()).await();
    const pubnub_download_file_opts_t c = download_c();
    const pubnub_res_t                c_res =
        c_code(pubnub_download_file(rig.c.native_handle(), &c));
    assert_false(w.ok());
    assert_int_equal(code_of(w), c_res);
    assert_int_equal(w.error().http_status(), 404);
}

#if PUBNUB_ENABLE_CRYPTO
static void download_decrypts_with_a_crypto_module_and_falls_back_to_raw(void** state)
{
    (void)state;
    pubnub_crypto_module_t* module =
        pubnub_crypto_module_legacy("secret-key", 0, nullptr);
    assert_non_null(module);
    {
        const std::string plain_text("decrypted-\0-file", 16);
        std::uint8_t*     cipher     = nullptr;
        std::size_t       cipher_len = 0;
        assert_int_equal(
            pubnub_crypto_module_encrypt(
                module,
                reinterpret_cast<const std::uint8_t*>(plain_text.data()),
                plain_text.size(),
                &cipher,
                &cipher_len),
            PUBNUB_OK);
        const std::string encrypted(reinterpret_cast<const char*>(cipher),
                                    cipher_len);
        pubnub_crypto_module_free(module, cipher);

        FilesRig   rig(module);
        FileScript s;
        s.item_body = encrypted;
        rig.script_both(s);
        Result<DownloadFileResult> w =
            rig.wrapper.download_file(download_opts()).await();
        assert_true(w.ok());
        assert_true(w.value().decrypted());
        assert_true(text_of(w.value().data()) == plain_text);

        /* Bytes that do not decrypt come back raw with decrypted() false, as in C. */
        FileScript junk;
        junk.item_body        = "not-encrypted-bytes!";
        rig.wrapper_fx.script = junk;
        Result<DownloadFileResult> raw =
            rig.wrapper.download_file(download_opts()).await();
        assert_true(raw.ok());
        assert_false(raw.value().decrypted());
        assert_true(text_of(raw.value().data()) == "not-encrypted-bytes!");
    }
    pubnub_crypto_module_destroy(module);
}
#endif

/* ---- publish_file_message ---- */

static PublishFileMessageOptions publish_opts()
{
    PublishFileMessageOptions o;
    o.channel             = "ch";
    o.file_id             = "id-a";
    o.file_name           = "a.bin";
    o.message             = "{\"cap\":\"x\"}";
    o.meta                = "{\"m\":1}";
    o.custom_message_type = "my-type";
    o.store               = true;
    o.ttl                 = 9;
    o.timeout_ms          = 2222;
    return o;
}

static pubnub_publish_file_message_opts_t publish_c()
{
    pubnub_publish_file_message_opts_t c = pubnub_publish_file_message_opts_t();
    c.channel                            = "ch";
    c.file_id                            = "id-a";
    c.file_name                          = "a.bin";
    c.message                            = "{\"cap\":\"x\"}";
    c.meta                               = "{\"m\":1}";
    c.custom_message_type                = "my-type";
    c.store                              = 1;
    c.ttl                                = 9;
    c.timeout_ms                         = 2222;
    return c;
}

static void publish_file_message_wire_and_result(void** state)
{
    (void)state;
    FilesRig                         rig;
    Result<PublishFileMessageResult> w =
        rig.wrapper.publish_file_message(publish_opts()).await();
    const pubnub_publish_file_message_opts_t c = publish_c();
    pubnub_future_t f = pubnub_publish_file_message(rig.c.native_handle(), &c);
    assert_int_equal(pubnub_await(f), PUBNUB_OK);
    const std::string c_tt =
        view_text(pubnub_publish_file_message_result(f).timetoken);
    pubnub_future_release(f);
    assert_same_requests(rig, 1);

    assert_true(w.ok());
    assert_string_equal(w.value().timetoken().c_str(), c_tt.c_str());
    assert_string_equal(w.value().timetoken().c_str(), "17000000000000001");
    const MockRequestRecord rec = rig.wrapper_fx.state.request_at(0);
    assert_true(rec.path.compare(0, 23, "/v1/files/publish-file/") == 0);
    assert_string_equal(rec.param("ttl").c_str(), "9");
    assert_string_equal(rec.param("custom_message_type").c_str(), "my-type");
    assert_true(rec.has_param("meta"));
    assert_false(rec.has_param("store"));
    assert_int_equal(rec.timeout_ms, 2222);
}

static void publish_file_message_store_false_and_defaults(void** state)
{
    (void)state;
    FilesRig                  rig;
    PublishFileMessageOptions w          = publish_opts();
    w.store                              = false;
    pubnub_publish_file_message_opts_t c = publish_c();
    c.store                              = 0;
    (void)rig.wrapper.publish_file_message(w).await();
    (void)c_code(pubnub_publish_file_message(rig.c.native_handle(), &c));
    assert_same_requests(rig, 1);
    const MockRequestRecord rec = rig.wrapper_fx.state.request_at(0);
    assert_string_equal(rec.param("store").c_str(), "0");
    assert_false(rec.has_param("ttl"));

    FilesRig                  plain;
    PublishFileMessageOptions d;
    d.channel   = "ch";
    d.file_id   = "i";
    d.file_name = "n";
    pubnub_publish_file_message_opts_t dc = pubnub_publish_file_message_opts_t();
    dc.channel   = "ch";
    dc.file_id   = "i";
    dc.file_name = "n";
    dc.store     = 1;
    (void)plain.wrapper.publish_file_message(d).await();
    (void)c_code(pubnub_publish_file_message(plain.c.native_handle(), &dc));
    assert_same_requests(plain, 1);
}

static void publish_file_message_replies_read_like_c(void** state)
{
    (void)state;

    struct Case {
        const char* name;
        int         status;
        const char* body;
    };

    const Case cases[] = {
        {"not json",     200, "<html>"                   },
        {"short array",  200, "[1,\"Sent\"]"             },
        {"server error", 403, "[0,\"Invalid Key\",\"0\"]"},
        {"object",       200, "{\"status\":200}"         },
    };
    for (std::size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        FilesRig   rig;
        FileScript s;
        s.publish_status = cases[i].status;
        s.publish_body   = cases[i].body;
        rig.script_both(s);
        Result<PublishFileMessageResult> w =
            rig.wrapper.publish_file_message(publish_opts()).await();
        const pubnub_publish_file_message_opts_t c = publish_c();
        pubnub_future_t f = pubnub_publish_file_message(rig.c.native_handle(), &c);
        const pubnub_res_t c_res = pubnub_await(f);
        const std::string  c_tt =
            c_res == PUBNUB_OK
                ? view_text(pubnub_publish_file_message_result(f).timetoken)
                : std::string();
        pubnub_future_release(f);
        if (code_of(w) != c_res) {
            print_error(
                "case: %s wrapper=%d c=%d\n", cases[i].name, code_of(w), c_res);
        }
        assert_int_equal(code_of(w), c_res);
        if (w.ok()) {
            assert_string_equal(w.value().timetoken().c_str(), c_tt.c_str());
        }
    }
}

static void publish_file_message_without_publish_key_is_invalid_argument(void** state)
{
    (void)state;
    FilesRig                         rig(nullptr, false);
    Result<PublishFileMessageResult> w =
        rig.wrapper.publish_file_message(publish_opts()).await();
    const pubnub_publish_file_message_opts_t c = publish_c();
    const pubnub_res_t                       c_res =
        c_code(pubnub_publish_file_message(rig.c.native_handle(), &c));
    assert_int_equal(code_of(w), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(c_res, PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(rig.wrapper_fx.state.request_count(), 0);
}

#if PUBNUB_ENABLE_CRYPTO
static void publish_file_message_encrypts_the_message_like_c(void** state)
{
    (void)state;
    pubnub_crypto_module_t* module =
        pubnub_crypto_module_legacy("secret-key", 0, nullptr);
    assert_non_null(module);
    {
        FilesRig rig(module);
        (void)rig.wrapper.publish_file_message(publish_opts()).await();
        const pubnub_publish_file_message_opts_t c = publish_c();
        (void)c_code(pubnub_publish_file_message(rig.c.native_handle(), &c));
        assert_same_requests(rig, 1);
        const MockRequestRecord rec = rig.wrapper_fx.state.request_at(0);
        assert_true(rec.path.find("cap") == std::string::npos);
    }
    pubnub_crypto_module_destroy(module);
}
#endif

/* ---- get_file_url ---- */

static std::string c_url(Client& c, const char* channel, const char* id, const char* name)
{
    pubnub_get_file_url_opts_t o = pubnub_get_file_url_opts_t();
    o.channel                    = channel;
    o.file_id                    = id;
    o.file_name                  = name;
    std::vector<char> buf(16384);
    size_t            len = 0;
    assert_int_equal(
        pubnub_get_file_url(c.native_handle(), &o, buf.data(), buf.size(), &len),
        PUBNUB_OK);
    return std::string(buf.data(), len);
}

static Result<std::string>
w_url(Client& c, StringView channel, StringView id, StringView name)
{
    GetFileUrlOptions o;
    o.channel   = channel;
    o.file_id   = id;
    o.file_name = name;
    // NOLINTNEXTLINE(clang-analyzer-cplusplus.Move): one caller passes a moved-from client on purpose
    return c.get_file_url(o);
}

static void get_file_url_matches_c_and_is_encoded(void** state)
{
    (void)state;
    FilesRig rig;
    const Result<std::string> w = w_url(rig.wrapper, "my ch", "id/1", "n ame.txt");
    assert_true(w.ok());
    assert_string_equal(w.value().c_str(),
                        c_url(rig.c, "my ch", "id/1", "n ame.txt").c_str());
    const std::string suffix =
        "/v1/files/sub-key/channels/my%20ch/files/id%2F1/n%20ame.txt";
    assert_true(w.value().size() > suffix.size());
    assert_string_equal(w.value().c_str() + (w.value().size() - suffix.size()),
                        suffix.c_str());
    assert_int_equal(rig.wrapper_fx.state.request_count(), 0);
}

static void get_file_url_sizes_the_buffer_around_the_stack_limit(void** state)
{
    (void)state;
    FilesRig          rig;
    const std::string empty_name_url = c_url(rig.c, "ch", "i", "x");
    /* Length with a 1-byte name; pad the name so the URL is 510..514 and far beyond. */
    const std::size_t fixed     = empty_name_url.size() - 1;
    const std::size_t targets[] = {510, 511, 512, 513, 514, 1023, 5000, 9000};
    for (std::size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
        const std::string         name(targets[i] - fixed, 'n');
        const Result<std::string> w = w_url(rig.wrapper, "ch", "i", name);
        assert_true(w.ok());
        assert_int_equal(w.value().size(), targets[i]);
        assert_true(w.value() == c_url(rig.c, "ch", "i", name.c_str()));
    }
}

static void get_file_url_invalid_input_matches_c(void** state)
{
    (void)state;
    FilesRig         rig;
    const StringView nul("a\0b", 3);

    struct Case {
        const char* name;
        StringView  channel;
        StringView  id;
        StringView  file_name;
    };

    const Case cases[] = {
        {"null channel", StringView(), "i", "n"},
        {"empty channel", "", "i", "n"},
        {"null id", "ch", StringView(), "n"},
        {"empty id", "ch", "", "n"},
        {"null name", "ch", "i", StringView()},
        {"empty name", "ch", "i", ""},
        {"id starting with NUL", "ch", StringView("\0x", 2), "n"},
    };
    for (std::size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        const Result<std::string> w =
            w_url(rig.wrapper, cases[i].channel, cases[i].id, cases[i].file_name);
        pubnub_get_file_url_opts_t o = pubnub_get_file_url_opts_t();
        o.channel                    = cases[i].channel.data();
        o.file_id                    = cases[i].id.data();
        o.file_name                  = cases[i].file_name.data();
        char               buf[64];
        size_t             len = 0;
        const pubnub_res_t c_res =
            pubnub_get_file_url(rig.c.native_handle(), &o, buf, sizeof(buf), &len);
        if (code_of(w) != PUBNUB_ERR_INVALID_ARGUMENT
            || c_res != PUBNUB_ERR_INVALID_ARGUMENT) {
            print_error(
                "case: %s wrapper=%d c=%d\n", cases[i].name, code_of(w), c_res);
        }
        assert_int_equal(code_of(w), PUBNUB_ERR_INVALID_ARGUMENT);
        assert_int_equal(c_res, PUBNUB_ERR_INVALID_ARGUMENT);
    }
    /* An embedded NUL cuts the id as in C. */
    const Result<std::string> cut = w_url(rig.wrapper, "ch", nul, "n");
    assert_true(cut.ok());
    assert_true(cut.value() == c_url(rig.c, "ch", "a", "n"));
}

static void get_file_url_on_a_moved_from_client(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    Client       other  = std::move(client);
    assert_int_equal(code_of(w_url(client, "", "", "")), PUBNUB_ERR_NOT_INITIALIZED);
}

/* ---- shared argument handling ---- */

static void rejected_input_is_invalid_argument_and_sends_nothing(void** state)
{
    (void)state;
    FilesRig         rig;
    const StringView empty("");
    const StringView none;
    const StringView targets[] = {empty, none};
    for (std::size_t t = 0; t < 2; ++t) {
        ListFilesOptions l;
        l.channel = targets[t];
        assert_int_equal(code_of(rig.wrapper.list_files(l).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        for (int field = 0; field < 3; ++field) {
            DeleteFileOptions d;
            d.channel   = field == 0 ? targets[t] : StringView("c");
            d.file_id   = field == 1 ? targets[t] : StringView("i");
            d.file_name = field == 2 ? targets[t] : StringView("n");
            assert_int_equal(code_of(rig.wrapper.delete_file(d).await()),
                             PUBNUB_ERR_INVALID_ARGUMENT);
            DownloadFileOptions dl;
            dl.channel   = d.channel;
            dl.file_id   = d.file_id;
            dl.file_name = d.file_name;
            assert_int_equal(code_of(rig.wrapper.download_file(dl).await()),
                             PUBNUB_ERR_INVALID_ARGUMENT);
            PublishFileMessageOptions p;
            p.channel   = d.channel;
            p.file_id   = d.file_id;
            p.file_name = d.file_name;
            assert_int_equal(code_of(rig.wrapper.publish_file_message(p).await()),
                             PUBNUB_ERR_INVALID_ARGUMENT);

            /* The C layer rejects the same input with the same code. */
            pubnub_delete_file_opts_t dc = pubnub_delete_file_opts_t();
            dc.channel                   = d.channel.data();
            dc.file_id                   = d.file_id.data();
            dc.file_name                 = d.file_name.data();
            assert_int_equal(c_code(pubnub_delete_file(rig.c.native_handle(), &dc)),
                             PUBNUB_ERR_INVALID_ARGUMENT);
            pubnub_download_file_opts_t dlc = pubnub_download_file_opts_t();
            dlc.channel                     = d.channel.data();
            dlc.file_id                     = d.file_id.data();
            dlc.file_name                   = d.file_name.data();
            assert_int_equal(
                c_code(pubnub_download_file(rig.c.native_handle(), &dlc)),
                PUBNUB_ERR_INVALID_ARGUMENT);
            pubnub_publish_file_message_opts_t pc =
                pubnub_publish_file_message_opts_t();
            pc.channel   = d.channel.data();
            pc.file_id   = d.file_id.data();
            pc.file_name = d.file_name.data();
            assert_int_equal(
                c_code(pubnub_publish_file_message(rig.c.native_handle(), &pc)),
                PUBNUB_ERR_INVALID_ARGUMENT);
        }
        pubnub_list_files_opts_t lc = pubnub_list_files_opts_t();
        lc.channel                  = targets[t].data();
        assert_int_equal(c_code(pubnub_list_files(rig.c.native_handle(), &lc)),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
    assert_int_equal(rig.wrapper_fx.state.request_count(), 0);
    assert_int_equal(rig.c_fx.state.request_count(), 0);
}

static void rejected_calls_do_not_leak_a_request_slot(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    auto         issue  = [&]() { return client.list_files(list_opts()); };
    const int    before = measure_capacity(fx.state, issue);
    for (int i = 0; i < before + 5; ++i) {
        ListFilesOptions bad;
        assert_int_equal(code_of(client.list_files(bad).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        DeleteFileOptions d;
        assert_int_equal(code_of(client.delete_file(d).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        DownloadFileOptions dl;
        assert_int_equal(code_of(client.download_file(dl).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
        PublishFileMessageOptions p;
        assert_int_equal(code_of(client.publish_file_message(p).await()),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
    assert_int_equal(measure_capacity(fx.state, issue), before);
}

static void queue_full_returns_an_immediate_error_future(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    assert_queue_full_then_recovers(
        fx.state, [&]() { return client.list_files(list_opts()); });
    assert_queue_full_then_recovers(
        fx.state, [&]() { return client.download_file(download_opts()); });
    assert_queue_full_then_recovers(fx.state, [&]() {
        return client.publish_file_message(publish_opts());
    });
}

static void moved_from_client_gives_an_error_future(void** state)
{
    (void)state;
    FilesFixture     fx;
    Client           client = fx.make();
    Client           other  = std::move(client);
    ListFilesOptions l;
    l.channel = "";
    // NOLINTBEGIN(clang-analyzer-cplusplus.Move): moved-from contract
    Future<ListFilesResult> f = client.list_files(l);
    assert_true(f.ready());
    assert_int_equal(code_of(std::move(f).await()), PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.delete_file(DeleteFileOptions()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(client.download_file(DownloadFileOptions()).await()),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(client.publish_file_message(PublishFileMessageOptions()).await()),
        PUBNUB_ERR_NOT_INITIALIZED);
    // NOLINTEND(clang-analyzer-cplusplus.Move)
    assert_int_equal(fx.state.request_count(), 0);
}

/* ---- ownership of results ---- */

static void result_is_copied_before_the_slot_is_reused(void** state)
{
    (void)state;
    FilesFixture            fx;
    Client                  client = fx.make();
    Result<ListFilesResult> first  = client.list_files(list_opts()).await();
    FileScript              other;
    other.list_body = "{\"data\":[{\"id\":\"zz\",\"name\":\"zz\",\"size\":1,"
                      "\"created\":\"c\"}]}";
    fx.script       = other;
    Result<ListFilesResult> second = client.list_files(list_opts()).await();
    assert_true(first.ok());
    assert_true(second.ok());
    assert_string_equal(dump(first.value()).c_str(),
                        "2|tok-next;id-a,a.txt,11,2026-01-02T03:04:05Z;"
                        "id-b,b.bin,2222,2027-06-07T08:09:10Z");
    assert_string_equal(dump(second.value()).c_str(), "1|;zz,zz,1,c");
}

static ListFilesResult list_temporary()
{
    FilesFixture fx;
    Client       client = fx.make();
    return client.list_files(list_opts()).await().take();
}

static DownloadFileResult download_temporary()
{
    FilesFixture fx;
    fx.script.item_body = binary_body();
    Client client       = fx.make();
    return client.download_file(download_opts()).await().take();
}

static void accessors_on_temporaries_return_owned_values(void** state)
{
    (void)state;
    /* Under cpp-asan a const-reference accessor on these temporaries is a use-after-free. */
    const std::string second = list_temporary().file(1).name;
    assert_string_equal(second.c_str(), "b.bin");
    assert_string_equal(list_temporary().file(99).id.c_str(), "");
    assert_string_equal(list_temporary().next().c_str(), "tok-next");
    std::string all;
    for (const FileInfo& each : list_temporary().files()) {
        all += each.id + ";";
    }
    assert_string_equal(all.c_str(), "id-a;id-b;");
    assert_int_equal(download_temporary().data().size(), 7);
    std::size_t sum = 0;
    for (std::uint8_t b : download_temporary().data()) {
        sum += b;
    }
    assert_int_equal(sum, 'a' + 'b' + 0xff + 0x80 + 'c');
}

static void accessors_on_a_named_result_still_reference_it(void** state)
{
    (void)state;
    const ListFilesResult r = list_temporary();
    assert_true(&r.file(1) == &r.files()[1]);
    assert_true(&r.next() == &r.next());
    const DownloadFileResult d = download_temporary();
    assert_true(&d.data() == &d.data());
    static_assert(std::is_reference<decltype(r.file(0))>::value,
                  "lvalue form is a reference");
    static_assert(!std::is_reference<decltype(list_temporary().file(0))>::value,
                  "rvalue form is a value");
    static_assert(std::is_reference<decltype(d.data())>::value,
                  "lvalue form is a reference");
    static_assert(!std::is_reference<decltype(download_temporary().data())>::value,
                  "rvalue form is a value");
}

struct ListProbe {
    std::mutex              mu;
    std::condition_variable cv;
    int                     calls = 0;
    pubnub_res_t            code  = PUBNUB_OK;
    std::string             text;
};

static void then_delivers_once_with_a_copied_result(void** state)
{
    (void)state;
    FilesFixture fx;
    Client       client = fx.make();
    ListProbe    probe;
    Result<void> reg =
        client.list_files(list_opts()).then([&probe](Result<ListFilesResult> r) {
            std::lock_guard<std::mutex> lock(probe.mu);
            ++probe.calls;
            probe.code = code_of(r);
            if (r.ok()) {
                probe.text = dump(r.value());
            }
            probe.cv.notify_all();
        });
    assert_true(reg.ok());
    assert_true(wait_until(probe.mu, probe.cv, [&] { return probe.calls >= 1; }));
    std::lock_guard<std::mutex> lock(probe.mu);
    assert_int_equal(probe.calls, 1);
    assert_int_equal(probe.code, PUBNUB_OK);
    assert_string_equal(probe.text.c_str(),
                        "2|tok-next;id-a,a.txt,11,2026-01-02T03:04:05Z;"
                        "id-b,b.bin,2222,2027-06-07T08:09:10Z");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(list_wire_and_result),
        cmocka_unit_test(list_defaults_send_no_optional_parameters),
        cmocka_unit_test(list_malformed_replies_read_like_c),
        cmocka_unit_test(list_server_error_fills_the_error),
        cmocka_unit_test(delete_wire_and_result),
        cmocka_unit_test(delete_server_error_matches_c),
        cmocka_unit_test(download_wire_and_bytes),
        cmocka_unit_test(download_empty_body_is_an_empty_file),
        cmocka_unit_test(download_server_error_matches_c),
#if PUBNUB_ENABLE_CRYPTO
        cmocka_unit_test(download_decrypts_with_a_crypto_module_and_falls_back_to_raw),
#endif
        cmocka_unit_test(publish_file_message_wire_and_result),
        cmocka_unit_test(publish_file_message_store_false_and_defaults),
        cmocka_unit_test(publish_file_message_replies_read_like_c),
        cmocka_unit_test(publish_file_message_without_publish_key_is_invalid_argument),
#if PUBNUB_ENABLE_CRYPTO
        cmocka_unit_test(publish_file_message_encrypts_the_message_like_c),
#endif
        cmocka_unit_test(get_file_url_matches_c_and_is_encoded),
        cmocka_unit_test(get_file_url_sizes_the_buffer_around_the_stack_limit),
        cmocka_unit_test(get_file_url_invalid_input_matches_c),
        cmocka_unit_test(get_file_url_on_a_moved_from_client),
        cmocka_unit_test(rejected_input_is_invalid_argument_and_sends_nothing),
        cmocka_unit_test(rejected_calls_do_not_leak_a_request_slot),
        cmocka_unit_test(queue_full_returns_an_immediate_error_future),
        cmocka_unit_test(moved_from_client_gives_an_error_future),
        cmocka_unit_test(result_is_copied_before_the_slot_is_reused),
        cmocka_unit_test(accessors_on_temporaries_return_owned_values),
        cmocka_unit_test(accessors_on_a_named_result_still_reference_it),
        cmocka_unit_test(then_delivers_once_with_a_copied_result),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
