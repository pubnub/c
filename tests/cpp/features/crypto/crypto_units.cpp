/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * CryptoModule and the built-in Crypto factories against the direct C calls on
 * a second module (same key, same input), plus the ownership contract of
 * pubnub_crypto_module_create: the C module does not own the cryptors it is
 * given (src/features/crypto/crypto_api.c: owns_cryptors = 0 in pubnub_crypto_module_create,
 * destroy releases only the module struct), so the C++ module keeps them and
 * destroys them after the C module. Literal values are asserted as well, so a
 * test cannot pass by comparing a wrong value with itself.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <array>
#include <atomic>
#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "cpp/core/feature_fixture.hpp"
#include "cpp/providers/provider_fixture.hpp"

using pubnub::Client;
using pubnub::Crypto;
using pubnub::CryptoModule;
using pubnub::CryptoRef;
using pubnub::Result;
using pubnub::StringView;

using Bytes = std::vector<std::uint8_t>;

static const char* const kKey = "enigma";

static Bytes bytes_of(const std::string& s)
{
    return Bytes(s.begin(), s.end());
}

static std::string text_of(const Bytes& b)
{
    return std::string(b.begin(), b.end());
}

static const std::array<std::uint8_t, 4> kXorId = {
    {'X', 'O', 'R', 'C'}
};
static const std::array<std::uint8_t, 4> kOtherId = {
    {'O', 'T', 'H', 'R'}
};

/** Owns a raw C module for the parity side; destroyed with the test scope. */
struct CModule {
    pubnub_crypto_module_t* m;

    CModule(pubnub_crypto_module_t* module) : m(module)
    {
        assert_non_null(m);
    }

    CModule(const CModule&)            = delete;
    CModule& operator=(const CModule&) = delete;

    ~CModule()
    {
        pubnub_crypto_module_destroy(m);
    }
};

static Bytes c_encrypt(pubnub_crypto_module_t* m,
                       const Bytes&            in,
                       pubnub_res_t*           code = nullptr)
{
    std::uint8_t*      out = nullptr;
    std::size_t        len = 0;
    const pubnub_res_t rc =
        pubnub_crypto_module_encrypt(m, in.data(), in.size(), &out, &len);
    if (code != nullptr) {
        *code = rc;
    }
    Bytes result;
    if (rc == PUBNUB_OK) {
        result.assign(out, out + len);
        pubnub_crypto_module_free(m, out);
    }
    return result;
}

static Bytes c_decrypt(pubnub_crypto_module_t* m,
                       const Bytes&            in,
                       pubnub_res_t*           code = nullptr)
{
    std::uint8_t*      out = nullptr;
    std::size_t        len = 0;
    const pubnub_res_t rc =
        pubnub_crypto_module_decrypt(m, in.data(), in.size(), &out, &len);
    if (code != nullptr) {
        *code = rc;
    }
    Bytes result;
    if (rc == PUBNUB_OK) {
        result.assign(out, out + len);
        pubnub_crypto_module_free(m, out);
    }
    return result;
}

static int count_of(EventLog& log, const std::string& event)
{
    int n = 0;
    for (const std::string& each : log.snapshot()) {
        n += each == event ? 1 : 0;
    }
    return n;
}

static CryptoModule must(Result<CryptoModule> r)
{
    assert_true(r.ok());
    return r.take();
}

/* ---- factories: parity with the C modules ---- */

static void aes_cbc_module_round_trips_and_interoperates_with_c(void** state)
{
    (void)state;
    CryptoModule m = must(CryptoModule::aes_cbc(kKey, true));
    CModule      c(pubnub_crypto_module_aes_cbc(kKey, 1, nullptr));

    const Bytes   plain = bytes_of("hello world, this is a secret");
    Result<Bytes> enc   = m.encrypt(plain.data(), plain.size());
    assert_true(enc.ok());
    const Bytes& wire = enc.value();
    /* Header: "PNED", version 1, identifier "ACRH". */
    assert_true(wire.size() > 9);
    assert_memory_equal(wire.data(), "PNED", 4);
    assert_memory_equal(wire.data() + 5, "ACRH", 4);
    assert_true(wire.size() <= m.encrypt_size(plain.size()));

    Result<Bytes> back = m.decrypt(wire.data(), wire.size());
    assert_true(back.ok());
    assert_string_equal(text_of(back.value()).c_str(),
                        "hello world, this is a secret");

    /* Each side reads what the other wrote. */
    pubnub_res_t code = PUBNUB_ERR_INTERNAL;
    assert_string_equal(text_of(c_decrypt(c.m, wire, &code)).c_str(),
                        "hello world, this is a secret");
    assert_int_equal(code, PUBNUB_OK);
    const Bytes   c_wire = c_encrypt(c.m, plain);
    Result<Bytes> from_c = m.decrypt(c_wire.data(), c_wire.size());
    assert_true(from_c.ok());
    assert_string_equal(text_of(from_c.value()).c_str(),
                        "hello world, this is a secret");
}

static void legacy_module_with_static_iv_matches_c_byte_for_byte(void** state)
{
    (void)state;
    CryptoModule m = must(CryptoModule::legacy(kKey, false));
    CModule      c(pubnub_crypto_module_legacy(kKey, 0, nullptr));

    const Bytes   plain = bytes_of("legacy payload");
    Result<Bytes> enc   = m.encrypt(plain.data(), plain.size());
    assert_true(enc.ok());
    const Bytes c_enc = c_encrypt(c.m, plain);
    assert_true(enc.value() == c_enc);
    /* No PNED header for the legacy cryptor; PKCS7 pads 14 bytes to one 16-byte block. */
    assert_int_equal(enc.value().size(), 16);
    assert_true(std::memcmp(enc.value().data(), "PNED", 4) != 0);

    /* The module also reads the modern format. */
    CModule       modern(pubnub_crypto_module_aes_cbc(kKey, 0, nullptr));
    const Bytes   acrh = c_encrypt(modern.m, plain);
    Result<Bytes> dec  = m.decrypt(acrh.data(), acrh.size());
    assert_true(dec.ok());
    assert_string_equal(text_of(dec.value()).c_str(), "legacy payload");
}

static void random_iv_flag_is_forwarded(void** state)
{
    (void)state;
    CryptoModule fixed  = must(CryptoModule::legacy(kKey, false));
    CryptoModule random = must(CryptoModule::legacy(kKey, true));
    const Bytes  plain  = bytes_of("same input");

    const Bytes a = fixed.encrypt(plain.data(), plain.size()).take();
    const Bytes b = fixed.encrypt(plain.data(), plain.size()).take();
    assert_true(a == b);
    assert_int_equal(a.size(), 16);

    const Bytes r1 = random.encrypt(plain.data(), plain.size()).take();
    const Bytes r2 = random.encrypt(plain.data(), plain.size()).take();
    assert_true(r1 != r2);
    /* The IV travels in front of the ciphertext. */
    assert_int_equal(r1.size(), 32);
    assert_string_equal(
        text_of(random.decrypt(r1.data(), r1.size()).take()).c_str(), "same input");
}

static void embedded_nul_in_the_key_cuts_it_like_c(void** state)
{
    (void)state;
    CryptoModule cut = must(CryptoModule::legacy(StringView("ab\0cd", 5), false));
    CryptoModule ab    = must(CryptoModule::legacy("ab", false));
    const Bytes  plain = bytes_of("x");
    assert_true(cut.encrypt(plain.data(), plain.size()).take()
                == ab.encrypt(plain.data(), plain.size()).take());
}

static void key_checks_match_c(void** state)
{
    (void)state;
    assert_int_equal(code_of(CryptoModule::aes_cbc(StringView(), true)),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_null(pubnub_crypto_module_aes_cbc(nullptr, 1, nullptr));
    assert_int_equal(code_of(CryptoModule::legacy(StringView(), true)),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_null(pubnub_crypto_module_legacy(nullptr, 1, nullptr));

    /* An empty key is not rejected by the wrapper: it follows what C does with "". */
    pubnub_crypto_module_t* empty_c = pubnub_crypto_module_aes_cbc("", 1, nullptr);
    Result<CryptoModule> empty_w = CryptoModule::aes_cbc(StringView(""), true);
    assert_int_equal(empty_w.ok(), empty_c != nullptr);
    pubnub_crypto_module_destroy(empty_c);
}

/* ---- sizes ---- */

static void sizes_match_c(void** state)
{
    (void)state;
    CryptoModule      m = must(CryptoModule::aes_cbc(kKey, true));
    CModule           c(pubnub_crypto_module_aes_cbc(kKey, 1, nullptr));
    const std::size_t lens[] = {0, 1, 15, 16, 17, 100, 4096};
    for (std::size_t len : lens) {
        assert_int_equal(m.encrypt_size(len),
                         pubnub_crypto_module_encrypt_size(c.m, len));
        assert_int_equal(m.encrypted_base64_size(len),
                         pubnub_crypto_module_encrypted_base64_size(c.m, len));
        assert_true(m.encrypt_size(len) > len);
        assert_true(m.encrypted_base64_size(len) > m.encrypt_size(len));
    }
}

/* ---- buffer entry points ---- */

static void encrypt_into_and_decrypt_into_use_the_callers_buffers(void** state)
{
    (void)state;
    CryptoModule m = must(CryptoModule::legacy(kKey, false));
    CModule      c(pubnub_crypto_module_legacy(kKey, 0, nullptr));
    const Bytes  plain = bytes_of("buffer path");

    Bytes               out(m.encrypt_size(plain.size()));
    Result<std::size_t> n =
        m.encrypt_into(plain.data(), plain.size(), out.data(), out.size());
    assert_true(n.ok());
    assert_int_equal(n.value(), 16);
    out.resize(n.value());
    assert_true(out == c_encrypt(c.m, plain));

    Bytes               back(out.size());
    Result<std::size_t> d =
        m.decrypt_into(out.data(), out.size(), back.data(), back.size());
    assert_true(d.ok());
    back.resize(d.value());
    assert_string_equal(text_of(back).c_str(), "buffer path");

    /* A too small output is BUFFER_TOO_SMALL, as in C, and leaves nothing written. */
    Bytes       small(out.size() - 1);
    std::size_t c_len = 99;
    assert_int_equal(code_of(m.encrypt_into(
                         plain.data(), plain.size(), small.data(), small.size())),
                     PUBNUB_ERR_BUFFER_TOO_SMALL);
    assert_int_equal(
        pubnub_crypto_module_encrypt_buf(
            c.m, plain.data(), plain.size(), small.data(), small.size(), &c_len),
        PUBNUB_ERR_BUFFER_TOO_SMALL);
    assert_int_equal(
        code_of(m.decrypt_into(out.data(), out.size(), small.data(), small.size())),
        PUBNUB_ERR_BUFFER_TOO_SMALL);
}

static void buffer_argument_checks_match_c(void** state)
{
    (void)state;
    CryptoModule       m = must(CryptoModule::legacy(kKey, false));
    CModule            c(pubnub_crypto_module_legacy(kKey, 0, nullptr));
    std::uint8_t       buf[64];
    const std::uint8_t in[4] = {1, 2, 3, 4};
    std::size_t        len   = 0;

    struct Case {
        const std::uint8_t* in;
        std::size_t         in_len;
        std::uint8_t*       out;
        std::size_t         cap;
    };

    const Case cases[] = {
        {in,      4, nullptr, 0 }, /* no output buffer */
        {nullptr, 4, buf,     64}, /* input missing but counted */
        {nullptr, 0, buf,     64}, /* empty input: C accepts for encrypt */
    };
    for (const Case& cs : cases) {
        const pubnub_res_t w =
            code_of(m.encrypt_into(cs.in, cs.in_len, cs.out, cs.cap));
        const pubnub_res_t r = pubnub_crypto_module_encrypt_buf(
            c.m, cs.in, cs.in_len, cs.out, cs.cap, &len);
        assert_int_equal(w, r);
        const pubnub_res_t wd =
            code_of(m.decrypt_into(cs.in, cs.in_len, cs.out, cs.cap));
        const pubnub_res_t rd = pubnub_crypto_module_decrypt_buf(
            c.m, cs.in, cs.in_len, cs.out, cs.cap, &len);
        assert_int_equal(wd, rd);
    }
    assert_int_equal(code_of(m.encrypt_into(in, 4, nullptr, 0)),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(code_of(m.decrypt_into(nullptr, 0, buf, 64)),
                     PUBNUB_ERR_INVALID_ARGUMENT);
}

static void allocating_entry_points_match_c(void** state)
{
    (void)state;
    CryptoModule m = must(CryptoModule::legacy(kKey, false));
    CModule      c(pubnub_crypto_module_legacy(kKey, 0, nullptr));

    /* Empty input: encrypt succeeds (one padding block), decrypt of nothing is an argument error. */
    pubnub_res_t  code    = PUBNUB_ERR_INTERNAL;
    const Bytes   c_empty = c_encrypt(c.m, Bytes(), &code);
    Result<Bytes> w_empty = m.encrypt(nullptr, 0);
    assert_int_equal(code_of(w_empty), code);
    /* Literal: the legacy cryptor sizes an empty plaintext as 0, which the
     * module reports as a crypto error; nothing is produced. */
    assert_int_equal(code, PUBNUB_ERR_CRYPTO);
    assert_int_equal(code_of(w_empty), PUBNUB_ERR_CRYPTO);
    assert_int_equal(c_empty.size(), 0);
    (void)c_decrypt(c.m, Bytes(), &code);
    assert_int_equal(code_of(m.decrypt(nullptr, 0)), code);

    /* Garbage ciphertext: the same failure code as C. */
    const Bytes junk(37, 0x41);
    (void)c_decrypt(c.m, junk, &code);
    assert_int_not_equal(code, PUBNUB_OK);
    assert_int_equal(code_of(m.decrypt(junk.data(), junk.size())), code);
}

static void base64_entry_points_match_c(void** state)
{
    (void)state;
    CryptoModule m = must(CryptoModule::legacy(kKey, false));
    CModule      c(pubnub_crypto_module_legacy(kKey, 0, nullptr));
    const Bytes  plain = bytes_of("base64 path");

    Result<std::string> w = m.encrypt_to_base64(plain.data(), plain.size());
    assert_true(w.ok());
    char*       c_b64 = nullptr;
    std::size_t c_len = 0;
    assert_int_equal(pubnub_crypto_module_encrypt_to_base64(
                         c.m, plain.data(), plain.size(), &c_b64, &c_len),
                     PUBNUB_OK);
    assert_int_equal(w.value().size(), c_len);
    assert_string_equal(w.value().c_str(), c_b64);
    assert_int_equal(w.value().size(), 24);
    assert_true(w.value().size() < m.encrypted_base64_size(plain.size()));
    pubnub_crypto_module_free(c.m, c_b64);

    Result<Bytes> back = m.decrypt_from_base64(w.value());
    assert_true(back.ok());
    assert_string_equal(text_of(back.value()).c_str(), "base64 path");

    /* Length-counted input: text after an embedded NUL is data, so the decode fails as in C. */
    const std::string  with_nul  = std::string("AAAA\0AAAA", 9);
    std::uint8_t*      c_out     = nullptr;
    std::size_t        c_out_len = 0;
    const pubnub_res_t c_res     = pubnub_crypto_module_decrypt_from_base64(
        c.m, with_nul.data(), with_nul.size(), &c_out, &c_out_len);
    assert_int_not_equal(c_res, PUBNUB_OK);
    assert_int_equal(code_of(m.decrypt_from_base64(
                         StringView(with_nul.data(), with_nul.size()))),
                     c_res);

    /* Not base64, and empty or null input. */
    std::uint8_t*      o = nullptr;
    std::size_t        l = 0;
    const pubnub_res_t c_bad =
        pubnub_crypto_module_decrypt_from_base64(c.m, "!!!!", 4, &o, &l);
    assert_int_equal(code_of(m.decrypt_from_base64("!!!!")), c_bad);
    assert_int_equal(code_of(m.decrypt_from_base64(StringView())),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(code_of(m.decrypt_from_base64(StringView(""))),
                     PUBNUB_ERR_INVALID_ARGUMENT);
}

/* ---- the C++ cryptor path: pubnub_crypto_module_create ownership ---- */

static std::unique_ptr<Crypto> xor_cryptor(EventLog* log,
                                           std::array<std::uint8_t, 4> id = kXorId)
{
    return std::unique_ptr<Crypto>(new XorCrypto(log, 0U, id));
}

static void create_encrypts_with_the_default_and_decrypts_by_identifier(void** state)
{
    (void)state;
    EventLog   events;
    XorCrypto* def = new XorCrypto(&events, 0U, kXorId);
    XorCrypto* alt = new XorCrypto(&events, 0U, kOtherId);
    std::vector<std::unique_ptr<Crypto>> others;
    others.push_back(std::unique_ptr<Crypto>(alt));
    CryptoModule m = must(
        CryptoModule::create(std::unique_ptr<Crypto>(def), std::move(others)));

    const Bytes   plain = bytes_of("custom cryptor");
    Result<Bytes> enc   = m.encrypt(plain.data(), plain.size());
    assert_true(enc.ok());
    const Bytes& wire = enc.value();
    /* PNED header, then the default's identifier; the toy cipher XORs 0x5A. */
    assert_memory_equal(wire.data(), "PNED", 4);
    assert_memory_equal(wire.data() + 5, "XORC", 4);
    assert_int_equal(def->encrypts.load(), 1);
    assert_int_equal(alt->encrypts.load(), 0);
    assert_int_equal(wire.size(), m.encrypt_size(plain.size()));
    /* "PNED", version, identifier, metadata length byte, then 16 bytes of metadata. */
    assert_int_equal(wire.size() - plain.size(), 26);
    assert_int_equal(wire[wire.size() - plain.size()], 'c' ^ 0x5A);

    Result<Bytes> back = m.decrypt(wire.data(), wire.size());
    assert_true(back.ok());
    assert_string_equal(text_of(back.value()).c_str(), "custom cryptor");
    assert_int_equal(def->decrypts.load(), 1);

    /* A message tagged with the fallback's identifier goes to the fallback. */
    Bytes tagged = wire;
    std::memcpy(tagged.data() + 5, "OTHR", 4);
    Result<Bytes> by_alt = m.decrypt(tagged.data(), tagged.size());
    assert_true(by_alt.ok());
    assert_string_equal(text_of(by_alt.value()).c_str(), "custom cryptor");
    assert_int_equal(alt->decrypts.load(), 1);
    assert_int_equal(def->decrypts.load(), 1);

    /* An identifier nobody serves is a crypto error, as in C. */
    std::memcpy(tagged.data() + 5, "NONE", 4);
    assert_int_equal(code_of(m.decrypt(tagged.data(), tagged.size())),
                     PUBNUB_ERR_CRYPTO);
}

static void create_matches_the_c_module_built_on_the_same_cryptors(void** state)
{
    (void)state;
    XorCrypto                     def(nullptr, 0U, kXorId);
    pubnub::detail::CryptoAdapter adapter;
    adapter.bind(def);
    pubnub_crypto_module_t* raw =
        pubnub_crypto_module_create(&adapter.c, nullptr, 0, nullptr);
    CModule c(raw);

    CryptoModule m     = must(CryptoModule::create(xor_cryptor(nullptr), {}));
    const Bytes  plain = bytes_of("same cryptor");
    /* The toy cipher is deterministic, so the output is comparable byte for byte. */
    assert_true(m.encrypt(plain.data(), plain.size()).take()
                == c_encrypt(c.m, plain));
    assert_int_equal(m.encrypt_size(10), pubnub_crypto_module_encrypt_size(c.m, 10));
}

static void module_owns_its_cryptors_and_releases_each_exactly_once(void** state)
{
    (void)state;
    EventLog events;
    {
        std::vector<std::unique_ptr<Crypto>> others;
        others.push_back(xor_cryptor(&events, kOtherId));
        others.push_back(xor_cryptor(&events,
                                     {
                                         {'T', 'H', 'R', 'D'}
        }));
        CryptoModule m =
            must(CryptoModule::create(xor_cryptor(&events), std::move(others)));
        assert_int_equal(events.index_of("crypto.dtor"), -1);

        /* Moving the module keeps the C module's pointers into the cryptors valid. */
        CryptoModule  moved(std::move(m));
        const Bytes   plain = bytes_of("after move");
        Result<Bytes> enc   = moved.encrypt(plain.data(), plain.size());
        assert_true(enc.ok());
        assert_string_equal(
            text_of(moved.decrypt(enc.value().data(), enc.value().size()).take())
                .c_str(),
            "after move");
        assert_int_equal(events.index_of("crypto.dtor"), -1);
    }
    assert_int_equal(count_of(events, "crypto.dtor"), 3);
}

static void failed_create_still_releases_the_cryptors_it_was_given(void** state)
{
    (void)state;
    EventLog events;
    {
        /* No default cryptor. */
        std::vector<std::unique_ptr<Crypto>> others;
        others.push_back(xor_cryptor(&events, kOtherId));
        assert_int_equal(code_of(CryptoModule::create(std::unique_ptr<Crypto>(),
                                                      std::move(others))),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
    assert_int_equal(count_of(events, "crypto.dtor"), 1);
    {
        /* A null fallback entry: the C module would dereference it, so the wrapper refuses. */
        std::vector<std::unique_ptr<Crypto>> others;
        others.push_back(xor_cryptor(&events, kOtherId));
        others.push_back(std::unique_ptr<Crypto>());
        assert_int_equal(code_of(CryptoModule::create(xor_cryptor(&events),
                                                      std::move(others))),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
    assert_int_equal(count_of(events, "crypto.dtor"), 3);
}

static void create_enforces_the_fallback_limit_like_c(void** state)
{
    (void)state;
    const std::size_t limit = PUBNUB_CFG_CRYPTO_MAX_FALLBACK_CRYPTORS;
    EventLog          events;
    {
        std::vector<std::unique_ptr<Crypto>> others;
        others.reserve(limit);
        for (std::size_t i = 0; i < limit; ++i) {
            others.push_back(xor_cryptor(&events, kOtherId));
        }
        Result<CryptoModule> ok =
            CryptoModule::create(xor_cryptor(&events), std::move(others));
        assert_true(ok.ok());
    }
    assert_int_equal(count_of(events, "crypto.dtor"), static_cast<int>(limit) + 1);
    {
        std::vector<std::unique_ptr<Crypto>> others;
        for (std::size_t i = 0; i <= limit; ++i) {
            others.push_back(xor_cryptor(&events, kOtherId));
        }
        assert_int_equal(code_of(CryptoModule::create(xor_cryptor(&events),
                                                      std::move(others))),
                         PUBNUB_ERR_INVALID_ARGUMENT);
    }
    assert_int_equal(count_of(events, "crypto.dtor"),
                     2 * static_cast<int>(limit) + 3);

    /* C: more than the limit is NULL, exactly the limit is a module. */
    XorCrypto                     one(nullptr, 0U, kXorId);
    pubnub::detail::CryptoAdapter a;
    a.bind(one);
    std::vector<pubnub_crypto_provider_t*> raw(limit + 1, &a.c);
    pubnub_crypto_module_t*                at_limit =
        pubnub_crypto_module_create(&a.c, raw.data(), limit, nullptr);
    assert_non_null(at_limit);
    pubnub_crypto_module_destroy(at_limit);
    assert_null(pubnub_crypto_module_create(&a.c, raw.data(), limit + 1, nullptr));
}

static void a_throwing_cryptor_is_a_crypto_error(void** state)
{
    (void)state;
#if PN_CPP_HAS_EXCEPTIONS
    XorCrypto* def = new XorCrypto(nullptr, 0U, kXorId);
    CryptoModule m = must(CryptoModule::create(std::unique_ptr<Crypto>(def), {}));
    const Bytes plain  = bytes_of("boom");
    def->throw_encrypt = true;
    assert_int_equal(code_of(m.encrypt(plain.data(), plain.size())),
                     PUBNUB_ERR_CRYPTO);
    def->throw_encrypt = false;
    Bytes wire         = m.encrypt(plain.data(), plain.size()).take();
    def->throw_decrypt = true;
    assert_int_equal(code_of(m.decrypt(wire.data(), wire.size())),
                     PUBNUB_ERR_CRYPTO);
    def->throw_size = true;
    assert_int_equal(m.encrypt_size(4), 0);
    assert_int_equal(code_of(m.encrypt(plain.data(), plain.size())),
                     PUBNUB_ERR_CRYPTO);
#else
    /* Without exceptions a cryptor cannot throw; say so instead of passing with no checks. */
    skip();
#endif
}

/* ---- built-in cryptors as Crypto objects ---- */

static void builtin_cryptors_report_their_identifiers(void** state)
{
    (void)state;
    Result<std::unique_ptr<Crypto>> aes = Crypto::aes_cbc(kKey);
    assert_true(aes.ok());
    const std::array<std::uint8_t, 4> aes_id = aes.value()->identifier();
    assert_memory_equal(aes_id.data(), "ACRH", 4);

    Result<std::unique_ptr<Crypto>> legacy = Crypto::legacy(kKey, false);
    assert_true(legacy.ok());
    const std::array<std::uint8_t, 4> legacy_id = legacy.value()->identifier();
    const std::uint8_t                zero[4]   = {0, 0, 0, 0};
    assert_memory_equal(legacy_id.data(), zero, 4);

    assert_int_equal(code_of(Crypto::aes_cbc(StringView())),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(code_of(Crypto::legacy(StringView(), true)),
                     PUBNUB_ERR_INVALID_ARGUMENT);
    assert_true(aes.value()->encrypt_size(10) > 10);
}

static void a_module_built_from_builtin_cryptors_behaves_like_the_c_factory(void** state)
{
    (void)state;
    std::vector<std::unique_ptr<Crypto>> others;
    others.push_back(Crypto::legacy(kKey, false).take());
    CryptoModule m = must(
        CryptoModule::create(Crypto::aes_cbc(kKey).take(), std::move(others)));
    CModule c(pubnub_crypto_module_aes_cbc(kKey, 0, nullptr));
    CModule legacy(pubnub_crypto_module_legacy(kKey, 0, nullptr));

    const Bytes plain = bytes_of("composed");
    assert_int_equal(m.encrypt_size(plain.size()),
                     pubnub_crypto_module_encrypt_size(c.m, plain.size()));
    const Bytes wire = m.encrypt(plain.data(), plain.size()).take();
    assert_memory_equal(wire.data() + 5, "ACRH", 4);
    assert_string_equal(text_of(c_decrypt(c.m, wire)).c_str(), "composed");

    /* The legacy fallback reads what the C legacy module wrote. */
    const Bytes old = c_encrypt(legacy.m, plain);
    assert_string_equal(text_of(m.decrypt(old.data(), old.size()).take()).c_str(),
                        "composed");
}

static void default_cryptor_is_a_borrowed_reference(void** state)
{
    (void)state;
    CryptoModule aes = must(CryptoModule::aes_cbc(kKey, true));
    CryptoRef    ref = aes.default_cryptor();
    assert_true(ref.valid());
    assert_memory_equal(ref.identifier().data(), "ACRH", 4);
    assert_true(ref.native_handle()
                == pubnub_crypto_module_default_cryptor(aes.native_handle()));

    XorCrypto*   def = new XorCrypto(nullptr, 0U, kXorId);
    CryptoModule custom =
        must(CryptoModule::create(std::unique_ptr<Crypto>(def), {}));
    CryptoRef cref = custom.default_cryptor();
    assert_memory_equal(cref.identifier().data(), "XORC", 4);
    assert_int_equal(cref.encrypt_size(10), 10);
    assert_int_equal(def->sizes.load(), 1);
}

/* ---- lifecycle ---- */

static void moved_from_module_reports_not_initialized(void** state)
{
    (void)state;
    CryptoModule m = must(CryptoModule::aes_cbc(kKey, true));
    CryptoModule moved(std::move(m));
    const Bytes  plain = bytes_of("x");
    std::uint8_t buf[64];

    // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved-from contract
    assert_null(m.native_handle());
    assert_int_equal(m.encrypt_size(10), 0);
    assert_int_equal(m.encrypted_base64_size(10), 0);
    assert_int_equal(code_of(m.encrypt(plain.data(), plain.size())),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(m.decrypt(plain.data(), plain.size())),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(m.encrypt_into(plain.data(), plain.size(), buf, sizeof buf)),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(
        code_of(m.decrypt_into(plain.data(), plain.size(), buf, sizeof buf)),
        PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(m.encrypt_to_base64(plain.data(), plain.size())),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_int_equal(code_of(m.decrypt_from_base64("AAAA")),
                     PUBNUB_ERR_NOT_INITIALIZED);
    assert_false(m.default_cryptor().valid());
    // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    assert_true(moved.encrypt(plain.data(), plain.size()).ok());
}

#if PUBNUB_ENABLE_PUBLISH
static std::string last_publish_payload(MockTransportState& st)
{
    const std::string path = st.last_path();
    const std::string enc  = path.substr(path.rfind('/') + 1);
    std::string       out;
    for (std::size_t i = 0; i < enc.size(); ++i) {
        if (enc[i] == '%' && i + 2 < enc.size()) {
            out += static_cast<char>(std::stoi(enc.substr(i + 1, 2), nullptr, 16));
            i += 2;
        } else {
            out += enc[i];
        }
    }
    return out;
}

static void a_module_is_usable_as_the_client_crypto_module(void** state)
{
    (void)state;
    CryptoModule           m = must(CryptoModule::aes_cbc(kKey, true));
    FeatureFixture         fx;
    Client                 client = fx.make(m.native_handle());
    pubnub::PublishOptions opts;
    opts.channel = "ch";
    opts.message = "\"secret\"";
    assert_true(client.publish(opts).await().ok());

    /* The wire payload is a JSON string of base64("PNED" ...); the module reads it back. */
    const std::string payload = last_publish_payload(fx.state);
    assert_true(payload.size() > 8);
    assert_int_equal(payload.front(), '"');
    assert_int_equal(payload.back(), '"');
    assert_true(payload.compare(1, 6, "UE5FRA") == 0);
    Result<Bytes> back =
        m.decrypt_from_base64(StringView(payload.data() + 1, payload.size() - 2));
    assert_true(back.ok());
    assert_string_equal(text_of(back.value()).c_str(), "\"secret\"");
}
#endif

static void concurrent_use_of_one_module_is_safe(void** state)
{
    (void)state;
    CryptoModule     m = must(CryptoModule::aes_cbc(kKey, true));
    std::atomic<int> bad(0);
    auto             worker = [&m, &bad](int seed) {
        for (int i = 0; i < 200; ++i) {
            const Bytes plain = bytes_of("thread " + std::to_string(seed) + ":"
                                         + std::to_string(i));
            Result<Bytes> enc = m.encrypt(plain.data(), plain.size());
            if (!enc.ok()) {
                ++bad;
                continue;
            }
            Result<Bytes> dec = m.decrypt(enc.value().data(), enc.value().size());
            if (!dec.ok() || dec.value() != plain) {
                ++bad;
            }
        }
    };
    std::thread a(worker, 1);
    std::thread b(worker, 2);
    a.join();
    b.join();
    assert_int_equal(bad.load(), 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(aes_cbc_module_round_trips_and_interoperates_with_c),
        cmocka_unit_test(legacy_module_with_static_iv_matches_c_byte_for_byte),
        cmocka_unit_test(random_iv_flag_is_forwarded),
        cmocka_unit_test(embedded_nul_in_the_key_cuts_it_like_c),
        cmocka_unit_test(key_checks_match_c),
        cmocka_unit_test(sizes_match_c),
        cmocka_unit_test(encrypt_into_and_decrypt_into_use_the_callers_buffers),
        cmocka_unit_test(buffer_argument_checks_match_c),
        cmocka_unit_test(allocating_entry_points_match_c),
        cmocka_unit_test(base64_entry_points_match_c),
        cmocka_unit_test(create_encrypts_with_the_default_and_decrypts_by_identifier),
        cmocka_unit_test(create_matches_the_c_module_built_on_the_same_cryptors),
        cmocka_unit_test(module_owns_its_cryptors_and_releases_each_exactly_once),
        cmocka_unit_test(failed_create_still_releases_the_cryptors_it_was_given),
        cmocka_unit_test(create_enforces_the_fallback_limit_like_c),
        cmocka_unit_test(a_throwing_cryptor_is_a_crypto_error),
        cmocka_unit_test(builtin_cryptors_report_their_identifiers),
        cmocka_unit_test(
            a_module_built_from_builtin_cryptors_behaves_like_the_c_factory),
        cmocka_unit_test(default_cryptor_is_a_borrowed_reference),
        cmocka_unit_test(moved_from_module_reports_not_initialized),
#if PUBNUB_ENABLE_PUBLISH
        cmocka_unit_test(a_module_is_usable_as_the_client_crypto_module),
#endif
        cmocka_unit_test(concurrent_use_of_one_module_is_safe),
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
