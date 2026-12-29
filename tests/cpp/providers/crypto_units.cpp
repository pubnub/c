/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Crypto provider adapter: an encrypted publish runs through the C++ cryptor,
 * its wire payload carries the cryptor identifier, and a subscribed message is
 * decrypted by the same cryptor. Built in every configuration: without
 * PUBNUB_ENABLE_CRYPTO it checks that a C++ cryptor is refused.
 */

/* cmocka defines fail() as a macro: it must come after every standard header. */
#include <pubnub/cpp/pubnub.hpp>

#include <array>
#include <csetjmp>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <cmocka.h>

#include "provider_fixture.hpp"
#if PUBNUB_ENABLE_SUBSCRIBE
#include "cpp/subscribe/subscribe_fixture.hpp"
#endif

using pubnub::Client;
using pubnub::Result;

#if PUBNUB_ENABLE_CRYPTO

static const std::array<std::uint8_t, 4> kXorId = {
    {'X', 'O', 'R', 'C'}
};

static Client make_client(XorCrypto* crypto, MockTransport* transport)
{
    pubnub::Config cfg = mock_config(transport);
    cfg.crypto(std::unique_ptr<pubnub::Crypto>(crypto));
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    return created.take();
}

static std::string percent_decode(const std::string& in)
{
    std::string out;
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%' && i + 2 < in.size()) {
            out += static_cast<char>(std::stoi(in.substr(i + 1, 2), nullptr, 16));
            i += 2;
        } else {
            out += in[i];
        }
    }
    return out;
}

static std::vector<std::uint8_t> base64_decode(const std::string& in)
{
    static const std::string alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::vector<std::uint8_t> out;
    unsigned                  acc  = 0;
    int                       bits = 0;
    for (char ch : in) {
        const std::size_t v = alphabet.find(ch);
        if (v == std::string::npos) {
            continue; /* '=' padding */
        }
        acc = (acc << 6U) | static_cast<unsigned>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>(
                (acc >> static_cast<unsigned>(bits)) & 0xFFU));
        }
    }
    return out;
}

/** The published JSON payload: last path segment of the publish request, percent-decoded. */
static std::string published_payload(MockTransportState& st)
{
    const std::string path = st.last_path();
    return percent_decode(path.substr(path.rfind('/') + 1));
}

/* The SDK encrypts the payload with the C++ cryptor; init/deinit bracket the context. */
static void crypto_serves_an_encrypted_publish(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    EventLog   events;
    XorCrypto* crypto =
        new XorCrypto(&events, pubnub::Crypto::cap_lifecycle, kXorId);
    {
        Client client = make_client(crypto, &transport);
        assert_int_equal(crypto->inits.load(), 1);
        const pubnub::detail::ProviderBlock* block =
            client.provider_block_for_testing();
        assert_true(vtable_is_first(block->crypto));
        assert_memory_equal(block->crypto.c.identifier, kXorId.data(), 4);
        assert_null(block->crypto.c.hmac_sha256);
        assert_non_null(block->crypto.c.init);
        Result<pubnub::PublishResult> sent = publish_and_wait(client, "\"secret\"");
        assert_true(sent.ok());
        assert_int_equal(crypto->sizes.load() > 0, 1);
        assert_int_equal(crypto->encrypts.load(), 1);
        assert_string_equal(crypto->last_plaintext().c_str(), "\"secret\"");

        /* Wire payload: a JSON string of base64("PNED" version identifier ...). */
        const std::string payload = published_payload(st);
        assert_true(payload.size() > 2);
        assert_int_equal(payload.front(), '"');
        assert_int_equal(payload.back(), '"');
        const std::vector<std::uint8_t> wire =
            base64_decode(payload.substr(1, payload.size() - 2));
        assert_true(wire.size() >= 9);
        assert_memory_equal(wire.data(), "PNED", 4);
        assert_memory_equal(wire.data() + 5, kXorId.data(), 4);
    }
    const int deinit = events.index_of("crypto.deinit");
    assert_true(deinit >= 0);
    assert_true(events.index_of("crypto.dtor") > deinit);
}

#if PUBNUB_ENABLE_SUBSCRIBE && PUBNUB_ENABLE_PUBLISH
/* A received message is decrypted by the C++ cryptor that encrypted it. */
static void crypto_decrypts_a_subscribed_message(void** state)
{
    (void)state;
    /* Produce the wire payload with one client... */
    MockTransportState pub_state;
    MockTransport      pub_transport;
    mock_transport_init(&pub_transport, &pub_state);
    std::string payload;
    {
        Client publisher = make_client(
            new XorCrypto(nullptr, pubnub::Crypto::cap_lifecycle, kXorId),
            &pub_transport);
        assert_true(publish_and_wait(publisher, "\"secret\"").ok());
        payload = published_payload(pub_state);
    }

    /* ...and receive it on another, whose cryptor decrypts it. */
    SubFixture fx;
    XorCrypto* crypto =
        new XorCrypto(nullptr, pubnub::Crypto::cap_lifecycle, kXorId);
    pubnub::Config cfg = mock_config(&fx.transport);
    cfg.crypto(std::unique_ptr<pubnub::Crypto>(crypto));
    Result<Client> created = Client::create(std::move(cfg));
    assert_true(created.ok());
    Client           client = created.take();
    Recorder         rec;
    pubnub::Listener listener =
        client.add_listener(recording_callbacks(rec)).take();
    pubnub::Entity       chat = client.channel("ch").take();
    pubnub::Subscription sub  = pubnub::Subscription::create(chat).take();
    assert_true(sub.subscribe().ok());
    assert_true(rec.wait_status(PUBNUB_SUBSCRIBE_STATUS_CONNECTED));
    fx.push({sub_message("ch", payload)});
    assert_true(rec.wait_messages(1));
    assert_true(crypto->decrypts.load() >= 1);
    {
        std::lock_guard<std::mutex> lock(rec.mu);
        assert_string_equal(rec.messages[0].c_str(), "ch:\"secret\"");
    }
}
#endif

static void crypto_slots_follow_capabilities(void** state)
{
    (void)state;
    XorCrypto                     plain(nullptr, 0U);
    pubnub::detail::CryptoAdapter a;
    a.bind(plain);
    assert_true(vtable_is_first(a));
    const std::uint8_t legacy[4] = {0, 0, 0, 0};
    assert_memory_equal(a.c.identifier, legacy, 4);
    assert_non_null(a.c.encrypt_size);
    assert_non_null(a.c.encrypt);
    assert_non_null(a.c.decrypt);
    assert_null(a.c.hmac_sha256);
    assert_null(a.c.init);
    assert_null(a.c.deinit);

    XorCrypto full(
        nullptr, pubnub::Crypto::cap_lifecycle | pubnub::Crypto::cap_hmac_sha256);
    pubnub::detail::CryptoAdapter b;
    b.bind(full);
    assert_non_null(b.c.hmac_sha256);
    assert_non_null(b.c.init);
    assert_non_null(b.c.deinit);
    std::uint8_t out[32];
    std::size_t  out_len = sizeof out;
    /* XorCrypto keeps the base hmac_sha256: NOT_SUPPORTED reaches C unchanged. */
    assert_int_equal(b.c.hmac_sha256(&b.c, out, 1, out, 1, out, &out_len),
                     PUBNUB_ERR_NOT_SUPPORTED);

    /* Round trip through the C vtable. */
    const char*             plaintext = "abc";
    std::uint8_t            cipher[3];
    pubnub_encrypted_data_t enc = {cipher, sizeof cipher, nullptr, 0};
    assert_int_equal(
        b.c.encrypt(&b.c, reinterpret_cast<const std::uint8_t*>(plaintext), 3, &enc),
        PUBNUB_OK);
    std::uint8_t back[3];
    std::size_t  back_len = sizeof back;
    assert_int_equal(b.c.decrypt(&b.c, &enc, back, &back_len), PUBNUB_OK);
    assert_memory_equal(back, plaintext, 3);
    assert_int_equal(full.encrypts.load(), 1);
    assert_int_equal(full.decrypts.load(), 1);
}

#if PN_CPP_HAS_EXCEPTIONS
/* Each entry's throw is contained on its own: no flag stands in for another. */
static void crypto_throws_map_to_the_c_convention(void** state)
{
    (void)state;
    XorCrypto                     crypto;
    pubnub::detail::CryptoAdapter a;
    a.bind(crypto);
    std::uint8_t            buf[4] = {1, 2, 3, 4};
    pubnub_encrypted_data_t enc    = {buf, sizeof buf, nullptr, 0};
    std::size_t             len    = sizeof buf;

    crypto.throw_size = true;
    assert_int_equal(a.c.encrypt_size(&a.c, 4), 0);
    assert_int_equal(a.c.encrypt(&a.c, buf, 4, &enc), PUBNUB_OK);
    crypto.throw_size    = false;
    crypto.throw_encrypt = true;
    assert_int_equal(a.c.encrypt_size(&a.c, 4), 4);
    assert_int_equal(a.c.encrypt(&a.c, buf, 4, &enc), PUBNUB_ERR_CRYPTO);
    assert_int_equal(a.c.decrypt(&a.c, &enc, buf, &len), PUBNUB_OK);
    crypto.throw_encrypt = false;
    crypto.throw_decrypt = true;
    len                  = sizeof buf;
    assert_int_equal(a.c.decrypt(&a.c, &enc, buf, &len), PUBNUB_ERR_CRYPTO);
    assert_int_equal(a.c.encrypt(&a.c, buf, 4, &enc), PUBNUB_OK);

    /* End to end: a throwing encrypt fails the publish (after encrypt_size
     * succeeded) instead of unwinding through the SDK, and nothing is sent. */
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    XorCrypto* throwing                  = new XorCrypto();
    throwing->throw_encrypt              = true;
    Client                        client = make_client(throwing, &transport);
    Result<pubnub::PublishResult> sent = publish_and_wait(client, "\"secret\"");
    assert_false(sent.ok());
    assert_true(throwing->sizes.load() >= 1);
    assert_int_equal(throwing->encrypts.load(), 1);
    assert_int_equal(st.sends.load(), 0);
}
#endif

/* The C++ cryptor and a raw crypto module are the same family: both at once is rejected. */
static void crypto_conflicts_with_raw_module(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    EventLog                events;
    pubnub_crypto_module_t* module =
        pubnub_crypto_module_aes_cbc("key", 1, nullptr);
    assert_non_null(module);
    pubnub::Config cfg = mock_config(&transport);
    cfg.crypto_module  = module;
    cfg.crypto(std::unique_ptr<pubnub::Crypto>(new XorCrypto(&events)));
    Result<Client> created = Client::create(std::move(cfg));
    assert_false(created.ok());
    assert_int_equal(created.error().code(), PUBNUB_ERR_INVALID_ARGUMENT);
    assert_int_equal(events.index_of("crypto.init"), -1);
    assert_true(events.index_of("crypto.dtor") >= 0);
    pubnub_crypto_module_destroy(module);
}

#else  /* !PUBNUB_ENABLE_CRYPTO */

/* Without the crypto module there is no C slot for a cryptor: creation refuses it. */
static void crypto_refused_without_crypto_module(void** state)
{
    (void)state;
    MockTransportState st;
    MockTransport      transport;
    mock_transport_init(&transport, &st);
    EventLog       events;
    pubnub::Config cfg = mock_config(&transport);
    cfg.crypto(std::unique_ptr<pubnub::Crypto>(new XorCrypto(&events)));
    Result<Client> created = Client::create(std::move(cfg));
    assert_false(created.ok());
    assert_int_equal(created.error().code(), PUBNUB_ERR_NOT_SUPPORTED);
    assert_int_equal(events.index_of("crypto.init"), -1);
    assert_true(events.index_of("crypto.dtor") >= 0);
}

#endif /* PUBNUB_ENABLE_CRYPTO */

int main(void)
{
    const struct CMUnitTest tests[] = {
#if PUBNUB_ENABLE_CRYPTO
        cmocka_unit_test(crypto_serves_an_encrypted_publish),
#if PUBNUB_ENABLE_SUBSCRIBE && PUBNUB_ENABLE_PUBLISH
        cmocka_unit_test(crypto_decrypts_a_subscribed_message),
#endif
        cmocka_unit_test(crypto_slots_follow_capabilities),
#if PN_CPP_HAS_EXCEPTIONS
        cmocka_unit_test(crypto_throws_map_to_the_c_convention),
#endif
        cmocka_unit_test(crypto_conflicts_with_raw_module),
#else
        cmocka_unit_test(crypto_refused_without_crypto_module),
#endif
    };
    return cmocka_run_group_tests(tests, nullptr, nullptr);
}
