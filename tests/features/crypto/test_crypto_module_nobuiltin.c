/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * Crypto module built with PN_USE_BUILTIN_CRYPTO=0 and a stub provider
 * that does not define pn_cryptor_aes_gcm_create.
 *
 * R2: this binary linking at all.
 * R3: nobuiltin_module_* cases.
 * R4: nobuiltin_gcm_* cases.
 */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* cmocka must come after the std headers. */
#include <cmocka.h>

#include "pubnub/error.h"
#include "pubnub/features/crypto.h"
#include "pubnub/providers/allocator.h"
#include "pubnub/providers/crypto.h"

#include "core/pn_crypto_module.h"

static void* stub_alloc(pubnub_allocator_provider_t* self, size_t size, size_t align)
{
    (void)self;
    (void)align;
    return malloc(size);
}

static void stub_free(pubnub_allocator_provider_t* self, void* ptr)
{
    (void)self;
    free(ptr);
}

static pubnub_allocator_provider_t s_alloc = {
    .alloc       = stub_alloc,
    .realloc     = NULL,
    .free        = stub_free,
    .buf_acquire = NULL,
    .buf_release = NULL,
    .buf_grow    = NULL,
};

static const char* const TEST_KEY = "enigma";

static const uint8_t TEST_PLAINTEXT[] = "Hello, PubNub crypto module!";
#define TEST_PLAINTEXT_LEN (sizeof(TEST_PLAINTEXT) - 1)

/* PNED, version 1, identifier ACGM, 12-byte metadata length byte, then a
 * 12-byte nonce and a 16-byte body: the layout of the GCM vectors in
 * test_crypto_module.c. */
static const uint8_t GCM_MESSAGE[] = {
    'P',  'N',  'E',  'D',  0x01, 'A',  'C',  'G',  'M',  0x0C,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
    0x0B, 0x0C, 0xD1, 0x38, 0xFB, 0xFC, 0x4B, 0xD0, 0xC3, 0x37,
    0xE2, 0x9D, 0x9F, 0x2C, 0x98, 0xA5, 0xDD, 0x07,
};

static void nobuiltin_module_has_one_fallback(void** state)
{
    (void)state;

    pubnub_crypto_module_t* module =
        pubnub_crypto_module_aes_cbc(TEST_KEY, 1, &s_alloc);
    assert_non_null(module);
    assert_non_null(module->default_cryptor);
    assert_int_equal(module->others_count, 1);
    assert_non_null(module->others[0]);

    /* The single fallback is the legacy cryptor. */
    assert_int_equal(module->others[0]->identifier[0], 0);
    assert_int_equal(module->others[0]->identifier[1], 0);
    assert_int_equal(module->others[0]->identifier[2], 0);
    assert_int_equal(module->others[0]->identifier[3], 0);

    pubnub_crypto_module_destroy(module);
}

static void nobuiltin_legacy_module_has_one_fallback(void** state)
{
    (void)state;

    pubnub_crypto_module_t* module =
        pubnub_crypto_module_legacy(TEST_KEY, 1, &s_alloc);
    assert_non_null(module);
    assert_int_equal(module->others_count, 1);
    assert_non_null(module->others[0]);

    /* The single fallback is the ACRH cryptor. */
    assert_memory_equal(module->others[0]->identifier, "ACRH", 4);

    pubnub_crypto_module_destroy(module);
}

static void nobuiltin_encrypt_uses_default_cryptor(void** state)
{
    (void)state;

    pubnub_crypto_module_t* module =
        pubnub_crypto_module_aes_cbc(TEST_KEY, 1, &s_alloc);
    assert_non_null(module);

    size_t enc_size = pubnub_crypto_module_encrypt_size(module, TEST_PLAINTEXT_LEN);
    assert_true(enc_size > 0);

    uint8_t* enc_buf = (uint8_t*)malloc(enc_size);
    assert_non_null(enc_buf);

    size_t       enc_len = 0;
    pubnub_res_t res     = pubnub_crypto_module_encrypt_buf(
        module, TEST_PLAINTEXT, TEST_PLAINTEXT_LEN, enc_buf, enc_size, &enc_len);
    assert_int_equal(res, PUBNUB_OK);
    assert_true(enc_len > 9);

    /* PNED sentinel, version 1, then the default cryptor identifier. */
    assert_memory_equal(enc_buf, "PNED", 4);
    assert_int_equal(enc_buf[4], 0x01);
    assert_memory_equal(enc_buf + 5, module->default_cryptor->identifier, 4);
    assert_memory_equal(enc_buf + 5, "ACRH", 4);

    free(enc_buf);
    pubnub_crypto_module_destroy(module);
}

static void nobuiltin_default_roundtrip(void** state)
{
    (void)state;

    pubnub_crypto_module_t* module =
        pubnub_crypto_module_aes_cbc(TEST_KEY, 1, &s_alloc);
    assert_non_null(module);

    size_t enc_size = pubnub_crypto_module_encrypt_size(module, TEST_PLAINTEXT_LEN);
    uint8_t* enc_buf = (uint8_t*)malloc(enc_size);
    assert_non_null(enc_buf);

    size_t       enc_len = 0;
    pubnub_res_t res     = pubnub_crypto_module_encrypt_buf(
        module, TEST_PLAINTEXT, TEST_PLAINTEXT_LEN, enc_buf, enc_size, &enc_len);
    assert_int_equal(res, PUBNUB_OK);

    uint8_t dec_buf[256];
    size_t  dec_len = 0;
    res             = pubnub_crypto_module_decrypt_buf(
        module, enc_buf, enc_len, dec_buf, sizeof(dec_buf), &dec_len);
    assert_int_equal(res, PUBNUB_OK);
    assert_int_equal(dec_len, TEST_PLAINTEXT_LEN);
    assert_memory_equal(dec_buf, TEST_PLAINTEXT, TEST_PLAINTEXT_LEN);

    free(enc_buf);
    pubnub_crypto_module_destroy(module);
}

static void nobuiltin_decrypts_legacy_payload(void** state)
{
    (void)state;

    /* Produce a header-less legacy payload with a legacy-default module. */
    pubnub_crypto_module_t* legacy_module =
        pubnub_crypto_module_legacy(TEST_KEY, 1, &s_alloc);
    assert_non_null(legacy_module);

    size_t enc_size =
        pubnub_crypto_module_encrypt_size(legacy_module, TEST_PLAINTEXT_LEN);
    uint8_t* enc_buf = (uint8_t*)malloc(enc_size);
    assert_non_null(enc_buf);

    size_t       enc_len = 0;
    pubnub_res_t res     = pubnub_crypto_module_encrypt_buf(
        legacy_module, TEST_PLAINTEXT, TEST_PLAINTEXT_LEN, enc_buf, enc_size, &enc_len);
    assert_int_equal(res, PUBNUB_OK);
    assert_true(0 != memcmp(enc_buf, "PNED", 4));
    pubnub_crypto_module_destroy(legacy_module);

    /* Decrypt it through the module whose default is the ACRH cryptor. */
    pubnub_crypto_module_t* module =
        pubnub_crypto_module_aes_cbc(TEST_KEY, 1, &s_alloc);
    assert_non_null(module);

    uint8_t dec_buf[256];
    size_t  dec_len = 0;
    res             = pubnub_crypto_module_decrypt_buf(
        module, enc_buf, enc_len, dec_buf, sizeof(dec_buf), &dec_len);
    assert_int_equal(res, PUBNUB_OK);
    assert_int_equal(dec_len, TEST_PLAINTEXT_LEN);
    assert_memory_equal(dec_buf, TEST_PLAINTEXT, TEST_PLAINTEXT_LEN);

    free(enc_buf);
    pubnub_crypto_module_destroy(module);
}

static void nobuiltin_gcm_message_returns_crypto_error(void** state)
{
    (void)state;

    pubnub_crypto_module_t* module =
        pubnub_crypto_module_aes_cbc(TEST_KEY, 1, &s_alloc);
    assert_non_null(module);

    uint8_t      dec_buf[256];
    size_t       dec_len = 99;
    pubnub_res_t res     = pubnub_crypto_module_decrypt_buf(
        module, GCM_MESSAGE, sizeof(GCM_MESSAGE), dec_buf, sizeof(dec_buf), &dec_len);
    assert_int_equal(res, PUBNUB_ERR_CRYPTO);
    assert_int_equal(dec_len, 0);

    pubnub_crypto_module_destroy(module);
}

static void nobuiltin_gcm_message_returns_crypto_error_legacy_default(void** state)
{
    (void)state;

    pubnub_crypto_module_t* module =
        pubnub_crypto_module_legacy(TEST_KEY, 1, &s_alloc);
    assert_non_null(module);

    uint8_t      dec_buf[256];
    size_t       dec_len = 99;
    pubnub_res_t res     = pubnub_crypto_module_decrypt_buf(
        module, GCM_MESSAGE, sizeof(GCM_MESSAGE), dec_buf, sizeof(dec_buf), &dec_len);
    assert_int_equal(res, PUBNUB_ERR_CRYPTO);
    assert_int_equal(dec_len, 0);

    pubnub_crypto_module_destroy(module);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(nobuiltin_module_has_one_fallback),
        cmocka_unit_test(nobuiltin_legacy_module_has_one_fallback),
        cmocka_unit_test(nobuiltin_encrypt_uses_default_cryptor),
        cmocka_unit_test(nobuiltin_default_roundtrip),
        cmocka_unit_test(nobuiltin_decrypts_legacy_payload),
        cmocka_unit_test(nobuiltin_gcm_message_returns_crypto_error),
        cmocka_unit_test(nobuiltin_gcm_message_returns_crypto_error_legacy_default),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
