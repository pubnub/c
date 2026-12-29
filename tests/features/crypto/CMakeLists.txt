# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.

pubnub_add_unit_test(test_feature_crypto_module_units SOURCES test_crypto_module.c LIBS pubnub)
target_include_directories(test_feature_crypto_module_units PRIVATE "${CMAKE_SOURCE_DIR}/src")

pubnub_add_unit_test(test_feature_crypto_header_units SOURCES test_crypto_header.c LIBS pubnub)
target_include_directories(test_feature_crypto_header_units PRIVATE "${CMAKE_SOURCE_DIR}/src")

# Compiles crypto_api.c directly with the built-in GCM cryptor excluded, so the
# pubnub library must not be linked (it already contains crypto_api.c).
pubnub_add_unit_test(
    test_crypto_module_nobuiltin
    SOURCES
        test_crypto_module_nobuiltin.c
        stub_provider_nobuiltin.c
        "${CMAKE_SOURCE_DIR}/src/features/crypto/crypto_api.c"
        "${CMAKE_SOURCE_DIR}/src/core/pn_crypto_module.c"
        "${CMAKE_SOURCE_DIR}/src/features/crypto/crypto_header.c"
        "${CMAKE_SOURCE_DIR}/src/core/protocol_common/pn_base64.c"
)
target_compile_definitions(
    test_crypto_module_nobuiltin
    PRIVATE PN_USE_BUILTIN_CRYPTO=0 PUBNUB_ENABLE_CRYPTO=1
)
target_include_directories(test_crypto_module_nobuiltin PRIVATE "${CMAKE_SOURCE_DIR}/src")
