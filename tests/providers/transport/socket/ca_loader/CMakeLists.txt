# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.

# Builds one generated-CA-loader test. The caller sets PN_CA_LOADER_CASE,
# PN_CA_LOADER_EXPECT_OK and PUBNUB_TLS_CA_CERT_FILE (normal variables,
# visible only in this directory scope) before add_subdirectory().
include("${CMAKE_SOURCE_DIR}/src/providers/transport/socket/tls/certs/sources.cmake")

set(_pn_test_name "test_tls_ca_loader_${PN_CA_LOADER_CASE}")
pubnub_add_unit_test(
    ${_pn_test_name}
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/test_tls_ca_loader.c" "${PN_TLS_CERT_LOADER_SOURCE}"
    LIBS MbedTLS::mbedx509 MbedTLS::mbedcrypto
)
target_include_directories(
    ${_pn_test_name}
    PRIVATE "${CMAKE_SOURCE_DIR}/src/providers/transport/socket"
)
target_compile_definitions(
    ${_pn_test_name}
    PRIVATE PN_TEST_EXPECT_LOADER_OK=${PN_CA_LOADER_EXPECT_OK}
)
