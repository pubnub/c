# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.
#
# Select the TLS CA certificate loader source.
#
# When PUBNUB_TLS_CA_CERT_FILE is set, generates a C source file at configure
# time that embeds the specified PEM file as a static const array. This
# replaces the platform-specific cert file, allowing callers to provide
# exactly the root CAs their endpoints use (reduces binary size).
#
# When not set, one of the platform-specific files is selected:
#   certs_linux.c, certs_macos.c, certs_windows.c, certs_esp.c, certs_none.c
#
# Zephyr has no platform file. It is detected first, before any ESP-IDF test:
#   1. PUBNUB_PROVIDER_PLATFORM=zephyr (forced by cmake/zephyr) is always Zephyr,
#      even when IDF_PATH is set in the environment.
#   2. Otherwise Zephyr is assumed when BOARD or ZEPHYR_TOOLCHAIN_VARIANT is
#      defined, or CMAKE_SYSTEM_NAME is Zephyr, unless ESP-IDF (IDF_PATH set or
#      PUBNUB_PLATFORM=esp-idf) or FreeRTOS is detected. A bare BOARD with
#      IDF_PATH set (no PUBNUB_PROVIDER_PLATFORM=zephyr) is therefore ESP-IDF.
#      This heuristic also requires the TLS backend to be unset or mbedtls, as
#      the generated loader needs <mbedtls/x509_crt.h>.
# When PUBNUB_TLS_CA_CERT_FILE is empty on Zephyr (and not Windows), it defaults
# to the bundled pubnub_roots.pem (a normal variable, not cached, so the default
# does not persist across reconfigures) and goes through the generated loader
# like any user-supplied file.
#
# A relative PUBNUB_TLS_CA_CERT_FILE is resolved against CMAKE_SOURCE_DIR.
#
# Only one source file is compiled per build.

set(_pn_certs_none OFF)
set(_pn_ca_file "${PUBNUB_TLS_CA_CERT_FILE}")
set(_pn_is_zephyr OFF)
if(PUBNUB_PROVIDER_PLATFORM STREQUAL "zephyr")
    set(_pn_is_zephyr ON)
elseif(
    NOT PUBNUB_PLATFORM STREQUAL "esp-idf"
    AND NOT DEFINED ENV{IDF_PATH}
    AND NOT PUBNUB_PLATFORM STREQUAL "freertos"
    AND NOT CMAKE_SYSTEM_NAME STREQUAL "FreeRTOS"
    AND (NOT PUBNUB_SOCKET_TLS_BACKEND OR PUBNUB_SOCKET_TLS_BACKEND STREQUAL "mbedtls")
    AND (DEFINED BOARD OR DEFINED ZEPHYR_TOOLCHAIN_VARIANT OR CMAKE_SYSTEM_NAME STREQUAL "Zephyr")
)
    set(_pn_is_zephyr ON)
endif()
if(NOT _pn_ca_file AND _pn_is_zephyr AND NOT WIN32)
    set(_pn_ca_file "${CMAKE_CURRENT_LIST_DIR}/pubnub_roots.pem")
endif()

if(_pn_ca_file)
    get_filename_component(_pn_ca_file "${_pn_ca_file}" ABSOLUTE BASE_DIR "${CMAKE_SOURCE_DIR}")
    if(NOT EXISTS "${_pn_ca_file}")
        message(
            FATAL_ERROR
            "[PubNub] PUBNUB_TLS_CA_CERT_FILE='${PUBNUB_TLS_CA_CERT_FILE}' (resolved to '${_pn_ca_file}') does not exist."
        )
    endif()

    # Cheap sanity check (no certificate parsing in CMake): the file must be PEM.
    file(READ "${_pn_ca_file}" _pn_cert_text)
    string(FIND "${_pn_cert_text}" "-----BEGIN CERTIFICATE-----" _pn_cert_marker)
    if(_pn_cert_marker EQUAL -1)
        message(
            FATAL_ERROR
            "[PubNub] '${_pn_ca_file}' (PUBNUB_TLS_CA_CERT_FILE='${PUBNUB_TLS_CA_CERT_FILE}') "
            "contains no '-----BEGIN CERTIFICATE-----' marker. Only PEM is supported (DER is not). "
            "A stale cache entry may point at a moved SDK or a wrong file; "
            "check or clear PUBNUB_TLS_CA_CERT_FILE."
        )
    endif()
    unset(_pn_cert_text)
    file(SIZE "${_pn_ca_file}" _pn_cert_size)
    if(_pn_cert_size GREATER 65536)
        message(
            WARNING
            "[PubNub] CA bundle '${_pn_ca_file}' is ${_pn_cert_size} bytes; it is embedded in "
            "flash and parsed into heap at run time. Trim it to the roots your endpoints need."
        )
    endif()

    # Re-run CMake configure when the cert file is modified.
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_pn_ca_file}")

    # Embed the file as a byte array: a single string literal over 4095 characters
    # is rejected by -Wpedantic -Werror (-Woverlength-strings) builds. A trailing
    # newline and NUL are appended, as mbedtls_x509_crt_parse() requires a
    # NUL-terminated PEM buffer whose length includes the terminator.
    file(READ "${_pn_ca_file}" _pn_cert_hex HEX)
    string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," _pn_cert_hex "${_pn_cert_hex}")
    # One source line per PEM line (CMake regex has no {n} repetition).
    string(REPLACE "0x0a," "0x0a,\n    " _pn_cert_hex "${_pn_cert_hex}")

    # Build the generated C source content.
    set(_pn_cert_c "/* Copyright (c) PubNub Inc. */\n")
    string(APPEND _pn_cert_c "/* Auto-generated from PUBNUB_TLS_CA_CERT_FILE — do not edit. */\n")
    string(APPEND _pn_cert_c "/* Source: ${_pn_ca_file} */\n")
    string(APPEND _pn_cert_c "\n")
    string(APPEND _pn_cert_c "#include \"tls/certs/pn_tls_cert_loader.h\"\n")
    string(APPEND _pn_cert_c "#include <mbedtls/x509_crt.h>\n")
    string(APPEND _pn_cert_c "#include <stddef.h>\n")
    string(APPEND _pn_cert_c "\n")
    string(APPEND _pn_cert_c "/**\n")
    string(
        APPEND _pn_cert_c
        " * @brief Embedded CA bundle generated from PUBNUB_TLS_CA_CERT_FILE.\n"
    )
    string(APPEND _pn_cert_c " *\n")
    string(
        APPEND _pn_cert_c
        " * Compiled in at configure time. To update, change PUBNUB_TLS_CA_CERT_FILE\n"
    )
    string(
        APPEND _pn_cert_c
        " * and re-run CMake — the configure step re-reads the file automatically.\n"
    )
    string(APPEND _pn_cert_c " */\n")
    string(APPEND _pn_cert_c "static const unsigned char pn_custom_ca_bundle_pem[] = {\n")
    string(APPEND _pn_cert_c "    ${_pn_cert_hex}0x0a, 0x00\n")
    string(APPEND _pn_cert_c "};\n")
    string(APPEND _pn_cert_c "\n")
    string(APPEND _pn_cert_c "static int pn_tls_certs_custom(\n")
    string(APPEND _pn_cert_c "    void* ca_chain, void* ssl_conf, void* user_data)\n")
    string(APPEND _pn_cert_c "{\n")
    string(APPEND _pn_cert_c "    mbedtls_x509_crt* chain = (mbedtls_x509_crt*)ca_chain;\n")
    string(APPEND _pn_cert_c "    (void)ssl_conf;\n")
    string(APPEND _pn_cert_c "    (void)user_data;\n")
    string(APPEND _pn_cert_c "    if (NULL == chain) {\n")
    string(APPEND _pn_cert_c "        return -1;\n")
    string(APPEND _pn_cert_c "    }\n")
    string(
        APPEND _pn_cert_c
        "    /* Tolerant parse: a positive return is the number of certificates that\n"
    )
    string(
        APPEND _pn_cert_c
        "     * failed to parse while the others were added to the chain. Succeed\n"
    )
    string(APPEND _pn_cert_c "     * only if the chain holds at least one certificate. */\n")
    string(
        APPEND _pn_cert_c
        "    int rc = mbedtls_x509_crt_parse(chain, pn_custom_ca_bundle_pem,\n"
    )
    string(
        APPEND _pn_cert_c
        "                                    sizeof(pn_custom_ca_bundle_pem));\n"
    )
    string(APPEND _pn_cert_c "    if (0 > rc) {\n")
    string(APPEND _pn_cert_c "        return -1;\n")
    string(APPEND _pn_cert_c "    }\n")
    string(APPEND _pn_cert_c "    return (NULL != chain->raw.p) ? 0 : -1;\n")
    string(APPEND _pn_cert_c "}\n")
    string(APPEND _pn_cert_c "\n")
    string(APPEND _pn_cert_c "/* NOLINTNEXTLINE(misc-use-internal-linkage) */\n")
    string(APPEND _pn_cert_c "pn_tls_system_cert_fn_t pn_tls_get_default_cert_loader(void)\n")
    string(APPEND _pn_cert_c "{\n")
    string(APPEND _pn_cert_c "    return pn_tls_certs_custom;\n")
    string(APPEND _pn_cert_c "}\n")

    set(_pn_cert_out "${CMAKE_CURRENT_BINARY_DIR}/pn_custom_ca_bundle.c")
    file(WRITE "${_pn_cert_out}" "${_pn_cert_c}")
    set(PN_TLS_CERT_LOADER_SOURCE "${_pn_cert_out}")
elseif(WIN32)
    set(PN_TLS_CERT_LOADER_SOURCE "${CMAKE_CURRENT_LIST_DIR}/certs_windows.c")
elseif(NOT _pn_is_zephyr AND (DEFINED ENV{IDF_PATH} OR PUBNUB_PLATFORM STREQUAL "esp-idf"))
    set(PN_TLS_CERT_LOADER_SOURCE "${CMAKE_CURRENT_LIST_DIR}/certs_esp.c")
elseif(CMAKE_SYSTEM_NAME STREQUAL "FreeRTOS" OR PUBNUB_PLATFORM STREQUAL "freertos")
    set(PN_TLS_CERT_LOADER_SOURCE "${CMAKE_CURRENT_LIST_DIR}/certs_none.c")
    set(_pn_certs_none ON)
elseif(APPLE)
    set(PN_TLS_CERT_LOADER_SOURCE "${CMAKE_CURRENT_LIST_DIR}/certs_macos.c")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" OR CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    set(PN_TLS_CERT_LOADER_SOURCE "${CMAKE_CURRENT_LIST_DIR}/certs_linux.c")
else()
    set(PN_TLS_CERT_LOADER_SOURCE "${CMAKE_CURRENT_LIST_DIR}/certs_none.c")
    set(_pn_certs_none ON)
endif()

if(_pn_certs_none)
    message(
        WARNING
        "[PubNub] No default TLS CA source exists for this platform (certs_none.c). "
        "TLS certificate verification will fail unless PUBNUB_TLS_CA_CERT_FILE is set "
        "(mbedTLS backend) or pubnub_set_tls_ca_bundle() is called at run time."
    )
endif()
