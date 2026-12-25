# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.

# ---------------------------------------------------------------------------
# Unit / integration test infrastructure (requires PUBNUB_BUILD_TESTS=ON).
# Fuzz tests live in tests/fuzz/ and are gated separately.
# ---------------------------------------------------------------------------
if(NOT PUBNUB_BUILD_TESTS AND NOT PUBNUB_BUILD_FUZZ_TESTS AND NOT PUBNUB_BUILD_IOT_TESTS)
    return()
endif()

if(PUBNUB_BUILD_TESTS)
    # ---------------------------------------------------------------------------
    # CMocka resolution: system install / user path -> FetchContent fallback.
    #
    # Use -Dcmocka_ROOT=<path> or -DCMAKE_PREFIX_PATH=<path> to point at a
    # local cmocka installation. When not found, cmocka 2.0.2 is fetched
    # from the upstream repository automatically.
    # ---------------------------------------------------------------------------

    find_package(cmocka 2.0 QUIET)

    if(cmocka_FOUND)
        message(STATUS "[PubNub] Found system cmocka: ${cmocka_VERSION}")

        # The package config exports cmocka::cmocka only; tests link the plain
        # name `cmocka` (as the FetchContent branch defines it). ALIAS of an
        # IMPORTED target needs CMake 3.18, so forward through an INTERFACE target.
        if(NOT TARGET cmocka)
            add_library(cmocka INTERFACE IMPORTED)
            set_target_properties(cmocka PROPERTIES INTERFACE_LINK_LIBRARIES cmocka::cmocka)
        endif()
    else()
        message(STATUS "[PubNub] cmocka not found locally — fetching 2.0.2 via FetchContent")

        include(FetchContent)
        FetchContent_Declare(
            cmocka
            GIT_REPOSITORY https://gitlab.com/cmocka/cmocka.git
            # Pinned to immutable commit SHA (tags are mutable / repointable).
            GIT_TAG
                fefa2b8a023121f7235e18ed17249e4012dd144f # cmocka-2.0.2
            EXCLUDE_FROM_ALL
        )

        set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
        set(WITH_EXAMPLES OFF CACHE BOOL "" FORCE)
        set(WITH_CMOCKERY_SUPPORT OFF CACHE BOOL "" FORCE)
        set(UNIT_TESTING ON CACHE BOOL "" FORCE)

        pubnub_fetch_locked(MAKE_AVAILABLE cmocka)
    endif()

    set(PN_PROVIDERS_SRC_DIR "${CMAKE_SOURCE_DIR}/src/providers")

    # ---------------------------------------------------------------------------
    # pubnub_add_unit_test(<name> SOURCES src... [LIBS lib...])
    #
    # Compiles the listed SOURCES (test code + module-under-test sources)
    # into a standalone executable. Links cmocka and pubnub_public_headers
    # only — no SDK, no provider libraries.
    # ---------------------------------------------------------------------------
    function(pubnub_add_unit_test name)
        cmake_parse_arguments(_T "" "" "SOURCES;LIBS" ${ARGN})
        if(NOT _T_SOURCES)
            message(FATAL_ERROR "pubnub_add_unit_test(${name}): SOURCES is required")
        endif()

        add_executable(${name} ${_T_SOURCES})

        list(TRANSFORM _T_LIBS REPLACE "^pubnub$" "${PUBNUB_TEST_LINK_TARGET}")
        target_link_libraries(${name} PRIVATE cmocka pubnub_public_headers ${_T_LIBS})

        # tests/ is on the path so shared helpers resolve as
        # "support/<helper>.h" from any test subdirectory.
        target_include_directories(
            ${name}
            PRIVATE
                "${CMAKE_SOURCE_DIR}/src"
                "${CMAKE_SOURCE_DIR}/tests"
                "${CMAKE_BINARY_DIR}/src/core"
        )

        set_target_properties(
            ${name}
            PROPERTIES C_STANDARD ${PUBNUB_C_STANDARD} C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
        )

        pubnub_target_sanitizers(${name})

        add_test(NAME ${name} COMMAND ${name})
    endfunction()

    # ---------------------------------------------------------------------------
    # pubnub_add_cpp_test(<name> SOURCES src... [LIBS lib...] [STANDARD 11|14|17|20]
    #                     [COMPILE_OPTIONS opt...])
    #
    # C++ counterpart of pubnub_add_unit_test for the header-only wrapper.
    # Links cmocka, the pubnub_cpp INTERFACE target (public C++ headers) and the
    # SDK test library, so wrapper tests exercise the real C core. STANDARD
    # raises the language level above the wrapper's C++11 floor; extensions are
    # off so non-portable constructs fail here. Only defined when the wrapper
    # is enabled.
    # ---------------------------------------------------------------------------
    if(PUBNUB_ENABLE_CPP_WRAPPER)
        function(pubnub_add_cpp_test name)
            cmake_parse_arguments(_T "" "STANDARD" "SOURCES;LIBS;COMPILE_OPTIONS" ${ARGN})
            if(NOT _T_SOURCES)
                message(FATAL_ERROR "pubnub_add_cpp_test(${name}): SOURCES is required")
            endif()
            if(NOT _T_STANDARD)
                set(_T_STANDARD 11)
            endif()

            add_executable(${name} ${_T_SOURCES})

            list(TRANSFORM _T_LIBS REPLACE "^pubnub$" "${PUBNUB_TEST_LINK_TARGET}")
            target_link_libraries(
                ${name}
                PRIVATE cmocka pubnub_cpp ${PUBNUB_TEST_LINK_TARGET} ${_T_LIBS}
            )
            # Only public headers: the wrapper must not see src/. A test that truly needs
            # an internal header adds its own include directory for that test alone.
            target_include_directories(${name} PRIVATE "${CMAKE_SOURCE_DIR}/tests")
            # Warnings are errors for wrapper consumers compiled by the build.
            if(MSVC)
                target_compile_options(${name} PRIVATE /W4 /WX)
            else()
                target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)
            endif()
            if(_T_COMPILE_OPTIONS)
                target_compile_options(${name} PRIVATE ${_T_COMPILE_OPTIONS})
            endif()

            set_target_properties(
                ${name}
                PROPERTIES CXX_STANDARD ${_T_STANDARD} CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
            )

            pubnub_target_sanitizers(${name})

            add_test(NAME ${name} COMMAND ${name})
        endfunction()
    endif()

    # ---------------------------------------------------------------------------
    # pubnub_add_integration_test(<name> SOURCES src... [LIBS lib...])
    #
    # Links against the full SDK (pubnub aggregate library with the
    # selected provider set) and cmocka. Used by CI matrix jobs that
    # test a specific provider combination end-to-end.
    # ---------------------------------------------------------------------------
    function(pubnub_add_integration_test name)
        cmake_parse_arguments(_T "" "" "SOURCES;LIBS" ${ARGN})
        if(NOT _T_SOURCES)
            message(FATAL_ERROR "pubnub_add_integration_test(${name}): SOURCES is required")
        endif()

        add_executable(${name} ${_T_SOURCES})

        target_link_libraries(${name} PRIVATE ${_T_LIBS})

        target_include_directories(${name} PRIVATE "${CMAKE_SOURCE_DIR}/src")

        set_target_properties(
            ${name}
            PROPERTIES C_STANDARD ${PUBNUB_C_STANDARD} C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
        )

        pubnub_target_sanitizers(${name})

        add_test(NAME ${name} COMMAND ${name})
    endfunction()

    # ---------------------------------------------------------------------------
    # CA bundle validation (needs the openssl CLI and bash; skipped otherwise).
    # Checks the bundled pubnub_roots.pem and, when set, PUBNUB_TLS_CA_CERT_FILE
    # (relative paths resolve against the top-level source dir, as in
    # tls/certs/sources.cmake).
    # ---------------------------------------------------------------------------
    find_program(PN_OPENSSL_CLI NAMES openssl)
    find_program(PN_BASH_PROGRAM NAMES bash)
    if(PN_OPENSSL_CLI AND PN_BASH_PROGRAM)
        set(_pn_roots_pem
            "${CMAKE_SOURCE_DIR}/src/providers/transport/socket/tls/certs/pubnub_roots.pem"
        )
        add_test(
            NAME ca_bundle_pubnub_roots
            COMMAND
                "${PN_BASH_PROGRAM}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_ca_bundle.sh"
                "${_pn_roots_pem}" 4
        )
        if(PUBNUB_TLS_CA_CERT_FILE)
            get_filename_component(
                _pn_user_ca
                "${PUBNUB_TLS_CA_CERT_FILE}"
                ABSOLUTE
                BASE_DIR "${CMAKE_SOURCE_DIR}"
            )
            if(NOT _pn_user_ca STREQUAL _pn_roots_pem)
                add_test(
                    NAME ca_bundle_custom
                    COMMAND
                        "${PN_BASH_PROGRAM}"
                        "${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_ca_bundle.sh" "${_pn_user_ca}"
                )
            endif()
        endif()
    else()
        message(
            STATUS
            "[PubNub] openssl CLI or bash not found -- CA bundle validation tests skipped"
        )
    endif()

    # ---------------------------------------------------------------------------
    # Subdirectories
    # ---------------------------------------------------------------------------
    add_subdirectory(core)
    add_subdirectory(features)
    add_subdirectory(providers)
    if(PUBNUB_ENABLE_CPP_WRAPPER)
        add_subdirectory(cpp)
    endif()

    option(
        PUBNUB_BUILD_INTEGRATION_TESTS
        "Build integration tests that make real HTTP requests to PubNub sandbox"
        OFF
    )
    option(
        PUBNUB_BUILD_CROSS_SDK_TESTS
        "Build cross-SDK parity tests (requires PUBNUB_BUILD_INTEGRATION_TESTS=ON and Node.js)"
        OFF
    )
    if(PUBNUB_BUILD_CROSS_SDK_TESTS AND NOT PUBNUB_BUILD_INTEGRATION_TESTS)
        message(
            FATAL_ERROR
            "[PubNub] PUBNUB_BUILD_CROSS_SDK_TESTS requires PUBNUB_BUILD_INTEGRATION_TESTS=ON"
        )
    endif()
    if(PUBNUB_BUILD_INTEGRATION_TESTS)
        add_subdirectory(integration)
    endif()
    if(PUBNUB_BUILD_CROSS_SDK_TESTS)
        add_subdirectory(cross_sdk)
    endif()
endif() # PUBNUB_BUILD_TESTS

# ---------------------------------------------------------------------------
# Fuzz test targets (independent of unit/integration test infrastructure).
# ---------------------------------------------------------------------------
if(PUBNUB_BUILD_FUZZ_TESTS)
    add_subdirectory(fuzz)
endif()

# ---------------------------------------------------------------------------
# IoT kitchensink end-to-end test (ESP-IDF only, built via idf.py).
# ---------------------------------------------------------------------------
add_subdirectory(iot_kitchensink)
