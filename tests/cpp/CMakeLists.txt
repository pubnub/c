# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.

# ---------------------------------------------------------------------------
# C++ wrapper tests. Added by tests/CMakeLists.txt only when
# PUBNUB_ENABLE_CPP_WRAPPER=ON and PUBNUB_BUILD_TESTS=ON.
# ---------------------------------------------------------------------------

if(NOT TARGET pubnub_cpp)
    message(
        FATAL_ERROR
        "[PubNub] tests/cpp requires the pubnub_cpp target; the root CMakeLists.txt must "
        "add_subdirectory(src/cpp) when PUBNUB_ENABLE_CPP_WRAPPER=ON."
    )
endif()

# Configure-time rejections: each invalid combination must fail the configure
# and name the cause.
function(pubnub_add_cpp_configure_rejects name extra_args expect)
    add_test(
        NAME ${name}
        COMMAND
            "${CMAKE_COMMAND}" "-DPN_SOURCE_DIR=${PN_SDK_SOURCE_ROOT}"
            "-DPN_WORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/${name}" "-DPN_EXPECT=${expect}"
            "-DPN_EXTRA_ARGS=${extra_args}" -P "${CMAKE_CURRENT_SOURCE_DIR}/configure_rejects.cmake"
    )
endfunction()

pubnub_add_cpp_configure_rejects(
    cpp_configure_rejects_no_heap
    "-DPUBNUB_CFG_NO_HEAP=ON"
    "PUBNUB_CFG_NO_HEAP"
)
pubnub_add_cpp_configure_rejects(
    cpp_configure_rejects_arena_allocator
    "-DPUBNUB_PROVIDER_ALLOCATOR=arena"
    "PUBNUB_PROVIDER_ALLOCATOR=arena"
)

# Overriding the thread-safety setting must be visible: an explicit
# -DPUBNUB_CFG_THREAD_SAFETY=OFF still configures, but warns. The inner
# configure has no profile, so it names the platform provider itself.
if(WIN32)
    set(_pn_cpp_platform windows)
else()
    set(_pn_cpp_platform posix)
endif()
add_test(
    NAME cpp_configure_warns_thread_safety_override
    COMMAND
        "${CMAKE_COMMAND}" "-DPN_SOURCE_DIR=${PN_SDK_SOURCE_ROOT}"
        "-DPN_WORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/cpp_configure_warns_thread_safety_override"
        "-DPN_EXPECT=PUBNUB_CFG_THREAD_SAFETY=OFF was explicitly set"
        "-DPN_EXTRA_ARGS=-DPUBNUB_CFG_THREAD_SAFETY=OFF;-DPUBNUB_PROVIDER_PLATFORM=${_pn_cpp_platform}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/configure_warns.cmake"
)

# Option ON with a compiler that has no exceptions: configure succeeds with a warning (the build
# then behaves as OFF, see the _noexcept_on targets below). The inner configure has no profile.
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_test(
        NAME cpp_configure_warns_exceptions_without_compiler_support
        COMMAND
            "${CMAKE_COMMAND}" "-DPN_SOURCE_DIR=${PN_SDK_SOURCE_ROOT}"
            "-DPN_WORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/cpp_configure_warns_exceptions"
            "-DPN_EXPECT=PUBNUB_CPP_EXCEPTIONS=ON has no effect"
            "-DPN_EXTRA_ARGS=-DPUBNUB_CPP_EXCEPTIONS=ON;-DCMAKE_CXX_FLAGS=-fno-exceptions;-DPUBNUB_PROVIDER_PLATFORM=${_pn_cpp_platform}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/configure_warns.cmake"
    )
endif()

# Umbrella header compiles at every supported language level. The expected
# language-level value is passed in so a silently ignored standard flag fails.
# MSVC reports _MSVC_LANG instead of __cplusplus, and its C++11 row builds at
# the MSVC C++14 floor, so that row expects 201402L.
foreach(_pair "11;201103L" "14;201402L" "17;201703L")
    list(GET _pair 0 _std)
    list(GET _pair 1 _expect)
    if(MSVC AND _std STREQUAL "11")
        set(_expect "201402L")
    endif()
    pubnub_add_cpp_test(
        test_cpp_header_compile_cxx${_std}
        SOURCES header_compile.cpp
        STANDARD ${_std}
        COMPILE_OPTIONS "-DPUBNUB_CPP_EXPECT_STANDARD=${_expect}"
    )
endforeach()

# Same header with exceptions disabled (GCC/Clang only; MSVC has no equivalent
# switch that keeps the standard library usable).
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    pubnub_add_cpp_test(
        test_cpp_header_compile_noexcept
        SOURCES header_compile.cpp
        COMPILE_OPTIONS -fno-exceptions -DPUBNUB_CPP_EXPECT_NO_EXCEPTIONS=1
    )
endif()

# Core value type tests run at every language level and without exceptions.
# Names carry "cpp" so the harness cpp profile selects them.
foreach(
    _unit
    result
    json
    json_mock
    config
    client
    future
)
    foreach(_std 11 14 17)
        pubnub_add_cpp_test(
            test_cpp_${_unit}_cxx${_std}
            SOURCES core/${_unit}_units.cpp
            STANDARD ${_std}
        )
    endforeach()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        pubnub_add_cpp_test(
            test_cpp_${_unit}_noexcept
            SOURCES core/${_unit}_units.cpp
            COMPILE_OPTIONS -fno-exceptions
        )
    endif()
endforeach()

# Throw policy (PUBNUB_CPP_EXCEPTIONS, see include/pubnub/cpp/detail/exceptions.hpp). The regular
# result targets above run in whichever mode the build selected, and state it so a drifting macro
# fails the compile. The *_exc_on targets force the option ON per target (identical to the build's
# own definition when it is already ON), so one build covers both modes:
#   _exc_on        exceptions enabled, option ON: value() throws, provider throws contained
#   _noexcept_on   -fno-exceptions, option ON: behaves as OFF (the configure warning case)
# Option OFF with exceptions available is covered by the regular targets of a default build.
# Plain targets expect the configured mode: the option ON and a compiler that has exceptions
# (PUBNUB_CPP_COMPILER_HAS_EXCEPTIONS, set by the configure check in the root CMakeLists.txt only
# when the option is ON).
if(PUBNUB_CPP_EXCEPTIONS AND PUBNUB_CPP_COMPILER_HAS_EXCEPTIONS)
    set(_pn_cpp_plain_expect_throws 1)
else()
    set(_pn_cpp_plain_expect_throws 0)
endif()
foreach(_std 11 14 17)
    target_compile_definitions(
        test_cpp_result_cxx${_std}
        PRIVATE PUBNUB_CPP_TEST_EXPECT_THROWS=${_pn_cpp_plain_expect_throws}
    )
endforeach()
if(TARGET test_cpp_result_noexcept)
    target_compile_definitions(test_cpp_result_noexcept PRIVATE PUBNUB_CPP_TEST_EXPECT_THROWS=0)
endif()
pubnub_add_cpp_test(test_cpp_result_exc_on SOURCES core/result_units.cpp)
target_compile_definitions(
    test_cpp_result_exc_on
    PRIVATE PUBNUB_CPP_EXCEPTIONS=1 PUBNUB_CPP_TEST_EXPECT_THROWS=1
)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    pubnub_add_cpp_test(
        test_cpp_result_noexcept_on
        SOURCES core/result_units.cpp
        COMPILE_OPTIONS -fno-exceptions
    )
    target_compile_definitions(
        test_cpp_result_noexcept_on
        PRIVATE PUBNUB_CPP_EXCEPTIONS=1 PUBNUB_CPP_TEST_EXPECT_THROWS=0
    )
endif()

# The future tests count releases through the internal PUBNUB_CPP_TESTING seam. It is set per
# target so every translation unit of the executable agrees; pubnub_cpp never carries it.
foreach(_target test_cpp_future_cxx11 test_cpp_future_cxx14 test_cpp_future_cxx17)
    target_compile_definitions(${_target} PRIVATE PUBNUB_CPP_TESTING=1)
endforeach()
if(TARGET test_cpp_future_noexcept)
    target_compile_definitions(test_cpp_future_noexcept PRIVATE PUBNUB_CPP_TESTING=1)
endif()

# Lifetime and concurrency units with the throw option forced ON (one C++11 build per family), so
# the sanitizer lifetime stages (test_cpp_future_*, test_cpp_client_*, test_cpp_listener_*,
# test_cpp_feature_files_lifetime_*) cover both modes without a harness change. Each unit asserts
# the mode it claims through PUBNUB_CPP_TEST_EXPECT_THROWS; the -fno-exceptions targets claim 0.
#   _exc_on      exceptions enabled, option ON (PN_CPP_THROWS == 1)
#   _noexcept    -fno-exceptions (PN_CPP_THROWS == 0)
function(pubnub_add_cpp_lifetime_exc_on name sources)
    pubnub_add_cpp_test(${name} SOURCES ${sources} STANDARD 11)
    target_compile_definitions(
        ${name}
        PRIVATE PUBNUB_CPP_EXCEPTIONS=1 PUBNUB_CPP_TEST_EXPECT_THROWS=1 ${ARGN}
    )
endfunction()
pubnub_add_cpp_lifetime_exc_on(test_cpp_future_exc_on_cxx11 core/future_units.cpp PUBNUB_CPP_TESTING=1)
pubnub_add_cpp_lifetime_exc_on(test_cpp_client_exc_on_cxx11 core/client_units.cpp)
foreach(_target test_cpp_future_noexcept test_cpp_client_noexcept)
    if(TARGET ${_target})
        target_compile_definitions(${_target} PRIVATE PUBNUB_CPP_TEST_EXPECT_THROWS=0)
    endif()
endforeach()

# Provider adapter tests: one C++ recording provider per family reached through the C vtables,
# end to end through a real Client where the SDK uses the family. They need publish (the request
# that drives every family). The crypto unit builds in every configuration: without
# PUBNUB_ENABLE_CRYPTO it checks that a C++ cryptor is refused. They read the Client's adapter
# block through the internal seam, so they carry PUBNUB_CPP_TESTING (per target, as above).
if(PUBNUB_ENABLE_PUBLISH)
    foreach(
        _unit
        logger
        platform
        allocator
        transport
        serialization
        lifecycle
        crypto
    )
        set(_targets "")
        foreach(_std 11 14 17)
            pubnub_add_cpp_test(
                test_cpp_provider_${_unit}_cxx${_std}
                SOURCES providers/${_unit}_units.cpp
                STANDARD ${_std}
            )
            list(APPEND _targets test_cpp_provider_${_unit}_cxx${_std})
        endforeach()
        if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
            pubnub_add_cpp_test(
                test_cpp_provider_${_unit}_noexcept
                SOURCES providers/${_unit}_units.cpp
                COMPILE_OPTIONS -fno-exceptions
            )
            list(APPEND _targets test_cpp_provider_${_unit}_noexcept)
        endif()
        foreach(_target ${_targets})
            target_compile_definitions(${_target} PRIVATE PUBNUB_CPP_TESTING=1)
        endforeach()
    endforeach()

    # A throwing provider under option ON: contained per its documented fallback (the same
    # tests as the regular targets, built with the option forced ON).
    foreach(_unit transport logger platform)
        pubnub_add_cpp_test(test_cpp_provider_${_unit}_exc_on SOURCES providers/${_unit}_units.cpp)
        target_compile_definitions(
            test_cpp_provider_${_unit}_exc_on
            PRIVATE PUBNUB_CPP_TESTING=1 PUBNUB_CPP_EXCEPTIONS=1
        )
    endforeach()
endif()

# Subscribe wrapper tests: entities, subscriptions, sets and listeners, with events delivered end
# to end through the mock transport. The listener tests read the internal listener storage
# counter and drain hook, so they carry PUBNUB_CPP_TESTING (per target, as above).
if(PUBNUB_ENABLE_SUBSCRIBE)
    foreach(_unit entity subscription listener)
        set(_targets "")
        foreach(_std 11 14 17)
            pubnub_add_cpp_test(
                test_cpp_${_unit}_cxx${_std}
                SOURCES subscribe/${_unit}_units.cpp
                STANDARD ${_std}
            )
            list(APPEND _targets test_cpp_${_unit}_cxx${_std})
        endforeach()
        if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
            pubnub_add_cpp_test(
                test_cpp_${_unit}_noexcept
                SOURCES subscribe/${_unit}_units.cpp
                COMPILE_OPTIONS -fno-exceptions
            )
            list(APPEND _targets test_cpp_${_unit}_noexcept)
        endif()
        if(_unit STREQUAL "listener")
            foreach(_target ${_targets})
                target_compile_definitions(${_target} PRIVATE PUBNUB_CPP_TESTING=1)
            endforeach()
        endif()
    endforeach()
    pubnub_add_cpp_lifetime_exc_on(
        test_cpp_listener_exc_on_cxx11
        subscribe/listener_units.cpp
        PUBNUB_CPP_TESTING=1
    )
    if(TARGET test_cpp_listener_noexcept)
        target_compile_definitions(
            test_cpp_listener_noexcept
            PRIVATE PUBNUB_CPP_TEST_EXPECT_THROWS=0
        )
    endif()
endif()

# Feature wrapper tests (one executable per feature at C++11/14/17 and without exceptions). Each
# unit drives the wrapper through the real SDK on the mock transport and compares the wire request
# with the direct C call. Names carry "cpp" so the harness cpp profile selects them. A feature is
# added by one call: the unit name, then its PUBNUB_ENABLE_* switch value. The source defaults to
# features/<unit>/<unit>_units.cpp; a large feature passes the source of each of its units as a
# third argument (features/app_context/uuid_units.cpp for the unit app_context_uuid).
function(pubnub_add_cpp_feature_units feature enabled)
    if(NOT enabled)
        return()
    endif()
    if(ARGC GREATER 2)
        set(_source "${ARGV2}")
    else()
        set(_source "features/${feature}/${feature}_units.cpp")
    endif()
    foreach(_std 11 14 17)
        pubnub_add_cpp_test(
            test_cpp_feature_${feature}_cxx${_std}
            SOURCES ${_source}
            STANDARD ${_std}
        )
    endforeach()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        pubnub_add_cpp_test(
            test_cpp_feature_${feature}_noexcept
            SOURCES ${_source}
            COMPILE_OPTIONS -fno-exceptions
        )
    endif()
endfunction()

pubnub_add_cpp_feature_units(access "${PUBNUB_ENABLE_PAM}")
pubnub_add_cpp_feature_units(
    app_context_uuid
    "${PUBNUB_ENABLE_APP_CONTEXT}"
    features/app_context/uuid_units.cpp
)
pubnub_add_cpp_feature_units(
    app_context_channel
    "${PUBNUB_ENABLE_APP_CONTEXT}"
    features/app_context/channel_units.cpp
)
pubnub_add_cpp_feature_units(
    app_context_relations
    "${PUBNUB_ENABLE_APP_CONTEXT}"
    features/app_context/relations_units.cpp
)
pubnub_add_cpp_feature_units(
    app_context_ownership
    "${PUBNUB_ENABLE_APP_CONTEXT}"
    features/app_context/ownership_units.cpp
)
# The typed event decoders need the subscribe wrapper as well.
if(PUBNUB_ENABLE_APP_CONTEXT AND PUBNUB_ENABLE_SUBSCRIBE)
    set(_pn_app_context_events 1)
else()
    set(_pn_app_context_events 0)
endif()
pubnub_add_cpp_feature_units(
    app_context_events
    "${_pn_app_context_events}"
    features/app_context/events_units.cpp
)
pubnub_add_cpp_feature_units(channel_groups "${PUBNUB_ENABLE_CHANNEL_GROUPS}")
pubnub_add_cpp_feature_units(crypto "${PUBNUB_ENABLE_CRYPTO}")
pubnub_add_cpp_feature_units(
    files_send
    "${PUBNUB_ENABLE_FILES}"
    features/files/send_units.cpp
)
pubnub_add_cpp_feature_units(
    files_basic
    "${PUBNUB_ENABLE_FILES}"
    features/files/basic_units.cpp
)
pubnub_add_cpp_feature_units(
    files_lifetime
    "${PUBNUB_ENABLE_FILES}"
    features/files/lifetime_units.cpp
)
if(PUBNUB_ENABLE_FILES)
    pubnub_add_cpp_lifetime_exc_on(
        test_cpp_feature_files_lifetime_exc_on_cxx11
        features/files/lifetime_units.cpp
    )
    if(TARGET test_cpp_feature_files_lifetime_noexcept)
        target_compile_definitions(
            test_cpp_feature_files_lifetime_noexcept
            PRIVATE PUBNUB_CPP_TEST_EXPECT_THROWS=0
        )
    endif()
endif()

# Allocation failure injection: links the replacement operator new/delete (support/alloc_hooks.cpp)
# into the listed targets. ThreadSanitizer's runtime already defines operator new/delete, so under
# PUBNUB_ENABLE_TSAN the file replaces nothing and the tests that need a failing allocator skip.
function(pubnub_add_cpp_alloc_hooks)
    if(PUBNUB_ENABLE_TSAN)
        set(_pn_under_tsan 1)
    else()
        set(_pn_under_tsan 0)
    endif()
    foreach(_target ${ARGN})
        if(TARGET ${_target})
            target_sources(${_target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/support/alloc_hooks.cpp")
            target_compile_definitions(${_target} PRIVATE PUBNUB_TEST_UNDER_TSAN=${_pn_under_tsan})
        endif()
    endforeach()
endfunction()
pubnub_add_cpp_alloc_hooks(
    test_cpp_feature_app_context_ownership_cxx11
    test_cpp_feature_app_context_ownership_cxx14
    test_cpp_feature_app_context_ownership_cxx17
    test_cpp_feature_app_context_ownership_noexcept
    test_cpp_feature_files_lifetime_cxx11
    test_cpp_feature_files_lifetime_cxx14
    test_cpp_feature_files_lifetime_cxx17
    test_cpp_feature_files_lifetime_noexcept
    test_cpp_feature_files_lifetime_exc_on_cxx11
)

pubnub_add_cpp_feature_units(history "${PUBNUB_ENABLE_HISTORY}")
pubnub_add_cpp_feature_units(message_actions "${PUBNUB_ENABLE_MESSAGE_ACTIONS}")
pubnub_add_cpp_feature_units(presence "${PUBNUB_ENABLE_PRESENCE}")
pubnub_add_cpp_feature_units(publish "${PUBNUB_ENABLE_PUBLISH}")
pubnub_add_cpp_feature_units(push "${PUBNUB_ENABLE_PUSH_NOTIFICATIONS}")
pubnub_add_cpp_feature_units(signal "${PUBNUB_ENABLE_SIGNAL}")
pubnub_add_cpp_feature_units(time "${PUBNUB_ENABLE_TIME}")

# Optional nlohmann::json adapter: the normal build, and a second build whose nlohmann is
# compiled with JSON_NOEXCEPTION and the compiler with exceptions off, proving the adapter never
# throws. Names carry "cpp" so the harness cpp profiles select them.
if(PUBNUB_CPP_NLOHMANN_JSON)
    foreach(_std 11 14 17)
        pubnub_add_cpp_test(
            test_cpp_nlohmann_cxx${_std}
            SOURCES json/nlohmann_units.cpp
            LIBS pubnub_cpp_nlohmann
            STANDARD ${_std}
        )
    endforeach()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        pubnub_add_cpp_test(
            test_cpp_nlohmann_noexcept
            SOURCES json/nlohmann_units.cpp
            LIBS pubnub_cpp_nlohmann
            COMPILE_OPTIONS -fno-exceptions -DJSON_NOEXCEPTION
        )
    endif()
endif()
