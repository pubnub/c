# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.
#
# Fails when a test expected in the MbedTLS crypto lane is not registered
# (run with cmake -P from the harness stage crypto-mbedtls-registered).
# tests/providers/crypto/CMakeLists.txt registers the cross-provider AES-GCM
# test only when both OpenSSL and MbedTLS are found, so a missing dependency
# silently drops it; this check turns that into a failure.
#
# Required -D inputs:
#   PN_BUILD_DIR  configured build directory (absolute, or relative to the cwd)

if(NOT DEFINED PN_BUILD_DIR)
    message(FATAL_ERROR "check-crypto-registered: PN_BUILD_DIR is required")
endif()
get_filename_component(PN_BUILD_DIR "${PN_BUILD_DIR}" ABSOLUTE)
if(NOT EXISTS "${PN_BUILD_DIR}/CMakeCache.txt")
    message(
        FATAL_ERROR
        "check-crypto-registered: ${PN_BUILD_DIR} is not a configured build directory"
    )
endif()

set(_expected test_provider_crypto_mbedtls_units test_provider_crypto_cross_units)

file(GLOB_RECURSE _testfiles "${PN_BUILD_DIR}/CTestTestfile.cmake")
set(_all "")
foreach(_file IN LISTS _testfiles)
    file(READ "${_file}" _text)
    string(APPEND _all "${_text}\n")
endforeach()

set(_errors "")
foreach(_name IN LISTS _expected)
    # CTest writes add_test([=[name]=] ...) for generated names.
    string(FIND "${_all}" "add_test([=[${_name}]=]" _quoted)
    string(FIND "${_all}" "add_test(${_name} " _plain)
    if(_quoted EQUAL -1 AND _plain EQUAL -1)
        string(APPEND _errors "test ${_name} is not registered in ${PN_BUILD_DIR}\n")
    endif()
endforeach()

if(_errors)
    message(FATAL_ERROR "MbedTLS crypto lane lost expected tests:\n${_errors}")
endif()

message(STATUS "check-crypto-registered: ${_expected} registered in ${PN_BUILD_DIR}")
