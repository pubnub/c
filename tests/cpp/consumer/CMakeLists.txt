# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.
#
# Consumer of the INSTALLED PubNub package. This project never sees the SDK source or build
# tree: it finds the package through CMAKE_PREFIX_PATH, links pubnub::cpp and builds. The harness
# stages cpp-installed-consumer and cpp-template-instantiation drive it (tests/cpp/
# check_installed_consumer.cmake). It is not added to the SDK build.
#
# Inputs (-D):
#   PN_CONSUMER_CXX_STANDARD  11, 14 or 17 (default 11)
#   PN_CONSUMER_NLOHMANN      ON to also build the nlohmann adapter consumer
#   PN_EXPECT_THROWS          1 when the installed wrapper must throw (PN_CPP_THROWS == 1),
#                             0 otherwise (default 0)

cmake_minimum_required(VERSION 3.16)
project(pubnub_cpp_consumer LANGUAGES CXX)

if(NOT PN_EXPECT_THROWS)
    set(PN_EXPECT_THROWS 0)
endif()

if(NOT PN_CONSUMER_CXX_STANDARD)
    set(PN_CONSUMER_CXX_STANDARD 11)
endif()

if(PN_CONSUMER_NLOHMANN)
    find_package(PubNub 1 CONFIG REQUIRED COMPONENTS cpp cpp_nlohmann)
else()
    find_package(PubNub 1 CONFIG REQUIRED COMPONENTS cpp)
endif()

# Expected __cplusplus per standard, so a silently ignored standard flag fails the build.
set(_pn_expect_11 201103L)
set(_pn_expect_14 201402L)
set(_pn_expect_17 201703L)
set(_pn_expect "${_pn_expect_${PN_CONSUMER_CXX_STANDARD}}")
if(NOT _pn_expect)
    message(FATAL_ERROR "PN_CONSUMER_CXX_STANDARD must be 11, 14 or 17")
endif()

function(pn_consumer_target name source)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE pubnub::cpp ${ARGN})
    target_compile_definitions(
        ${name}
        PRIVATE
            PN_CONSUMER_EXPECT_STANDARD=${_pn_expect}
            PN_CONSUMER_EXPECT_THROWS=${PN_EXPECT_THROWS}
    )
    set_target_properties(
        ${name}
        PROPERTIES
            CXX_STANDARD ${PN_CONSUMER_CXX_STANDARD}
            CXX_STANDARD_REQUIRED ON
            CXX_EXTENSIONS OFF
    )
    if(MSVC)
        target_compile_options(${name} PRIVATE /W4 /WX)
    else()
        target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)
    endif()
endfunction()

# Representative operations through the installed headers and library.
pn_consumer_target(pn_consumer consumer.cpp)
# Every public template, instantiated.
pn_consumer_target(pn_templates templates.cpp)
if(PN_CONSUMER_NLOHMANN)
    pn_consumer_target(pn_consumer_nlohmann nlohmann.cpp pubnub::cpp_nlohmann)
endif()
