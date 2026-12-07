# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.
#
# Installs an already built SDK tree into a scratch prefix and builds + runs the consumer project
# tests/cpp/consumer against that prefix only (cmake -P, used by the harness stages
# cpp-installed-consumer and cpp-template-instantiation).
#
# Required -D inputs:
#   PN_BUILD_DIR    configured and built SDK build directory (wrapper ON)
#   PN_SOURCE_DIR   SDK source root
#   PN_WORK_DIR     scratch directory (removed first); holds prefix/ and one build dir per run
#   PN_INSTALL      ON installs into PN_WORK_DIR/prefix first and checks the installed files;
#                   OFF reuses the prefix an earlier stage installed there
#   PN_TARGETS      consumer executables to build and run (pn_consumer, pn_templates, ...)
#   PN_STANDARDS    C++ standards to build the consumer with, for example 11;14;17
#
# Optional -D input:
#   PN_EXPECT_THROWS  1 when the SDK build enables wrapper exceptions (PN_CPP_THROWS == 1), so the
#                     consumer asserts it; default 0
#
# The consumer is configured with the compiler, generator and build type of the SDK build so the
# installed library and the consumer agree. The nlohmann adapter consumer is added only when the
# SDK build found an installed nlohmann_json package (a fetched copy is not part of the install).

foreach(
    _var
    PN_BUILD_DIR
    PN_SOURCE_DIR
    PN_WORK_DIR
    PN_INSTALL
    PN_TARGETS
    PN_STANDARDS
)
    if(NOT DEFINED ${_var})
        message(FATAL_ERROR "check_installed_consumer: ${_var} is required")
    endif()
endforeach()
if(NOT PN_EXPECT_THROWS)
    set(PN_EXPECT_THROWS 0)
endif()
get_filename_component(PN_BUILD_DIR "${PN_BUILD_DIR}" ABSOLUTE)
get_filename_component(PN_SOURCE_DIR "${PN_SOURCE_DIR}" ABSOLUTE)
get_filename_component(PN_WORK_DIR "${PN_WORK_DIR}" ABSOLUTE)
if(NOT EXISTS "${PN_BUILD_DIR}/CMakeCache.txt")
    message(FATAL_ERROR "check_installed_consumer: ${PN_BUILD_DIR} is not a configured build")
endif()

function(pn_cache_value var out)
    file(STRINGS "${PN_BUILD_DIR}/CMakeCache.txt" _line REGEX "^${var}:[A-Z]+=")
    if(_line)
        list(GET _line 0 _first)
        string(REGEX REPLACE "^[^=]*=" "" _value "${_first}")
        set(${out} "${_value}" PARENT_SCOPE)
    else()
        set(${out} "" PARENT_SCOPE)
    endif()
endfunction()

pn_cache_value(CMAKE_CXX_COMPILER _cxx)
pn_cache_value(CMAKE_GENERATOR _generator)
pn_cache_value(CMAKE_BUILD_TYPE _build_type)
pn_cache_value(nlohmann_json_DIR _nlohmann_dir)
if(NOT _cxx)
    message(
        FATAL_ERROR
        "check_installed_consumer: the SDK build has no C++ compiler (wrapper OFF?)"
    )
endif()
if(NOT _build_type)
    set(_build_type Debug)
endif()

set(_prefix "${PN_WORK_DIR}/prefix")

function(pn_run description)
    execute_process(
        COMMAND ${ARGN}
        RESULT_VARIABLE _result
        OUTPUT_VARIABLE _out
        ERROR_VARIABLE _err
    )
    if(NOT _result EQUAL 0)
        message(FATAL_ERROR "${description} failed (${_result}):\n${_out}\n${_err}")
    endif()
endfunction()

if(PN_INSTALL)
    file(REMOVE_RECURSE "${PN_WORK_DIR}")
    file(MAKE_DIRECTORY "${PN_WORK_DIR}")
    pn_run(
        "cmake --install"
        "${CMAKE_COMMAND}"
        --install
        "${PN_BUILD_DIR}"
        --config
        "${_build_type}"
        --prefix
        "${_prefix}"
    )

    # The package must be relocatable: no path of the build or source tree may be recorded.
    file(GLOB_RECURSE _installed_cmake "${_prefix}/lib/cmake/PubNub/*.cmake")
    if(NOT _installed_cmake)
        set(_cause "")
        if(EXISTS "${PN_BUILD_DIR}/pubnub_package_skipped.txt")
            file(READ "${PN_BUILD_DIR}/pubnub_package_skipped.txt" _cause)
            set(_cause "\nCause (from the SDK configure): ${_cause}")
        endif()
        message(
            FATAL_ERROR
            "no package files were installed under ${_prefix}/lib/cmake/PubNub${_cause}"
        )
    endif()
    set(_leaks "")
    foreach(_file IN LISTS _installed_cmake)
        file(READ "${_file}" _text)
        foreach(_tree "${PN_BUILD_DIR}" "${PN_SOURCE_DIR}")
            string(FIND "${_text}" "${_tree}" _pos)
            if(NOT _pos EQUAL -1)
                string(APPEND _leaks "${_file} records ${_tree}\n")
            endif()
        endforeach()
    endforeach()
    if(_leaks)
        message(FATAL_ERROR "installed package leaks build-tree paths:\n${_leaks}")
    endif()

    # The installed headers must be the whole public surface the wrapper includes.
    foreach(_header pubnub/config.h pubnub/pubnub.h pubnub/cpp/pubnub.hpp)
        if(NOT EXISTS "${_prefix}/include/${_header}")
            message(FATAL_ERROR "installed header missing: include/${_header}")
        endif()
    endforeach()
elseif(NOT EXISTS "${_prefix}/lib/cmake/PubNub")
    message(FATAL_ERROR "no installed prefix at ${_prefix}: run the installing stage first")
endif()

set(_targets ${PN_TARGETS})
set(_with_nlohmann OFF)
if(_nlohmann_dir AND NOT _nlohmann_dir MATCHES "NOTFOUND")
    set(_with_nlohmann ON)
    if("pn_consumer" IN_LIST PN_TARGETS)
        list(APPEND _targets pn_consumer_nlohmann)
    endif()
endif()

foreach(_std IN LISTS PN_STANDARDS)
    set(_dir "${PN_WORK_DIR}/consumer-cxx${_std}")
    # PN_INSTALL creates a fresh prefix/workspace. The following template stage reuses
    # the just-configured trees; do not compile both executables twice.
    set(_generator_args "")
    if(_generator)
        set(_generator_args -G "${_generator}")
    endif()
    pn_run(
        "consumer configure (C++${_std})"
        "${CMAKE_COMMAND}"
        ${_generator_args}
        -S
        "${PN_SOURCE_DIR}/tests/cpp/consumer"
        -B
        "${_dir}"
        "-DCMAKE_PREFIX_PATH=${_prefix}"
        "-DCMAKE_CXX_COMPILER=${_cxx}"
        "-DCMAKE_BUILD_TYPE=${_build_type}"
        "-DPN_CONSUMER_CXX_STANDARD=${_std}"
        "-DPN_CONSUMER_NLOHMANN=${_with_nlohmann}"
        "-DPN_EXPECT_THROWS=${PN_EXPECT_THROWS}"
    )
    pn_run(
        "consumer build (C++${_std})"
        "${CMAKE_COMMAND}"
        --build
        "${_dir}"
        --config
        "${_build_type}"
        --target
        ${_targets}
    )
    foreach(_target IN LISTS _targets)
        # Locate the executable in single- and multi-config layouts.
        file(GLOB_RECURSE _exe "${_dir}/${_target}" "${_dir}/${_target}.exe")
        if(NOT _exe)
            message(FATAL_ERROR "consumer executable ${_target} was not built in ${_dir}")
        endif()
        list(GET _exe 0 _exe_path)
        pn_run("consumer run ${_target} (C++${_std})" "${_exe_path}")
        message(STATUS "check_installed_consumer: ${_target} passed at C++${_std}")
    endforeach()
endforeach()
