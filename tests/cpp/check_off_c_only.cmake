# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.
#
# Proves the C++ wrapper OFF claim for an already configured build directory
# (run with cmake -P from the harness stage cpp-off-c-only):
#   - the CXX language was never enabled: no CMAKE_CXX_COMPILER cache entry, no
#     CMakeCXXCompiler.cmake and no CMAKE_CXX_COMPILER_LOADED in the build tree;
#   - the targets pubnub_cpp and pubnub::cpp do not exist in the generated
#     project (checked on the target graph, which also lists INTERFACE targets).
#
# Required -D inputs:
#   PN_BUILD_DIR  configured build directory (absolute, or relative to the cwd)

if(NOT DEFINED PN_BUILD_DIR)
    message(FATAL_ERROR "check_off_c_only: PN_BUILD_DIR is required")
endif()
get_filename_component(PN_BUILD_DIR "${PN_BUILD_DIR}" ABSOLUTE)
if(NOT EXISTS "${PN_BUILD_DIR}/CMakeCache.txt")
    message(FATAL_ERROR "check_off_c_only: ${PN_BUILD_DIR} is not a configured build directory")
endif()

set(_errors "")

file(STRINGS "${PN_BUILD_DIR}/CMakeCache.txt" _cxx_cache REGEX "^CMAKE_CXX_COMPILER[:_]")
# The ccache launcher entry (PUBNUB_CCACHE=1) is not a C++ compiler signal.
list(FILTER _cxx_cache EXCLUDE REGEX "^CMAKE_CXX_COMPILER_LAUNCHER:")
if(_cxx_cache)
    string(APPEND _errors "CMakeCache.txt has a CMAKE_CXX_COMPILER entry: ${_cxx_cache}\n")
endif()

file(GLOB_RECURSE _cxx_compiler_files "${PN_BUILD_DIR}/CMakeFiles/CMakeCXXCompiler.cmake")
if(_cxx_compiler_files)
    string(APPEND _errors "C++ compiler description generated: ${_cxx_compiler_files}\n")
endif()

set(_graph "${PN_BUILD_DIR}/cpp_off_targets.dot")
file(REMOVE "${_graph}")
execute_process(
    COMMAND "${CMAKE_COMMAND}" "--graphviz=${_graph}" "${PN_BUILD_DIR}"
    RESULT_VARIABLE _graph_result
    OUTPUT_VARIABLE _graph_out
    ERROR_VARIABLE _graph_err
)
if(NOT _graph_result EQUAL 0 OR NOT EXISTS "${_graph}")
    string(APPEND _errors "target graph generation failed (${_graph_result}): ${_graph_err}\n")
else()
    file(READ "${_graph}" _graph_text)
    # Positive control: the graph must list the C library, otherwise an empty
    # graph would make the absence checks below meaningless.
    if(NOT _graph_text MATCHES "\"pubnub\"")
        string(APPEND _errors "target graph does not list the pubnub library\n")
    endif()
    if(_graph_text MATCHES "pubnub_cpp|pubnub::cpp")
        string(APPEND _errors "target pubnub_cpp / pubnub::cpp exists with the wrapper OFF\n")
    endif()
endif()

# The graph run re-configures; C++ must still be absent afterwards.
file(STRINGS "${PN_BUILD_DIR}/CMakeCache.txt" _cxx_cache_after REGEX "^CMAKE_CXX_COMPILER[:_]")
list(FILTER _cxx_cache_after EXCLUDE REGEX "^CMAKE_CXX_COMPILER_LAUNCHER:")
if(_cxx_cache_after)
    string(APPEND _errors "CMakeCache.txt gained a CMAKE_CXX_COMPILER entry\n")
endif()

if(_errors)
    message(FATAL_ERROR "wrapper OFF is not C-only:\n${_errors}")
endif()

message(STATUS "check_off_c_only: no CXX language, no pubnub_cpp target in ${PN_BUILD_DIR}")
