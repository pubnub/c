# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.
#
# Configure-diagnostic check for the C++ wrapper (run with cmake -P).
#
# Required -D inputs:
#   PN_SOURCE_DIR  SDK source root
#   PN_WORK_DIR    scratch build directory (recreated on every run)
#   PN_EXPECT      regular expression that the configure output must match
#   PN_EXTRA_ARGS  ';'-separated extra -D arguments
#
# The inner configure must SUCCEED and its output must contain the diagnostic,
# so an overridden user setting is never silent.

foreach(_var PN_SOURCE_DIR PN_WORK_DIR PN_EXPECT PN_EXTRA_ARGS)
    if(NOT DEFINED ${_var})
        message(FATAL_ERROR "configure_warns: ${_var} is required")
    endif()
endforeach()

file(REMOVE_RECURSE "${PN_WORK_DIR}")
file(MAKE_DIRECTORY "${PN_WORK_DIR}")

execute_process(
    COMMAND
        "${CMAKE_COMMAND}" -S "${PN_SOURCE_DIR}" -B "${PN_WORK_DIR}" -DPUBNUB_ENABLE_CPP_WRAPPER=ON
        -DPUBNUB_BUILD_TESTS=OFF ${PN_EXTRA_ARGS}
    RESULT_VARIABLE _result
    OUTPUT_VARIABLE _out
    ERROR_VARIABLE _err
)

if(NOT _result EQUAL 0)
    message(FATAL_ERROR "configure failed (${_result}) for: ${PN_EXTRA_ARGS}\n${_out}\n${_err}")
endif()

if(NOT "${_out}${_err}" MATCHES "${PN_EXPECT}")
    message(
        FATAL_ERROR
        "configure succeeded but the output does not match '${PN_EXPECT}':\n${_out}\n${_err}"
    )
endif()

message(STATUS "configure_warns: diagnostic present (${PN_EXPECT})")
