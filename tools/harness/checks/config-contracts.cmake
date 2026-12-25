# Run through verify --profile config-contracts. Each probe receives a fresh build directory.
# A negative case must fail for its specific diagnostic; unrelated errors never satisfy it.
cmake_minimum_required(VERSION 3.20)
if(NOT IS_DIRECTORY "${PN_ROOT}/cmake" OR NOT DEFINED PN_WORK)
    message(FATAL_ERROR "PN_ROOT and PN_WORK are required")
endif()
file(MAKE_DIRECTORY "${PN_WORK}")
function(probe name expected diagnostic)
    set(build "${PN_WORK}/${name}")
    if(EXISTS "${build}")
        message(FATAL_ERROR "Probe directory already exists; use a fresh run: ${build}")
    endif()
    execute_process(
        COMMAND
            "${CMAKE_COMMAND}" -S "${PN_ROOT}/tools/harness/checks/config-probe" -B "${build}"
            "-DPN_ROOT=${PN_ROOT}" "-DPN_CASE=${name}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )
    set(log "${output}\n${error}")
    file(WRITE "${PN_WORK}/${name}.log" "${log}")
    # CMake may wrap diagnostic text according to terminal width.
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${log}")
    if(expected STREQUAL "success")
        if(NOT result STREQUAL "0")
            message(FATAL_ERROR "FAIL ${name}: ${result}; log=${PN_WORK}/${name}.log")
        endif()
    elseif(NOT result MATCHES "^[1-9][0-9]*$" OR NOT normalized MATCHES "${diagnostic}")
        message(
            FATAL_ERROR
            "FAIL ${name}: expected diagnostic absent or unexpected success; log=${PN_WORK}/${name}.log"
        )
    endif()
    message(STATUS "PASS ${name}: expected ${expected}; log=${PN_WORK}/${name}.log")
endfunction()
probe(optional-openssl success "")
probe(required-openssl failure "CMAKE_DISABLE_FIND_PACKAGE_OpenSSL.*REQUIRED")
probe(relative-openssl failure "is relative but OPENSSL_ROOT_DIR is not set")
probe(
    cjson-arena
    failure
    "PUBNUB_PROVIDER_SERIALIZATION=cjson requires PUBNUB_PROVIDER_ALLOCATOR=stdlib"
)
probe(jsmn-arena success "")
