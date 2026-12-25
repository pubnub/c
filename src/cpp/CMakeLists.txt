# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.

# Header-only C++11 wrapper over the public C API. The headers live in
# include/pubnub/cpp/; this directory holds only the target definition.
add_library(pubnub_cpp INTERFACE)
add_library(pubnub::cpp ALIAS pubnub_cpp)
target_compile_features(pubnub_cpp INTERFACE cxx_std_11)
target_link_libraries(pubnub_cpp INTERFACE pubnub_public_headers)
# The wrapper calls the C library, so the installed target carries it. In the build tree the
# tests choose the library themselves (a shared build links the static test copy that keeps the
# hidden pn_* symbols visible), hence the link is install-only.
target_link_libraries(pubnub_cpp INTERFACE $<INSTALL_INTERFACE:pubnub::pubnub>)
# Throw policy (include/pubnub/cpp/detail/exceptions.hpp): the definition is carried by the
# installed target so consumers compile the headers with the policy the package was built with.
# It is added only when ON; the header defaults to 0.
if(PUBNUB_CPP_EXCEPTIONS)
    target_compile_definitions(pubnub_cpp INTERFACE PUBNUB_CPP_EXCEPTIONS=1)
endif()
set_target_properties(pubnub_cpp PROPERTIES EXPORT_NAME cpp)
install(TARGETS pubnub_cpp EXPORT PubNubTargets)

# Optional adapter between nlohmann::json and pubnub::Json (include/pubnub/cpp/nlohmann.hpp).
# The header is always installed with the others but is usable only by consumers that link this
# target, which brings in nlohmann_json::nlohmann_json. The root CMakeLists.txt rejects the option
# without the wrapper.
if(PUBNUB_CPP_NLOHMANN_JSON)
    pubnub_resolve_nlohmann_json()
    add_library(pubnub_cpp_nlohmann INTERFACE)
    add_library(pubnub::cpp_nlohmann ALIAS pubnub_cpp_nlohmann)
    target_link_libraries(pubnub_cpp_nlohmann INTERFACE pubnub_cpp nlohmann_json::nlohmann_json)
    set_target_properties(pubnub_cpp_nlohmann PROPERTIES EXPORT_NAME cpp_nlohmann)
    install(TARGETS pubnub_cpp_nlohmann EXPORT PubNubTargets)
endif()
