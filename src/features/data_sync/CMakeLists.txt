# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.

include(sources.cmake)

_pn_sdk_library(pn_feature_data_sync)
target_sources(pn_feature_data_sync PRIVATE ${PN_FEATURE_DATA_SYNC_SOURCES})

target_link_libraries(pn_feature_data_sync PRIVATE pn_core)

target_include_directories(
    pn_feature_data_sync
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${PN_SDK_SOURCE_ROOT}/src"
)

set_target_properties(
    pn_feature_data_sync
    PROPERTIES C_STANDARD ${PUBNUB_C_STANDARD} C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
)

pubnub_target_warnings(pn_feature_data_sync)
pubnub_target_sanitizers(pn_feature_data_sync)
