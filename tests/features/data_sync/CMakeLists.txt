# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.

pubnub_add_unit_test(test_feature_data_sync_wire_units SOURCES data_sync_wire_units.c LIBS pubnub)
target_include_directories(test_feature_data_sync_wire_units PRIVATE "${CMAKE_SOURCE_DIR}/src")

pubnub_add_unit_test(
    test_feature_data_sync_dispatch_units
    SOURCES data_sync_dispatch_units.c
    LIBS pubnub
)
target_include_directories(test_feature_data_sync_dispatch_units PRIVATE "${CMAKE_SOURCE_DIR}/src")

pubnub_add_unit_test(
    test_feature_data_sync_ownership_units
    SOURCES data_sync_ownership_units.c
    LIBS pubnub
)
target_include_directories(
    test_feature_data_sync_ownership_units
    PRIVATE "${CMAKE_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}/tests"
)

if(PUBNUB_ENABLE_SUBSCRIBE)
    pubnub_add_unit_test(
        test_feature_data_sync_events_units
        SOURCES data_sync_events_units.c
        LIBS pubnub
    )
endif()
