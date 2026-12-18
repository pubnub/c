# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.

set(PN_FEATURE_SUBSCRIBE_SOURCES
    "${CMAKE_CURRENT_LIST_DIR}/subscribe_api.c"
    "${CMAKE_CURRENT_LIST_DIR}/subscribe_effects.c"
    "${CMAKE_CURRENT_LIST_DIR}/subscribe_event_accessors.c"
    "${CMAKE_CURRENT_LIST_DIR}/subscribe_event_queue.c"
    "${CMAKE_CURRENT_LIST_DIR}/subscribe_manager.c"
    "${CMAKE_CURRENT_LIST_DIR}/subscribe_state.c"
    "${CMAKE_CURRENT_LIST_DIR}/subscribe_wire.c"
    "${CMAKE_CURRENT_LIST_DIR}/subscribe_wire_data_sync.c"
)
