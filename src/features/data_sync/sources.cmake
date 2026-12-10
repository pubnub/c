# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.

set(PN_FEATURE_DATA_SYNC_SOURCES
    "${CMAKE_CURRENT_LIST_DIR}/data_sync_api_common.c"
    "${CMAKE_CURRENT_LIST_DIR}/data_sync_api_entity.c"
    "${CMAKE_CURRENT_LIST_DIR}/data_sync_api_relationship.c"
    "${CMAKE_CURRENT_LIST_DIR}/data_sync_wire_common.c"
    "${CMAKE_CURRENT_LIST_DIR}/data_sync_wire_body.c"
    "${CMAKE_CURRENT_LIST_DIR}/data_sync_wire_parse.c"
)
