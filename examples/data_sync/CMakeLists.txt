# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.
#
# Examples for the Data Sync feature (custom entities and relationships).
#
#   entities.c      -- create, read, paginated list, conditional JSON
#                      Patch update, and remove of an entity.
#   relationships.c -- link two entities, list links by entity A,
#                      conditional replace, and cleanup.
#
# Both need a keyset with Data Sync enabled and the classes named in
# each file's header comment.

foreach(_pn_ds_example entities relationships)
    set(_pn_ds_target example_data_sync_${_pn_ds_example})
    add_executable(${_pn_ds_target} ${_pn_ds_example}.c)
    target_link_libraries(${_pn_ds_target} PRIVATE pubnub)
    set_target_properties(
        ${_pn_ds_target}
        PROPERTIES C_STANDARD ${PUBNUB_C_STANDARD} C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
    )
    pubnub_target_warnings(${_pn_ds_target})
    pubnub_target_sanitizers(${_pn_ds_target})
endforeach()
