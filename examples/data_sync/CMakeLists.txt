# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.
#
# Examples for the Data Sync feature.
#
#   entities.c      -- create, read, paginated list, conditional JSON
#                      Patch update, and remove of an entity.
#   relationships.c -- link two entities, list links by entity A,
#                      conditional replace, and cleanup.
#   memberships.c   -- create a user and a channel, link them, list the
#                      channel's members, conditional updates, cleanup.
#   events.c        -- subscribe to an entity's channel and print the
#                      create, update and delete events (needs subscribe).
#
# All need a keyset with Data Sync enabled and the classes named in
# each file's header comment.

set(_pn_ds_examples entities relationships memberships)
if(PUBNUB_ENABLE_SUBSCRIBE)
    list(APPEND _pn_ds_examples events)
endif()

foreach(_pn_ds_example ${_pn_ds_examples})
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
