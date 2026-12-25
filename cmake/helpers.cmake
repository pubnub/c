# Copyright (c) PubNub Inc.
# See LICENSE in the root directory of this source tree.
#
# Internal build helpers shared across the SDK's CMake tree.

# _pn_sdk_library(<target> [sources...])
#
# Create an OBJECT library and register it for aggregation into the
# final `pubnub` target. All internal SDK targets (pn_* and
# pubnub_provider_*) must use this instead of bare add_library().
#
# Sources may be passed inline or added later via target_sources().
function(_pn_sdk_library target)
    add_library(${target} OBJECT ${ARGN})
    set_property(GLOBAL APPEND PROPERTY PN_ALL_OBJECT_TARGETS ${target})
endfunction()

# _pn_derive_profile_embedded(<out_var>)
#
# Derive the internal embedded-vs-hosted profile signal that config_internal.h
# consumes as PN_PROFILE_EMBEDDED. Constrained targets (the "embedded" profile
# or any no-heap configuration) enforce tight socket-transport stack/resource
# ceilings; hosted targets relax them. Sets <out_var> to exactly 1 or 0 in the
# CALLER's scope so it is visible to the configure_file(config_internal.h.in)
# call that must follow it.
#
# The "embedded" profile and PUBNUB_CFG_NO_HEAP are decoupled deliberately: a
# hosted OS build may opt into no-heap and must still select the tight ceilings.
# Do not collapse this to a single variable. This is the single source of truth
# for the derivation — every configure_file(config_internal.h.in) site must call
# it first (host build and ESP-IDF build both do).
function(_pn_derive_profile_embedded out_var)
    if(PUBNUB_PROFILE STREQUAL "embedded" OR PUBNUB_CFG_NO_HEAP)
        set(${out_var} 1 PARENT_SCOPE)
    else()
        set(${out_var} 0 PARENT_SCOPE)
    endif()
endfunction()

# _pn_collect_package_link_items(<items_var> <packages_var> <blockers_var>)
#
# Walks the link closure of the SDK object libraries (PN_ALL_OBJECT_TARGETS) and reports what a
# consumer of the installed STATIC pubnub library must link besides it: imported targets and
# plain library names (<items_var>), the find_package names that provide the imported targets
# (<packages_var>) and the reasons the closure cannot be described by an installed package
# (<blockers_var>: a target built in this tree such as a fetched libcurl or zlib, an imported
# target of an unknown package, or a generator expression). pn_* / pubnub_* targets are the SDK's
# own and are followed, never reported; they are never exported (see the install rules).
function(_pn_collect_package_link_items items_var packages_var blockers_var)
    get_property(_queue GLOBAL PROPERTY PN_ALL_OBJECT_TARGETS)
    set(_seen "")
    set(_items "")
    set(_packages "")
    set(_blockers "")
    # Packages that provide an imported target the install can re-find for the consumer.
    set(_known_packages CURL OpenSSL ZLIB Threads)
    while(_queue)
        list(POP_FRONT _queue _target)
        if(_target IN_LIST _seen)
            continue()
        endif()
        list(APPEND _seen "${_target}")
        foreach(_prop LINK_LIBRARIES INTERFACE_LINK_LIBRARIES)
            get_target_property(_libs ${_target} ${_prop})
            if(NOT _libs)
                continue()
            endif()
            foreach(_lib IN LISTS _libs)
                if(_lib MATCHES "^\\$<LINK_ONLY:(.*)>$")
                    set(_lib "${CMAKE_MATCH_1}")
                endif()
                if(_lib MATCHES "^\\$<")
                    # Conditional links of the SDK's own features ($<$<BOOL:ON>:pn_feature_x>)
                    # are followed; any other expression cannot be described by the package.
                    string(REGEX MATCHALL "(pn|pubnub)_[A-Za-z0-9_]+" _own "${_lib}")
                    if(_own AND NOT _lib MATCHES "::")
                        foreach(_own_target IN LISTS _own)
                            # A feature that is OFF has no target; the condition never links it.
                            if(TARGET ${_own_target})
                                list(APPEND _queue ${_own_target})
                            endif()
                        endforeach()
                    else()
                        list(APPEND _blockers "${_target} links the generator expression ${_lib}")
                    endif()
                elseif(TARGET ${_lib} AND NOT _lib MATCHES "::")
                    # The SDK's own target (followed) or an unexported target of this tree.
                    if(_lib MATCHES "^(pn_|pubnub_)")
                        list(APPEND _queue "${_lib}")
                    else()
                        list(APPEND _blockers "${_lib} is built in this tree and is not installed")
                    endif()
                elseif(_lib MATCHES "::")
                    # Namespaced: an imported target of a find_package package. Imported targets
                    # are directory scoped and may be invisible here, so the name decides, except
                    # for an alias of a target built in this tree (a fetched libcurl).
                    set(_imported TRUE)
                    if(TARGET ${_lib})
                        get_target_property(_imported ${_lib} IMPORTED)
                    endif()
                    string(REGEX REPLACE "::.*$" "" _package "${_lib}")
                    if(NOT _imported)
                        list(APPEND _blockers "${_lib} is built in this tree and is not installed")
                    elseif(_package IN_LIST _known_packages)
                        list(APPEND _items "${_lib}")
                        list(APPEND _packages "${_package}")
                    else()
                        list(APPEND _blockers "${_lib} comes from an unknown package")
                    endif()
                else()
                    # A plain library name or flag (m, resolv, ws2_32, ...).
                    list(APPEND _items "${_lib}")
                endif()
            endforeach()
        endforeach()
    endwhile()
    list(REMOVE_DUPLICATES _items)
    list(REMOVE_DUPLICATES _packages)
    list(REMOVE_DUPLICATES _blockers)
    set(${items_var} "${_items}" PARENT_SCOPE)
    set(${packages_var} "${_packages}" PARENT_SCOPE)
    set(${blockers_var} "${_blockers}" PARENT_SCOPE)
endfunction()
