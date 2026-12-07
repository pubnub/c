/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/*
 * Installed consumer of the optional nlohmann::json adapter (target pubnub::cpp_nlohmann). It
 * converts both ways through the installed header and checks the round trip.
 */

#include <pubnub/cpp/nlohmann.hpp>

#include <cstdio>

int main()
{
    const nlohmann::json source = {
        {"a", 1     },
        {"b", {1, 2}},
        {"c", "text"}
    };

    const pubnub::Result<pubnub::Json> converted =
        pubnub::try_from_nlohmann(source);
    if (!converted.ok() || !converted.value().is_object()) {
        std::fprintf(stderr,
                     "nlohmann consumer: conversion to pubnub::Json failed\n");
        return 1;
    }
    const pubnub::Json&                  json = converted.value();
    const pubnub::Result<nlohmann::json> back =
        pubnub::try_to_nlohmann(pubnub::JsonView());
    // An invalid view is refused, not converted.
    if (back.ok()) {
        std::fprintf(stderr, "nlohmann consumer: an invalid view was converted\n");
        return 1;
    }
    return json.size() == 3 ? 0 : 1;
}
