/* Copyright (c) PubNub Inc. */
/* See LICENSE in the root directory of this source tree. */

/**
 * @file pubnub.hpp
 * @brief Umbrella header of the header-only C++11 wrapper over the PubNub C API.
 *
 * Includes the public C umbrella header, the wrapper value types, @c Client, @c Future and the
 * feature wrappers enabled in this build.
 */

#ifndef PUBNUB_CPP_PUBNUB_HPP
#define PUBNUB_CPP_PUBNUB_HPP

#include "pubnub/pubnub.h"

#include "pubnub/cpp/client.hpp"
#include "pubnub/cpp/config.hpp"
#include "pubnub/cpp/error.hpp"
#include "pubnub/cpp/features/access.hpp"
#include "pubnub/cpp/features/app_context.hpp"
#include "pubnub/cpp/features/channel_groups.hpp"
#include "pubnub/cpp/features/crypto.hpp"
#include "pubnub/cpp/features/files.hpp"
#include "pubnub/cpp/features/history.hpp"
#include "pubnub/cpp/features/message_actions.hpp"
#include "pubnub/cpp/features/presence.hpp"
#include "pubnub/cpp/features/publish.hpp"
#include "pubnub/cpp/features/push.hpp"
#include "pubnub/cpp/features/signal.hpp"
#include "pubnub/cpp/features/time.hpp"
#include "pubnub/cpp/future.hpp"
#include "pubnub/cpp/json.hpp"
#include "pubnub/cpp/listener.hpp"
#include "pubnub/cpp/providers/allocator.hpp"
#include "pubnub/cpp/providers/crypto.hpp"
#include "pubnub/cpp/providers/logger.hpp"
#include "pubnub/cpp/providers/platform.hpp"
#include "pubnub/cpp/providers/serialization.hpp"
#include "pubnub/cpp/providers/transport.hpp"
#include "pubnub/cpp/result.hpp"
#include "pubnub/cpp/string_view.hpp"
#include "pubnub/cpp/subscribe.hpp"

#endif /* PUBNUB_CPP_PUBNUB_HPP */
