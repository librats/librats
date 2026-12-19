#pragma once

// What a socket, or what stands for one, is ready for: libdegitx's IoEvents, with names for the
// events librats raises itself. A connection whose bytes come out of another peer's connection
// (transport/relay_link.h) or off a shared datagram socket (transport/udp_mux.h) has no socket to
// watch; the module that feeds it tells it the same things an event loop would.

#include <degitx/async/event_loop.hpp>

namespace librats {

using degitx::async::IoEvents;

inline constexpr IoEvents kReadable{IoEvents::kReadable}; // something to read, or the end of it
inline constexpr IoEvents kWritable{IoEvents::kWritable}; // room to write, or a finished connect
inline constexpr IoEvents kBroken{IoEvents::kError};      // it failed

} // namespace librats
