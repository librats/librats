#pragma once

// Where librats' log goes when the program cannot say so itself.
//
// librats logs through degitx::log (librats/core/log.h) and installs no sinks: a C++ program adds
// its own with degitx::log::add_sink(). A program that reaches librats through a binding (the C
// ABI, React Native) cannot, so the binding manages the outputs here, process-wide:
//  - the console: stderr, or logcat on Android, where an app's stderr goes nowhere. Installed by
//    the first call below, and replaced while a sink is set with set_sink();
//  - a file, optional, rotated at 10 MiB with 5 old files kept.
//
// Thread-safety: every function is thread-safe. None may be called from inside a sink (the
// logger aborts: it would deadlock).

#include "librats/core/result.h"
#include "librats/util/rats_export.h"

#include <degitx/log/category.hpp>
#include <degitx/log/sink.hpp>

#include <memory>
#include <string_view>

namespace librats::log_output {

// Installs the console unless an earlier call here chose the outputs already.
RATS_API void use_defaults();

// The level of every category (degitx::log::set_levels with a bare level). Installs the defaults.
RATS_API void set_level(degitx::log::Level level);

// Also writes to `path`, creating its directory; an empty path stops file logging. The previous
// file is closed either way. Installs the defaults.
RATS_API Status set_file(std::string_view path);

// Hands every record to `sink` instead of the console; nullptr goes back to the console. When
// this returns, the previous sink is not called any more.
RATS_API void set_sink(std::shared_ptr<degitx::log::Sink> sink);

} // namespace librats::log_output
