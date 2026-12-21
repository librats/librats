#include "librats/core/log_output.h"

#include <degitx/log/logger.hpp>
#include <degitx/log/sinks.hpp>
#include <degitx/sys/file.hpp>
#include <degitx/sys/paths.hpp>

#include <mutex>
#include <utility>

namespace librats::log_output {
namespace {

namespace dlog = degitx::log;

struct Outputs {
    std::mutex mutex;
    bool chosen = false;
    std::shared_ptr<dlog::Sink> console; // the console, or the sink set with set_sink()
    std::shared_ptr<dlog::Sink> file;
};

Outputs& outputs() {
    static Outputs instance;
    return instance;
}

std::shared_ptr<dlog::Sink> console_output() {
#if defined(__ANDROID__)
    if (auto logcat = dlog::logcat_sink("librats")) {
        return *std::move(logcat);
    }
#endif
    return dlog::console_sink();
}

// Caller holds the mutex.
void install_defaults(Outputs& out) {
    if (out.chosen) {
        return;
    }
    out.chosen = true;
    out.console = console_output();
    dlog::add_sink(out.console);
}

} // namespace

void use_defaults() {
    auto& out = outputs();
    const std::lock_guard lock(out.mutex);
    install_defaults(out);
}

void set_level(dlog::Level level) {
    use_defaults();
    // A bare level is always a valid specification.
    static_cast<void>(dlog::set_levels(dlog::to_string(level)));
}

Status set_file(std::string_view path) {
    auto& out = outputs();
    const std::lock_guard lock(out.mutex);
    install_defaults(out);
    if (out.file) {
        dlog::remove_sink(*out.file);
        out.file.reset();
    }
    if (path.empty()) {
        return {};
    }

    if (const std::string_view directory = degitx::sys::parent_path(path); !directory.empty()) {
        // Not checked on its own: opening the file reports what is wrong.
        static_cast<void>(degitx::sys::create_directories(directory));
    }
    auto file = dlog::file_sink(path);
    if (!file) {
        return file.error().with_context("logging to {}", path);
    }
    out.file = *std::move(file);
    dlog::add_sink(out.file);
    return {};
}

void set_sink(std::shared_ptr<dlog::Sink> sink) {
    auto& out = outputs();
    const std::lock_guard lock(out.mutex);
    out.chosen = true;
    auto next = sink ? std::move(sink) : console_output();
    // The new output first, so no record is lost in between. remove_sink() waits for a delivery
    // in progress, so the old sink is idle once this returns.
    dlog::add_sink(next);
    if (out.console) {
        dlog::remove_sink(*out.console);
    }
    out.console = std::move(next);
}

} // namespace librats::log_output
