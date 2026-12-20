#include "HybridNativeLibrary.hpp"

#include <librats/core/log_output.h>
#include <librats/util/version.h>

#include <degitx/log/category.hpp>
#include <degitx/log/sink.hpp>

#include <memory>
#include <stdexcept>
#include <utility>

namespace margelo::nitro::librats {

namespace {

using LogSink = std::function<void(const std::string&, const std::string&, const std::string&)>;

/// Hands records to JS, escaped to one line (they quote network input). The call
/// is queued for the JS thread, so it never holds up the thread that logged.
class JsSink final : public degitx::log::Sink {
 public:
  explicit JsSink(LogSink sink) : sink_(std::move(sink)) {}

  void write(const degitx::log::Record& record) noexcept override {
    std::string message;
    degitx::log::append_escaped(message, record.message);
    sink_(levelName(record.level), std::string(record.category->name()), message);
  }

 private:
  static const char* levelName(degitx::log::Level level) {
    using degitx::log::Level;
    switch (level) {
      case Level::trace:
      case Level::debug: return "debug";
      case Level::info: return "info";
      case Level::warn: return "warn";
      default: return "error";
    }
  }

  LogSink sink_;
};

}  // namespace

HybridNativeLibrary::~HybridNativeLibrary() {
  if (hasLogCallback_) ::librats::log_output::set_sink(nullptr);
}

void HybridNativeLibrary::setLogCallback(const std::optional<LogSink>& sink) {
  ::librats::log_output::set_sink(sink ? std::make_shared<JsSink>(*sink) : nullptr);
  hasLogCallback_ = sink.has_value();
}

void HybridNativeLibrary::setLogLevel(const std::string& level) {
  using degitx::log::Level;
  Level value;
  if (level == "debug") value = Level::debug;
  else if (level == "info") value = Level::info;
  else if (level == "warn") value = Level::warn;
  else if (level == "error") value = Level::error;
  else throw std::invalid_argument("log level must be 'debug', 'info', 'warn' or 'error', not '" + level + "'");
  ::librats::log_output::set_level(value);
}

void HybridNativeLibrary::setLogFile(const std::optional<std::string>& path) {
  if (::librats::Status opened = ::librats::log_output::set_file(path.value_or("")); !opened) {
    throw std::runtime_error(opened.error().message());
  }
}

std::string HybridNativeLibrary::getVersion() { return ::librats::version::STRING; }

}  // namespace margelo::nitro::librats
