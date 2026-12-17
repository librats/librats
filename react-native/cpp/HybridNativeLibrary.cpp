#include "HybridNativeLibrary.hpp"

#include <librats/core/log_output.h>
#include <librats/util/version.h>

#include <stdexcept>

namespace margelo::nitro::librats {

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
