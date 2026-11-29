#include "HybridNativeLibrary.hpp"

#include <librats/util/version.h>

// logger.h names its levels DEBUG and ERROR. CocoaPods defines DEBUG=1 in a
// pod's Debug configuration (and windows.h defines ERROR), which would rewrite
// the enum; the macros are set aside for the include and restored after it, and
// the levels are reached by value, never by name.
#pragma push_macro("DEBUG")
#pragma push_macro("ERROR")
#undef DEBUG
#undef ERROR
#include <librats/util/logger.h>
#pragma pop_macro("ERROR")
#pragma pop_macro("DEBUG")

#include <stdexcept>

namespace margelo::nitro::librats {

void HybridNativeLibrary::setLogLevel(const std::string& level) {
  int value;  // LogLevel's values, in order
  if (level == "debug") value = 0;
  else if (level == "info") value = 1;
  else if (level == "warn") value = 2;
  else if (level == "error") value = 3;
  else throw std::invalid_argument("log level must be 'debug', 'info', 'warn' or 'error', not '" + level + "'");
  ::librats::Logger::getInstance().set_log_level(static_cast<::librats::LogLevel>(value));
}

void HybridNativeLibrary::setLogFile(const std::optional<std::string>& path) {
  auto& logger = ::librats::Logger::getInstance();
  if (path && !path->empty()) {
    logger.set_log_file_path(*path);
    logger.set_file_logging_enabled(true);
  } else {
    logger.set_file_logging_enabled(false);
  }
}

std::string HybridNativeLibrary::getVersion() { return ::librats::version::STRING; }

}  // namespace margelo::nitro::librats
