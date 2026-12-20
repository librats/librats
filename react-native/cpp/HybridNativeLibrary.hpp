#pragma once

#include "HybridNativeLibrarySpec.hpp"

#include <functional>
#include <optional>
#include <string>

namespace margelo::nitro::librats {

/// Process-wide settings: they belong to the library, not to any one node.
class HybridNativeLibrary : public HybridNativeLibrarySpec {
 public:
  HybridNativeLibrary() : HybridObject(TAG) {}
  /// Takes the log callback back: the JS runtime it belongs to is going away.
  ~HybridNativeLibrary() override;

  void setLogLevel(const std::string& level) override;
  void setLogFile(const std::optional<std::string>& path) override;
  void setLogCallback(const std::optional<std::function<void(const std::string&, const std::string&,
                                                             const std::string&)>>& sink) override;
  std::string getVersion() override;

 private:
  bool hasLogCallback_ = false;
};

}  // namespace margelo::nitro::librats
