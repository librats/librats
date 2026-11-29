#pragma once

#include "HybridNativeLibrarySpec.hpp"

namespace margelo::nitro::librats {

/// Process-wide settings: they belong to the library, not to any one node.
class HybridNativeLibrary : public HybridNativeLibrarySpec {
 public:
  HybridNativeLibrary() : HybridObject(TAG) {}

  void setLogLevel(const std::string& level) override;
  void setLogFile(const std::optional<std::string>& path) override;
  std::string getVersion() override;
};

}  // namespace margelo::nitro::librats
