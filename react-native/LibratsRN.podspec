require "json"
require "fileutils"

# Resolve symlinks first: an app reaches this package through
# node_modules/react-native-librats -> .., and walking up from the linked path
# would land in node_modules instead of the librats repository.
root = File.realpath(__dir__)
package = JSON.parse(File.read(File.join(root, "package.json"), encoding: "UTF-8"))

# --- librats core -----------------------------------------------------------
# The core comes in as the XCFramework ios/build-xcframework.sh builds from the
# C++ sources, never by listing those sources here. Built at the first
# `pod install` when it is missing -- here rather than in prepare_command,
# which CocoaPods skips for a local path pod, i.e. for every app that links this
# package from a checkout. A published package ships the XCFramework instead and
# this does nothing.
xcframework = File.join(root, "ios", "CLibrats.xcframework")
unless File.exist?(xcframework)
  repo_build = File.expand_path("../ios/build", root)
  built = File.join(repo_build, "CLibrats.xcframework")
  unless File.exist?(built)
    script = File.expand_path("../ios/build-xcframework.sh", root)
    raise "[librats] #{script} not found: build CLibrats.xcframework and put it in #{xcframework}" unless File.exist?(script)
    Pod::UI.puts "[librats] building CLibrats.xcframework from the C++ core (first pod install only)..."
    system(script, "--no-macos", repo_build) or raise "[librats] #{script} failed"
  end
  FileUtils.mkdir_p(File.dirname(xcframework))
  FileUtils.cp_r(built, xcframework)
end

Pod::Spec.new do |s|
  # Must match `iosModuleName` in nitro.json: the clang module the generated
  # code compiles into.
  s.name         = "LibratsRN"
  s.version      = package["version"]
  s.summary      = package["description"]
  s.license      = package["license"]
  s.authors      = "librats"
  s.homepage     = "https://github.com/DEgITx/librats"
  s.platforms    = { :ios => "16.3" }
  # submodules: the core build needs degitx common (external/common).
  s.source       = { :git => "https://github.com/DEgITx/librats.git", :tag => "v#{s.version}", :submodules => true }

  # The binding's own C++, the one implementation shared with Android.
  s.source_files = "cpp/**/*.{hpp,cpp}"
  s.vendored_frameworks = "ios/CLibrats.xcframework"

  # Nitro's generated sources, the NitroModules dependency, C++20 settings.
  load File.join(root, "nitrogen/generated/ios/LibratsRN+autolinking.rb")
  add_nitrogen_files(s)

  # No HEADER_SEARCH_PATHS for the XCFramework, on purpose. CocoaPods adds
  # $(PODS_XCFRAMEWORKS_BUILD_DIR)/LibratsRN/Headers, the slice being built, so
  # "librats/node/node.h" resolves exactly as it does in-tree. Naming the slices
  # by hand puts two copies of the framework's module map in scope ("redefinition
  # of module 'CLibrats'"), and an SDK-conditional HEADER_SEARCH_PATHS[sdk=...]
  # replaces the unconditional value instead of extending it, dropping every
  # React header.
  s.pod_target_xcconfig = (s.attributes_hash["pod_target_xcconfig"] || {}).merge({
    "CLANG_CXX_LIBRARY" => "libc++",
  })

  install_modules_dependencies(s) if respond_to?(:install_modules_dependencies)
end
