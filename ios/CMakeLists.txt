cmake_minimum_required(VERSION 3.25)

# ---------------------------------------------------------------------------
# Apple build of librats: one slice of CLibrats.xcframework.
#
# Like android/src/main/cpp/CMakeLists.txt it never duplicates the source list.
# The root CMakeLists.txt owns LIBRARY_SOURCES and the generated version.h /
# features.h; this file only configures that build for an Apple platform and
# pulls it in with add_subdirectory. `cmake --install` then stages the static
# library, the header tree and the module map the slice is assembled from.
#
# The platform comes from the caller, because the slices differ only in it.
# build-xcframework.sh drives all of them; one by hand:
#
#   cmake -S ios -B build/ios-device -DCMAKE_SYSTEM_NAME=iOS \
#         -DCMAKE_OSX_SYSROOT=iphoneos -DCMAKE_OSX_ARCHITECTURES=arm64 \
#         -DCMAKE_OSX_DEPLOYMENT_TARGET=16.3
#   cmake -S ios -B build/ios-macos -DCMAKE_OSX_ARCHITECTURES="arm64;x86_64" \
#         -DCMAKE_OSX_DEPLOYMENT_TARGET=13.3
# ---------------------------------------------------------------------------

project(librats_apple C CXX)

if(NOT APPLE)
    message(FATAL_ERROR "ios/ builds librats for Apple platforms; configure it on macOS.")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "iOS")
    # A try_compile for iOS links a full executable, which the SDK expects to be
    # signed and bundled, so the root's check_cxx_source_compiles() probes would
    # fail for reasons unrelated to what they ask. Compiling them to a static
    # library keeps them meaningful. The one consequence: the HAVE_BUILTIN_ATOMIC64
    # probe becomes a compile check and always says "builtin" -- the right answer
    # for every iOS target, all of which are 64-bit.
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    set(RATS_CROSSCOMPILING ON CACHE BOOL "Cross-compiling to iOS" FORCE)
endif()

set(LIBRATS_SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/..)
if(NOT EXISTS "${LIBRATS_SOURCE_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "librats root CMakeLists.txt not found at ${LIBRATS_SOURCE_DIR}.")
endif()

# Static on purpose: it links into the app binary, so there is no embedded dylib
# to code-sign and no dynamic-loader work at launch.
set(RATS_STATIC_LIBRARY ON  CACHE BOOL "" FORCE)
set(RATS_SHARED_LIBRARY OFF CACHE BOOL "" FORCE)
# The C ABI is what Swift imports; React Native uses the C++ headers of the same
# slice, so both are built and installed.
set(RATS_BINDINGS       ON  CACHE BOOL "" FORCE)
set(RATS_INSTALL        ON  CACHE BOOL "" FORCE)
set(RATS_BUILD_CLIENT   OFF CACHE BOOL "" FORCE)
set(RATS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
# GoogleTest host binaries cannot run on a device; the Swift package's own tests
# cover this build instead (see README.md).
set(RATS_BUILD_TESTS    OFF CACHE BOOL "" FORCE)

add_subdirectory(${LIBRATS_SOURCE_DIR} ${CMAKE_BINARY_DIR}/librats)

if(NOT TARGET rats)
    message(FATAL_ERROR "the root CMakeLists.txt did not create the 'rats' target")
endif()

# Bitcode is gone from Xcode and rejected by the App Store; keep anything from
# re-adding it to the archive handed to xcodebuild -create-xcframework.
set_target_properties(rats PROPERTIES XCODE_ATTRIBUTE_ENABLE_BITCODE NO)

# The module map is what makes the C ABI importable from Swift (`import CLibrats`)
# with no shim. clang resolves its header paths relative to the map, so it sits at
# the root of the header tree, beside librats/. Here it must not sit beside
# Package.swift: SwiftPM would take the package for a system library and ignore its targets.
include(GNUInstallDirs)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/CLibrats/module.modulemap
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

message(STATUS "librats apple slice: ${CMAKE_SYSTEM_NAME} sysroot=${CMAKE_OSX_SYSROOT} "
               "arch=${CMAKE_OSX_ARCHITECTURES} min=${CMAKE_OSX_DEPLOYMENT_TARGET}")
