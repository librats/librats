cmake_minimum_required(VERSION 3.22.1)

# The project and library name must match `androidCxxLibName` in nitro.json: the
# generated autolinking .cmake adds its sources to a target of exactly this name,
# and the generated Kotlin loader calls System.loadLibrary("LibratsRN").
project(LibratsRN)

# C++20: Nitrogen's generated structs use defaulted operator==. librats itself is
# C++17 and compiles cleanly as C++20.
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(LibratsRN SHARED
    ../cpp/HybridNativeNode.cpp
    ../cpp/HybridNativeLibrary.cpp
    src/main/cpp/cpp-adapter.cpp
)
target_include_directories(LibratsRN PRIVATE ../cpp)

# --- librats core -----------------------------------------------------------
# Never duplicate LIBRARY_SOURCES (the same rule as android/ and ios/): configure
# the root build for this platform and pull it in.
#
# Resolve symlinks before walking up. An example app, and any npm/yarn workspace,
# reaches this package through a link (node_modules/react-native-librats -> ..),
# and CMAKE_CURRENT_SOURCE_DIR keeps the *linked* path, so a plain "../.." would
# land in node_modules rather than the repository root.
get_filename_component(LIBRATS_RN_ANDROID_DIR "${CMAKE_CURRENT_SOURCE_DIR}" REALPATH)
get_filename_component(LIBRATS_SOURCE_DIR "${LIBRATS_RN_ANDROID_DIR}/../.." REALPATH)
if(NOT EXISTS "${LIBRATS_SOURCE_DIR}/CMakeLists.txt")
    message(FATAL_ERROR
        "librats root CMakeLists.txt not found at ${LIBRATS_SOURCE_DIR}. This package "
        "builds the core from the repository it lives in; a published package would "
        "ship prebuilt libraries instead.")
endif()

set(RATS_BUILD_CLIENT   OFF CACHE BOOL "" FORCE)
set(RATS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(RATS_BUILD_TESTS    OFF CACHE BOOL "" FORCE)
set(RATS_CROSSCOMPILING ON  CACHE BOOL "" FORCE)
set(RATS_INSTALL        OFF CACHE BOOL "" FORCE)
set(RATS_STATIC_LIBRARY ON  CACHE BOOL "" FORCE)
set(RATS_SHARED_LIBRARY OFF CACHE BOOL "" FORCE)
# The binding calls the C++ Node API directly; the C ABI is not needed.
set(RATS_BINDINGS       OFF CACHE BOOL "" FORCE)

add_subdirectory(${LIBRATS_SOURCE_DIR} ${CMAKE_BINARY_DIR}/librats)
target_link_libraries(LibratsRN rats)

# --- Nitro ------------------------------------------------------------------
# The generated sources, plus NitroModules, JSI, fbjni and react-native (prefabs).
include(${CMAKE_CURRENT_SOURCE_DIR}/../nitrogen/generated/android/LibratsRN+autolinking.cmake)
