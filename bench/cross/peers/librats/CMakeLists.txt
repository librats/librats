# The librats peer of the cross-library benchmark, and the UDP path emulator.
# Builds against any librats checkout, so an old release can be measured with the
# same code as the current one:
#   cmake -S . -B build -DLIBRATS_ROOT=/path/to/librats
cmake_minimum_required(VERSION 3.25)
project(librats_cross_bench C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

set(LIBRATS_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../.." CACHE PATH "librats checkout to measure")

foreach(opt RATS_BUILD_TESTS RATS_BUILD_CLIENT RATS_BUILD_EXAMPLES RATS_BINDINGS RATS_INSTALL RATS_SHARED_LIBRARY)
    set(${opt} OFF CACHE BOOL "" FORCE)
endforeach()
set(RATS_STATIC_LIBRARY ON CACHE BOOL "" FORCE)
add_subdirectory(${LIBRATS_ROOT} librats_build EXCLUDE_FROM_ALL)

find_package(Threads REQUIRED)
add_executable(peer_librats peer.cpp)
target_link_libraries(peer_librats PRIVATE rats Threads::Threads)

add_executable(udp_path ../../tools/udp_path.cpp)
if(WIN32)
    target_link_libraries(udp_path PRIVATE ws2_32 winmm)
endif()
if(MINGW)
    target_link_options(peer_librats PRIVATE -static)
    target_link_options(udp_path PRIVATE -static)
endif()
