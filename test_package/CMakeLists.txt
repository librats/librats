cmake_minimum_required(VERSION 3.25)
project(test_package CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(rats CONFIG REQUIRED)

# A shared library offers the C API alone; a static one the C++ API as well.
get_target_property(_rats_type rats::rats TYPE)
if(_rats_type STREQUAL "SHARED_LIBRARY")
    add_executable(test_package test_package_c_api.cpp)
else()
    add_executable(test_package test_package.cpp)
endif()
target_link_libraries(test_package PRIVATE rats::rats)
