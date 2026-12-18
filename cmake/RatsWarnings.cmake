# Compiler warnings and conformance flags of librats' own targets.
#
# The same set as libdegitx's (cmake/DegitxCompiler.cmake in external/libdegitx): librats is
# migrating onto libdegitx and its code is held to the same standard. Keep the lists in sync with
# libdegitx's when they change there. Applied per target, never through add_compile_options() or
# CMAKE_<LANG>_FLAGS, so neither libdegitx's targets nor GoogleTest nor a consumer that embeds
# librats inherit them.
#
# C sources (the vendored primitives in src/librats/crypto) get only the base set: they are
# ported reference code, kept close to upstream.

include_guard(GLOBAL)

set(_rats_warnings_msvc
    /W4
    /w14062 # enumerator not handled in switch
    /w14242 /w14254 # narrowing conversions
    /w14263 # member function hides a virtual function
    /w14265 # class with virtual functions has a non-virtual destructor
    /w14296 # expression is always true/false
    /w14826 # sign-extending conversion
    /w14905 /w14906 # string literal casts
    /w14928 # illegal copy-initialization
)

set(_rats_warnings_gnu_base -Wall -Wextra -Wpedantic)
set(_rats_warnings_gnu_cxx
    -Wshadow
    -Wconversion
    -Wsign-conversion
    -Wnon-virtual-dtor
    -Wold-style-cast
    -Woverloaded-virtual
    -Wcast-align
    -Wdouble-promotion
    -Wformat=2
    -Wimplicit-fallthrough
    -Wundef
    -Wmissing-declarations
)
set(_rats_warnings_gcc_only -Wduplicated-cond -Wduplicated-branches -Wlogical-op)
set(_rats_warnings_clang_only -Wextra-semi -Wcomma -Wnull-dereference)
set(_rats_warnings_clang_cl
    -Wshadow -Wconversion -Wsign-conversion -Wold-style-cast -Wundef ${_rats_warnings_clang_only})

# rats_target_options(<target>): warnings (errors with RATS_WARNINGS_AS_ERRORS) and, for MSVC,
# the standard-conformance switches libdegitx is built with. A list inside a generator expression
# is quoted, or CMake would split the expression at its semicolons.
function(rats_target_options target)
    set(cxx "$<COMPILE_LANGUAGE:CXX>")
    if(CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
        target_compile_options(${target} PRIVATE ${_rats_warnings_msvc} /utf-8
            "$<${cxx}:/permissive-;/Zc:inline;/EHsc>")
        # fopen, sscanf, strncpy, ... are standard C; their Annex K "_s" replacements are
        # MSVC-only. Deprecations of Windows APIs (C4996 too) are not covered by this.
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            # clang-cl understands GNU-style warning flags as well.
            target_compile_options(${target} PRIVATE "$<${cxx}:${_rats_warnings_clang_cl}>")
        else()
            target_compile_options(${target} PRIVATE
                "$<${cxx}:/Zc:preprocessor;/Zc:__cplusplus;/volatile:iso>")
        endif()
        if(RATS_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE ${_rats_warnings_gnu_base}
            "$<${cxx}:${_rats_warnings_gnu_cxx}>")
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            target_compile_options(${target} PRIVATE "$<${cxx}:${_rats_warnings_gcc_only}>")
        else()
            target_compile_options(${target} PRIVATE "$<${cxx}:${_rats_warnings_clang_only}>")
        endif()
        if(RATS_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()
