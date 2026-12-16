cmake_minimum_required(VERSION 3.25)
project(librats_bench C CXX)  # C: the ported Noise primitives (bench_crypto) are .c

# ─────────────────────────────────────────────────────────────────────────────
#  Layout
#
#    framework/   the harness. Project-agnostic, no librats in it: the timing
#                 loop (bench.h) and the operator new/delete counters
#                 (alloc_track). Reusable anywhere.
#    support/     scaffolding a suite needs to exercise librats: mocked sockets,
#                 dataset generators. librats-specific, but not under test.
#    baseline/    frozen copies of the implementation each suite is measured
#                 *against*, in their own namespaces so old and new link into
#                 one binary. Never "fixed" — they must behave like what shipped.
#    suites/      the benchmarks themselves. One file, one executable.
#
#  Everything includes from the bench/ root, so a path says which layer it is:
#  #include "framework/bench.h", "support/net_mock.h", "baseline/stable_json.h".
# ─────────────────────────────────────────────────────────────────────────────

# Benchmarks must be optimized regardless of how the parent tree is configured.
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-O3 -DNDEBUG -fno-omit-frame-pointer)
elseif(MSVC)
    add_compile_options(/O2 /DNDEBUG)
    # With the Visual Studio (multi-config) generator CMAKE_BUILD_TYPE is ignored
    # and the default Debug config injects /RTC1, which is incompatible with /O2
    # (compiler error D8016). Strip the runtime-check flags from every config so
    # the bench is always optimized, regardless of how it's built.
    foreach(_cfg "" _DEBUG _RELWITHDEBINFO _MINSIZEREL _RELEASE)
        string(REGEX REPLACE "/RTC[1csu]+" "" CMAKE_CXX_FLAGS${_cfg} "${CMAKE_CXX_FLAGS${_cfg}}")
    endforeach()
endif()

set(LIBRATS_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")

# librats/util/rats_export.h includes the generated librats/util/features.h, so
# every source compiled straight in here needs it on the include path. The parent
# tree's copy lives in its binary dir and this is a standalone project that never
# configures it, so generate our own: every switch OFF, which is exactly
# what the suites want — they measure core/, wire/ and util/ code that no feature
# flag touches, and a static-linked bench must not see RATS_IMPORT_DLL.
set(RATS_BITTORRENT OFF)
set(RATS_DHT_SPIDER OFF)
set(RATS_STORAGE OFF)
set(RATS_IMPORT_DLL OFF)
set(LIBRATS_GENERATED_INCLUDE "${CMAKE_CURRENT_BINARY_DIR}/generated")
configure_file(
    ${LIBRATS_ROOT}/src/librats/util/features.h.in
    ${LIBRATS_GENERATED_INCLUDE}/librats/util/features.h
    @ONLY
)

# ── add_bench(<name> SOURCES ... [DEFS ...] [INCLUDES ...] [WIN_LIBS ...]
#                                 [STATIC_RUNTIME]) ─────────────────────────────
#
# STATIC_RUNTIME is for suites that override the global operator new/delete: the
# override must be the only one in the program, so the C++ runtime is linked in
# rather than shared (a shared libstdc++ has its own, and blocks allocated here
# would be freed across a DLL boundary). Only Windows needs it: on ELF the
# executable's definitions interpose on libstdc++.so's, and a fully static link
# would demand glibc-static / libstdc++-static (and is impossible on macOS).
function(add_bench name)
    cmake_parse_arguments(A "STATIC_RUNTIME" "" "SOURCES;DEFS;INCLUDES;WIN_LIBS" ${ARGN})

    add_executable(${name} ${A_SOURCES})
    target_include_directories(${name} PRIVATE
        ${LIBRATS_ROOT}/src            # the code under test
        ${LIBRATS_GENERATED_INCLUDE}   # generated librats/util/features.h
        ${CMAKE_CURRENT_SOURCE_DIR}    # framework/ support/ baseline/
        ${A_INCLUDES}
    )
    target_compile_definitions(${name} PRIVATE ${A_DEFS})
    target_link_libraries(${name} PRIVATE degitx::core degitx::crypto degitx::sys)
    if(WIN32 AND A_WIN_LIBS)
        target_link_libraries(${name} PRIVATE ${A_WIN_LIBS})
    endif()
    if(A_STATIC_RUNTIME AND WIN32 AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_link_options(${name} PRIVATE -static)
    endif()
    set_target_properties(${name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/bin
    )
endfunction()

# ── Reference libraries — bench_json / bench_mem only ────────────────────────
#
# FetchContent_Populate hard-errors when the download fails, which would
# otherwise leave an offline machine unable to configure *any* target here,
# including the I/O suites that have no third-party dependencies at all.
option(BENCH_FETCH_REFS "Fetch nlohmann/json + RapidJSON for the JSON suites" ON)

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)

FetchContent_Declare(nlohmann_json                       # single header
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp
    URL_HASH SHA256=9bea4c8066ef4a1c206b2be5a36302f8926f7fdc6087af5d20b417d0cf103ea6
    DOWNLOAD_NO_EXTRACT TRUE
)
FetchContent_Declare(rapidjson                           # header-only tree
    GIT_REPOSITORY https://github.com/Tencent/rapidjson.git
    GIT_TAG 24b5e7a8b27f42fa16b96fc70aade9106cf7102f     # master @ 2023, stable headers
    GIT_SHALLOW TRUE
)
FetchContent_Declare(noisec                              # bench_crypto's reference
    GIT_REPOSITORY https://github.com/rweather/noise-c.git
    GIT_TAG cfe25410979a87391bb9ac8d4d4bef64e9f268c6     # master @ 2023-12
)

set(BENCH_DEFS "")
set(BENCH_INCLUDES "")

if(BENCH_FETCH_REFS)
    FetchContent_GetProperties(nlohmann_json)
    if(NOT nlohmann_json_POPULATED)
        FetchContent_Populate(nlohmann_json)
    endif()
endif()
if(EXISTS "${nlohmann_json_SOURCE_DIR}/json.hpp")
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/include/nlohmann")
    configure_file("${nlohmann_json_SOURCE_DIR}/json.hpp"
                   "${CMAKE_CURRENT_BINARY_DIR}/include/nlohmann/json.hpp" COPYONLY)
    list(APPEND BENCH_INCLUDES "${CMAKE_CURRENT_BINARY_DIR}/include")
    list(APPEND BENCH_DEFS BENCH_HAVE_NLOHMANN=1)
    message(STATUS "bench: nlohmann/json available")
else()
    message(WARNING "bench: nlohmann/json NOT available — skipping that column")
endif()

if(BENCH_FETCH_REFS)
    FetchContent_GetProperties(rapidjson)
    if(NOT rapidjson_POPULATED)
        FetchContent_Populate(rapidjson)
    endif()
endif()
if(EXISTS "${rapidjson_SOURCE_DIR}/include/rapidjson/document.h")
    list(APPEND BENCH_INCLUDES "${rapidjson_SOURCE_DIR}/include")
    list(APPEND BENCH_DEFS BENCH_HAVE_RAPIDJSON=1)
    message(STATUS "bench: RapidJSON available")
else()
    message(WARNING "bench: RapidJSON NOT available — skipping that column")
endif()

# noise-c — the reference bench_crypto measures against. The baseline/noisec_*.c
# shims #include the upstream .c files as <src/crypto/...>, so all that is needed
# is the noise-c root on the include path. Point BENCH_NOISEC_DIR at an existing
# checkout to use it instead of fetching (nothing is built from the tree — only
# those few .c files are #include-d).
set(BENCH_NOISEC_DIR "" CACHE PATH "Existing noise-c checkout for bench_crypto (fetched if empty)")

if(BENCH_NOISEC_DIR)
    set(NOISEC_DIR "${BENCH_NOISEC_DIR}")
elseif(BENCH_FETCH_REFS)
    FetchContent_GetProperties(noisec)
    if(NOT noisec_POPULATED)
        FetchContent_Populate(noisec)
    endif()
    set(NOISEC_DIR "${noisec_SOURCE_DIR}")
endif()

if(NOISEC_DIR AND EXISTS "${NOISEC_DIR}/src/crypto/sha2/sha256.c")
    set(BENCH_HAVE_NOISEC TRUE)
    message(STATUS "bench: noise-c reference at ${NOISEC_DIR}")
else()
    set(BENCH_HAVE_NOISEC FALSE)
    message(WARNING "bench: noise-c reference NOT available — skipping bench_crypto "
                    "(pass -DBENCH_NOISEC_DIR=/path/to/noise-c)")
endif()

# ── degitx common ────────────────────────────────────────────────────────────
#
# librats is built on it, so the headers the micro-suites compile reach it too
# (core/result.h, dht/id.h, …), and bench_crypto measures its SHA-2. Added the
# way the librats tree adds it (and before it, so the librats subproject below
# reuses this copy): RATS_COMMON_SOURCE_DIR picks another checkout.
set(RATS_COMMON_SOURCE_DIR "${LIBRATS_ROOT}/external/common" CACHE PATH
    "degitx common sources (default: the external/common submodule)")
if(NOT TARGET degitx::core)
    set(DEGITX_INSTALL OFF)
    add_subdirectory("${RATS_COMMON_SOURCE_DIR}" common_build EXCLUDE_FROM_ALL)
endif()

# ── The code under test ──────────────────────────────────────────────────────
#
# librats sources are compiled straight into each benchmark rather than linked
# from the main tree, so what is measured is optimized identically to whatever it
# is being compared against — independent of how the parent tree was configured.

set(JSON_UNDER_TEST ${LIBRATS_ROOT}/src/librats/util/json.cpp)
set(IO_UNDER_TEST
    ${LIBRATS_ROOT}/src/librats/core/receive_buffer.cpp
    ${LIBRATS_ROOT}/src/librats/core/chained_send_buffer.cpp
    ${LIBRATS_ROOT}/src/librats/wire/frame.cpp                   # needs htonl -> ws2_32
)

# Crypto primitives librats ported from noise-c. Compiled straight in so they are
# optimized identically to the reference they are measured against.
set(CRYPTO_UNDER_TEST
    ${LIBRATS_ROOT}/src/librats/crypto/blake2b.c
    ${LIBRATS_ROOT}/src/librats/crypto/blake2s.c
    ${LIBRATS_ROOT}/src/librats/crypto/chacha.c
    ${LIBRATS_ROOT}/src/librats/crypto/poly1305.c
    ${LIBRATS_ROOT}/src/librats/crypto/curve25519.c
    ${LIBRATS_ROOT}/src/librats/crypto/chachapoly.c
)
# The noise-c reference primitives, each symbol-isolated behind nc_* (baseline/).
set(NOISEC_REF
    baseline/noisec_sha256.c
    baseline/noisec_sha512.c
    baseline/noisec_blake2b.c
    baseline/noisec_blake2s.c
    baseline/noisec_chacha.c
    baseline/noisec_poly1305.c
    baseline/noisec_curve25519.c
    baseline/noisec_aead.c
)

# ── The suites ───────────────────────────────────────────────────────────────

# JSON: librats::Json vs nlohmann vs RapidJSON vs the previous librats::Json,
# including one deliberately nasty document end to end.
add_bench(bench_json
    SOURCES  suites/bench_json.cpp ${JSON_UNDER_TEST} baseline/stable_json.cpp
    DEFS     ${BENCH_DEFS}
    INCLUDES ${BENCH_INCLUDES}
)

# JSON: resident heap of a parsed DOM. A separate binary on purpose — its
# allocation instrumentation would otherwise skew bench_json's timings.
add_bench(bench_mem
    SOURCES  suites/bench_mem.cpp ${JSON_UNDER_TEST} baseline/stable_json.cpp
             framework/alloc_track.cpp
    DEFS     ${BENCH_DEFS}
    INCLUDES ${BENCH_INCLUDES}
    STATIC_RUNTIME
)

# I/O: the receive and the send path, current vs pre-5d64343. Both count syscalls
# (support/net_mock.h) and allocations (framework/alloc_track.h).
add_bench(bench_rx
    SOURCES  suites/bench_rx.cpp ${IO_UNDER_TEST}
             baseline/legacy_buffers.cpp framework/alloc_track.cpp
    WIN_LIBS ws2_32
    STATIC_RUNTIME
)
add_bench(bench_tx
    SOURCES  suites/bench_tx.cpp ${IO_UNDER_TEST}
             baseline/legacy_buffers.cpp framework/alloc_track.cpp
    WIN_LIBS ws2_32
    STATIC_RUNTIME
)

# Poller: what one readiness notification costs — how many wakeups it takes to
# deliver one message, and what each costs as the registered set grows. Real
# loopback sockets: a readiness notification is not something you can mock and
# still be measuring it, so this suite counts wakeups rather than syscalls.
add_bench(bench_poller
    SOURCES  suites/bench_poller.cpp
             ${LIBRATS_ROOT}/src/librats/core/io_poller.cpp
             ${LIBRATS_ROOT}/src/librats/core/socket.cpp        # + what socket.cpp pulls in
             ${LIBRATS_ROOT}/src/librats/core/address.cpp
             ${LIBRATS_ROOT}/src/librats/core/ip_address.cpp
             ${LIBRATS_ROOT}/src/librats/core/endpoint_parse.cpp
             ${LIBRATS_ROOT}/src/librats/util/logger.cpp
             ${LIBRATS_ROOT}/src/librats/util/network_utils.cpp
             ${LIBRATS_ROOT}/src/librats/util/fs.cpp            # logger's rotation support
    WIN_LIBS ws2_32 iphlpapi
)

# DHT: librats' keyspace primitives vs a standalone re-port of libtorrent's.
# Header-only (src/librats/dht/id.h).
add_bench(bench_dht
    SOURCES suites/bench_dht.cpp
)

# Crypto: librats' Noise primitives vs the noise-c reference they were ported from.
if(BENCH_HAVE_NOISEC)
    add_bench(bench_crypto
        SOURCES  suites/bench_crypto.cpp ${CRYPTO_UNDER_TEST} ${NOISEC_REF}
        INCLUDES ${NOISEC_DIR}
    )
endif()

# ── Transport: TCP vs the reliable-UDP stream, end to end ────────────────────
#
# The one suite here whose subject is a whole path rather than a component: two
# real Nodes, real loopback sockets, a real Noise_XX handshake. It therefore
# needs the whole library, not a hand-listed handful of sources, so this target
# builds librats as a subproject and links it instead of compiling sources in.
#
# The "optimized identically to what it is compared against" rule still holds:
# add_compile_options(-O3 -DNDEBUG) above applies to every directory added after
# it, so the library is built with the same flags as the suite regardless of how
# the parent tree is configured. Everything the parent build offers that is not
# the library itself (tests, client, examples, bindings, install rules) is forced
# off — this is a benchmark, not a build of the project.
#
# -DBENCH_TRANSPORT=OFF skips it if you only want the micro-suites.
option(BENCH_TRANSPORT "Build the end-to-end transport suite (builds librats)" ON)

if(BENCH_TRANSPORT)
    set(RATS_BUILD_TESTS     OFF CACHE BOOL "" FORCE)
    set(RATS_BUILD_CLIENT    OFF CACHE BOOL "" FORCE)
    set(RATS_BUILD_EXAMPLES  OFF CACHE BOOL "" FORCE)
    set(RATS_BINDINGS        OFF CACHE BOOL "" FORCE)
    set(RATS_INSTALL         OFF CACHE BOOL "" FORCE)
    set(RATS_STATIC_LIBRARY  ON  CACHE BOOL "" FORCE)
    set(RATS_SHARED_LIBRARY  OFF CACHE BOOL "" FORCE)
    # bench_node idles a node with every subsystem the library has, so the
    # optional modules are compiled in here (the micro-suites above generated
    # their own features.h with them off; no header they include tests these).
    set(RATS_BITTORRENT ON)
    set(RATS_STORAGE    ON)

    if(NOT TARGET rats)
        add_subdirectory(${LIBRATS_ROOT} librats_build EXCLUDE_FROM_ALL)
    endif()

    add_bench(bench_transport SOURCES suites/bench_transport.cpp)
    target_link_libraries(bench_transport PRIVATE rats)
    find_package(Threads REQUIRED)
    target_link_libraries(bench_transport PRIVATE Threads::Threads)
    if(WIN32)
        target_link_libraries(bench_transport PRIVATE psapi)  # resident_bytes()
    endif()

    # What a node costs while it does nothing: threads, wakeups, CPU per idle
    # second, start/stop time — bare, and with every subsystem attached.
    add_bench(bench_node SOURCES suites/bench_node.cpp)
    target_link_libraries(bench_node PRIVATE rats Threads::Threads)
    if(WIN32)
        target_link_libraries(bench_node PRIVATE psapi)  # GetProcessMemoryInfo
    endif()

    # The datagram transport against a modelled path (delay, queue, loss) in
    # virtual time. No sockets and no threads — UdpConnection takes `now` as a
    # parameter, so the whole congestion controller runs deterministically.
    add_bench(bench_path SOURCES suites/bench_path.cpp framework/alloc_track.cpp)
    target_link_libraries(bench_path PRIVATE rats)
    target_link_libraries(bench_path PRIVATE Threads::Threads)
endif()
