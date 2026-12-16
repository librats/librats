vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO librats/librats
    REF "${VERSION}"
    SHA512 77efccd059b6faaac14824f2a62e04682cc900f4b40e2ea294c8a0a65e20db0d81d43e946f34f00433306f96af9daa896557bbcd639b094a5bae7cf00e6e83a3
    HEAD_REF master
)

# degitx common, which librats builds on. In the repository it is the
# external/common submodule, and a GitHub source tarball carries no submodules,
# so it is fetched on its own. REF is the submodule commit of the librats release
# above: update both together.
vcpkg_from_github(
    OUT_SOURCE_PATH COMMON_SOURCE_PATH
    REPO DEgITx/common
    REF 66976dc4e7bf38cb0a7f511b7b6008013424aaab
    SHA512 77ce82fa0a21d0d341f99c2146a317deefd389bae21b272be8e369675a05f6c920b95595e4ab349a064107edea1600b791b39d47483b795bc9a998459281cb67
    HEAD_REF main
)

vcpkg_check_features(
    OUT_FEATURE_OPTIONS FEATURE_OPTIONS
    FEATURES
        bindings         RATS_BINDINGS
        bittorrent       RATS_BITTORRENT
        dht-spider       RATS_DHT_SPIDER
        storage          RATS_STORAGE
)

string(COMPARE EQUAL "${VCPKG_LIBRARY_LINKAGE}" "dynamic" RATS_SHARED)
string(COMPARE EQUAL "${VCPKG_LIBRARY_LINKAGE}" "static" RATS_STATIC)

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        ${FEATURE_OPTIONS}
        -DRATS_SHARED_LIBRARY=${RATS_SHARED}
        -DRATS_STATIC_LIBRARY=${RATS_STATIC}
        -DRATS_BUILD_TESTS=OFF
        -DRATS_BUILD_CLIENT=OFF
        -DRATS_BUILD_EXAMPLES=OFF
        -DRATS_INSTALL=ON
        -DRATS_VERSION_OVERRIDE=${VERSION}
        "-DRATS_COMMON_SOURCE_DIR=${COMMON_SOURCE_PATH}"
)

vcpkg_cmake_install()

# A static librats installs degitx common's package beside its own, since the
# `rats` target links common's targets. A shared one contains common.
if(RATS_STATIC)
    vcpkg_cmake_config_fixup(PACKAGE_NAME degitx CONFIG_PATH lib/cmake/degitx
                             DO_NOT_DELETE_PARENT_CONFIG_PATH)
endif()
vcpkg_cmake_config_fixup(PACKAGE_NAME rats CONFIG_PATH lib/cmake/rats)
vcpkg_fixup_pkgconfig()

# Headers only — drop debug copy and any binaries that landed under share/.
file(REMOVE_RECURSE
    "${CURRENT_PACKAGES_DIR}/debug/include"
    "${CURRENT_PACKAGES_DIR}/debug/share"
)

# librats is MIT, but it embeds adapted single-primitive crypto sources. Each keeps
# its own notice; see THIRD_PARTY_NOTICES.md upstream for provenance and the list
# of modifications.
vcpkg_install_copyright(
    COMMENT [[
librats is licensed under the MIT license. It additionally embeds adapted
third-party sources that carry their own notices, reproduced below:

  * src/librats/crypto/curve25519.*   curve25519-donna       BSD-3-Clause
  * src/librats/crypto/poly1305.*     poly1305-donna         MIT
  * src/librats/crypto/{chacha,sha256,sha512,blake2*}.*
                                      noise-c                MIT

The static library also ships degitx common (MIT), whose license follows
librats' own.
]]
    FILE_LIST
        "${SOURCE_PATH}/LICENSE"
        "${COMMON_SOURCE_PATH}/LICENSE"
        "${SOURCE_PATH}/licenses/curve25519-donna.LICENSE"
        "${SOURCE_PATH}/licenses/poly1305-donna.LICENSE"
        "${SOURCE_PATH}/licenses/noise-c.LICENSE"
)
