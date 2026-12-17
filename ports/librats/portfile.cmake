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
    REF fe8a7148d0b1ac014d95afa11010364dd49ebd5a
    SHA512 fe2bf3e9284a45bb1f96f3c3233937f196bdbdb974aecbb83e4deaab01cc1a1a739596e8db4f654a84bf4fc9ef2e4d026165973dd60cf817b16cab8f4fd8489e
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

# librats and degitx common are both MIT; common's notices list the code it adapted.
vcpkg_install_copyright(
    COMMENT [[
librats is licensed under the MIT license. The static library also ships
degitx common (MIT), whose license and third-party notices follow librats' own.
]]
    FILE_LIST
        "${SOURCE_PATH}/LICENSE"
        "${COMMON_SOURCE_PATH}/LICENSE"
        "${COMMON_SOURCE_PATH}/THIRD_PARTY_NOTICES.md"
)
