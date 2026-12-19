vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO librats/librats
    REF "${VERSION}"
    SHA512 77efccd059b6faaac14824f2a62e04682cc900f4b40e2ea294c8a0a65e20db0d81d43e946f34f00433306f96af9daa896557bbcd639b094a5bae7cf00e6e83a3
    HEAD_REF master
)

# libdegitx, which librats builds on. In the repository it is the
# external/libdegitx submodule, and a GitHub source tarball carries no submodules,
# so it is fetched on its own. REF is the submodule commit of the librats release
# above: update both together.
vcpkg_from_github(
    OUT_SOURCE_PATH DEGITX_SOURCE_PATH
    REPO DEgITx/libdegitx
    REF ba910aa9e56e5b0925f70456afb5cc323aa6d413
    SHA512 a2c0b56f261093e1533b1572bb5d3da37c78032196981b0aec838600f2fc55b4a51dbd49437769a844f19f897200fc7deac062a5acdc55d8b6030b0864905487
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
        "-DRATS_DEGITX_SOURCE_DIR=${DEGITX_SOURCE_PATH}"
)

vcpkg_cmake_install()

# A static librats installs libdegitx's package beside its own, since the
# `rats` target links libdegitx's targets. A shared one contains libdegitx.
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

# librats and libdegitx are both MIT; libdegitx's notices list the code it adapted.
vcpkg_install_copyright(
    COMMENT [[
librats is licensed under the MIT license. The static library also ships
libdegitx (MIT), whose license and third-party notices follow librats' own.
]]
    FILE_LIST
        "${SOURCE_PATH}/LICENSE"
        "${DEGITX_SOURCE_PATH}/LICENSE"
        "${DEGITX_SOURCE_PATH}/THIRD_PARTY_NOTICES.md"
)
