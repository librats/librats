#!/usr/bin/env bash
#
# Build librats for Apple platforms and assemble CLibrats.xcframework.
#
#   ios/build-xcframework.sh [--zip] [--no-macos] [output-dir]   (default: ios/build)
#
# Three slices, because one static archive cannot hold them: device (arm64),
# simulator (arm64 + x86_64) and macOS (arm64 + x86_64). Device and simulator
# arm64 are different platforms to the linker even though the architecture name
# matches -- the problem an XCFramework exists to solve. The macOS slice is what
# lets `swift test` run the package's tests on the Mac itself.
#
# Each slice's library is ONE archive: librats plus the degitx common archives it
# needs (the external/common submodule), merged with libtool, so a consumer of the
# XCFramework links a single library as before. The list is the Libs line of the
# rats.pc the slice installs, which the librats build derives from its link graph.
#
# --zip also writes CLibrats.xcframework.zip and prints its SwiftPM checksum, the
# two things a release needs to publish the package as a remote binaryTarget.
# --no-macos skips the macOS slice, for a consumer that only ships to iOS (the
# React Native pod).
#
# Environment: IOS_DEPLOYMENT_TARGET (16.3), MACOS_DEPLOYMENT_TARGET (13.3),
# CMAKE (cmake on PATH), JOBS (all cores).
set -euo pipefail

ZIP=0
MACOS=1
while [[ "${1:-}" == --* ]]; do
    case "$1" in
        --zip)      ZIP=1 ;;
        --no-macos) MACOS=0 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift
done

IOS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${IOS_DIR}/build}"
IOS_MIN="${IOS_DEPLOYMENT_TARGET:-16.3}"
MACOS_MIN="${MACOS_DEPLOYMENT_TARGET:-13.3}"
JOBS="${JOBS:-$(sysctl -n hw.ncpu)}"
CMAKE="${CMAKE:-$(command -v cmake || true)}"
[[ -x "${CMAKE}" ]] || { echo "error: cmake not found (brew install cmake, or set CMAKE=)" >&2; exit 1; }

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

# configure + build + install one slice into ${OUT_DIR}/stage-<name>, then merge
# its archives into ${OUT_DIR}/lib-<name>/librats.a
build_slice() {
    local name="$1"; shift
    local build="${OUT_DIR}/build-${name}" stage="${OUT_DIR}/stage-${name}"
    local merged="${OUT_DIR}/lib-${name}"
    local log="${OUT_DIR}/${name}.log"
    echo "==> ${name}"
    rm -rf "${stage}" "${merged}"
    {
        "${CMAKE}" -S "${IOS_DIR}" -B "${build}" -DCMAKE_BUILD_TYPE=Release \
            -DCMAKE_INSTALL_PREFIX="${stage}" "$@" &&
        "${CMAKE}" --build "${build}" --parallel "${JOBS}" &&
        "${CMAKE}" --install "${build}"
    } > "${log}" 2>&1 || { echo "${name} failed, see ${log}:" >&2; tail -40 "${log}" >&2; exit 1; }

    # Every -l<name> of rats.pc that is an archive in the prefix. The rest are
    # system libraries and frameworks, which an Apple link resolves by itself
    # today; one that it does not would also need a linkerSetting in Package.swift.
    local archives=() flag
    for flag in $(sed -n 's/^Libs://p' "${stage}/lib/pkgconfig/rats.pc"); do
        case "${flag}" in
            -l*) [[ -f "${stage}/lib/lib${flag#-l}.a" ]] && archives+=("${stage}/lib/lib${flag#-l}.a") ;;
        esac
    done
    [[ ${#archives[@]} -gt 0 ]] || { echo "${name}: no archives listed in rats.pc" >&2; exit 1; }
    mkdir -p "${merged}"
    libtool -static -no_warning_for_no_symbols -o "${merged}/librats.a" "${archives[@]}" \
        >> "${log}" 2>&1 || { echo "${name}: libtool failed, see ${log}" >&2; exit 1; }
    echo "    $(lipo -archs "${merged}/librats.a"): $(basename -a "${archives[@]}" | tr '\n' ' ')"
}

build_slice ios-device \
    -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=iphoneos \
    -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET="${IOS_MIN}"
build_slice ios-simulator \
    -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=iphonesimulator \
    -DCMAKE_OSX_ARCHITECTURES="arm64;x86_64" -DCMAKE_OSX_DEPLOYMENT_TARGET="${IOS_MIN}"
SLICES=(ios-device ios-simulator)
if [[ ${MACOS} -eq 1 ]]; then
    build_slice macos \
        -DCMAKE_OSX_ARCHITECTURES="arm64;x86_64" -DCMAKE_OSX_DEPLOYMENT_TARGET="${MACOS_MIN}"
    SLICES+=(macos)
fi

XCF="${OUT_DIR}/CLibrats.xcframework"
rm -rf "${XCF}"
echo "==> $(basename "${XCF}")"
args=()
for s in "${SLICES[@]}"; do
    args+=(-library "${OUT_DIR}/lib-${s}/librats.a" -headers "${OUT_DIR}/stage-${s}/include")
done
xcodebuild -create-xcframework "${args[@]}" -output "${XCF}" > "${OUT_DIR}/xcframework.log" 2>&1 \
    || { tail -20 "${OUT_DIR}/xcframework.log" >&2; exit 1; }
echo "    ${XCF}"

if [[ ${ZIP} -eq 1 ]]; then
    ( cd "${OUT_DIR}" && rm -f CLibrats.xcframework.zip &&
      ditto -c -k --sequesterRsrc --keepParent CLibrats.xcframework CLibrats.xcframework.zip )
    echo "    ${OUT_DIR}/CLibrats.xcframework.zip"
    # Run from the package directory: `swift package` looks for a Package.swift.
    echo "    checksum: $(cd "${IOS_DIR}" && swift package compute-checksum "${OUT_DIR}/CLibrats.xcframework.zip")"
fi
