#!/usr/bin/env bash
#
# Build CLibrats.xcframework if it is missing, then run the Swift package's tests
# on the Mac and on an iOS simulator.
#
#   ios/test.sh [--rebuild] [simulator-name]     (default simulator: iPhone 16)
set -euo pipefail

IOS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${1:-}" == "--rebuild" ]]; then rm -rf "${IOS_DIR}/build/CLibrats.xcframework"; shift; fi
SIMULATOR="${1:-iPhone 16}"

[[ -d "${IOS_DIR}/build/CLibrats.xcframework" ]] || "${IOS_DIR}/build-xcframework.sh"

cd "${IOS_DIR}"
echo "==> swift test (macOS)"
swift test

echo "==> xcodebuild test (${SIMULATOR})"
xcodebuild test -quiet -scheme Librats \
    -destination "platform=iOS Simulator,name=${SIMULATOR}"
