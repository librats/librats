// swift-tools-version:5.9
//
// librats for Swift: an idiomatic API (`Librats`) over the C ABI (`CLibrats`).
//
// CLibrats is the XCFramework build-xcframework.sh produces from the C++ core, so
// run that once before opening or testing the package:
//
//   ios/build-xcframework.sh          # -> ios/build/CLibrats.xcframework
//   cd ios && swift test              # the tests, on the Mac (macOS slice)
//
// To depend on it from an app, add this directory as a local package. A release
// would instead publish the zip that `build-xcframework.sh --zip` writes and
// point the binaryTarget at it with `url:` and `checksum:`.
import PackageDescription

let package = Package(
    name: "Librats",
    platforms: [.iOS("16.3"), .macOS("13.3")],
    products: [
        .library(name: "Librats", targets: ["Librats"]),
    ],
    targets: [
        .binaryTarget(name: "CLibrats", path: "build/CLibrats.xcframework"),
        .target(
            name: "Librats",
            dependencies: ["CLibrats"],
            // The core is a C++ static library; Swift does not link the C++
            // runtime on its own. (The module map also says so, but autolinking
            // can be turned off by the consuming target.)
            linkerSettings: [.linkedLibrary("c++")]
        ),
        .testTarget(name: "LibratsTests", dependencies: ["Librats"]),
    ]
)
