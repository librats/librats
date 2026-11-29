//! Builds the librats C++ core with its own CMakeLists.txt and links it.
//!
//! The source list lives in one place, the root CMakeLists.txt, which every
//! other binding (Android, Apple, React Native) also includes rather than
//! listing sources itself. So this script configures that project, installs it
//! into OUT_DIR and links the static library it produces.
//!
//! Environment:
//! - `LIBRATS_DIR`: link an existing install prefix (`<dir>/lib`,
//!   `<dir>/include`) instead of building from source.
//! - `LIBRATS_LINK`: `static` (the default) or `dylib`, for `LIBRATS_DIR`.
//! - `CXXSTDLIB`: the C++ runtime to link, as the `cc` crate reads it; empty
//!   links none.
//! - `CMAKE_GENERATOR`, `CMAKE`, toolchain variables: read by the `cmake` crate.

use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=LIBRATS_DIR");
    println!("cargo:rerun-if-env-changed=LIBRATS_LINK");
    println!("cargo:rerun-if-env-changed=CXXSTDLIB");

    let include = match env::var_os("LIBRATS_DIR") {
        Some(prefix) => link_prebuilt(Path::new(&prefix)),
        None => build_from_source(),
    };
    link_runtime();
    compile_layout_probe(&include);

    // Exposed to dependants' build scripts as DEP_RATS_INCLUDE.
    println!("cargo:include={}", include.display());
}

fn build_from_source() -> PathBuf {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest.join("..").join("..");
    if !root.join("CMakeLists.txt").is_file() || !root.join("src/librats").is_dir() {
        panic!(
            "librats-sys builds the C++ core from the librats repository it sits in, \
             and found none at {}. Depend on it from a checkout (a path or git \
             dependency), or set LIBRATS_DIR to an installed librats.",
            root.display()
        );
    }
    for path in ["CMakeLists.txt", "cmake", "src/librats", "version.rc.in"] {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }

    let on_off = |on: bool| if on { "ON" } else { "OFF" };
    let mut cmake = cmake::Config::new(&root);
    cmake
        .define("RATS_STATIC_LIBRARY", "ON")
        .define("RATS_SHARED_LIBRARY", "OFF")
        .define("RATS_BINDINGS", "ON")
        .define("RATS_INSTALL", "ON")
        .define("RATS_BUILD_TESTS", "OFF")
        .define("RATS_BUILD_CLIENT", "OFF")
        .define("RATS_BUILD_EXAMPLES", "OFF")
        .define("RATS_SEARCH_FEATURES", on_off(cfg!(feature = "bittorrent")))
        // Not lib64 on the Linux distributions whose GNUInstallDirs picks it.
        .define("CMAKE_INSTALL_LIBDIR", "lib")
        // Optimised in every Rust profile: a debug build of the core logs and
        // checks far more than a Rust debug build needs. RelWithDebInfo keeps
        // symbols for a debugger; neither uses MSVC's debug runtime, which Rust
        // does not link.
        .profile(if env::var("PROFILE").as_deref() == Ok("release") {
            "Release"
        } else {
            "RelWithDebInfo"
        });

    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Match the C runtime Rust links: the DLL one unless crt-static is on.
        let crt_static = env::var("CARGO_CFG_TARGET_FEATURE")
            .map(|f| f.split(',').any(|f| f == "crt-static"))
            .unwrap_or(false);
        cmake
            .define("CMAKE_POLICY_DEFAULT_CMP0091", "NEW")
            .define(
                "CMAKE_MSVC_RUNTIME_LIBRARY",
                if crt_static { "MultiThreaded" } else { "MultiThreadedDLL" },
            );
    }

    let prefix = cmake.build();
    println!("cargo:rustc-link-search=native={}", prefix.join("lib").display());
    println!("cargo:rustc-link-lib=static=rats");
    prefix.join("include")
}

fn link_prebuilt(prefix: &Path) -> PathBuf {
    let include = prefix.join("include");
    if !include.join("librats/bindings/rats.h").is_file() {
        panic!("LIBRATS_DIR={} has no include/librats/bindings/rats.h", prefix.display());
    }
    let kind = match env::var("LIBRATS_LINK").as_deref() {
        Ok("dylib") => "dylib",
        Ok("static") | Err(_) => "static",
        Ok(other) => panic!("LIBRATS_LINK must be `static` or `dylib`, not `{other}`"),
    };
    println!("cargo:rustc-link-search=native={}", prefix.join("lib").display());
    println!("cargo:rustc-link-lib={kind}=rats");
    include
}

/// What a static librats needs from the platform: the C++ runtime and the
/// libraries the root CMakeLists.txt links the `rats` target with.
fn link_runtime() {
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let pointer_width = env::var("CARGO_CFG_TARGET_POINTER_WIDTH").unwrap();

    let stdlib = match env::var("CXXSTDLIB") {
        Ok(name) => (!name.is_empty()).then_some(name),
        Err(_) => match (os.as_str(), target_env.as_str()) {
            (_, "msvc") => None,
            ("macos" | "ios" | "tvos" | "watchos" | "visionos", _) => Some("c++".into()),
            ("freebsd" | "openbsd" | "netbsd", _) => Some("c++".into()),
            ("android", _) => Some("c++_shared".into()),
            _ => Some("stdc++".into()),
        },
    };
    if let Some(stdlib) = stdlib {
        println!("cargo:rustc-link-lib={stdlib}");
    }

    match os.as_str() {
        "windows" => {
            for lib in ["ws2_32", "iphlpapi", "bcrypt", "advapi32"] {
                println!("cargo:rustc-link-lib={lib}");
            }
        }
        // The logger writes through __android_log_print.
        "android" => println!("cargo:rustc-link-lib=log"),
        // 64-bit atomics are libcalls into libatomic on 32-bit GNU targets;
        // CMake links it for the same reason (HAVE_BUILTIN_ATOMIC64).
        "linux" if pointer_width == "32" && target_env == "gnu" => {
            println!("cargo:rustc-link-lib=atomic")
        }
        _ => {}
    }
}

/// A table of the C structs' sizes and field offsets, as the C compiler lays
/// them out. The crate's tests compare it with the Rust declarations, so a
/// change to rats.h that the Rust side missed fails a test instead of
/// corrupting memory.
fn compile_layout_probe(include: &Path) {
    println!("cargo:rerun-if-changed=layout.c");
    cc::Build::new()
        .file("layout.c")
        .include(include)
        .warnings(true)
        .compile("rats_sys_layout");
}
