//! Builds the librats C++ core with its own CMakeLists.txt and links it.
//!
//! The source list lives in one place, the root CMakeLists.txt, which every
//! other binding (Android, Apple, React Native) also includes rather than
//! listing sources itself. So this script configures that project, installs it
//! into OUT_DIR and links the static library it produces.
//!
//! librats is not one archive: it needs libdegitx's archives (the
//! `external/libdegitx` submodule) and the system libraries both use. The install
//! lists them, in link order, in `lib/pkgconfig/rats.pc`; that list is what gets
//! linked, so it is never repeated here.
//!
//! The published crate has no repository around it and carries a copy of the
//! core's sources in `native-src` instead (`prepare-package.py` makes it).
//!
//! Environment:
//! - `LIBRATS_DIR`: link an existing install prefix (`<dir>/lib`,
//!   `<dir>/include`) instead of building from source.
//! - `LIBRATS_LINK`: `static` (the default) or `dylib`, for `LIBRATS_DIR`.
//! - `CXXSTDLIB`: the C++ runtime to link, as the `cc` crate reads it; empty
//!   links none.
//! - `CMAKE_GENERATOR`, `CMAKE`, toolchain variables: read by the `cmake` crate.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=LIBRATS_DIR");
    println!("cargo:rerun-if-env-changed=LIBRATS_LINK");
    println!("cargo:rerun-if-env-changed=CXXSTDLIB");
    println!("cargo:rerun-if-env-changed=DOCS_RS");

    // docs.rs only documents the crate, which links nothing, and its builders
    // need not have the compiler the core asks for.
    if env::var_os("DOCS_RS").is_some() {
        return;
    }

    let include = match env::var_os("LIBRATS_DIR") {
        Some(prefix) => link_prebuilt(Path::new(&prefix)),
        None => build_from_source(),
    };
    link_cxx_runtime();
    compile_layout_probe(&include);

    // Exposed to dependants' build scripts as DEP_RATS_INCLUDE.
    println!("cargo:include={}", include.display());
}

fn build_from_source() -> PathBuf {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    // The repository first: a copy left in it by an earlier publish is stale.
    let repository = manifest.join("..").join("..");
    let packaged = manifest.join("native-src");
    let has_core =
        |dir: &Path| dir.join("CMakeLists.txt").is_file() && dir.join("src/librats").is_dir();
    let in_repository = has_core(&repository);
    let root = if in_repository { repository } else { packaged };
    if !has_core(&root) {
        panic!(
            "librats-sys found no sources of the C++ core: neither a librats repository \
             around {} nor a copy in its native-src (prepare-package.py makes it before \
             publishing). LIBRATS_DIR can name an installed librats instead.",
            manifest.display()
        );
    }
    if !root.join("external/libdegitx/CMakeLists.txt").is_file() {
        panic!(
            "libdegitx is missing from {}. It is a git submodule: run \
             `git submodule update --init` in the librats checkout.",
            root.join("external/libdegitx").display()
        );
    }
    for path in [
        "CMakeLists.txt",
        "cmake",
        "src/librats",
        "version.rc.in",
        "external/libdegitx/CMakeLists.txt",
        "external/libdegitx/cmake",
        "external/libdegitx/src",
    ] {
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
        .define("RATS_BITTORRENT", on_off(cfg!(feature = "bittorrent")))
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
        cmake.define(
            "CMAKE_MSVC_RUNTIME_LIBRARY",
            if crt_static { "MultiThreaded" } else { "MultiThreadedDLL" },
        );
    }

    // In the repository CMake reads the version from git.
    if !in_repository {
        let version = fs::read_to_string(root.join("VERSION")).expect("native-src/VERSION");
        cmake.define("RATS_VERSION_OVERRIDE", version.trim());
    }

    let prefix = cmake.build();
    if !link_from_pkg_config(&prefix) {
        panic!("the librats install in {} has no lib/pkgconfig/rats.pc", prefix.display());
    }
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
    // A shared librats is linked alone: libdegitx and the system libraries are
    // already linked into it.
    if kind == "dylib" || !link_from_pkg_config(prefix) {
        println!("cargo:rustc-link-search=native={}", prefix.join("lib").display());
        println!("cargo:rustc-link-lib={kind}=rats");
        if kind == "static" {
            // An install from before rats.pc existed, i.e. before librats used
            // libdegitx: only the system libraries it linked then.
            link_system_fallback();
        }
    }
    include
}

/// Links what `<prefix>/lib/pkgconfig/rats.pc` lists, in its order: librats,
/// libdegitx's archives and the system libraries. Returns false when the
/// prefix has no rats.pc.
fn link_from_pkg_config(prefix: &Path) -> bool {
    let pc = prefix.join("lib").join("pkgconfig").join("rats.pc");
    let Ok(text) = fs::read_to_string(&pc) else {
        return false;
    };

    // name=value variables and `Libs:`, with ${name} references expanded.
    let mut vars = HashMap::from([("pcfiledir".to_string(), pc.parent().unwrap().display().to_string())]);
    let expand = |value: &str, vars: &HashMap<String, String>| {
        let mut out = value.to_string();
        while let Some(start) = out.find("${") {
            let Some(len) = out[start..].find('}') else { break };
            let name = &out[start + 2..start + len];
            let value = vars.get(name).cloned().unwrap_or_default();
            out.replace_range(start..start + len + 1, &value);
        }
        out
    };
    let mut libs = String::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Libs:") {
            libs = expand(rest, &vars);
        } else if let Some((name, value)) = line.split_once('=') {
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let value = expand(value.trim(), &vars);
                vars.insert(name.to_string(), value);
            }
        }
    }

    // An archive that is in the prefix links statically (into this crate);
    // anything else is a system library.
    let msvc = env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let archive = |dir: &Path, name: &str| {
        dir.join(if msvc { format!("{name}.lib") } else { format!("lib{name}.a") })
    };
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut tokens = libs.split_whitespace();
    while let Some(token) = tokens.next() {
        if let Some(dir) = token.strip_prefix("-L") {
            println!("cargo:rustc-link-search=native={dir}");
            dirs.push(PathBuf::from(dir));
        } else if let Some(name) = token.strip_prefix("-l") {
            if dirs.iter().any(|dir| archive(dir, name).is_file()) {
                println!("cargo:rustc-link-lib=static={name}");
            } else {
                println!("cargo:rustc-link-lib={name}");
            }
        } else if token == "-framework" {
            if let Some(name) = tokens.next() {
                println!("cargo:rustc-link-lib=framework={name}");
            }
        } else if Path::new(token).is_absolute() {
            // A library by full path (liblog.so from the NDK sysroot, say).
            let path = Path::new(token);
            if let Some(dir) = path.parent() {
                println!("cargo:rustc-link-search=native={}", dir.display());
            }
            let stem = path.file_stem().unwrap().to_string_lossy();
            let name = stem.strip_prefix("lib").unwrap_or(&stem);
            let is_archive = matches!(path.extension().and_then(|e| e.to_str()), Some("a" | "lib"));
            println!("cargo:rustc-link-lib={}{name}", if is_archive { "static=" } else { "" });
        } else {
            println!("cargo:rustc-link-arg={token}");   // -pthread and the like
        }
    }
    true
}

/// The C++ runtime a static librats needs, which Rust does not link on its own.
fn link_cxx_runtime() {
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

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
}

/// The system libraries of a librats install that predates rats.pc: what the
/// root CMakeLists.txt linked the `rats` target with then.
fn link_system_fallback() {
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let pointer_width = env::var("CARGO_CFG_TARGET_POINTER_WIDTH").unwrap();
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
