from conan import ConanFile
from conan.tools.cmake import CMake, CMakeDeps, CMakeToolchain, cmake_layout
from conan.tools.files import copy, get
from conan.tools.scm import Version
import os


class LibratsConan(ConanFile):
    name = "librats"
    license = "MIT"
    url = "https://github.com/librats/librats"
    homepage = "https://github.com/librats/librats"
    description = (
        "C++20 peer-to-peer networking library: encrypted P2P (Noise XX), "
        "DHT/mDNS discovery, NAT traversal (STUN/UPnP/NAT-PMP), GossipSub "
        "pub/sub, file transfer, optional BitTorrent."
    )
    topics = ("p2p", "networking", "dht", "noise-protocol",
              "gossipsub", "bittorrent", "nat-traversal")

    settings = "os", "arch", "compiler", "build_type"
    options = {
        "shared":          [True, False],
        "fPIC":            [True, False],
        "bittorrent":      [True, False],   # BitTorrent client
        "dht_spider":      [True, False],   # DHT spider mode (infohash crawler)
        "storage":         [True, False],   # Distributed storage
        "bindings":        [True, False],   # C API
    }
    default_options = {
        "shared":          False,
        "fPIC":            True,
        "bittorrent":      False,
        "dht_spider":      False,
        "storage":         False,
        "bindings":        True,
    }

    exports_sources = (
        "CMakeLists.txt",
        "cmake/*",
        "src/*",
        "tests/*",
        "examples/*",
        "version.rc.in",
        "LICENSE",
        # libdegitx, the external/libdegitx submodule: what a subproject build
        # of it reads. Its tests, benchmarks and docs are not built then.
        "external/libdegitx/CMakeLists.txt",
        "external/libdegitx/LICENSE",
        "external/libdegitx/THIRD_PARTY_NOTICES.md",
        "external/libdegitx/cmake/*",
        "external/libdegitx/src/*",
    )

    def config_options(self):
        if self.settings.os == "Windows":
            del self.options.fPIC

    def configure(self):
        if self.options.shared:
            self.options.rm_safe("fPIC")
            # A shared librats offers the C API alone: its consumers never see the
            # C++ standard library it was built with. A static one is the C++ API,
            # so libcxx and cppstd stay part of its package id.
            self.settings.rm_safe("compiler.libcxx")
            self.settings.rm_safe("compiler.cppstd")

    def validate(self):
        if self.settings.compiler.get_safe("cppstd"):
            from conan.tools.build import check_min_cppstd
            check_min_cppstd(self, 20)

    def layout(self):
        cmake_layout(self)

    def generate(self):
        tc = CMakeToolchain(self)
        # Conan controls library kind via the standard `shared` option;
        # mirror it onto the project's RATS_* switches.
        tc.cache_variables["RATS_SHARED_LIBRARY"] = bool(self.options.shared)
        tc.cache_variables["RATS_STATIC_LIBRARY"] = not bool(self.options.shared)
        tc.cache_variables["RATS_BUILD_TESTS"] = False
        tc.cache_variables["RATS_BUILD_CLIENT"] = False
        tc.cache_variables["RATS_BUILD_EXAMPLES"] = False
        tc.cache_variables["RATS_BINDINGS"] = bool(self.options.bindings)
        tc.cache_variables["RATS_BITTORRENT"] = bool(self.options.bittorrent)
        tc.cache_variables["RATS_DHT_SPIDER"] = bool(self.options.dht_spider)
        tc.cache_variables["RATS_STORAGE"] = bool(self.options.storage)
        tc.cache_variables["RATS_INSTALL"] = True
        # Provide a deterministic version when building outside a git checkout.
        tc.cache_variables["RATS_VERSION_OVERRIDE"] = str(self.version)
        tc.generate()

        deps = CMakeDeps(self)
        deps.generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        cmake = CMake(self)
        cmake.install()
        copy(self, "LICENSE",
             src=self.source_folder,
             dst=os.path.join(self.package_folder, "licenses"))
        # Every librats ships libdegitx (a shared one inside, a static one beside it),
        # so its license and the notices of the code it adapted too.
        for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
            copy(self, name,
                 src=os.path.join(self.source_folder, "external", "libdegitx"),
                 dst=os.path.join(self.package_folder, "licenses", "libdegitx"))

    def package_info(self):
        self.cpp_info.set_property("cmake_file_name", "rats")
        self.cpp_info.set_property("cmake_target_name", "rats::rats")
        self.cpp_info.libs, self.cpp_info.system_libs = self._link_line()
        # One root: headers spell their own path in full ("librats/node/node.h"),
        # so include/ alone is enough and nothing generic lands on the consumer's
        # include path. Mirrors INSTALL_INTERFACE in CMakeLists.txt.
        self.cpp_info.includedirs = ["include"]

        # No defines are repeated here on purpose. RATS_BITTORRENT, RATS_DHT_SPIDER,
        # RATS_STORAGE and — for the Windows DLL — RATS_IMPORT_DLL are baked into
        # the installed librats/util/features.h by the build itself, so the headers
        # describe the package they came from and cannot disagree with it. That
        # matters for Conan specifically: CMakeDeps generates its own config from
        # this method and never reads the project's ratsConfig.cmake, so anything
        # declared only in CMakeLists.txt would otherwise have to be mirrored here
        # and kept in sync by hand.

        if self.settings.os in ("Linux", "FreeBSD") and "pthread" not in self.cpp_info.system_libs:
            self.cpp_info.system_libs.append("pthread")

    def _link_line(self):
        """Libraries in the package and system libraries, in link order.

        A static librats needs libdegitx's archives and the system libraries
        both link. The build lists them in the rats.pc it installs, derived from
        its own link graph (cmake/RatsPkgConfig.cmake), so they are read from
        there instead of being repeated here. A shared librats lists only itself.
        """
        libdir = os.path.join(self.package_folder, "lib")
        pc = os.path.join(libdir, "pkgconfig", "rats.pc")
        with open(pc, encoding="utf-8") as f:
            tokens = next(line for line in f if line.startswith("Libs:"))[5:].split()

        packaged = os.listdir(libdir)
        libs, system_libs = [], []
        for token in tokens:
            if token.startswith("-l"):
                name = token[2:]
            elif os.path.isabs(token):
                # A system library by full path (liblog.so on Android).
                name = os.path.splitext(os.path.basename(token))[0]
                name = name[3:] if name.startswith("lib") else name
            else:
                continue  # -L${libdir}, and flags such as -pthread
            in_package = any(f == f"{name}.lib" or f.startswith(f"lib{name}.") for f in packaged)
            (libs if in_package else system_libs).append(name)
        return libs, system_libs
