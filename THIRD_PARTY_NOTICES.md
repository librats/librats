# Third-party notices

librats is licensed under the MIT license (see [LICENSE](LICENSE)) and embeds no third-party
source code.

It is built on [libdegitx](https://github.com/DEgITx/libdegitx) (MIT), the `external/libdegitx`
submodule, which every librats build includes: a shared library contains it, a static one is
linked with it. Its license is
[`external/libdegitx/LICENSE`](external/libdegitx/LICENSE); the code it adapted from other projects,
with those notices, is listed in
[`external/libdegitx/THIRD_PARTY_NOTICES.md`](external/libdegitx/THIRD_PARTY_NOTICES.md).

The effective license of a build is therefore MIT.

## Formerly embedded

librats 3.x carried adapted copies of
curve25519-donna (BSD-3-Clause, Google Inc. / Adam Langley), poly1305-donna (MIT / public
domain, Andrew Moon) and the ChaCha20, BLAKE2 and SHA-2 code of
[noise-c](https://github.com/rweather/noise-c) (MIT, Southern Storm Software). None of that
code remains: libdegitx's implementations were written from the RFCs and FIPS 180-4.

## Not shipped

`bench/` fetches noise-c at configure time and compiles a few of its sources as the reference
the crypto benchmark measures against (`bench/baseline/`). It is not part of the library or of
any package.
