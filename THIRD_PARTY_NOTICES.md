# Third-party notices

librats is licensed under the MIT license (see [LICENSE](LICENSE)) and embeds no third-party
source code.

It is built on [degitx common](https://github.com/DEgITx/common) (MIT), the `external/common`
submodule, which a static librats contains. Its license is
[`external/common/LICENSE`](external/common/LICENSE); the code it adapted from other projects,
with those notices, is listed in
[`external/common/THIRD_PARTY_NOTICES.md`](external/common/THIRD_PARTY_NOTICES.md).

The effective license of a build is therefore MIT.

## Formerly embedded

Until librats moved onto degitx common (December 2026) it carried adapted copies of
curve25519-donna (BSD-3-Clause, Google Inc. / Adam Langley), poly1305-donna (MIT / public
domain, Andrew Moon) and the ChaCha20, BLAKE2 and SHA-2 code of
[noise-c](https://github.com/rweather/noise-c) (MIT, Southern Storm Software). None of that
code remains: common's implementations were written from the RFCs and FIPS 180-4.

## Not shipped

`bench/` fetches noise-c at configure time and compiles a few of its sources as the reference
the crypto benchmark measures against (`bench/baseline/`). It is not part of the library or of
any package.
