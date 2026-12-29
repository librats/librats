#!/usr/bin/env python3
"""Copies what the published crates need from outside their directories.

`cargo publish` packs only a crate's own directory, while librats-sys builds the
C++ core from the repository around it. This puts a copy of the core's sources
into librats-sys/native-src (build.rs uses it where there is no repository) and
the license into both crates. Run this right before `cargo package` or
`cargo publish`, as the copies do not follow later changes.

git ignores the copies, and cargo counts packaged files that git does not track as
uncommitted, so both commands need `--allow-dirty`. The check it turns off is made
here instead, for the crates and for the sources copied.

    python3 prepare-package.py [--allow-dirty]
"""

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

RUST = Path(__file__).resolve().parent
ROOT = RUST.parent
NATIVE = RUST / "librats-sys" / "native-src"
DEGITX = "external/libdegitx"

# What the root CMakeLists.txt reads when it builds the library alone.
CORE = ["CMakeLists.txt", "LICENSE", "version.rc.in", "cmake", "src/librats"]
DEGITX_PARTS = ["CMakeLists.txt", "LICENSE", "THIRD_PARTY_NOTICES.md", "cmake", "src"]


def git(*args, cwd=ROOT):
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, stdout=subprocess.PIPE, encoding="utf-8"
    ).stdout


def copy_tracked(source, paths, destination):
    """Copies the files git tracks under `paths`, so nothing stray is published."""
    count = 0
    for path in paths:
        files = [name for name in git("ls-files", "-z", "--", path, cwd=source).split("\0") if name]
        if not files:
            sys.exit(f"error: git tracks no {path} in {source}")
        for name in files:
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, target)
        count += len(files)
    return count


def main():
    parser = argparse.ArgumentParser(description="Prepare the Rust crates for publishing.")
    parser.add_argument(
        "--allow-dirty", action="store_true", help="go on with uncommitted changes"
    )
    args = parser.parse_args()

    degitx = ROOT / DEGITX
    if not (degitx / "CMakeLists.txt").is_file():
        sys.exit(f"error: {DEGITX} is missing: run `git submodule update --init`")

    # Covers the submodule too: another commit checked out, or changes inside it.
    dirty = git("status", "--porcelain", "--", "rust", *CORE, DEGITX)
    if dirty and not args.allow_dirty:
        sys.exit(f"error: uncommitted changes (--allow-dirty goes on anyway):\n{dirty}")

    # The package has no git history for CMake to read the core's version from.
    tag = git("describe", "--tags", "--abbrev=0").strip()
    version = re.fullmatch(r"v?(\d+\.\d+\.\d+)", tag)
    if not version:
        sys.exit(f"error: the latest tag, {tag}, is not a version X.Y.Z")

    # The crates carry the version of the release whose core is inside.
    crates = re.search(r'^version = "(.+)"', (RUST / "Cargo.toml").read_text(encoding="utf-8"), re.M)
    if crates[1] != version[1]:
        print(f"warning: the crates are {crates[1]}, the latest release is {version[1]}")
    changed = git("diff", "--name-only", tag, "--", *CORE, DEGITX).splitlines()
    if changed:
        print(f"warning: {len(changed)} files of the core differ from release {tag}: "
              "fine for a test, not for publishing")

    if NATIVE.exists():
        shutil.rmtree(NATIVE)
    count = copy_tracked(ROOT, CORE, NATIVE)
    count += copy_tracked(degitx, DEGITX_PARTS, NATIVE / DEGITX)
    (NATIVE / "VERSION").write_text(version[1] + "\n", encoding="utf-8", newline="\n")
    for crate in ("librats", "librats-sys"):
        shutil.copyfile(ROOT / "LICENSE", RUST / crate / "LICENSE")
    print(f"librats {version[1]}: {count} files in {NATIVE.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
