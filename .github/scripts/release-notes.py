#!/usr/bin/env python3
"""What a release says is new, from the commits since the release before.

    release-notes.py [REF]      # a tag, or HEAD (the default): what the next one would say

Written in Markdown for the release on GitHub (.github/workflows/release-notes.yml).

A commit is told by its subject, under New, Fixed or Changed by its first word
or its type ("feat: ", "fix(dht): "; "feat!: " is a breaking change), if it
touches what the library's users get: the library, its bindings, the packages.
Tests, benchmarks, examples, docs, CI and the website are left out.
A commit says it better itself with trailers, one for each thing to tell:

    Changelog: breaking: Building needs a C++20 compiler
    Changelog: fixed: A relayed connection no longer stalls when the relay restarts
    Changelog: none
"""

import re
import subprocess
import sys

REPOSITORY = "https://github.com/librats/librats"
KINDS = {"breaking": "Breaking changes", "new": "New", "fixed": "Fixed", "changed": "Changed"}
NEW = {"add", "allow", "enable", "expose", "implement", "introduce", "let", "offer", "support"}
FIXED = {"avoid", "correct", "fix", "prevent", "repair", "stop"}
TYPES = {"feat": "new", "fix": "fixed", "perf": "changed", "refactor": "changed",
         "chore": None, "ci": None, "docs": None, "test": None}
SHIPPED = ("src/", "android/", "ios/", "nodejs/", "python/", "react-native/",
           "rust/", "ports/", "cmake/", "conanfile.py")
UNSHIPPED = re.compile(r"(^|/)(tests?|examples)/|\.md$|(^|/)CMakeLists\.txt$", re.IGNORECASE)
TYPED = re.compile(rf"({'|'.join(TYPES)})(?:\([^)]*\))?(!?): *(.+)", re.IGNORECASE)
# The submodule's new commit, told whatever else is touched; it moves with other changes too.
DEPENDENCY = re.compile(r"Update (\S+) to [0-9a-f]{7,40}$")


def git(*arguments):
    return subprocess.run(
        ["git", *arguments], check=True, capture_output=True, encoding="utf-8"
    ).stdout


def previous_release(ref):
    """The release before `ref`; a full release's is a full one, not its candidates."""
    candidates = "-" in ref
    found = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0", "--match", "[0-9]*", "--match", "v[0-9]*",
         *([] if candidates else ["--exclude", "*-*"]), f"{ref}^"],
        capture_output=True, encoding="utf-8",
    )
    return found.stdout.strip() if found.returncode == 0 else None


def is_shipped(path):
    return path.startswith(SHIPPED) and not UNSHIPPED.search(path)


def entries(subject, trailers, paths):
    """What a commit tells: (kind, text) for each thing."""
    if trailers:
        for trailer in trailers:
            kind, _, text = trailer.partition(":")
            kind, text = kind.strip().lower(), text.strip()
            if kind in KINDS and text:
                yield kind, text
            elif kind != "none":
                print(f"warning: \"{subject}\": not understood: Changelog: {trailer}",
                      file=sys.stderr)
        return
    if not DEPENDENCY.match(subject) and not any(map(is_shipped, paths)):
        return
    typed = TYPED.match(subject)
    if typed:
        kind = "breaking" if typed[2] else TYPES[typed[1].lower()]
        if kind:
            yield kind, typed[3][0].upper() + typed[3][1:]
        return
    words = subject.split()
    # "fix CI", "update": nothing told.
    if len(words) < 3:
        return
    first = words[0].lower()
    yield "new" if first in NEW else "fixed" if first in FIXED else "changed", subject


def markdown(text):
    """`text` as it is: nothing in it markup, nor a mention that tells somebody."""
    text = re.sub(r"([\\`*_<>\[\]])", r"\\\1", text)
    return re.sub(r"(?<!\w)@(?=\w)", "@\u200b", text)


def main():
    ref = sys.argv[1] if len(sys.argv) > 1 else "HEAD"
    previous = previous_release(ref)
    log = git("-c", "core.quotePath=false", "log", "--no-merges", "--name-only",
              "--format=%x1e%s%x1f%(trailers:key=Changelog,valueonly,unfold)%x1f",
              f"{previous}..{ref}" if previous else ref)

    told = {kind: [] for kind in KINDS}
    updated = set()  # dependencies: the newest commit's update stands for those before it
    for commit in log.split("\x1e")[1:]:
        subject, trailers, paths = commit.split("\x1f")
        trailers = [line.strip() for line in trailers.splitlines() if line.strip()]
        for kind, text in entries(subject, trailers, paths.split("\n")):
            dependency = DEPENDENCY.match(text)
            if dependency:
                if dependency[1] in updated:
                    continue
                updated.add(dependency[1])
            if text not in told[kind]:
                told[kind].append(text)

    parts = [f"### {KINDS[kind]}\n\n" + "\n".join(f"- {markdown(text)}" for text in texts)
             for kind, texts in told.items() if texts]
    if not parts:
        parts.append("Small changes under the hood.")
    if previous:
        parts.append(f"**Full Changelog**: {REPOSITORY}/compare/{previous}...{ref}")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    print("\n\n".join(parts))


if __name__ == "__main__":
    main()
