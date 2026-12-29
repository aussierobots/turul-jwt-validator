#!/usr/bin/env bash
# Checks out turul-http and turul-rt beside this repository, at the revisions in ci/.
# For CI: it refuses to touch a sibling that already exists.
set -euo pipefail
cd "$(dirname "$0")/.."
for r in turul-http turul-rt; do
  if [ -e "../$r" ]; then echo "../$r already exists" >&2; exit 1; fi
  rev=$(cat "ci/$r.rev")
  # A 64-digit revision comes from a repository in git's SHA-256 format.
  if [ ${#rev} = 64 ]; then format=sha256; else format=sha1; fi
  git init -q --object-format=$format "../$r"
  git -C "../$r" fetch -q --depth 1 "https://github.com/aussierobots/$r" "$rev"
  git -C "../$r" checkout -q FETCH_HEAD
done
