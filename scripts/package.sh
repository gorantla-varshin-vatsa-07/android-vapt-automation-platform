#!/usr/bin/env bash
# Build the distributable ZIP from Git-tracked files only (allow-list).
# Untracked and ignored files (data/, .env, firebase-debug.log and other *-debug.log
# emulator logs, caches) can never be packaged. Fails if a debug log would be included.
#
# Usage: bash scripts/package.sh [output.zip]   (default: ../assessment-manager.zip)
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
name="$(basename "$PWD")"
out="${1:-../${name}.zip}"
out="$(cd "$(dirname "$out")" && pwd)/$(basename "$out")"

files="$(git ls-files)"
if printf '%s\n' "$files" | grep -Eq '(^|/)[^/]*-debug\.log$'; then
  echo "Refusing to package: a *-debug.log file is tracked by Git." >&2
  exit 1
fi

tmp="$(mktemp "${out}.XXXXXX")"
rm -f "$tmp"
( cd .. && printf '%s\n' "$files" | sed "s#^#${name}/#" | zip -q -X "$tmp" -@ )
mv "$tmp" "$out"
echo "Wrote $out ($(printf '%s\n' "$files" | wc -l) files)"
