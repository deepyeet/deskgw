#!/usr/bin/env bash
# Publish checksums for release artifacts: make-checksums.sh file... > SHA256SUMS
set -euo pipefail
[ $# -ge 1 ] || { echo "usage: $0 file..." >&2; exit 2; }
for f in "$@"; do sha256sum "$f"; done
