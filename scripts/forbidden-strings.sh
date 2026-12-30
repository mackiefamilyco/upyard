#!/usr/bin/env bash
# Scan the current tree, a target directory, or every reachable commit.
set -euo pipefail
exec python3 "$(dirname "$0")/forbidden-strings.py" "$@"
