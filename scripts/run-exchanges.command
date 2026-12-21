#!/bin/sh
# macOS Finder and non-interactive shells may not load the user's shell profile.
set -eu
export PATH="$PATH:${CARGO_HOME:-$HOME/.cargo}/bin:/opt/homebrew/bin:/usr/local/bin:/usr/local/go/bin"
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 -u "$script_dir/check-exchanges.py" "$@"
