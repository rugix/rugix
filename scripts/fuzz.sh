#!/usr/bin/env bash
# Fuzz one target with the pinned nightly, starting from its seeds.
#
# Usage: fuzz.sh TARGET [LIBFUZZER_ARGS...]
set -euo pipefail

target="$1"
shift
cd "$(dirname "$0")/../fuzz"
mkdir -p "corpus/$target"
cargo "+$NIGHTLY_TOOLCHAIN" fuzz run "$target" "corpus/$target" "seeds/$target" -- "$@"
