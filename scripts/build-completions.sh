#!/usr/bin/env bash
# Generate once with a host binary, including for cross-compiled releases.
set -euo pipefail

mkdir -p build/completions
for shell in bash fish zsh; do
    "$1" completions "$shell" > "build/completions/rugix-ctrl.$shell"
done

# Exercise Bash dispatch for the hyphenated executable name.
source build/completions/rugix-ctrl.bash
COMP_WORDS=(rugix-ctrl update install --reboot de)
COMP_CWORD=4
_rugix-ctrl rugix-ctrl de --reboot
[[ "${COMPREPLY[*]}" == deferred ]]
