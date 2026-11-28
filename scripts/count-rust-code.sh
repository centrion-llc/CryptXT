#!/usr/bin/env sh
set -eu

if ! command -v tokei >/dev/null 2>&1; then
    printf '%s\n' "tokei is required to measure Rust code lines." >&2
    printf '%s\n' "Install it with: cargo install tokei" >&2
    exit 127
fi

tokei src --output json
