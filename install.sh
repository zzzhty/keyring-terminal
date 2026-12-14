#!/usr/bin/env bash
# Install user files only. Service activation and shell hooks are explicit.
set -euo pipefail
cd -- "$(dirname -- "$0")"
cargo build --locked --release --bins --target-dir target

bin="$HOME/.local/bin"
share="$HOME/.local/share/keyring-terminal"
mkdir -p "$bin" "$share"
install -m 700 target/release/unlock "$bin/unlock"
install -m 700 target/release/keyring-reminder "$share/keyring-reminder"
install -m 600 remind.sh keyring-reminder.service "$share/"
