#!/usr/bin/env bash
# Build the static Linux Unix socket broker and copy it under bin/.
# Usage: build.sh [x86_64|aarch64]   (default: host arch)
# Requires Rust (cargo); a non-host target also needs that Rust target and linker.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
cd "$here"

host_arch="$(rustc -vV | awk '/^host:/{print $2}' | cut -d- -f1)"
want_arch="${1:-$host_arch}"
case "$want_arch" in
  x86_64) out_arch="linux-x64"; rust_target="x86_64-unknown-linux-gnu" ;;
  aarch64) out_arch="linux-arm64"; rust_target="aarch64-unknown-linux-gnu" ;;
  *) echo "unsupported arch: $want_arch" >&2; exit 1 ;;
esac

if [ "$want_arch" = "$host_arch" ]; then
  RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --offline
  src="target/release/pi-sock-broker"
else
  RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --offline --target "$rust_target"
  src="target/$rust_target/release/pi-sock-broker"
fi
mkdir -p "$root/bin/$out_arch"
cp "$src" "$root/bin/$out_arch/pi-sock-broker"
chmod 755 "$root/bin/$out_arch/pi-sock-broker"
echo "built $root/bin/$out_arch/pi-sock-broker"
