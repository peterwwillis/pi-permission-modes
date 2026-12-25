#!/usr/bin/env bash
# Build the static (musl) Linux Unix socket broker and copy it under bin/.
# Usage: build.sh [x86_64|aarch64]   (default: host arch)
# Requires Rust (cargo) with the matching *-unknown-linux-musl target:
#   rustup target add x86_64-unknown-linux-musl
#   rustup target add aarch64-unknown-linux-musl
# Cross-builds use Rust's bundled rust-lld as the linker.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
cd "$here"

host_arch="$(rustc -vV | awk '/^host:/{print $2}' | cut -d- -f1)"
want_arch="${1:-$host_arch}"
case "$want_arch" in
  x86_64) out_arch="linux-x64"; rust_target="x86_64-unknown-linux-musl" ;;
  aarch64) out_arch="linux-arm64"; rust_target="aarch64-unknown-linux-musl" ;;
  *) echo "unsupported arch: $want_arch" >&2; exit 1 ;;
esac

if [ ! -d "$(rustc --print sysroot)/lib/rustlib/$rust_target/lib" ]; then
  echo "missing Rust target $rust_target; run: rustup target add $rust_target" >&2
  exit 1
fi

RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld" \
  cargo build --release --target "$rust_target"
src="target/$rust_target/release/pi-sock-broker"
mkdir -p "$root/bin/$out_arch"
cp "$src" "$root/bin/$out_arch/pi-sock-broker"
chmod 755 "$root/bin/$out_arch/pi-sock-broker"
echo "built $root/bin/$out_arch/pi-sock-broker"
