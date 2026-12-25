#!/usr/bin/env bash
# Check both bundled broker binaries exist, are executable, and are static
# (no dynamic interpreter and no NEEDED shared libraries).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
for arch in linux-x64 linux-arm64; do
  f="$root/bin/$arch/pi-sock-broker"
  if [ ! -x "$f" ]; then
    echo "missing executable: $f" >&2
    exit 1
  fi
  if readelf -l "$f" | grep -q "INTERP"; then
    echo "$f has a dynamic interpreter" >&2
    exit 1
  fi
  if readelf -d "$f" 2>/dev/null | grep -q "NEEDED"; then
    echo "$f has shared library dependencies" >&2
    exit 1
  fi
  if command -v file >/dev/null 2>&1 && ! file "$f" | grep -qE "statically linked|static-pie linked"; then
    echo "$f is not a static binary: $(file "$f")" >&2
    exit 1
  fi
done
echo "broker binaries OK (static, executable)"
