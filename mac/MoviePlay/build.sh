#!/bin/sh
# Builds MoviePlay with Retro68 in a container and writes build/MoviePlay.bin. Set OM_RETRO68 to
# a Retro68 image that has Apple's Universal Interfaces installed, since Retro68's own headers
# have no QuickTime.
set -e
cd "$(dirname "$0")"
[ -n "$OM_RETRO68" ] || { echo "Set OM_RETRO68 to a Retro68 image with Apple's Universal Interfaces." >&2; exit 1; }
docker run --rm --platform linux/amd64 --entrypoint sh -v "$PWD":/src -w /src "$OM_RETRO68" -c '
	mkdir -p build && cd build &&
	cmake .. -DCMAKE_TOOLCHAIN_FILE=/Retro68-build/toolchain/m68k-apple-macos/cmake/retro68.toolchain.cmake >/dev/null &&
	make'
