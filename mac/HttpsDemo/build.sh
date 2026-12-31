#!/bin/sh
# Builds HttpsDemo with Retro68 in a container, pinned by digest, and writes build/HttpsDemo.bin.
set -e
cd "$(dirname "$0")"
IMAGE=ghcr.io/autc04/retro68@sha256:dd923969100f408943f73c9618b3c7628686aae819583eecb0ddd1837da6943c
exec docker run --rm --platform linux/amd64 -v "$PWD/..":/src -w /src/HttpsDemo "$IMAGE" sh -c '
	set -e
	mkdir -p build
	cd build
	cmake .. -DCMAKE_TOOLCHAIN_FILE=/Retro68-build/toolchain/m68k-apple-macos/cmake/retro68.toolchain.cmake >/dev/null
	make 2>&1 | tail -60'
