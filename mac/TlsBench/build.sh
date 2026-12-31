#!/bin/sh
# Builds TlsBench with Retro68 in a container, pinned by digest, and writes TlsBench.dsk, an
# 800K HFS disk with the application on it. It fetches the third-party code first. Run
# gen-kat.py after runtime/tests/fetch-vectors.sh when kat.c needs making again. The variables
# OPT_BEAR_HASH, OPT_BEAR_SYM, OPT_BEAR_BIG, OPT_MLK and OPT_MBED set the optimization flags of
# each part, and CMakeLists.txt has the defaults. A change of flags starts from a clean build.
set -e
cd "$(dirname "$0")"
./fetch.sh
IMAGE=ghcr.io/autc04/retro68@sha256:dd923969100f408943f73c9618b3c7628686aae819583eecb0ddd1837da6943c
exec docker run --rm --platform linux/amd64 -e OPT_BEAR_HASH -e OPT_BEAR_SYM -e OPT_BEAR_BIG -e OPT_MLK -e OPT_MBED -e SLOW_MUL15_C25519 -e SLOW_MUL15_P256 -v "$PWD":/src -w /src "$IMAGE" sh -c '
	set -e
	rm -rf build
	mkdir -p build
	cd build
	cmake .. -DCMAKE_TOOLCHAIN_FILE=/Retro68-build/toolchain/m68k-apple-macos/cmake/retro68.toolchain.cmake -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="-DMLK_CONFIG_NO_RANDOMIZED_API" ${OPT_BEAR_HASH:+"-DOPT_BEAR_HASH=$OPT_BEAR_HASH"} ${OPT_BEAR_SYM:+"-DOPT_BEAR_SYM=$OPT_BEAR_SYM"} ${OPT_BEAR_BIG:+"-DOPT_BEAR_BIG=$OPT_BEAR_BIG"} ${OPT_MLK:+"-DOPT_MLK=$OPT_MLK"} ${OPT_MBED:+"-DOPT_MBED=$OPT_MBED"} ${SLOW_MUL15_C25519:+"-DSLOW_MUL15_C25519=$SLOW_MUL15_C25519"} ${SLOW_MUL15_P256:+"-DSLOW_MUL15_P256=$SLOW_MUL15_P256"} >/dev/null
	make 2>&1 | tail -40
	cd ..
	rm -f TlsBench.dsk
	dd if=/dev/zero of=TlsBench.dsk bs=1024 count=800 2>/dev/null
	hformat -l TlsBench TlsBench.dsk >/dev/null
	hcopy -m build/TlsBench.bin :TlsBench
	humount'
