#!/bin/sh
# Builds OmTest with Retro68 in a container, pinned by digest, and writes OmTest.dsk, an 800K
# HFS disk with the application on it. The kernels come from kernels/build in this repo, and
# each one becomes a C header with the module's bytes in an array.
set -e
cd "$(dirname "$0")"
IMAGE=ghcr.io/autc04/retro68@sha256:dd923969100f408943f73c9618b3c7628686aae819583eecb0ddd1837da6943c
exec docker run --rm --platform linux/amd64 -v "$PWD/../..":/om -w /om/mac/OmTest "$IMAGE" sh -c '
	set -e
	mkdir -p build
	embed() {
		{
			echo "/* $1, made by build.sh from kernels/build/$1 */"
			echo "static const unsigned char $2[] = {"
			od -An -v -tx1 "../../kernels/build/$1" | sed "s/ \([0-9a-f][0-9a-f]\)/0x\1,/g"
			echo "};"
		} > "build/$3"
	}
	embed call-tv6m.omm callKernel CallKernel.h
	embed fault-tv6m.omm faultKernel FaultKernel.h
	cd build
	cmake .. -DCMAKE_TOOLCHAIN_FILE=/Retro68-build/toolchain/m68k-apple-macos/cmake/retro68.toolchain.cmake >/dev/null
	make
	cd ..
	rm -f OmTest.dsk
	dd if=/dev/zero of=OmTest.dsk bs=1024 count=800 2>/dev/null
	hformat -l OmTest OmTest.dsk >/dev/null
	hcopy -m build/OmTest.bin :OmTest
	humount'
