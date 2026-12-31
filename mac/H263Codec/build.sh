#!/bin/sh
# Builds the H.263 Offload extension with Retro68 in a container and writes build/H.263 Offload.bin.
# Retro68's own headers have no QuickTime. Set OM_RETRO68 to a Retro68 image that has Apple's
# Universal Interfaces installed, and OM_PYTHON to a Python with machfs and macresources.
set -e
cd "$(dirname "$0")"
[ -n "$OM_RETRO68" ] || { echo "Set OM_RETRO68 to a Retro68 image with Apple's Universal Interfaces." >&2; exit 1; }
docker run --rm --platform linux/amd64 --entrypoint sh -v "$PWD/..":/src -w /src/H263Codec "$OM_RETRO68" -c '
	set -e
	export PATH=/Retro68-build/toolchain/bin:$PATH
	mkdir -p build
	CC="m68k-apple-macos-gcc -m68020 -ffunction-sections -fdata-sections -I../OmLib"
	$CC -O2 -Wall -Wno-multichar -Wno-pointer-sign -c H263Codec.c -o build/codec.o
	$CC -Os -c ../OmLib/OmLib.c -o build/omlib.o
	$CC -Wl,--mac-flat -Wl,--gc-sections -nostartfiles build/codec.o build/omlib.o -o build/codec.flt -Wl,-eCODECMAIN'
"${OM_PYTHON:-python3}" -I package.py build/codec.flt ../../kernels/build/h263-tv6m.omm "build/H.263 Offload.bin"
