#!/bin/sh
# Builds the Mac side of Om with Retro68 in a container, pinned by digest, and makes the disks.
#   build/Offload Manager.bin   the extension and control panel, for the System Folder
#   build/Offload Monitor.bin   the desk accessory in a Font/DA Mover suitcase
#   build/SHA-256 Demo.bin      the demo application
#   build/OmBench.bin           the benchmark application
#   build/CopyTest.bin          the check of copies of any size
#   build/libOmLib.a            the library, with OmLib/OffloadManager.h
#   Offload.dsk                 an 800K floppy with the three files on it
# The disks need machfs and macresources. OM_PYTHON names a Python that has them.
# The call kernel comes from kernels/build at the top of the repo, or from OM_KERNELS.
set -e
cd "$(dirname "$0")"
KERNELS=${OM_KERNELS:-../kernels/build}
mkdir -p build/kernels
rm -f build/kernels/*.omm
if ls "$KERNELS"/call-*.omm >/dev/null 2>&1; then
	cp "$KERNELS"/call-*.omm build/kernels/
else
	echo "No call kernel in $KERNELS, so launching a built-in won't work. Set OM_KERNELS." >&2
fi
IMAGE=ghcr.io/autc04/retro68@sha256:dd923969100f408943f73c9618b3c7628686aae819583eecb0ddd1837da6943c
PY=${OM_PYTHON:-python3}
docker run --rm --platform linux/amd64 -v "$PWD":/src -w /src "$IMAGE" sh -c '
	set -e
	sh tools/cc.sh
	mkdir -p build/app && cd build/app
	cmake ../.. -DCMAKE_TOOLCHAIN_FILE=/Retro68-build/toolchain/m68k-apple-macos/cmake/retro68.toolchain.cmake >/dev/null
	make
	cp libOmLib.a SHA256Demo.bin OmBench.bin CopyTest.bin ..'
"$PY" -I tools/disk.py suitcase "build/Offload Monitor.bin" build/Monitor.bin
"$PY" -I tools/disk.py floppy Offload.dsk "build/Offload Manager.bin" "build/Offload Monitor.bin" "build/SHA256Demo.bin=SHA-256 Demo"
echo "Wrote Offload.dsk"
