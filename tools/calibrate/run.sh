#!/bin/sh
# Builds the calibration firmware and the calibration tool in Docker, runs the tool and writes
# runtime/src/costs.rs. Unicorn's build needs cmake and libclang. When the image has neither,
# CMAKE_DIR can name a directory whose bin/cmake to use, and CLANG_ROOT a directory with
# libclang and LLVM unpacked under usr/lib.
set -e
cd "$(dirname "$0")/../.."
OM=$PWD
MOUNTS=""
if [ -n "$CMAKE_DIR" ]; then
    MOUNTS="-v $CMAKE_DIR:/cmake"
fi
if [ -n "$CLANG_ROOT" ]; then
    MOUNTS="$MOUNTS -v $CLANG_ROOT:/clang"
fi
# CARGO_HOME_DIR names a folder to use as the container's cargo home, such as one on the Mac's
# disk when Docker's volumes are full. Without it the volume snow-om-cargo holds the registry.
CARGO_MOUNT="-v snow-om-cargo:/usr/local/cargo/registry"
if [ -n "$CARGO_HOME_DIR" ]; then
    CARGO_MOUNT="-v $CARGO_HOME_DIR:/cg -e CARGO_HOME=/cg"
fi
exec docker run --rm -v "$OM":/om $MOUNTS \
    $CARGO_MOUNT -v snow-om-rustup:/usr/local/rustup \
    -w /om/tools/calibrate rust:1 sh -c '
	set -e
	[ -d /cmake ] && export PATH=/cmake/bin:$PATH
	if [ -d /clang ]; then
		LIB=/clang/usr/lib/aarch64-linux-gnu
		export LIBCLANG_PATH=$LIB LD_LIBRARY_PATH=$LIB
		export BINDGEN_EXTRA_CLANG_ARGS="-I/clang/usr/lib/llvm-19/lib/clang/19/include"
	fi
	(cd firmware && cargo build --release -q)
	(cd host && cargo build --release -q)
	host/target/release/om-calibrate \
		firmware/target/thumbv8m.main-none-eabihf/release/om-calibrate-firmware \
		/om/runtime/src/costs.rs'
