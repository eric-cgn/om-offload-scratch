#!/bin/sh
# Builds the crypto firmware and the crypto calibration tool in Docker, runs the tool and
# writes tools/calibrate/crypto-costs.csv. It never touches runtime/src/costs.rs. Unicorn's
# build needs cmake and libclang, so CMAKE_DIR and CLANG_ROOT work as they do in run.sh.
# CARGO_HOME_DIR names a folder for the container's cargo home.
set -e
cd "$(dirname "$0")/../.."
OM=$PWD
MOUNTS=""
[ -n "$CMAKE_DIR" ] && MOUNTS="-v $CMAKE_DIR:/cmake"
[ -n "$CLANG_ROOT" ] && MOUNTS="$MOUNTS -v $CLANG_ROOT:/clang"
exec docker run --rm -v "$OM":/om $MOUNTS -v "${CARGO_HOME_DIR:?}":/cg -e CARGO_HOME=/cg \
    -v snow-om-rustup:/usr/local/rustup -w /om/tools/calibrate rust:1 sh -c '
	set -e
	[ -d /cmake ] && export PATH=/cmake/bin:$PATH
	if [ -d /clang ]; then
		LIB=/clang/usr/lib/aarch64-linux-gnu
		export LIBCLANG_PATH=$LIB LD_LIBRARY_PATH=$LIB
		export BINDGEN_EXTRA_CLANG_ARGS="-I/clang/usr/lib/llvm-19/lib/clang/19/include"
	fi
	(cd firmware && cargo build --release -q --bin om-calibrate-crypto-firmware)
	(cd host && cargo build --release -q --bin om-calibrate-crypto)
	host/target/release/om-calibrate-crypto \
		firmware/target/thumbv8m.main-none-eabihf/release/om-calibrate-crypto-firmware \
		crypto-costs.csv'
