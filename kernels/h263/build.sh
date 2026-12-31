#!/bin/sh
# Builds kernels/build/h263-tv6m.omm with Rust and the toolchain image of ../build.sh.
set -e
cd "$(dirname "$0")"
docker build -q -t om-kernels .. >/dev/null
docker run --rm $OM_DOCKER -v "$PWD/../..":/om -w /om/kernels/h263 rust:1 sh -c '
	set -e
	rustup target add thumbv6m-none-eabi 2>/dev/null
	cargo rustc --release --lib --target thumbv6m-none-eabi --crate-type staticlib'
docker run --rm -v "$PWD/../..":/om -w /om/kernels om-kernels sh -c '
	set -e
	mkdir -p build
	arm-none-eabi-gcc -mcpu=cortex-m0plus -mthumb -nostdlib -nostartfiles -Wl,-q -Wl,--gc-sections \
		-Wl,-u,OM_EXPORTS -T kernel.ld -o build/h263-tv6m.elf \
		h263/target/thumbv6m-none-eabi/release/libh263_kernel.a -lgcc
	arm-none-eabi-size build/h263-tv6m.elf
	python3 ../tools/ommod.py tv6m=build/h263-tv6m.elf build/h263-tv6m.omm'
