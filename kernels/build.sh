#!/bin/sh
# Builds the kernel modules in kernels/build with the toolchain image that the Dockerfile here
# describes.
set -e
cd "$(dirname "$0")"
docker build -q -t om-kernels . >/dev/null
exec docker run --rm -v "$PWD/..":/om -w /om/kernels om-kernels make "$@"
