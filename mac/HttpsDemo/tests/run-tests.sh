#!/bin/sh
# Builds and runs the host tests with the address and undefined-behavior sanitizers.
set -e
cd "$(dirname "$0")"
OUT=${TMPDIR:-/tmp}/om_test_core
${CC:-cc} -std=c99 -D_DARWIN_C_SOURCE -D_GNU_SOURCE -g -O1 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	-o "$OUT" test_core.c ../TlsCore.c ../X509.c
ASAN_OPTIONS=detect_leaks=0 "$OUT"
