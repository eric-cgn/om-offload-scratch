#!/bin/sh
# Writes mac/OmLib/OMBuiltins.h from the schemas in the runtime. It uses cargo when the Mac has
# it, and the rust:1 container otherwise. CARGO_VOLUMES can add docker options such as -v for a
# cargo cache.
set -e
top=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp)
if command -v cargo >/dev/null 2>&1; then
	(cd "$top/runtime" && cargo run -q --example genbuiltins --features period) >"$tmp"
else
	docker run --rm -v "$top":/om -w /om/runtime ${CARGO_VOLUMES:-} rust:1 \
		cargo run -q --example genbuiltins --features period >"$tmp"
fi
mv "$tmp" "$top/mac/OmLib/OMBuiltins.h"
echo "Wrote $top/mac/OmLib/OMBuiltins.h"
