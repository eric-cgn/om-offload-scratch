#!/bin/sh
# Builds the crypto firmware once for each group of functions, and once with none, and prints
# the flash each takes. A group's size is its build less the empty build. Run it from this
# folder with the same Docker arguments as run.sh uses, or set DOCKER_ARGS.
set -e
cd "$(dirname "$0")"
run() {
	docker run --rm -v "$(cd ../.. && pwd)":/om -v "${CARGO_HOME_DIR:?}":/cg -v snow-om-rustup:/usr/local/rustup \
		-e CARGO_HOME=/cg -w /om/tools/calibrate/firmware rust:1 "$@"
}
for set in none kex kdf sig aead period "kex,kdf,sig,aead" "kex,kdf,sig,aead,period"; do
	f=$set
	[ "$set" = none ] && f=""
	run cargo build --release -q --bin om-calibrate-crypto-firmware --no-default-features --features "$f" 2>/dev/null
	printf '%-28s' "$set"
	python3 -I crypto-sizes.py firmware/target/thumbv8m.main-none-eabihf/release/om-calibrate-crypto-firmware
done
