#!/bin/sh
# Runs the handshake tests against real OpenSSL servers.
#
# The modern server is the OpenSSL 3.5 or later on this Mac. TLS 1.0 with RC4 is gone from
# current OpenSSL, so the period server is OpenSSL 1.1.1w built from source in a container.
# OSSL_OLD names the folder that holds that build, with bin/openssl in it. build-old-openssl.sh
# builds it.
#
# Other settings: OSSL_NEW (the new openssl), CARGO_HOME_DIR (where the container keeps its
# crates, on the Mac's disk), IMAGE (a Rust image that is already present).
set -e
cd "$(dirname "$0")/../.."
REPO=$PWD
OSSL_NEW=${OSSL_NEW:-/opt/homebrew/bin/openssl}
IMAGE=${IMAGE:-rust:1}
CARGO_HOME_DIR=${CARGO_HOME_DIR:?set CARGO_HOME_DIR to a folder for the container cargo home}
OSSL_OLD=${OSSL_OLD:?set OSSL_OLD to the folder with the OpenSSL 1.1.1 build}
PKI=$REPO/runtime/tests/pki
mkdir -p "$PKI"
cd "$PKI"
[ -s hello.txt ] || printf 'om-tls handshake page %s\n' "$$" > hello.txt

old() { docker run --rm -v "$OSSL_OLD":/out -v "$PKI":/pki -w /pki "$IMAGE" /out/inst/bin/openssl "$@"; }

[ -s modern-cert.pem ] || "$OSSL_NEW" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -sha256 -nodes -days 3650 -subj /CN=localhost -keyout modern-key.pem -out modern-cert.pem 2>/dev/null
[ -s period-cert.pem ] || old req -x509 -newkey rsa:1024 -sha1 -nodes -days 3650 \
    -subj /CN=localhost -keyout period-key.pem -out period-cert.pem 2>/dev/null

"$OSSL_NEW" s_server -accept 4433 -cert modern-cert.pem -key modern-key.pem -tls1_3 \
    -groups X25519MLKEM768 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -WWW -quiet \
    >modern-server.log 2>&1 &
MODERN=$!
docker rm -f om-tls-ossl-old >/dev/null 2>&1 || true
docker run -d --name om-tls-ossl-old -p 4434:4434 -v "$OSSL_OLD":/out -v "$PKI":/pki -w /pki "$IMAGE" \
    /out/inst/bin/openssl s_server -accept 4434 -cert period-cert.pem -key period-key.pem -tls1 \
    -cipher 'RC4-MD5:@SECLEVEL=0' -WWW -quiet >/dev/null
trap 'kill $MODERN 2>/dev/null; docker rm -f om-tls-ossl-old >/dev/null 2>&1' EXIT
sleep 2

docker run --rm -v "$REPO":/om -v "$CARGO_HOME_DIR":/cg -e CARGO_HOME=/cg \
    -e CARGO_TARGET_DIR=/om/runtime/target -w /om/runtime --add-host=host.docker.internal:host-gateway \
    -e OM_TLS_MODERN=host.docker.internal:4433 -e OM_TLS_MODERN_CA=/om/runtime/tests/pki/modern-cert.pem \
    -e OM_TLS_PERIOD=host.docker.internal:4434 -e OM_TLS_PERIOD_CA=/om/runtime/tests/pki/period-cert.pem \
    -e OM_TLS_PAGE=/om/runtime/tests/pki/hello.txt \
    "$IMAGE" cargo test --release --features period --test tls_handshake --test tls_device -- --nocapture --test-threads=1
