#!/bin/sh
# Downloads the published test vectors into tests/vectors, which git ignores.
# The commits are pinned, so every run gets the same files.
set -e
cd "$(dirname "$0")"
mkdir -p vectors
W=https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1
A=https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files
for f in x25519_test chacha20_poly1305_test hkdf_sha256_test hmac_sha256_test hmac_md5_test \
    ecdsa_secp256r1_sha256_test rsa_signature_2048_sha1_test rsa_signature_3072_sha256_test \
    rsa_pkcs1_1024_sig_gen_test rsa_signature_8192_sha256_test rsa_signature_2048_sha256_test; do
    [ -s vectors/$f.json ] || curl -sfL -o vectors/$f.json $W/$f.json || rm -f vectors/$f.json
done
for d in ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203; do
    for f in prompt expectedResults internalProjection; do
        [ -s vectors/$d-$f.json ] || curl -sfL -o vectors/$d-$f.json $A/$d/$f.json
    done
done
