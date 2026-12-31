#!/bin/sh
# Builds OpenSSL 1.1.1w from source with RC4 and TLS 1.0 left in. Output goes to /out.
set -e
# Run it in a container that mounts an empty folder at /out, for example
#   docker run --rm -v $PWD/ossl-old:/out -v $PWD/build-old-openssl.sh:/b.sh rust:1 sh /b.sh
mkdir -p /out/src
cd /out/src
[ -f openssl-1.1.1w.tar.gz ] || curl -sfL -O https://www.openssl.org/source/old/1.1.1/openssl-1.1.1w.tar.gz || curl -sfL -o openssl-1.1.1w.tar.gz https://github.com/openssl/openssl/releases/download/OpenSSL_1_1_1w/openssl-1.1.1w.tar.gz
echo "cf3098950cb4d853ad95c0841f1f9c6d3dc102dccfcacd521d93925208b76ac8  openssl-1.1.1w.tar.gz" | sha256sum -c -
tar xzf openssl-1.1.1w.tar.gz
cd openssl-1.1.1w
mkdir -p /out/inst/ssl
cat > /out/inst/ssl/openssl.cnf <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = localhost
EOF
./config --prefix=/out/inst --openssldir=/out/inst/ssl no-shared enable-weak-ssl-ciphers enable-ssl3 enable-ssl3-method >/dev/null
make -j4 >/dev/null 2>&1
make install_sw >/dev/null 2>&1
/out/inst/bin/openssl version
