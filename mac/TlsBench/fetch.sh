#!/bin/sh
# Downloads the C code that TlsBench times, at pinned versions, into third_party/. Git ignores
# that folder, and nothing from it is copied into the repo. It then applies the patches in
# patches/ once, and each one says why it exists.
#   BearSSL 0.6, MIT, https://bearssl.org/
#   mlkem-native v2.1.0, Apache-2.0 or ISC or MIT, https://github.com/pq-code-package/mlkem-native
#   Mbed TLS 2.28.10, Apache-2.0 or GPL-2.0-or-later, https://github.com/Mbed-TLS/mbedtls (arc4.c only)
set -e
cd "$(dirname "$0")"
mkdir -p third_party
get() {
	name=$1 url=$2 sha=$3
	[ -d "third_party/$name" ] && return 0
	curl -sfL -o "third_party/$name.tgz" "$url"
	echo "$sha  third_party/$name.tgz" | shasum -a 256 -c - >/dev/null || { echo "$name: the download doesn't match its pinned digest" >&2; rm -f "third_party/$name.tgz"; exit 1; }
	mkdir "third_party/$name"
	tar xzf "third_party/$name.tgz" -C "third_party/$name" --strip-components=1
	rm "third_party/$name.tgz"
}
get bearssl https://bearssl.org/bearssl-0.6.tar.gz 6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14
get mlkem-native https://github.com/pq-code-package/mlkem-native/archive/refs/tags/v2.1.0.tar.gz ae8d178cc14c15721644898cbe36234a434568306e8d5e3000e36b538f41d598
get mbedtls https://github.com/Mbed-TLS/mbedtls/archive/refs/tags/mbedtls-2.28.10.tar.gz c785ddf2ad66976ab429c36dffd4a021491e40f04fe493cfc39d6ed9153bc246

# patch NAME SCRIPT: runs a patch script on a fresh download and leaves a mark so it runs only once
patch_once() {
	[ -f "third_party/$1/.patched-$2" ] && return 0
	"patches/$2" "third_party/$1"
	touch "third_party/$1/.patched-$2"
}
patch_once bearssl bearssl-mul16.sh
