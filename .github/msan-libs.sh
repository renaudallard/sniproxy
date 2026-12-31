#!/bin/sh
# Build the libraries sniproxy uses with MemorySanitizer: it takes memory that
# code built without it has filled in for uninitialized.
# usage: msan-libs.sh PREFIX

set -eu

PREFIX=$1
MSAN="-fsanitize=memory -fsanitize-memory-track-origins"
export CC=clang
export CPPFLAGS="-I$PREFIX/include"
export CFLAGS="$MSAN -fno-omit-frame-pointer -g -O1"
export LDFLAGS="-L$PREFIX/lib -fsanitize=memory"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"

# fetch URL SHA256: enter the directory of a release
fetch() {
	file=${1##*/}
	cd "$WORK"
	wget -nv --tries=3 --timeout=30 "$1"
	echo "$2  $file" | sha256sum -c -
	tar xf "$file"
	cd "${file%.tar.*}"
}

build() {
	./configure --prefix="$PREFIX" "$@"
	make -j"$(nproc)"
	make install
}

WORK=$(mktemp -d)
mkdir -p "$PREFIX"

# libbsd needs it
fetch https://libbsd.freedesktop.org/releases/libmd-1.1.0.tar.xz \
	1bd6aa42275313af3141c7cf2e5b964e8b1fd488025caf2f971f43b00776b332
build

fetch https://libbsd.freedesktop.org/releases/libbsd-0.11.7.tar.xz \
	9baa186059ebbf25c06308e9f991fda31f7183c0f24931826d83aa6abd8a0261
build

fetch https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.42/pcre2-10.42.tar.gz \
	c33b418e3b936ee3153de2c61cc638e7e4fe3156022a5c77d0711bcbb9d64f1f
build

fetch https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-4.2.1.tar.gz \
	6d5c2f58583588ea791f4c8645004071d00dfa554a5bf788a006ca1eb5abd70b
# MemorySanitizer does not see what assembly and some functions of the C
# library write: arc4random_buf(), getentropy() and __vasprintf_chk(), which
# the hardening calls. What LibreSSL's own arc4random gives is random, and no
# error.
printf '[memory]\nsrc:*compat/arc4random.c\n' > "$WORK/ignore"
build --disable-asm --disable-hardening ac_cv_func_arc4random=no \
	ac_cv_func_arc4random_buf=no ac_cv_func_arc4random_uniform=no \
	CFLAGS="$CFLAGS -fsanitize-ignorelist=$WORK/ignore"

fetch https://github.com/c-ares/c-ares/releases/download/v1.34.9/c-ares-1.34.9.tar.gz \
	9364b70a12eb59a06830fb488d9357f90100dff0d98b23ea3593a183d43e6f2f
build --disable-tests

# No release of libev is served over TLS
cd "$WORK"
git clone -q https://github.com/enki/libev.git
cd libev
git checkout -q 93823e6ca699df195a6c7b8bfa6006ec40ee0003
sh autogen.sh
build
