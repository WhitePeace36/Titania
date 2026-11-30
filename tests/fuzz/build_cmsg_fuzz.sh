#!/bin/sh
# Builds the CryptMsg decoder fuzzer (tests/fuzz/cmsg_fuzz.cpp) with libFuzzer, ASan and UBSan.
# usage: tests/fuzz/build_cmsg_fuzz.sh OUTDIR [i386]
# then:  CMSG_FUZZ_SEEDS=OUTDIR/seeds OUTDIR/cmsg_fuzz -runs=0       (seed corpus from the encoder)
#        OUTDIR/cmsg_fuzz -max_len=8192 -timeout=10 OUTDIR/corpus OUTDIR/seeds
set -e
OUT=${1:?outdir}; ARCH=${2:-x86_64}
cd "$(dirname "$0")/../.."
mkdir -p "$OUT"
if [ "$ARCH" = i386 ]; then
    M="-m32 -msse2 -mfpmath=sse -D_FILE_OFFSET_BITS=64"
    PC="env PKG_CONFIG_LIBDIR=/usr/lib32/pkgconfig:/usr/share/pkgconfig pkg-config"
else
    M=""; PC=pkg-config
fi
F="$M -std=gnu++20 -fno-exceptions -fno-rtti -fno-threadsafe-statics -g -O1 -fno-omit-frame-pointer -Iinclude -D_GNU_SOURCE -U_FORTIFY_SOURCE
   -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-sanitize=function,vptr -Wno-everything $($PC --cflags libcrypto)"
clang++ $F -fsanitize=fuzzer-no-link -c src/crypt_asn1.cpp -o "$OUT/crypt_asn1.o"
clang++ $F -fsanitize=fuzzer -o "$OUT/cmsg_fuzz" tests/fuzz/cmsg_fuzz.cpp "$OUT/crypt_asn1.o" $($PC --libs libcrypto) -lpthread
echo "built $OUT/cmsg_fuzz ($ARCH)"
