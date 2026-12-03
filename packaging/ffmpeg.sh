#!/bin/sh
# Titania's minimal 32-bit FFmpeg (packaging/deps.sh, packaging/arch/PKGBUILD): the fallback of the
# 32-bit runtime when the distribution has no multilib FFmpeg (lib32-ffmpeg, ffmpeg:i386).
#
#   packaging/ffmpeg.sh SRCDIR OUTDIR     configure + build the unpacked release in SRCDIR (built in
#                                         place) and write OUTDIR/i386/ and OUTDIR/include/
#
# OUTDIR/i386: libav{util,codec,format}.so.N, libsw{scale,resample}.so.N (one file each, named by
# soname, RUNPATH $ORIGIN), COPYING.LGPLv2.1, LICENSE.md, VERSION. OUTDIR/include: the headers
# (the 32-bit runtime is compiled against them when the system has no 32-bit FFmpeg);
# OUTDIR/configure.log, OUTDIR/build.log.
# Security: the system's FFmpeg is preferred when usable (distribution updates); this copy follows
# FFmpeg's 9.1.x point releases (bump the pin in packaging/deps.sh, PKGBUILD and .SRCINFO when one ships).
# Licence: LGPL-2.1-or-later. No --enable-gpl, --enable-version3 or --enable-nonfree; no external
# libraries, no encoders/muxers, no network; decoders, demuxers and parsers of game video and audio only.
# C only by default: inline asm addresses tables absolutely on i386, i.e. text relocations in a shared
# library (h264_cabac, swscale), and the build fails if any are left. FFMPEG_X86ASM=1 adds the nasm
# SIMD code (much faster H.264/HEVC/VP9 decoding; needs nasm, and must pass the same check).
set -euf   # -f: the decoder lists hold patterns for configure (pcm_*), not file globs
src=$1
out=$2
mkdir -p "$out"
out=$(cd "$out" && pwd)

# the AVI/MCI era too: Cinepak, Indeo 2-5, MS Video 1, MS RLE, TrueMotion, QuickTime's SMC/RPZA/RLE,
# VP6/FLV, AC-3 (MPEG-PS). Not tscc/zmbv/flashsv (they need zlib: no external libraries).
decoders='h264 hevc vp8 vp9 mpeg1video mpeg2video mpeg4 h263 msmpeg4v1 msmpeg4v2 msmpeg4v3 wmv1 wmv2 wmv3 vc1 theora mjpeg
  cinepak indeo2 indeo3 indeo4 indeo5 msvideo1 msrle truemotion1 truemotion2 truemotion2rt smc rpza qtrle aasc vp6 vp6f vp6a flv
  aac aac_latm mp1 mp1float mp2 mp2float mp3 mp3float vorbis opus wmav1 wmav2 wmapro wmalossless xma1 xma2 flac ac3 eac3
  gsm gsm_ms pcm_* adpcm_*'
demuxers='mov matroska asf avi ogg mpegps mpegts mpegvideo wav xwma mp3 aac flac ac3 flv'
parsers='h264 hevc vp8 vp9 mpegvideo mpeg4video vc1 mjpeg mpegaudio aac aac_latm vorbis opus flac ac3 gsm'
set --
for d in $decoders; do set -- "$@" --enable-decoder="$d"; done
for d in $demuxers; do set -- "$@" --enable-demuxer="$d"; done
for p in $parsers; do set -- "$@" --enable-parser="$p"; done
[ "${FFMPEG_X86ASM:-0}" = 1 ] || set -- "$@" --disable-x86asm

cd "$src"
# makepkg's/the host's flags are for 64-bit code: FFmpeg gets only -m32
env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS ./configure \
    --prefix=/usr --arch=x86_32 --target-os=linux --cc="${CC:-gcc} -m32" --extra-ldflags='-m32 -Wl,-rpath,\\\$\$\$\$ORIGIN' \
    --enable-shared --disable-static --enable-pic --disable-inline-asm --disable-debug --disable-doc --disable-programs \
    --disable-autodetect --disable-everything --disable-network --disable-avdevice --disable-avfilter \
    --enable-avformat --enable-avcodec --enable-swscale --enable-swresample --enable-protocol=file \
    "$@" >"$out/configure.log" 2>&1 || { tail -n 30 "$out/configure.log" >&2; echo "ffmpeg.sh: configure failed (log $out/configure.log)" >&2; exit 1; }
grep -q '^License: LGPL version 2.1 or later' "$out/configure.log" || { echo "ffmpeg.sh: not an LGPL-2.1 configuration" >&2; exit 1; }
# every named decoder is in (configure silently drops GPL-only ones in an LGPL build)
for d in $decoders; do
    case $d in *'*'*) continue ;; esac
    grep -q "^#define CONFIG_$(echo "$d" | tr a-z A-Z)_DECODER 1" config_components.h || { echo "ffmpeg.sh: decoder $d not enabled" >&2; exit 1; }
done
env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS make -j"${JOBS:-4}" >"$out/build.log" 2>&1 || { tail -n 30 "$out/build.log" >&2; exit 1; }
rm -rf "$out/.inst"
env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS make install-libs install-headers DESTDIR="$out/.inst" >>"$out/build.log" 2>&1
rm -rf "$out/i386" "$out/include"
mkdir -p "$out/i386"
for l in avutil avcodec avformat swscale swresample; do
    so=$(readelf -d "$out/.inst/usr/lib/lib$l.so" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
    [ -n "$so" ] || { echo "ffmpeg.sh: lib$l.so has no soname" >&2; exit 1; }
    cp -L "$out/.inst/usr/lib/lib$l.so" "$out/i386/$so"
    strip --strip-unneeded "$out/i386/$so"
    ! readelf -d "$out/i386/$so" | grep -q TEXTREL || { echo "ffmpeg.sh: $so has text relocations" >&2; exit 1; }
    readelf -d "$out/i386/$so" | grep -q 'RUNPATH.*\[\$ORIGIN\]' || { echo "ffmpeg.sh: $so has no RUNPATH \$ORIGIN" >&2; exit 1; }
done
mv "$out/.inst/usr/include" "$out/include"
rm -rf "$out/.inst"
cp COPYING.LGPLv2.1 LICENSE.md "$out/i386/"
{ v=$(cat VERSION 2>/dev/null || cat RELEASE)
  printf 'FFmpeg %s, LGPL-2.1-or-later (COPYING.LGPLv2.1), i386\n' "$v"
  printf 'source: https://ffmpeg.org/releases/ffmpeg-%s.tar.xz, unmodified, configured and built by packaging/ffmpeg.sh of Titania\n' "$v"
  printf 'decoders: %s\ndemuxers: %s\nparsers: %s\n' "$(echo $decoders)" "$(echo $demuxers)" "$(echo $parsers)"; } >"$out/i386/VERSION"
