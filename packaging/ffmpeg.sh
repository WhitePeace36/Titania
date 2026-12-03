#!/bin/sh
# Titania's minimal 32-bit FFmpeg (packaging/deps.sh, packaging/arch/PKGBUILD): the fallback of the
# 32-bit runtime when the distribution has no multilib FFmpeg (lib32-ffmpeg, ffmpeg:i386).
#
#   packaging/ffmpeg.sh SRCDIR OUTDIR X264DIR   configure + build the unpacked release in SRCDIR (built
#                                               in place) with a static libx264 built from the x264
#                                               source in X264DIR (in place too), and write
#                                               OUTDIR/i386/ and OUTDIR/include/
#
# OUTDIR/i386: libav{util,codec,format}.so.N, libsw{scale,resample}.so.N (one file each, named by
# soname, RUNPATH $ORIGIN; libx264 is inside libavcodec), COPYING.GPLv2, COPYING.LGPLv2.1, LICENSE.md,
# COPYING.x264, VERSION. OUTDIR/include: the headers (the 32-bit runtime is compiled against them
# when the system has no 32-bit FFmpeg); OUTDIR/configure.log, OUTDIR/build.log, OUTDIR/x264.log.
# Security: the system's FFmpeg is preferred when usable (distribution updates); this copy follows
# FFmpeg's 9.1.x point releases and x264's stable branch (bump the pins in packaging/deps.sh, PKGBUILD
# and .SRCINFO when one ships).
# Licence: GPL-2.0-or-later (--enable-gpl for libx264, GPL-2.0-or-later; Titania is GPL-2.0-only). No
# --enable-version3 or --enable-nonfree; libx264 is the only external library; no network. Decoders,
# demuxers and parsers of game video and audio; for the sink writer (src/mfwriter.cpp) the encoders
# and muxers it maps, as the 64-bit system FFmpeg has them: H.264 through libx264, FFmpeg's own AAC,
# AC-3, FLAC, MP2, MPEG-1/2/4, MJPEG, WMA 1/2 and PCM, and the MP4/MOV/3GP/ASF/MP3/ADTS/WAVE/AVI/FLAC/AC-3
# muxers.
# C only by default: inline asm addresses tables absolutely on i386, i.e. text relocations in a shared
# library (h264_cabac, swscale), and the build fails if any are left. FFMPEG_X86ASM=1 adds the nasm
# SIMD code (much faster H.264/HEVC/VP9 decoding; needs nasm, and must pass the same check).
set -euf   # -f: the decoder lists hold patterns for configure (pcm_*), not file globs
src=$1
out=$2
x264=${3:?usage: ffmpeg.sh SRCDIR OUTDIR X264DIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
x264=$(cd "$x264" && pwd)

# libx264, static and position-independent (linked into libavcodec.so): 8-bit, no CLI, no OpenCL, no
# input libraries; its nasm code with FFMPEG_X86ASM=1 only, like FFmpeg's
xprefix=$out/.x264
rm -rf "$xprefix"
set -- --disable-asm
[ "${FFMPEG_X86ASM:-0}" = 1 ] && set --
(cd "$x264" && env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS CC="${CC:-gcc}" ./configure --prefix="$xprefix" \
    --host=i686-pc-linux-gnu --extra-cflags=-m32 --extra-ldflags=-m32 --enable-static --enable-pic --disable-cli \
    --disable-opencl --disable-lavf --disable-swscale --disable-ffms --disable-gpac --disable-lsmash --disable-avs \
    --bit-depth=8 "$@" &&
 env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS make -j"${JOBS:-4}" && make install-lib-static) >"$out/x264.log" 2>&1 \
    || { tail -n 30 "$out/x264.log" >&2; echo "ffmpeg.sh: x264 failed (log $out/x264.log)" >&2; exit 1; }

# the AVI/MCI era too: Cinepak, Indeo 2-5, MS Video 1, MS RLE, TrueMotion, QuickTime's SMC/RPZA/RLE,
# VP6/FLV, AC-3 (MPEG-PS). Not tscc/zmbv/flashsv (they need zlib: no external libraries).
decoders='h264 hevc vp8 vp9 mpeg1video mpeg2video mpeg4 h263 msmpeg4v1 msmpeg4v2 msmpeg4v3 wmv1 wmv2 wmv3 vc1 theora mjpeg
  cinepak indeo2 indeo3 indeo4 indeo5 msvideo1 msrle truemotion1 truemotion2 truemotion2rt smc rpza qtrle aasc vp6 vp6f vp6a flv
  aac aac_latm mp1 mp1float mp2 mp2float mp3 mp3float vorbis opus wmav1 wmav2 wmapro wmalossless xma1 xma2 flac ac3 eac3
  gsm gsm_ms pcm_* adpcm_*'
demuxers='mov matroska asf avi ogg mpegps mpegts mpegvideo wav xwma mp3 aac flac ac3 flv'
parsers='h264 hevc vp8 vp9 mpegvideo mpeg4video vc1 mjpeg mpegaudio aac aac_latm vorbis opus flac ac3 gsm'
# the sink writer's (src/mfwriter.cpp: find_encoder, container_muxer) (tgp: the "3gp" muxer)
encoders='libx264 aac ac3 flac mp2 mpeg4 mpeg1video mpeg2video mjpeg wmav1 wmav2 pcm_*'
muxers='mp4 mov tgp asf mp3 adts wav avi flac ac3'
set --
for d in $decoders; do set -- "$@" --enable-decoder="$d"; done
for d in $demuxers; do set -- "$@" --enable-demuxer="$d"; done
for p in $parsers; do set -- "$@" --enable-parser="$p"; done
for e in $encoders; do set -- "$@" --enable-encoder="$e"; done
for m in $muxers; do set -- "$@" --enable-muxer="$m"; done
[ "${FFMPEG_X86ASM:-0}" = 1 ] || set -- "$@" --disable-x86asm

cd "$src"
# makepkg's/the host's flags are for 64-bit code: FFmpeg gets only -m32
env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS PKG_CONFIG_PATH="$xprefix/lib/pkgconfig" PKG_CONFIG_LIBDIR="$xprefix/lib/pkgconfig" ./configure \
    --prefix=/usr --arch=x86_32 --target-os=linux --cc="${CC:-gcc} -m32" --extra-ldflags='-m32 -Wl,-rpath,\\\$\$\$\$ORIGIN' \
    --enable-gpl --enable-libx264 --pkg-config-flags=--static \
    --enable-shared --disable-static --enable-pic --disable-inline-asm --disable-debug --disable-doc --disable-programs \
    --disable-autodetect --disable-everything --disable-network --disable-avdevice --disable-avfilter \
    --enable-avformat --enable-avcodec --enable-swscale --enable-swresample --enable-protocol=file \
    "$@" >"$out/configure.log" 2>&1 || { tail -n 30 "$out/configure.log" >&2; echo "ffmpeg.sh: configure failed (log $out/configure.log)" >&2; exit 1; }
grep -q '^License: GPL version 2 or later' "$out/configure.log" || { echo "ffmpeg.sh: not a GPL-2.0-or-later configuration" >&2; exit 1; }
# every named component is in (configure silently drops what it cannot build)
check() {
    kind=$1; shift
    for d in "$@"; do
        case $d in *'*'*) continue ;; esac
        grep -q "^#define CONFIG_$(echo "$d" | tr a-z A-Z)_$kind 1" config_components.h || { echo "ffmpeg.sh: $d ($kind) not enabled" >&2; exit 1; }
    done
}
check DECODER $decoders
check ENCODER $encoders
check MUXER $muxers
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
rm -rf "$out/.inst" "$xprefix"
cp COPYING.GPLv2 COPYING.LGPLv2.1 LICENSE.md "$out/i386/"
cp "$x264/COPYING" "$out/i386/COPYING.x264"
{ v=$(cat VERSION 2>/dev/null || cat RELEASE)
  xv=$(git -C "$x264" rev-parse HEAD 2>/dev/null || echo unknown)
  xb=$(sed -n 's/^#define X264_BUILD \([0-9]*\).*/\1/p' "$x264/x264.h")
  printf 'FFmpeg %s with libx264 (build %s), GPL-2.0-or-later (COPYING.GPLv2; x264: COPYING.x264), i386\n' "$v" "$xb"
  printf 'source: https://ffmpeg.org/releases/ffmpeg-%s.tar.xz, unmodified, configured and built by packaging/ffmpeg.sh of Titania\n' "$v"
  printf 'x264 source: https://code.videolan.org/videolan/x264 commit %s, unmodified, linked statically into libavcodec\n' "$xv"
  printf 'decoders: %s\ndemuxers: %s\nparsers: %s\nencoders: %s\nmuxers: %s\n' "$(echo $decoders)" "$(echo $demuxers)" "$(echo $parsers)" \
    "$(echo $encoders)" "$(echo $muxers)"; } >"$out/i386/VERSION"
