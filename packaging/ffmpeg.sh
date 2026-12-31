#!/bin/sh
# Titania's minimal FFmpeg (packaging/deps.sh, packaging/arch/PKGBUILD): the fallback of the 32-bit
# runtime when the distribution has no multilib FFmpeg (lib32-ffmpeg, ffmpeg:i386), and a bundled
# 64-bit copy for hosts (e.g. Steam's runtime) without a usable system FFmpeg.
#
#   packaging/ffmpeg.sh SRCDIR OUTDIR X264DIR [ARCH]   configure + build the unpacked release in SRCDIR
#                                                      with a static libx264 built from the x264 source
#                                                      in X264DIR (both built out of tree, the sources
#                                                      stay untouched), and write OUTDIR/<arch>/ and
#                                                      OUTDIR/include/. ARCH: i386 (default), x86_64 or all
#
# OUTDIR/<arch>: libav{util,codec,format}.so.N, libsw{scale,resample}.so.N (one file each, named by
# soname, RUNPATH $ORIGIN; libx264 is inside libavcodec), COPYING.GPLv2, COPYING.LGPLv2.1, LICENSE.md,
# COPYING.x264, VERSION. OUTDIR/include: the headers (identical for both arches, checked; the runtime
# is compiled against them when the system has no FFmpeg of that arch); OUTDIR/{configure,build,x264}-<arch>.log.
# Security: the system's FFmpeg is preferred when usable (distribution updates); this copy follows
# FFmpeg's 9.1.x point releases and x264's stable branch (bump the pins in packaging/deps.sh, PKGBUILD
# and .SRCINFO when one ships).
# Licence: GPL-2.0-or-later (--enable-gpl for libx264, GPL-2.0-or-later; Titania is GPL-2.0-only). No
# --enable-version3 or --enable-nonfree; libx264 is the only external library; no network. Decoders,
# demuxers and parsers of game video and audio; for the sink writer (src/mfwriter.cpp) the encoders
# and muxers it maps, as the 64-bit system FFmpeg has them: H.264 through libx264, FFmpeg's own AAC,
# AC-3, FLAC, MP2, MPEG-1/2/4, MJPEG, WMA 1/2 and PCM, and the MP4/MOV/3GP/ASF/MP3/ADTS/WAVE/AVI/FLAC/AC-3
# muxers.
# i386 is C only: the inline asm and the nasm SIMD code both address their tables absolutely on i386, i.e.
# text relocations in a shared library, and the build fails if any are left. FFMPEG_X86ASM=1 tries the nasm
# code anyway and fails that check with FFmpeg 9.1 and x264 165 (the H.264, HEVC, VP9 and swscale code; -DPIC
# does not help): only for testing a later release. x86_64 code is position-independent: inline asm always, the
# nasm SIMD code when nasm is on PATH (FFMPEG_X86ASM=0: never); FFmpeg and x264 dropped yasm.
set -euf   # -f: the decoder lists hold patterns for configure (pcm_*), not file globs
top=$(cd "$(dirname "$0")/.." && pwd)
. "$top/packaging/build-conf.sh"
src=$1
out=$2
x264=${3:?usage: ffmpeg.sh SRCDIR OUTDIR X264DIR [i386|x86_64|all]}
case ${4:-i386} in i386|x86_64) arches=${4:-i386} ;; all) arches='i386 x86_64' ;; *) echo "ffmpeg.sh: unknown arch $4" >&2; exit 1 ;; esac
mkdir -p "$out"
src=$(cd "$src" && pwd)
out=$(cd "$out" && pwd)
x264=$(cd "$x264" && pwd)
jobs=${JOBS:-$(nproc 2>/dev/null || echo 1)}

# the AVI/MCI era too: uncompressed (rawvideo), Cinepak, Indeo 2-5, MS Video 1, MS RLE, TrueMotion,
# QuickTime's SMC/RPZA/RLE, VP6/FLV, AC-3 (MPEG-PS). Not tscc/zmbv/flashsv (they need zlib: no external libraries).
decoders='h264 hevc vp8 vp9 mpeg1video mpeg2video mpeg4 h263 msmpeg4v1 msmpeg4v2 msmpeg4v3 wmv1 wmv2 wmv3 vc1 theora mjpeg
  cinepak indeo2 indeo3 indeo4 indeo5 msvideo1 msrle truemotion1 truemotion2 truemotion2rt smc rpza qtrle aasc vp6 vp6f vp6a flv
  rawvideo aac aac_latm mp1 mp1float mp2 mp2float mp3 mp3float vorbis opus wmav1 wmav2 wmapro wmalossless xma1 xma2 flac ac3 eac3
  gsm gsm_ms pcm_* adpcm_*'
demuxers='mov matroska asf avi ogg mpegps mpegts mpegvideo wav xwma mp3 aac flac ac3 flv'
parsers='h264 hevc vp8 vp9 mpegvideo mpeg4video vc1 mjpeg mpegaudio aac aac_latm vorbis opus flac ac3 gsm'
# the sink writer's (src/mfwriter.cpp: find_encoder, container_muxer) (tgp: the "3gp" muxer)
encoders='libx264 aac ac3 flac mp2 mpeg4 mpeg1video mpeg2video mjpeg wmav1 wmav2 pcm_*'
muxers='mp4 mov tgp asf mp3 adts wav avi flac ac3'
# every named component is in (configure silently drops what it cannot build)
check() {
    kind=$1; shift
    for d in "$@"; do
        case $d in *'*'*) continue ;; esac
        grep -q "^#define CONFIG_$(echo "$d" | tr a-z A-Z)_$kind 1" config_components.h || { echo "ffmpeg.sh: $d ($kind) not enabled" >&2; exit 1; }
    done
}
# makepkg's/the host's flags may add LTO, debug or (on i386) 64-bit options: FFmpeg and x264 get only ours
build() {
    a=$1
    case $a in
        i386) host=i686-pc-linux-gnu m=-m32 march=$MARCH_I386 ffarch=x86_32 asm=${FFMPEG_X86ASM:-0} ;;
        x86_64) host=x86_64-pc-linux-gnu m= march=$MARCH_X64 ffarch=x86_64 asm=${FFMPEG_X86ASM:-auto}
            [ "$asm" = auto ] && { asm=0; command -v nasm >/dev/null && asm=1 || echo "ffmpeg.sh: no nasm, x86_64 without SIMD asm" >&2; } ;;
    esac
    # Keep FFmpeg/x264's own -O3 on default -O3/-O2; honor explicit low/size levels; always -fno-lto.
    ff_opt=
    case $OPT_LEVEL in -O0|-O1|-Os|-Oz) ff_opt=" $OPT_LEVEL" ;; esac
    ff_cflags="${m:+$m }-march=$march${ff_opt} -fno-lto"
    ff_ldflags="${m:+$m }-fno-lto -static-libgcc -Wl,--as-needed"
    b=$out/.build-$a
    rm -rf "$b"
    mkdir -p "$b/x264" "$b/ffmpeg"

    # libx264, static and position-independent (linked into libavcodec.so): 8-bit, no CLI, no OpenCL, no
    # input libraries; its nasm code only with FFmpeg's
    set -- --disable-asm
    [ "$asm" = 1 ] && set --
    (cd "$b/x264" && env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS CC="${CC:-gcc}" "$x264/configure" --prefix="$b/x264-inst" \
        --host=$host --extra-cflags="$ff_cflags" --extra-ldflags="${m:+$m }-fno-lto" --enable-static --enable-pic --disable-cli \
        --disable-opencl --disable-lavf --disable-swscale --disable-ffms --disable-gpac --disable-lsmash --disable-avs \
        --bit-depth=8 "$@" &&
     env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS nice -n 10 make -j"$jobs" && make install-lib-static) >"$out/x264-$a.log" 2>&1 \
        || { tail -n 30 "$out/x264-$a.log" >&2; echo "ffmpeg.sh: x264 ($a) failed (log $out/x264-$a.log)" >&2; exit 1; }

    set --
    for d in $decoders; do set -- "$@" --enable-decoder="$d"; done
    for d in $demuxers; do set -- "$@" --enable-demuxer="$d"; done
    for p in $parsers; do set -- "$@" --enable-parser="$p"; done
    for e in $encoders; do set -- "$@" --enable-encoder="$e"; done
    for x in $muxers; do set -- "$@" --enable-muxer="$x"; done
    [ "$asm" = 1 ] || set -- "$@" --disable-x86asm
    [ "$a" = i386 ] && set -- "$@" --disable-inline-asm
    cd "$b/ffmpeg"
    env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS PKG_CONFIG_PATH="$b/x264-inst/lib/pkgconfig" PKG_CONFIG_LIBDIR="$b/x264-inst/lib/pkgconfig" \
        "$src/configure" --prefix=/usr --arch=$ffarch --target-os=linux --cc="${CC:-gcc}${m:+ $m}" \
        --extra-cflags="$ff_cflags" \
        --extra-ldflags="$ff_ldflags "'-Wl,-rpath,\\\$\$\$\$ORIGIN' \
        --enable-gpl --enable-libx264 --pkg-config-flags=--static \
        --enable-shared --disable-static --enable-pic --disable-debug --disable-doc --disable-programs \
        --disable-autodetect --disable-everything --disable-network --disable-avdevice --disable-avfilter \
        --enable-avformat --enable-avcodec --enable-swscale --enable-swresample --enable-protocol=file \
        "$@" >"$out/configure-$a.log" 2>&1 || { tail -n 30 "$out/configure-$a.log" >&2; echo "ffmpeg.sh: configure ($a) failed (log $out/configure-$a.log)" >&2; exit 1; }
    grep -q '^License: GPL version 2 or later' "$out/configure-$a.log" || { echo "ffmpeg.sh: not a GPL-2.0-or-later configuration" >&2; exit 1; }
    check DECODER $decoders
    check ENCODER $encoders
    check MUXER $muxers
    env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS nice -n 10 make -j"$jobs" >"$out/build-$a.log" 2>&1 || { tail -n 30 "$out/build-$a.log" >&2; exit 1; }
    env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS make install-libs install-headers DESTDIR="$b/inst" >>"$out/build-$a.log" 2>&1
    rm -rf "$out/$a"
    mkdir -p "$out/$a"
    for l in avutil avcodec avformat swscale swresample; do
        so=$(readelf -d "$b/inst/usr/lib/lib$l.so" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
        [ -n "$so" ] || { echo "ffmpeg.sh: lib$l.so has no soname" >&2; exit 1; }
        cp -L "$b/inst/usr/lib/lib$l.so" "$out/$a/$so"
        strip --strip-unneeded "$out/$a/$so"
        ! readelf -d "$out/$a/$so" | grep -q TEXTREL || { echo "ffmpeg.sh: $so ($a) has text relocations" >&2; exit 1; }
        ! readelf -d "$out/$a/$so" | grep -q libgcc_s || { echo "ffmpeg.sh: $so ($a) needs libgcc_s.so" >&2; exit 1; }
        readelf -d "$out/$a/$so" | grep -q 'RUNPATH.*\[\$ORIGIN\]' || { echo "ffmpeg.sh: $so ($a) has no RUNPATH \$ORIGIN" >&2; exit 1; }
    done
    # one include/ serves both arches: the arches' headers (avconfig.h included) must match
    if [ -d "$out/include" ]; then
        diff -r "$out/include" "$b/inst/usr/include" >&2 || { echo "ffmpeg.sh: $a headers differ from the other arch's" >&2; exit 1; }
    else
        mv "$b/inst/usr/include" "$out/include"
    fi
    cd "$src"
    cp COPYING.GPLv2 COPYING.LGPLv2.1 LICENSE.md "$out/$a/"
    cp "$x264/COPYING" "$out/$a/COPYING.x264"
    { v=$(cat VERSION 2>/dev/null || cat RELEASE)
      xv=$(git -C "$x264" rev-parse HEAD 2>/dev/null || echo unknown)
      xb=$(sed -n 's/^#define X264_BUILD \([0-9]*\).*/\1/p' "$x264/x264.h")
      printf 'FFmpeg %s with libx264 (build %s), GPL-2.0-or-later (COPYING.GPLv2; x264: COPYING.x264), %s, x86 SIMD asm: %s\n' \
        "$v" "$xb" "$a" "$([ "$asm" = 1 ] && echo yes || echo no)"
      printf 'source: https://ffmpeg.org/releases/ffmpeg-%s.tar.xz, unmodified, configured and built by packaging/ffmpeg.sh of Titania\n' "$v"
      printf 'x264 source: https://code.videolan.org/videolan/x264 commit %s, unmodified, linked statically into libavcodec\n' "$xv"
      printf 'decoders: %s\ndemuxers: %s\nparsers: %s\nencoders: %s\nmuxers: %s\n' "$(echo $decoders)" "$(echo $demuxers)" "$(echo $parsers)" \
        "$(echo $encoders)" "$(echo $muxers)"; } >"$out/$a/VERSION"
    rm -rf "$b"
}

rm -rf "$out/include"
for a in $arches; do build "$a"; done
