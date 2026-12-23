#!/bin/sh
# Where the runtime takes FFmpeg from (src/mfav.cpp tt_av_libs, `titania --ffmpeg`): TITANIA_FFMPEG=0, TITANIA_FFMPEG_PATH
# (absolute only), all five libraries from one directory with at least the headers' version, else libavcodec alone. Usage: sh tests/sandbox.sh -w "$PWD/build" sh tests/ffmpeg_libs.sh RUNTIME [FFMPEG_DIR]; prints FFMPEG LIBS OK.
. "$(dirname "$0")/in_sandbox.sh"
RT=$1; DIR=${2:-}
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }

# TITANIA_FFMPEG=0: none, exit 1 and exactly one log line
out=$(env TITANIA_FFMPEG=0 "$RT" --ffmpeg 2>"$T/err"); rc=$?
ck "TITANIA_FFMPEG=0: exit 1, nothing on stdout" '[ $rc = 1 ] && [ -z "$out" ]'
ck "TITANIA_FFMPEG=0: one log line" '[ "$(wc -l <"$T/err")" = 1 ] && grep -q "FFmpeg disabled" "$T/err" || { cat "$T/err"; false; }'

# a directory without the libraries: the next place (system or Titania's own), or none with one log line
out=$(env -u TITANIA_FFMPEG TITANIA_FFMPEG_PATH="$T/nothing" "$RT" --ffmpeg 2>"$T/err"); rc=$?
ck "missing TITANIA_FFMPEG_PATH: falls through, says why once" 'grep -q "TITANIA_FFMPEG_PATH=$T/nothing: not used" "$T/err" &&
    { { [ $rc = 0 ] && ! printf "%s" "$out" | grep -q "$T/nothing"; } || { [ $rc = 1 ] && [ "$(wc -l <"$T/err")" = 2 ] && grep -q "not found for" "$T/err"; }; } ||
    { echo "rc=$rc $out"; cat "$T/err"; false; }'

# a relative TITANIA_FFMPEG_PATH would follow the program's current directory: ignored, with one log line
out=$(cd "$T" && env -u TITANIA_FFMPEG TITANIA_FFMPEG_PATH=rel "$RT" --ffmpeg 2>"$T/err")
ck "relative TITANIA_FFMPEG_PATH ignored" 'grep -q "TITANIA_FFMPEG_PATH=rel is not an absolute path: ignored" "$T/err" && ! printf "%s" "$out" | grep -q "from $T/rel" || { cat "$T/err"; false; }'

if [ -n "$DIR" ]; then
    out=$(env -u TITANIA_FFMPEG TITANIA_FFMPEG_PATH="$DIR" "$RT" --ffmpeg 2>&1); rc=$?
    ck "TITANIA_FFMPEG_PATH is used first" '[ $rc = 0 ] && printf "%s" "$out" | grep -q "from $DIR\$" || { echo "rc=$rc $out"; false; }'
    # only some of the five there: never a half set (libavutil from here, libavcodec from elsewhere)
    mkdir -p "$T/half" && ln -s "$DIR"/libavutil.so.* "$DIR"/libswresample.so.* "$T/half/"
    out=$(env -u TITANIA_FFMPEG TITANIA_FFMPEG_PATH="$T/half" "$RT" --ffmpeg 2>&1); rc=$?
    ck "an incomplete directory is not used" '! printf "%s" "$out" | grep -q "from $T/half" || { echo "$out"; false; }'
    # an explicit directory that is not used says why, once
    ck "an unusable TITANIA_FFMPEG_PATH is logged" 'printf "%s" "$out" | grep -q "TITANIA_FFMPEG_PATH=$T/half: not used" || { echo "$out"; false; }'
    # libavutil + libswresample + libavcodec only (split distribution packages): XAudio2's voices only, when no
    # place has all five; `--ffmpeg` then exits 1
    mkdir -p "$T/codec" && ln -s "$DIR"/libavutil.so.* "$DIR"/libswresample.so.* "$DIR"/libavcodec.so.* "$T/codec/"
    out=$(env -u TITANIA_FFMPEG TITANIA_FFMPEG_PATH="$T/codec" "$RT" --ffmpeg 2>&1); rc=$?
    ck "libavcodec alone: used only when nothing has all five" '{ [ $rc = 1 ] && printf "%s" "$out" | grep -q "(libavcodec only) from $T/codec\$"; } ||
        { [ $rc = 0 ] && ! printf "%s" "$out" | grep -q "from $T/codec"; } || { echo "rc=$rc $out"; false; }'
    # an older minor than the headers' (bug class: FFmpeg is only backward compatible): a fake libswscale of the
    # same soname reporting <major>.0.0, the other four real
    so=$(cd "$DIR" && ls libswscale.so.* | head -n1); major=${so##*.so.}
    m32=; [ "$(od -An -tu1 -j4 -N1 "$DIR/$so" | tr -d ' ')" = 1 ] && m32=-m32
    mkdir -p "$T/old" && ln -s "$DIR"/libavutil.so.* "$DIR"/libswresample.so.* "$DIR"/libavcodec.so.* "$DIR"/libavformat.so.* "$T/old/"
    printf 'unsigned swscale_version(void) { return %su << 16; }\n' "$major" >"$T/old.c"
    if cc $m32 -shared -fPIC -Wl,-soname,"$so" -o "$T/old/$so" "$T/old.c" 2>"$T/cc.err"; then
        out=$(env -u TITANIA_FFMPEG TITANIA_FFMPEG_PATH="$T/old" "$RT" --ffmpeg 2>&1)
        ck "an older minor is refused" '! printf "%s" "$out" | grep -q "(all) from $T/old" && printf "%s" "$out" | grep -q "$so is $major.0.0, Titania was built for" || { echo "$out"; false; }'
    else ck "fake libswscale builds" 'cat "$T/cc.err"; false'; fi
    # the runtime finds the libraries by soname in that directory, whatever the loader path says
    out=$(env -u TITANIA_FFMPEG TITANIA_FFMPEG_PATH="$DIR" LD_LIBRARY_PATH="$T/nothing" "$RT" --ffmpeg 2>&1)
    ck "TITANIA_FFMPEG_PATH works without LD_LIBRARY_PATH" 'printf "%s" "$out" | grep -q "from $DIR\$" || { echo "$out"; false; }'
fi
[ $fails = 0 ] && echo "FFMPEG LIBS OK"
