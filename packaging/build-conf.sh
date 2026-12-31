# Shared build configuration loader for Titania packaging scripts (sourced by POSIX sh).
# Precedence (highest -> lowest): incoming env > build.conf.local > build.conf > defaults.
# Set TT_BUILD_CONF_PORTABLE=1 before sourcing to ignore build.conf.local.

_tt_bc_env_opt=${OPT_LEVEL-}
_tt_bc_env_lto=${LTO-}
_tt_bc_env_m64=${MARCH_X64-}
_tt_bc_env_m32=${MARCH_I386-}

_tt_bc_dir=${TT_BUILD_CONF_DIR:-${top:-.}}

OPT_LEVEL=-O3
LTO=none
MARCH_X64=x86-64
MARCH_I386=i686

[ -f "$_tt_bc_dir/build.conf" ] && . "$_tt_bc_dir/build.conf"
if [ -z "${TT_BUILD_CONF_PORTABLE:-}" ] && [ -f "$_tt_bc_dir/build.conf.local" ]; then
    . "$_tt_bc_dir/build.conf.local"
fi

[ -n "$_tt_bc_env_opt" ] && OPT_LEVEL=$_tt_bc_env_opt
[ -n "$_tt_bc_env_lto" ] && LTO=$_tt_bc_env_lto
[ -n "$_tt_bc_env_m64" ] && MARCH_X64=$_tt_bc_env_m64
[ -n "$_tt_bc_env_m32" ] && MARCH_I386=$_tt_bc_env_m32

case $OPT_LEVEL in
    -O0|-O1|-O2|-O3|-Os|-Oz) ;;
    *) echo "build-conf.sh: invalid OPT_LEVEL '$OPT_LEVEL' (expected -O0|-O1|-O2|-O3|-Os|-Oz)" >&2; exit 1 ;;
esac

case $LTO in
    none|auto|thin|full) ;;
    *) echo "build-conf.sh: invalid LTO '$LTO' (expected none|auto|thin|full)" >&2; exit 1 ;;
esac

_tt_bc_check_march() {
    case $2 in
        ''|-*|*[!A-Za-z0-9._-]*)
            echo "build-conf.sh: invalid $1 '$2' (must match [A-Za-z0-9._-]+)" >&2
            exit 1 ;;
    esac
}
_tt_bc_check_march MARCH_X64 "$MARCH_X64"
_tt_bc_check_march MARCH_I386 "$MARCH_I386"

TT_BUILD_CONF_SIG="opt=${OPT_LEVEL}|lto=${LTO}|m64=${MARCH_X64}|m32=${MARCH_I386}"
export OPT_LEVEL LTO MARCH_X64 MARCH_I386 TT_BUILD_CONF_SIG

# tt_lto_flags <cc_cmd> [mode] [cflags|ldflags]
# Never emits --icf (breaks tt_peek_table unique-PC invariants).
tt_lto_flags() {
    _tt_cc_cmd=$1
    _tt_mode=${2:-$LTO}
    _tt_kind=${3:-ldflags}
    [ "$_tt_mode" = none ] && return 0
    _tt_cc_bin=${_tt_cc_cmd%% *}
    case $($_tt_cc_bin --version 2>/dev/null | head -n1) in
        *[Cc]lang*) _tt_clang=1 ;;
        *) _tt_clang=0 ;;
    esac
    if [ "$_tt_clang" = 1 ]; then
        _tt_lld=
        [ "$_tt_kind" != cflags ] && command -v ld.lld >/dev/null 2>&1 && _tt_lld=' -fuse-ld=lld'
        case $_tt_mode in
            auto|thin) printf '%s\n' "-flto=thin${_tt_lld}" ;;
            full) printf '%s\n' "-flto=full${_tt_lld}" ;;
            *) echo "build-conf.sh: invalid LTO mode '$_tt_mode'" >&2; return 1 ;;
        esac
    else
        case $_tt_mode in
            auto|full) printf '%s\n' '-flto=auto' ;;
            thin) echo "build-conf.sh: LTO=thin requires clang/clang++ (use LTO=auto or LTO=full with gcc)" >&2; return 1 ;;
            *) echo "build-conf.sh: invalid LTO mode '$_tt_mode'" >&2; return 1 ;;
        esac
    fi
}

# Verify a native-host .so has zero TEXTREL, libstdc++.so, or libgcc_s.so DT_NEEDED entries.
tt_check_native_so() {
    _tt_who=$1 _tt_so=$2
    [ -f "$_tt_so" ] || { echo "$_tt_who: missing native library $_tt_so" >&2; return 1; }
    _tt_d=$(readelf -d "$_tt_so")
    case $_tt_d in
        *TEXTREL*) echo "$_tt_who: $_tt_so has text relocations" >&2; return 1 ;;
        *'libstdc++'*) echo "$_tt_who: $_tt_so needs libstdc++.so" >&2; return 1 ;;
        *libgcc_s*) echo "$_tt_who: $_tt_so needs libgcc_s.so" >&2; return 1 ;;
    esac
}

# Set TT_NATIVE_CARGS, TT_NATIVE_LTO_ARGS, TT_NATIVE_LDARGS for x86_64 or i386 native-host Meson builds.
tt_native_meson_flags() {
    _tt_arch=$1
    _tt_host_clang=0
    case $(${CC:-gcc} --version 2>/dev/null | head -n1) in *[Cc]lang*) _tt_host_clang=1 ;; esac
    if [ "$_tt_arch" = x86_64 ]; then
        _tt_clang=$_tt_host_clang
        if [ "$_tt_clang" = 1 ]; then
            _tt_sc="-fstack-clash-protection -mstack-probe-size=2048"
            TT_NATIVE_CARGS="$OPT_LEVEL -march=$MARCH_X64 -mcx16 -mstack-alignment=8 -mstackrealign -fno-stack-protector -U_GLIBCXX_ASSERTIONS $_tt_sc -DNDEBUG"
        else
            _tt_sc="-fstack-clash-protection --param=stack-clash-protection-probe-interval=11"
            TT_NATIVE_CARGS="$OPT_LEVEL -march=$MARCH_X64 -mcx16 -mincoming-stack-boundary=3 -maccumulate-outgoing-args -fno-stack-protector -U_GLIBCXX_ASSERTIONS $_tt_sc -DNDEBUG"
        fi
    elif [ "$_tt_arch" = i386 ]; then
        # packaging/meson-linux-i386.ini pins gcc -m32 / g++ -m32.
        _tt_clang=0
        _tt_sc="-fstack-clash-protection --param=stack-clash-protection-probe-interval=11"
        TT_NATIVE_CARGS="$OPT_LEVEL -m32 -march=$MARCH_I386 -msse2 -mfpmath=sse -mincoming-stack-boundary=2 -fno-stack-protector -U_GLIBCXX_ASSERTIONS $_tt_sc -D_FILE_OFFSET_BITS=64 -DNDEBUG"
    else
        echo "build-conf.sh: invalid native arch '$_tt_arch' (expected x86_64 or i386)" >&2
        return 1
    fi
    TT_NATIVE_LDARGS=
    case $LTO in
        none) TT_NATIVE_LTO_ARGS="-Db_lto=false" ;;
        auto)
            if [ "$_tt_clang" = 1 ]; then
                TT_NATIVE_LTO_ARGS="-Db_lto=true -Db_lto_mode=thin"
            else
                TT_NATIVE_LTO_ARGS="-Db_lto=true"
            fi ;;
        thin)
            if [ "$_tt_clang" = 1 ]; then
                TT_NATIVE_LTO_ARGS="-Db_lto=true -Db_lto_mode=thin"
            elif [ "$_tt_arch" = i386 ] && [ "$_tt_host_clang" = 1 ]; then
                # Host CC=clang with LTO=thin still cross-builds i386 via gcc -m32 in meson-linux-i386.ini.
                TT_NATIVE_LTO_ARGS="-Db_lto=true"
            else
                echo "build-conf.sh: LTO=thin requires clang/clang++ (use LTO=auto or LTO=full with gcc)" >&2
                return 1
            fi ;;
        full)
            if [ "$_tt_clang" = 1 ]; then
                TT_NATIVE_LTO_ARGS="-Db_lto=true -Db_lto_mode=default"
            else
                TT_NATIVE_LTO_ARGS="-Db_lto=true"
            fi ;;
    esac
    if [ "$LTO" != none ]; then
        # Under --buildtype=plain, LTO link-time codegen needs OPT_LEVEL and 2 KiB stack-clash flags explicitly.
        TT_NATIVE_LDARGS="$OPT_LEVEL $_tt_sc"
        if [ "$_tt_clang" = 1 ] && command -v ld.lld >/dev/null 2>&1; then
            TT_NATIVE_LDARGS="$TT_NATIVE_LDARGS -fuse-ld=lld"
        fi
    fi
    return 0
}
