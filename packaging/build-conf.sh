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
