#!/bin/sh
# Regression test for build.conf / build.conf.local, packaging/build-conf.sh,
# packaging/apply-patches.sh, and Makefile LTO/optimization/march wiring.
set -eu

top=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
T=$(mktemp -d /tmp/titania-buildconf.XXXXXX)
trap 'rm -rf "$T"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
assert_eq() {
    if [ "$1" != "$2" ]; then
        fail "$3: expected '$2', got '$1'"
    fi
}

# ---- 1. Syntax check all packaging scripts ----
for s in packaging/build-conf.sh packaging/apply-patches.sh packaging/deps.sh \
         packaging/corelibs.sh packaging/ffmpeg.sh packaging/vkd3d.sh packaging/build-pkg.sh \
         packaging/prereq.sh packaging/install.sh; do
    sh -n "$top/$s" || fail "sh -n failed on $s"
done
bash -n "$top/packaging/arch/PKGBUILD" || fail "bash -n failed on PKGBUILD"

# ---- 2. packaging/build-conf.sh precedence, portable mode, validation & tt_lto_flags ----
cfg=$T/cfg
mkdir -p "$cfg"
cp "$top/build.conf" "$cfg/build.conf"

# 2a. Tracked defaults
out=$(env -u OPT_LEVEL -u LTO -u MARCH_X64 -u MARCH_I386 -u TT_BUILD_CONF_PORTABLE \
    TT_BUILD_CONF_DIR="$cfg" sh -eu -c '. "$1/packaging/build-conf.sh"; printf "%s\n" "$TT_BUILD_CONF_SIG"' _ "$top")
assert_eq "$out" "opt=-O3|lto=none|m64=x86-64|m32=i686" "default build.conf sig"

# 2b. build.conf.local overrides build.conf
cat >"$cfg/build.conf.local" <<'EOF'
OPT_LEVEL=-O2
LTO=auto
MARCH_X64=x86-64-v3
MARCH_I386=pentium4
EOF
out=$(env -u OPT_LEVEL -u LTO -u MARCH_X64 -u MARCH_I386 -u TT_BUILD_CONF_PORTABLE \
    TT_BUILD_CONF_DIR="$cfg" sh -eu -c '. "$1/packaging/build-conf.sh"; printf "%s\n" "$TT_BUILD_CONF_SIG"' _ "$top")
assert_eq "$out" "opt=-O2|lto=auto|m64=x86-64-v3|m32=pentium4" "build.conf.local override"

# 2c. Env overrides win over build.conf.local
out=$(env -u MARCH_I386 -u TT_BUILD_CONF_PORTABLE OPT_LEVEL=-Os LTO=full MARCH_X64=x86-64-v2 \
    TT_BUILD_CONF_DIR="$cfg" sh -eu -c '. "$1/packaging/build-conf.sh"; printf "%s\n" "$TT_BUILD_CONF_SIG"' _ "$top")
assert_eq "$out" "opt=-Os|lto=full|m64=x86-64-v2|m32=pentium4" "env override precedence"

# 2d. Portable mode ignores build.conf.local
out=$(env -u OPT_LEVEL -u LTO -u MARCH_X64 -u MARCH_I386 TT_BUILD_CONF_PORTABLE=1 \
    TT_BUILD_CONF_DIR="$cfg" sh -eu -c '. "$1/packaging/build-conf.sh"; printf "%s\n" "$TT_BUILD_CONF_SIG"' _ "$top")
assert_eq "$out" "opt=-O3|lto=none|m64=x86-64|m32=i686" "portable mode ignores build.conf.local"

# 2e. Validation failures
if env OPT_LEVEL=-O9 TT_BUILD_CONF_DIR="$cfg" sh -eu -c '. "$1/packaging/build-conf.sh"' _ "$top" 2>/dev/null; then
    fail "OPT_LEVEL=-O9 should fail"
fi
if env LTO=bogus TT_BUILD_CONF_DIR="$cfg" sh -eu -c '. "$1/packaging/build-conf.sh"' _ "$top" 2>/dev/null; then
    fail "LTO=bogus should fail"
fi
if env MARCH_X64="x86 64" TT_BUILD_CONF_DIR="$cfg" sh -eu -c '. "$1/packaging/build-conf.sh"' _ "$top" 2>/dev/null; then
    fail "MARCH_X64 with whitespace should fail"
fi
if env MARCH_X64="-bad" TT_BUILD_CONF_DIR="$cfg" sh -eu -c '. "$1/packaging/build-conf.sh"' _ "$top" 2>/dev/null; then
    fail "MARCH_X64 starting with '-' should fail"
fi
if env MARCH_I386="i686;id" TT_BUILD_CONF_DIR="$cfg" sh -eu -c '. "$1/packaging/build-conf.sh"' _ "$top" 2>/dev/null; then
    fail "MARCH_I386 with shell metachar should fail"
fi

# 2f. tt_lto_flags (gcc + clang)
f=$(env -u OPT_LEVEL -u LTO -u MARCH_X64 -u MARCH_I386 TT_BUILD_CONF_PORTABLE=1 TT_BUILD_CONF_DIR="$cfg" \
    sh -eu -c '. "$1/packaging/build-conf.sh"; tt_lto_flags gcc none' _ "$top")
assert_eq "$f" "" "gcc LTO=none"
f=$(env -u OPT_LEVEL -u LTO -u MARCH_X64 -u MARCH_I386 TT_BUILD_CONF_PORTABLE=1 TT_BUILD_CONF_DIR="$cfg" \
    sh -eu -c '. "$1/packaging/build-conf.sh"; tt_lto_flags gcc auto' _ "$top")
assert_eq "$f" "-flto=auto" "gcc LTO=auto"
f=$(env -u OPT_LEVEL -u LTO -u MARCH_X64 -u MARCH_I386 TT_BUILD_CONF_PORTABLE=1 TT_BUILD_CONF_DIR="$cfg" \
    sh -eu -c '. "$1/packaging/build-conf.sh"; tt_lto_flags gcc full' _ "$top")
assert_eq "$f" "-flto=auto" "gcc LTO=full"
if env TT_BUILD_CONF_PORTABLE=1 TT_BUILD_CONF_DIR="$cfg" \
    sh -eu -c '. "$1/packaging/build-conf.sh"; tt_lto_flags gcc thin' _ "$top" 2>/dev/null; then
    fail "tt_lto_flags gcc thin should fail fast"
fi
if command -v clang >/dev/null 2>&1; then
    f=$(env TT_BUILD_CONF_PORTABLE=1 TT_BUILD_CONF_DIR="$cfg" \
        sh -eu -c '. "$1/packaging/build-conf.sh"; tt_lto_flags clang thin cflags' _ "$top")
    assert_eq "$f" "-flto=thin" "clang LTO=thin cflags"
    f=$(env TT_BUILD_CONF_PORTABLE=1 TT_BUILD_CONF_DIR="$cfg" \
        sh -eu -c '. "$1/packaging/build-conf.sh"; tt_lto_flags clang full ldflags' _ "$top")
    case $f in
        *-flto=full*) ;;
        *) fail "clang LTO=full ldflags missing -flto=full: $f" ;;
    esac
    case $f in
        *--icf*) fail "clang LTO flags must never include --icf: $f" ;;
    esac
fi

# ---- 3. packaging/apply-patches.sh ----
for p in dxvk vkd3d-proton; do
    ph=$(sh "$top/packaging/apply-patches.sh" --hash "$top/patches/$p")
    case $ph in
        [0-9a-f]*) [ "${#ph}" -eq 64 ] || fail "$p series hash not 64-char sha256: '$ph'" ;;
        *) fail "$p populated series hash must be 64-char sha256, got '$ph'" ;;
    esac
done
assert_eq "$(sh "$top/packaging/apply-patches.sh" --hash "$T/nonexistent")" "none" "missing patch dir hash"

repo=$T/repo
pdir=$T/patches
mkdir -p "$repo" "$pdir"
git -C "$repo" init -q
git -C "$repo" config user.name "Test"
git -C "$repo" config user.email "test@example.com"
printf 'line1\nline2\nline3\n' >"$repo/foo.txt"
git -C "$repo" add foo.txt
git -C "$repo" commit -q -m "base"

# Empty / comment-only series is a clean no-op
printf '# comment\n\n   # indented\n' >"$pdir/series"
assert_eq "$(sh "$top/packaging/apply-patches.sh" --hash "$pdir")" "none" "comment-only series hash"
sh "$top/packaging/apply-patches.sh" "$pdir" "$repo"
[ ! -f "$repo/.titania-patches-applied" ] || fail "empty series must not write stamp"

# Create 2 dependent patches (0002 builds on 0001)
printf 'line1\nline2-p1\nline3\n' >"$repo/foo.txt"
git -C "$repo" diff >"$pdir/0001-first.patch"
git -C "$repo" commit -qam "p1"
printf 'line1\nline2-p1\nline3-p2\n' >"$repo/foo.txt"
git -C "$repo" diff >"$pdir/0002-second.patch"
git -C "$repo" reset -q --hard HEAD~1

cat >"$pdir/series" <<'EOF'
# test series
0001-first.patch
0002-second.patch # inline comment
EOF

h1=$(sh "$top/packaging/apply-patches.sh" --hash "$pdir")
[ "$h1" != "none" ] && [ "${#h1}" -eq 64 ] || fail "expected 64-char sha256 hash, got '$h1'"

# --check passes on clean tree without modifying foo.txt
sh "$top/packaging/apply-patches.sh" --check "$pdir" "$repo"
grep -qx 'line2' "$repo/foo.txt" || fail "--check modified working tree"

# Apply succeeds, writes stamp, updates file
sh "$top/packaging/apply-patches.sh" "$pdir" "$repo"
assert_eq "$(cat "$repo/.titania-patches-applied")" "$h1" "applied stamp matches hash"
grep -qx 'line3-p2' "$repo/foo.txt" || fail "patch 0002 did not apply"

# Idempotent re-run succeeds
sh "$top/packaging/apply-patches.sh" "$pdir" "$repo"

# Changing a patch changes --hash, and re-applying against mismatched stamp fails clearly
printf '\n' >>"$pdir/0002-second.patch"
h2=$(sh "$top/packaging/apply-patches.sh" --hash "$pdir")
[ "$h1" != "$h2" ] || fail "hash must change when patch changes"
if sh "$top/packaging/apply-patches.sh" "$pdir" "$repo" 2>"$T/err.txt"; then
    fail "mismatched stamp should fail"
fi
grep -q 'different patches applied' "$T/err.txt" || fail "missing mismatched stamp error message"

# Conflict prints failing patch path, HEAD SHA, and git am --3way hint
rm -f "$repo/.titania-patches-applied"
git -C "$repo" checkout -q -- foo.txt
printf 'conflict-line1\nconflict-line2\nconflict-line3\n' >"$repo/foo.txt"
if sh "$top/packaging/apply-patches.sh" "$pdir" "$repo" 2>"$T/conflict.txt"; then
    fail "conflicting patch should fail"
fi
grep -q '0001-first.patch' "$T/conflict.txt" || fail "conflict output missing patch name"
grep -q 'git -C .* am --3way' "$T/conflict.txt" || fail "conflict output missing rebase hint"

# ---- 4. Makefile -n dry-run flag verification ----
# Ensure no build.conf.local interference by using a scratch BUILD dir and explicit overrides
dry_def=$(make -C "$top" -n BUILD="$T/dry-def" OPT_LEVEL=-O3 LTO=none MARCH_X64=x86-64 \
    "$T/dry-def/sync.o" "$T/dry-def/ntdll.so" "$T/dry-def/wine64-preloader" \
    "$T/dry-def/hostlibs_stubs.S" "$T/dry-def/titania" 2>&1)
printf '%s\n' "$dry_def" | grep -F " -o $T/dry-def/sync.o " | grep -q -- '-O3' || fail "default make -n sync.o missing -O3"
printf '%s\n' "$dry_def" | grep -F " -o $T/dry-def/ntdll.so.tmp " | grep -q -- '-O2 -fno-lto' || fail "default make -n ntdll.so must stay -O2 -fno-lto"
printf '%s\n' "$dry_def" | grep -F " -o $T/dry-def/wine64-preloader.tmp " | grep -q -- '-O2 -fno-lto' || fail "default make -n preloader must stay -O2 -fno-lto"
printf '%s\n' "$dry_def" | grep -q -- '-march=x86-64' || fail "default make -n missing -march=x86-64"
printf '%s\n' "$dry_def" | grep -q -- 'gen/gen_hostlibs.py .* x86_64 nm ' || fail "default make -n should use nm"
if printf '%s\n' "$dry_def" | grep -q -- '-flto='; then
    fail "default make -n must not pass -flto="
fi

# Env override (`OPT_LEVEL=-O2 make`) must win over tracked build.conf (`OPT_LEVEL=-O3`)
dry_env=$(env -u LTO -u MARCH_X64 -u MARCH_I386 OPT_LEVEL=-O2 TT_BUILD_CONF_PORTABLE=1 \
    make -C "$top" -n BUILD="$T/dry-env" "$T/dry-env/sync.o" 2>&1)
printf '%s\n' "$dry_env" | grep -F " -o $T/dry-env/sync.o " | grep -q -- '-O2' || fail "env OPT_LEVEL=-O2 should override build.conf"
if printf '%s\n' "$dry_env" | grep -F " -o $T/dry-env/sync.o " | grep -q -- '-O3'; then
    fail "env OPT_LEVEL=-O2 leaked -O3"
fi

# Selective export: file-sourced build.conf vars are NOT exported; CLI/env overrides ARE exported
exp_file=$(env -u OPT_LEVEL -u LTO -u MARCH_X64 -u MARCH_I386 TT_BUILD_CONF_PORTABLE=1 \
    make -C "$top" -s --no-print-directory --eval='print-exp:; @printf "%s|%s\n" "$${OPT_LEVEL:-UNSET}" "$(OPT_LEVEL)"' print-exp)
assert_eq "$exp_file" "UNSET|-O3" "file-sourced OPT_LEVEL must not be exported"
exp_cli=$(env -u OPT_LEVEL -u LTO -u MARCH_X64 -u MARCH_I386 TT_BUILD_CONF_PORTABLE=1 \
    make -C "$top" -s --no-print-directory OPT_LEVEL=-O1 --eval='print-exp:; @printf "%s|%s\n" "$${OPT_LEVEL:-UNSET}" "$(OPT_LEVEL)"' print-exp)
assert_eq "$exp_cli" "-O1|-O1" "CLI OPT_LEVEL must be exported"
exp_env=$(env -u LTO -u MARCH_X64 -u MARCH_I386 OPT_LEVEL=-Os TT_BUILD_CONF_PORTABLE=1 \
    make -C "$top" -s --no-print-directory --eval='print-exp:; @printf "%s|%s\n" "$${OPT_LEVEL:-UNSET}" "$(OPT_LEVEL)"' print-exp)
assert_eq "$exp_env" "-Os|-Os" "env OPT_LEVEL must be exported"

dry_lto=$(make -C "$top" -n BUILD="$T/dry-lto" CC=gcc CXX=g++ OPT_LEVEL=-O3 LTO=auto MARCH_X64=x86-64-v3 \
    "$T/dry-lto/sync.o" "$T/dry-lto/seh.o" "$T/dry-lto/hostlibs.o" "$T/dry-lto/msvcrt_math32.o" "$T/dry-lto/process_suspend.o" \
    "$T/dry-lto/ntdll.so" "$T/dry-lto/wine64-preloader" "$T/dry-lto/glu/geom.o" \
    "$T/dry-lto/hostlibs_stubs.S" "$T/dry-lto/titania" 2>&1)
printf '%s\n' "$dry_lto" | grep -F " -o $T/dry-lto/sync.o " | grep -q -- '-O3' || fail "LTO sync.o missing -O3"
printf '%s\n' "$dry_lto" | grep -F " -o $T/dry-lto/sync.o " | grep -q -- '-march=x86-64-v3' || fail "LTO sync.o missing -march=x86-64-v3"
printf '%s\n' "$dry_lto" | grep -F " -o $T/dry-lto/sync.o " | grep -q -- '-flto=auto' || fail "LTO sync.o missing -flto=auto"
for tu in seh.o hostlibs.o msvcrt_math32.o process_suspend.o glu/geom.o; do
    printf '%s\n' "$dry_lto" | grep -F " -o $T/dry-lto/$tu " | grep -q -- '-fno-lto' || fail "LTO $tu missing -fno-lto"
done
printf '%s\n' "$dry_lto" | grep -F " -o $T/dry-lto/ntdll.so.tmp " | grep -q -- '-fno-lto' || fail "LTO ntdll.so missing -fno-lto"
printf '%s\n' "$dry_lto" | grep -F " -o $T/dry-lto/wine64-preloader.tmp " | grep -q -- '-fno-lto' || fail "LTO preloader missing -fno-lto"
printf '%s\n' "$dry_lto" | grep -q -- 'gen/gen_hostlibs.py .* x86_64 gcc-nm ' || fail "LTO make -n should use gcc-nm"
printf '%s\n' "$dry_lto" | grep -F " -o $T/dry-lto/titania.tmp " | grep -q -- '-flto=auto -O3 -fstack-clash-protection' || fail "LTO link line missing -flto=auto -O3 -fstack-clash-protection"

# Multi-word / injection validation in Makefile
if make -C "$top" -n BUILD="$T/dry-bad" OPT_LEVEL="-O3 -ffast-math" "$T/dry-bad/sync.o" >/dev/null 2>&1; then
    fail "Makefile should reject multi-word OPT_LEVEL"
fi
if make -C "$top" -n BUILD="$T/dry-bad" LTO="none auto" "$T/dry-bad/sync.o" >/dev/null 2>&1; then
    fail "Makefile should reject multi-word LTO"
fi
if make -C "$top" -n BUILD="$T/dry-bad" MARCH_X64="x86-64 -O0" "$T/dry-bad/sync.o" >/dev/null 2>&1; then
    fail "Makefile should reject multi-word MARCH_X64"
fi
if make -C "$top" -n BUILD="$T/dry-bad" MARCH_X64="-bad" "$T/dry-bad/sync.o" >/dev/null 2>&1; then
    fail "Makefile should reject leading-dash MARCH_X64"
fi
if make -C "$top" -n BUILD="$T/dry-bad" MARCH_I386="i686;id" "$T/dry-bad/sync.o" >/dev/null 2>&1; then
    fail "Makefile should reject metachar MARCH_I386"
fi

# GCC + LTO=thin must fail fast in Makefile
if make -C "$top" -n BUILD="$T/dry-bad" CC=gcc CXX=g++ LTO=thin "$T/dry-bad/sync.o" >/dev/null 2>&1; then
    fail "Makefile should reject LTO=thin with gcc"
fi

# audit-guardrails passes --no-obj when LTO != none
dry_audit=$(make -C "$top" -n BUILD="$T/dry-lto" CC=gcc CXX=g++ LTO=auto audit-guardrails 2>&1)
printf '%s\n' "$dry_audit" | grep -q -- 'audit_guardrails.py --no-obj' || fail "audit-guardrails with LTO=auto must pass --no-obj"

# ---- 5. deps.sh stale_dxvk/stale_vkd3d native .so + titania_d3d_host.h stamp checks & prereq widl ----
dtop=$T/dtop
ddeps=$T/ddeps
minbin=$T/minbin
mkdir -p "$dtop/packaging" "$dtop/patches" "$dtop/include" "$minbin"
cp "$top/build.conf" "$dtop/build.conf"
cp "$top/packaging/deps.sh" "$top/packaging/build-conf.sh" "$top/packaging/apply-patches.sh" \
   "$top/packaging/prereq.sh" "$top/packaging/ffmpeg.sh" "$dtop/packaging/"
cp -r "$top/patches/dxvk" "$top/patches/vkd3d-proton" "$dtop/patches/"
printf '/* abi v1 */\n' >"$dtop/include/titania_d3d_host.h"

# Minimal PATH without meson/ninja/glslangValidator/widl so any stale trigger fails fast in prereq_check
for cmd in sh cat cut dirname env head mkdir mktemp mv rm sed sha256sum sort tr; do
    p=$(command -v "$cmd")
    ln -sf "$p" "$minbin/$cmd"
done

dxvk_commit=$(sed -n 's/^DXVK_COMMIT=\([^ #]*\).*/\1/p' "$top/packaging/deps.sh")
vkd3d_commit=$(sed -n 's/^VKD3D_COMMIT=\([^ #]*\).*/\1/p' "$top/packaging/deps.sh")
dxvk_phash=$(sh "$dtop/packaging/apply-patches.sh" --hash "$dtop/patches/dxvk")
vkd3d_phash=$(sh "$dtop/packaging/apply-patches.sh" --hash "$dtop/patches/vkd3d-proton")
abi_h1=$(sha256sum <"$dtop/include/titania_d3d_host.h" | cut -d' ' -f1)
bc_sig="opt=-O3|lto=none|m64=x86-64|m32=i686"

mkdir -p "$ddeps/dxvk/x64" "$ddeps/dxvk/x32" "$ddeps/dxvk/native/x86_64" "$ddeps/dxvk/native/i386" \
         "$ddeps/vkd3d-proton/x64" "$ddeps/vkd3d-proton/x86" "$ddeps/vkd3d-proton/native/x86_64" "$ddeps/vkd3d-proton/native/i386"
: >"$ddeps/dxvk/x64/d3d11.dll"
: >"$ddeps/dxvk/x32/d3d11.dll"
: >"$ddeps/dxvk/native/x86_64/libtitania_dxvk.so"
: >"$ddeps/dxvk/native/i386/libtitania_dxvk.so"
printf '%s\n' "$dxvk_commit patches=$dxvk_phash abi=$abi_h1 $bc_sig" >"$ddeps/dxvk/.stamp"
: >"$ddeps/vkd3d-proton/x64/d3d12.dll"
: >"$ddeps/vkd3d-proton/x64/d3d12core.dll"
: >"$ddeps/vkd3d-proton/x86/d3d12.dll"
: >"$ddeps/vkd3d-proton/x86/d3d12core.dll"
: >"$ddeps/vkd3d-proton/native/x86_64/libtitania_vkd3d_proton.so"
: >"$ddeps/vkd3d-proton/native/i386/libtitania_vkd3d_proton.so"
printf '%s\n' "$vkd3d_commit patches=$vkd3d_phash abi=$abi_h1 $bc_sig" >"$ddeps/vkd3d-proton/.stamp"

run_deps_min() {
    env -i PATH="$minbin" DEPS_ONLY="$1" TT_BUILD_CONF_PORTABLE=1 sh "$dtop/packaging/deps.sh" "$ddeps"
}

# 5a. Up-to-date stamps + native .so files skip rebuild cleanly
run_deps_min dxvk >/dev/null || fail "up-to-date dxvk should not be stale"
run_deps_min vkd3d >/dev/null || fail "up-to-date vkd3d should not be stale"

# 5b. Missing native .so triggers stale_dxvk / stale_vkd3d
for f in dxvk/native/x86_64/libtitania_dxvk.so dxvk/native/i386/libtitania_dxvk.so; do
    rm -f "$ddeps/$f"
    if run_deps_min dxvk >/dev/null 2>"$T/deps-err.txt"; then
        fail "missing $f should trigger stale_dxvk"
    fi
    grep -q 'missing build tools:' "$T/deps-err.txt" || fail "missing $f did not hit prereq_check"
    : >"$ddeps/$f"
done
for f in vkd3d-proton/native/x86_64/libtitania_vkd3d_proton.so vkd3d-proton/native/i386/libtitania_vkd3d_proton.so vkd3d-proton/x86/d3d12core.dll; do
    rm -f "$ddeps/$f"
    if run_deps_min vkd3d >/dev/null 2>"$T/deps-err.txt"; then
        fail "missing $f should trigger stale_vkd3d"
    fi
    grep -q 'missing build tools:.*widl' "$T/deps-err.txt" || fail "missing $f did not check widl in prereq_check"
    : >"$ddeps/$f"
done

# 5c. Changed include/titania_d3d_host.h invalidates both dxvk and vkd3d stamps
printf '/* abi v2 */\n' >>"$dtop/include/titania_d3d_host.h"
if run_deps_min dxvk >/dev/null 2>"$T/deps-err.txt"; then
    fail "changed titania_d3d_host.h should trigger stale_dxvk"
fi
if run_deps_min vkd3d >/dev/null 2>"$T/deps-err.txt"; then
    fail "changed titania_d3d_host.h should trigger stale_vkd3d"
fi

# 5d. prereq.sh widl detection (widl and x86_64-w64-mingw32-widl) and distro hints
if env -i PATH="$minbin" sh -eu -c '. "$1/packaging/prereq.sh"; prereq_check test widl' _ "$top" 2>"$T/pq-err.txt"; then
    fail "prereq_check widl should fail without widl in PATH"
fi
grep -q 'Arch:.*wine' "$T/pq-err.txt" || fail "prereq widl missing Arch wine hint"
grep -q 'Fedora:.*mingw-w64-tools' "$T/pq-err.txt" || fail "prereq widl missing Fedora mingw-w64-tools hint"
grep -q 'Debian/Ubuntu:.*mingw-w64-tools' "$T/pq-err.txt" || fail "prereq widl missing Debian mingw-w64-tools hint"

wbin=$T/wbin
mkdir -p "$wbin"
cp -a "$minbin"/. "$wbin/"
printf '#!/bin/sh\nexit 0\n' >"$wbin/x86_64-w64-mingw32-widl"
chmod 755 "$wbin/x86_64-w64-mingw32-widl"
env -i PATH="$wbin" sh -eu -c '. "$1/packaging/prereq.sh"; prereq_check test widl' _ "$top" || fail "prereq_check widl should accept x86_64-w64-mingw32-widl"
rm -f "$wbin/x86_64-w64-mingw32-widl"
printf '#!/bin/sh\nexit 0\n' >"$wbin/widl"
chmod 755 "$wbin/widl"
env -i PATH="$wbin" sh -eu -c '. "$1/packaging/prereq.sh"; prereq_check test widl' _ "$top" || fail "prereq_check widl should accept widl"

# ---- 6. packaging/install.sh installs native/{x86_64,i386}/*.so with mode 755 ----
fbuild=$T/fbuild
fdest=$T/fdest
mkdir -p "$fbuild"
for f in titania ntdll.so wine64-preloader; do
    printf '#!/bin/sh\n' >"$fbuild/$f"
    chmod 755 "$fbuild/$f"
done
chmod 644 "$ddeps/dxvk/native/x86_64/libtitania_dxvk.so" "$ddeps/dxvk/native/i386/libtitania_dxvk.so" \
          "$ddeps/vkd3d-proton/native/x86_64/libtitania_vkd3d_proton.so" "$ddeps/vkd3d-proton/native/i386/libtitania_vkd3d_proton.so"
DESTDIR="$fdest" PREFIX=/usr BUILD="$fbuild" BUILD32="$T/no32" DEPS="$ddeps" ALLOW_PARTIAL=1 \
    sh "$top/packaging/install.sh" install >/dev/null 2>&1
for so in dxvk/native/x86_64/libtitania_dxvk.so dxvk/native/i386/libtitania_dxvk.so \
          vkd3d-proton/native/x86_64/libtitania_vkd3d_proton.so vkd3d-proton/native/i386/libtitania_vkd3d_proton.so; do
    p="$fdest/usr/lib/titania/$so"
    [ -f "$p" ] || fail "install.sh did not install $so"
    assert_eq "$(stat -c %a "$p")" "755" "mode of installed $so"
    grep -qx "/usr/lib/titania/$so" "$fdest/usr/lib/titania/install-manifest" || fail "manifest missing $so"
done
assert_eq "$(stat -c %a "$fdest/usr/lib/titania/dxvk/x64/d3d11.dll")" "644" "mode of installed PE dll"
DESTDIR="$fdest" PREFIX=/usr BUILD="$fbuild" BUILD32="$T/no32" DEPS="$ddeps" \
    sh "$top/packaging/install.sh" uninstall >/dev/null 2>&1
[ ! -e "$fdest/usr/lib/titania/dxvk/native/x86_64/libtitania_dxvk.so" ] || fail "uninstall did not remove native .so"

# ---- 7. tt_native_meson_flags under set -eu (GCC vs Clang, x86_64 vs i386, LTO modes, with/without ld.lld) ----
mbin_nolld=$T/mbin_nolld
mbin_lld=$T/mbin_lld
mkdir -p "$mbin_nolld" "$mbin_lld"
for cmd in sh head; do
    p=$(command -v "$cmd")
    ln -sf "$p" "$mbin_nolld/$cmd"
    ln -sf "$p" "$mbin_lld/$cmd"
done
printf '#!/bin/sh\necho "gcc (GCC) 16.2.1"\n' >"$mbin_nolld/fake-gcc"
printf '#!/bin/sh\necho "clang version 23.1.5"\n' >"$mbin_nolld/fake-clang"
chmod 755 "$mbin_nolld/fake-gcc" "$mbin_nolld/fake-clang"
cp -a "$mbin_nolld/fake-gcc" "$mbin_nolld/fake-clang" "$mbin_lld/"
printf '#!/bin/sh\nexit 0\n' >"$mbin_lld/ld.lld"
chmod 755 "$mbin_lld/ld.lld"

run_nmf() {
    _p=$1 _cc=$2 _lto=$3 _arch=$4
    env -i PATH="$_p" CC="$_cc" OPT_LEVEL=-O3 LTO="$_lto" MARCH_X64=x86-64-v3 MARCH_I386=pentium4 \
        TT_BUILD_CONF_PORTABLE=1 TT_BUILD_CONF_DIR="$cfg" \
        sh -eu -c '. "$1/packaging/build-conf.sh"; tt_native_meson_flags "$2"; printf "%s|%s|%s\n" "$TT_NATIVE_CARGS" "$TT_NATIVE_LTO_ARGS" "$TT_NATIVE_LDARGS"' _ "$top" "$_arch"
}

# 7a. GCC x86_64 + i386: none, auto, full (all exit 0 under set -eu, no -Db_lto_mode, LTO ldargs include OPT_LEVEL + 2 KiB stack-clash)
assert_eq "$(run_nmf "$mbin_nolld" fake-gcc none x86_64)" \
    "-O3 -march=x86-64-v3 -mcx16 -mincoming-stack-boundary=3 -maccumulate-outgoing-args -fno-stack-protector -U_GLIBCXX_ASSERTIONS -fstack-clash-protection --param=stack-clash-protection-probe-interval=11 -DNDEBUG|-Db_lto=false|" \
    "gcc x86_64 LTO=none"
for m in auto full; do
    assert_eq "$(run_nmf "$mbin_nolld" fake-gcc "$m" x86_64)" \
        "-O3 -march=x86-64-v3 -mcx16 -mincoming-stack-boundary=3 -maccumulate-outgoing-args -fno-stack-protector -U_GLIBCXX_ASSERTIONS -fstack-clash-protection --param=stack-clash-protection-probe-interval=11 -DNDEBUG|-Db_lto=true|-O3 -fstack-clash-protection --param=stack-clash-protection-probe-interval=11" \
        "gcc x86_64 LTO=$m"
    assert_eq "$(run_nmf "$mbin_nolld" fake-gcc "$m" i386)" \
        "-O3 -m32 -march=pentium4 -msse2 -mfpmath=sse -mincoming-stack-boundary=2 -fno-stack-protector -U_GLIBCXX_ASSERTIONS -fstack-clash-protection --param=stack-clash-protection-probe-interval=11 -D_FILE_OFFSET_BITS=64 -DNDEBUG|-Db_lto=true|-O3 -fstack-clash-protection --param=stack-clash-protection-probe-interval=11" \
        "gcc i386 LTO=$m"
done
if run_nmf "$mbin_nolld" fake-gcc thin x86_64 >/dev/null 2>&1; then
    fail "gcc x86_64 LTO=thin should fail fast"
fi
if run_nmf "$mbin_nolld" fake-gcc thin i386 >/dev/null 2>&1; then
    fail "gcc i386 LTO=thin should fail fast"
fi

# 7b. Clang x86_64 + i386 (with and without ld.lld under set -eu)
assert_eq "$(run_nmf "$mbin_lld" fake-clang auto x86_64)" \
    "-O3 -march=x86-64-v3 -mcx16 -mstack-alignment=8 -mstackrealign -fno-stack-protector -U_GLIBCXX_ASSERTIONS -fstack-clash-protection -mstack-probe-size=2048 -DNDEBUG|-Db_lto=true -Db_lto_mode=thin|-O3 -fstack-clash-protection -mstack-probe-size=2048 -fuse-ld=lld" \
    "clang+lld x86_64 LTO=auto"
assert_eq "$(run_nmf "$mbin_nolld" fake-clang auto x86_64)" \
    "-O3 -march=x86-64-v3 -mcx16 -mstack-alignment=8 -mstackrealign -fno-stack-protector -U_GLIBCXX_ASSERTIONS -fstack-clash-protection -mstack-probe-size=2048 -DNDEBUG|-Db_lto=true -Db_lto_mode=thin|-O3 -fstack-clash-protection -mstack-probe-size=2048" \
    "clang no-lld x86_64 LTO=auto"
assert_eq "$(run_nmf "$mbin_nolld" fake-clang thin x86_64)" \
    "-O3 -march=x86-64-v3 -mcx16 -mstack-alignment=8 -mstackrealign -fno-stack-protector -U_GLIBCXX_ASSERTIONS -fstack-clash-protection -mstack-probe-size=2048 -DNDEBUG|-Db_lto=true -Db_lto_mode=thin|-O3 -fstack-clash-protection -mstack-probe-size=2048" \
    "clang no-lld x86_64 LTO=thin"
assert_eq "$(run_nmf "$mbin_lld" fake-clang full x86_64)" \
    "-O3 -march=x86-64-v3 -mcx16 -mstack-alignment=8 -mstackrealign -fno-stack-protector -U_GLIBCXX_ASSERTIONS -fstack-clash-protection -mstack-probe-size=2048 -DNDEBUG|-Db_lto=true -Db_lto_mode=default|-O3 -fstack-clash-protection -mstack-probe-size=2048 -fuse-ld=lld" \
    "clang+lld x86_64 LTO=full"
assert_eq "$(run_nmf "$mbin_nolld" fake-clang full x86_64)" \
    "-O3 -march=x86-64-v3 -mcx16 -mstack-alignment=8 -mstackrealign -fno-stack-protector -U_GLIBCXX_ASSERTIONS -fstack-clash-protection -mstack-probe-size=2048 -DNDEBUG|-Db_lto=true -Db_lto_mode=default|-O3 -fstack-clash-protection -mstack-probe-size=2048" \
    "clang no-lld x86_64 LTO=full"
# Host CC=clang still builds i386 via gcc -m32 in meson-linux-i386.ini (uses GCC LTO + GCC stack-clash, never -fuse-ld=lld)
for m in auto thin full; do
    assert_eq "$(run_nmf "$mbin_lld" fake-clang "$m" i386)" \
        "-O3 -m32 -march=pentium4 -msse2 -mfpmath=sse -mincoming-stack-boundary=2 -fno-stack-protector -U_GLIBCXX_ASSERTIONS -fstack-clash-protection --param=stack-clash-protection-probe-interval=11 -D_FILE_OFFSET_BITS=64 -DNDEBUG|-Db_lto=true|-O3 -fstack-clash-protection --param=stack-clash-protection-probe-interval=11" \
        "clang host i386 LTO=$m"
done

# ---- 8. RUNPATH $ORIGIN quoting under set -eu (vkd3d.sh, ffmpeg.sh, corelibs.sh) ----
# Static check: no packaging script leaves an unescaped $ORIGIN outside single quotes (which fails under set -u).
for s in "$top"/packaging/*.sh; do
    bad=$(sed -e "s/'[^']*'//g" -e 's/#.*//' "$s" | grep -nE '(^|[^\\])(\\\\)*\$ORIGIN([^A-Za-z0-9_]|$)' || true)
    [ -z "$bad" ] || fail "$(basename "$s") has unescaped \$ORIGIN outside single quotes: $bad"
done

# Runtime eval under set -eu with ORIGIN unset: exact literal LDFLAGS expressions from vkd3d.sh, ffmpeg.sh, corelibs.sh.
vk_ld_expr=$(sed -n '/ORIGIN/s/^[[:space:]]*\(LDFLAGS=.*\)[[:space:]]*\\$/\1/p' "$top/packaging/vkd3d.sh")
[ -n "$vk_ld_expr" ] || fail "failed to extract LDFLAGS expression from packaging/vkd3d.sh"
for lto_val in "" "-flto=auto"; do
    got=$(env -u ORIGIN lto_ld="$lto_val" sh -eu -c 'eval "$1"; printf "%s" "$LDFLAGS"' _ "$vk_ld_expr")
    exp="${lto_val:+$lto_val }"'-static-libgcc -Wl,--as-needed -Wl,-rpath,\$$ORIGIN'
    assert_eq "$got" "$exp" "vkd3d.sh LDFLAGS (lto_ld='$lto_val')"
done

ff_ld_expr=$(sed -n '/ORIGIN/s/^[[:space:]]*\(--extra-ldflags=.*\)[[:space:]]*\\$/\1/p' "$top/packaging/ffmpeg.sh")
[ -n "$ff_ld_expr" ] || fail "failed to extract --extra-ldflags expression from packaging/ffmpeg.sh"
got=$(env -u ORIGIN ff_ldflags="-fno-lto -static-libgcc -Wl,--as-needed" sh -eu -c 'eval "val=$1"; printf "%s" "$val"' _ "$ff_ld_expr")
assert_eq "$got" '--extra-ldflags=-fno-lto -static-libgcc -Wl,--as-needed -Wl,-rpath,\\\$\$\$\$ORIGIN' "ffmpeg.sh --extra-ldflags"

cl_rpath_line=$(grep -F 'rpath.ld' "$top/packaging/corelibs.sh" | grep -F 'ORIGIN' | head -n 1)
[ -n "$cl_rpath_line" ] || fail "failed to extract rpath.ld line from packaging/corelibs.sh"
got=$(env -u ORIGIN w="$T" sh -eu -c "$cl_rpath_line && cat \"\$w/rpath.ld\"")
assert_eq "$got" '-rpath=$ORIGIN --enable-new-dtags' "corelibs.sh rpath.ld"

# ---- 9. packaging/build-pkg.sh deps_ready() patch-stamp & ABI-stamp verification ----
btop=$T/bpkg_top
bdeps=$T/bpkg_deps
mkdir -p "$btop/packaging" "$btop/patches" "$btop/include" "$bdeps"
cp "$top/build.conf" "$btop/build.conf"
cp "$top/packaging/build-conf.sh" "$top/packaging/apply-patches.sh" "$top/packaging/build-pkg.sh" "$btop/packaging/"
cp -r "$top/patches/dxvk" "$top/patches/vkd3d-proton" "$btop/patches/"
cp "$top/include/titania_d3d_host.h" "$btop/include/titania_d3d_host.h"

for _d in ffmpeg dxvk vkd3d-proton vkd3d dxvk-nvapi d7vk lsteamclient lib include openssl xkbcommon fonts; do
    mkdir -p "$bdeps/$_d"
done
mkdir -p "$bdeps/dxvk/native/x86_64" "$bdeps/dxvk/native/i386" \
         "$bdeps/vkd3d-proton/native/x86_64" "$bdeps/vkd3d-proton/native/i386"
: >"$bdeps/VERSIONS"
printf '%s\n' "$bc_sig" >"$bdeps/.build-conf"
for _f in dxvk/native/x86_64/libtitania_dxvk.so dxvk/native/i386/libtitania_dxvk.so \
          vkd3d-proton/native/x86_64/libtitania_vkd3d_proton.so vkd3d-proton/native/i386/libtitania_vkd3d_proton.so; do
    : >"$bdeps/$_f"
done
b_abi=$(sha256sum <"$btop/include/titania_d3d_host.h" | cut -d' ' -f1)
b_dxvk_ph=$(sh "$btop/packaging/apply-patches.sh" --hash "$btop/patches/dxvk")
b_vkd3d_ph=$(sh "$btop/packaging/apply-patches.sh" --hash "$btop/patches/vkd3d-proton")
printf '%s\n' "$dxvk_commit patches=$b_dxvk_ph abi=$b_abi $bc_sig" >"$bdeps/dxvk/.stamp"
printf '%s\n' "$vkd3d_commit patches=$b_vkd3d_ph abi=$b_abi $bc_sig" >"$bdeps/vkd3d-proton/.stamp"

check_deps_ready() {
    env -u OPT_LEVEL -u LTO -u MARCH_X64 -u MARCH_I386 TT_BUILD_CONF_PORTABLE=1 \
        sh -eu -c '
            top=$1; deps=$2
            . "$top/packaging/build-conf.sh"
            eval "$(sed -n "/^deps_ready()/,/^}/p" "$top/packaging/build-pkg.sh")"
            deps_ready "$deps"
        ' _ "$btop" "$bdeps"
}

check_deps_ready || fail "deps_ready should pass when dxvk + vkd3d-proton patch & ABI stamps match"

# Stale dxvk patch hash must fail deps_ready
printf '%s\n' "$dxvk_commit patches=0000000000000000000000000000000000000000000000000000000000000000 abi=$b_abi $bc_sig" >"$bdeps/dxvk/.stamp"
if check_deps_ready; then fail "deps_ready must reject stale dxvk patch hash"; fi
printf '%s\n' "$dxvk_commit patches=$b_dxvk_ph abi=$b_abi $bc_sig" >"$bdeps/dxvk/.stamp"

# Missing vkd3d-proton .stamp must fail deps_ready
rm -f "$bdeps/vkd3d-proton/.stamp"
if check_deps_ready; then fail "deps_ready must reject missing vkd3d-proton .stamp"; fi
printf '%s\n' "$vkd3d_commit patches=$b_vkd3d_ph abi=$b_abi $bc_sig" >"$bdeps/vkd3d-proton/.stamp"

# Stale ABI hash must fail deps_ready
printf '%s\n' "$vkd3d_commit patches=$b_vkd3d_ph abi=deadbeef $bc_sig" >"$bdeps/vkd3d-proton/.stamp"
if check_deps_ready; then fail "deps_ready must reject stale vkd3d-proton ABI hash"; fi
printf '%s\n' "$vkd3d_commit patches=$b_vkd3d_ph abi=$b_abi $bc_sig" >"$bdeps/vkd3d-proton/.stamp"

check_deps_ready || fail "deps_ready should pass again after restoring matching stamps"

# 10. make deps & packaging scripts default to all CPU cores (and honor JOBS / -jN)
ncpu=$(nproc 2>/dev/null || echo 1)
deps_cmd_default=$(env -u JOBS -u MAKEFLAGS make -C "$top" -n deps)
case "$deps_cmd_default" in
    *"JOBS=\"$ncpu\" sh packaging/deps.sh"*) ;;
    *) fail "make deps should default to all cores (JOBS=$ncpu), got: $deps_cmd_default" ;;
esac
deps_cmd_j=$(env -u JOBS -u MAKEFLAGS make -C "$top" -n -j7 deps)
case "$deps_cmd_j" in
    *'JOBS="7" sh packaging/deps.sh'*) ;;
    *) fail "make -j7 deps should pass JOBS=7, got: $deps_cmd_j" ;;
esac
deps_cmd_jobs=$(env -u MAKEFLAGS make -C "$top" -n JOBS=5 deps)
case "$deps_cmd_jobs" in
    *'JOBS="5" sh packaging/deps.sh'*) ;;
    *) fail "make JOBS=5 deps should pass JOBS=5, got: $deps_cmd_jobs" ;;
esac
for f in packaging/corelibs.sh packaging/ffmpeg.sh packaging/vkd3d.sh packaging/deps.sh; do
    sh -n "$top/$f" || fail "syntax error in $f"
    if grep -q 'JOBS:-4' "$top/$f"; then
        fail "$f still hardcodes JOBS:-4 instead of all cores"
    fi
done

# 11. VRR-aware dynamic Vulkan present mode patches:
#     VRR ON:  SyncInterval == 0 -> IMMEDIATE -> FIFO (skip MAILBOX); SyncInterval >= 1 -> FIFO
#     VRR OFF: SyncInterval == 0 -> IMMEDIATE -> MAILBOX -> FIFO;     SyncInterval >= 1 -> MAILBOX -> FIFO
grep -qx '0005-titania-default-mailbox-present-mode.patch' "$top/patches/dxvk/series" \
    || fail "DXVK series missing 0005-titania-default-mailbox-present-mode.patch"
grep -qx '0003-titania-default-mailbox-present-mode.patch' "$top/patches/vkd3d-proton/series" \
    || fail "vkd3d-proton series missing 0003-titania-default-mailbox-present-mode.patch"
dxvk_pm_patch="$top/patches/dxvk/0005-titania-default-mailbox-present-mode.patch"
vkd3d_pm_patch="$top/patches/vkd3d-proton/0003-titania-default-mailbox-present-mode.patch"
grep -q 'titania_surface_vrr_active' "$dxvk_pm_patch" \
    || fail "DXVK present mode patch missing titania_surface_vrr_active query"
grep -q 'tearFree != Tristate::Auto || !vrrActive' "$dxvk_pm_patch" \
    || fail "DXVK present mode patch must skip MAILBOX on SyncInterval==0 when VRR is active"
grep -q 'tearFree == Tristate::Auto && !vrrActive' "$dxvk_pm_patch" \
    || fail "DXVK present mode patch missing VRR-aware MAILBOX/FIFO switch for SyncInterval >= 1"
grep -q 'tearFree == Tristate::False' "$dxvk_pm_patch" \
    || fail "DXVK present mode patch must preserve dxvk.tearFree=False override"
grep -q 'm_hasDynamicVrr' "$dxvk_pm_patch" \
    || fail "DXVK present mode patch missing dynamic VRR mode switching"
grep -q 'titania_surface_vrr_active' "$vkd3d_pm_patch" \
    || fail "vkd3d-proton present mode patch missing titania_surface_vrr_active query"
grep -q 'dxgi_vk_swap_chain_pick_present_mode' "$vkd3d_pm_patch" \
    || fail "vkd3d-proton present mode patch missing VRR-aware present mode picker"
grep -q '(!vrr_active && has_mailbox) ? VK_PRESENT_MODE_MAILBOX_KHR : VK_PRESENT_MODE_FIFO_KHR;' "$vkd3d_pm_patch" \
    || fail "vkd3d-proton present mode patch missing VRR ON->FIFO / VRR OFF->MAILBOX fallback"
grep -q 'dynamic_present_mode_count' "$vkd3d_pm_patch" \
    || fail "vkd3d-proton present mode patch missing dynamic 4-mode compatibility check"
grep -q 'if (!chain->present.override_present_mode)' "$vkd3d_pm_patch" \
    || fail "vkd3d-proton present mode patch must preserve VKD3D_SWAPCHAIN_PRESENT_MODE override"
for pair in "dxvk:$top/deps/.work/dxvk" "vkd3d-proton:$top/deps/.work/vkd3d-proton"; do
    comp=${pair%%:*}
    src=${pair#*:}
    if [ -d "$src/.git" ] && [ ! -f "$src/.titania-patches-applied" ]; then
        sh "$top/packaging/apply-patches.sh" --check "$top/patches/$comp" "$src" \
            || fail "apply-patches.sh --check failed for $comp against $src"
    fi
done

echo "TEST_BUILD_CONF_1440 OK"
