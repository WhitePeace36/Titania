#!/bin/sh
# Shell checks for B04-START-PERF: regsp1 (deferred exit compaction + redist log visibility),
# env20 (copied prefix that lost .titania-proton-dlls-*), eng2-stale (DriverDesc refresh).
# Usage: start_perf_1440.sh RUNTIME EXE [CASE]
. "$(dirname "$0")/in_sandbox.sh"
R=$(realpath "${1:-../titania}")
EXE=$(realpath "${2:-./test_start_perf_1440.exe}")
CASE=${3:-all}
T=$(mktemp -d "$PWD/start-perf.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
export XDG_RUNTIME_DIR="$T" XDG_DATA_HOME="$T/data" XDG_CONFIG_HOME="$T/config" XDG_CACHE_HOME="$T/cache" HOME="$T/home"
export TITANIA_BUNDLED=0 TITANIA_PROTON=0 TITANIA_VCREDIST=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server
unset TITANIA_DEBUG TITANIA_TEST_HOOKS
case $("$R" --version) in *i386*) SYS=SysWOW64 LIST=.titania-proton-dlls-32 ARCH=i386-windows ;; *) SYS=system32 LIST=.titania-proton-dlls-64 ARCH=x86_64-windows ;; esac
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }

case_regsp1() {
    P="$T/regsp1"
    mkdir -p "$P"
    # Warm up prefix so system.reg exists
    TITANIA_PREFIX="$P" "$R" "$EXE" regsp1-check >/dev/null 2>&1 || true
    # Hold a live process in the prefix
    mkfifo "$T/hold.in" "$T/hold.out"
    TITANIA_PREFIX="$P" "$R" "$EXE" regsp1-hold <"$T/hold.in" >"$T/hold.out" 2>/dev/null &
    hpid=$!
    exec 3>"$T/hold.in"
    IFS= read -r line <"$T/hold.out"
    line=$(printf '%s' "$line" | tr -d '\r')
    ck "hold process ready ($line)" '[ "$line" = "HOLD READY" ]'
    ino0=$(stat -c %i "$P/system.reg")
    # Child writes ONE persistent HKLM value and exits while hold is alive: must NOT rewrite system.reg
    TITANIA_PREFIX="$P" "$R" "$EXE" regsp1-write
    rc=$?
    ino1=$(stat -c %i "$P/system.reg")
    ck "REGSP-1: child wrote HKLM value (rc=$rc)" '[ $rc -eq 0 ]'
    ck "REGSP-1: system.reg not rewritten while another process is alive (ino $ino0 -> $ino1)" '[ "$ino0" = "$ino1" ]'
    # Another process still sees the value via the log
    TITANIA_PREFIX="$P" "$R" "$EXE" regsp1-check
    ck "REGSP-1: another process sees logged HKLM value" '[ $? -eq 0 ]'
    # redist.cpp must see HKLM values in system.reg.log even before compaction:
    # create dummy dotnet48 files under the existing Microsoft.NET folder + write dotnet48 HKLM key in log,
    # then run --install-redist xna40 (needs dotnet48)
    mkdir -p "$P/drive_c/windows/Microsoft.NET/Framework64/v4.0.30319" "$P/drive_c/windows/Microsoft.NET/Framework/v4.0.30319"
    for f in Framework64/v4.0.30319/mscoreei.dll Framework64/v4.0.30319/clr.dll Framework/v4.0.30319/mscoreei.dll Framework/v4.0.30319/clr.dll; do
        printf 'MZdummy' >"$P/drive_c/windows/Microsoft.NET/$f"
    done
    before_rd=$(TITANIA_PREFIX="$P" "$R" --install-redist xna40 "$P" 2>&1 || true)
    ck "REGSP-1: redist xna40 sees dotnet48 missing before write" 'printf "%s\n" "$before_rd" | grep -q "it needs the Microsoft \.NET Framework 4\.8 first"'
    TITANIA_PREFIX="$P" "$R" "$EXE" regsp1-redist-write
    ck "REGSP-1: system.reg still not rewritten after second child write" '[ "$(stat -c %i "$P/system.reg")" = "$ino0" ]'
    after_rd=$(TITANIA_PREFIX="$P" "$R" --install-redist xna40 "$P" 2>&1 || true)
    ck "REGSP-1: redist checks_ok sees uncompacted HKLM log entry (dotnet48)" '! printf "%s\n" "$after_rd" | grep -q "it needs the Microsoft \.NET Framework 4\.8 first"'
    # Release the last process: it MUST compact system.reg now
    exec 3>&-
    wait "$hpid" 2>/dev/null || true
    ck "REGSP-1: last exiting process compacted TitaniaRegSp1 into system.reg" 'grep -qi "TitaniaRegSp1" "$P/system.reg"'
}

case_env20() {
    P="$T/env20"
    dxvk() {
        mkdir -p "$T/proton/files/lib/wine/dxvk/$ARCH"
        for f in d3d11 dxgi d3d9 d3d8; do
            echo "$f version $1" >"$T/proton/files/lib/wine/dxvk/$ARCH/$f.dll"
        done
    }
    dxvk 1
    TITANIA_PROTON="$T/proton" TITANIA_PREFIX="$P" "$R" "$EXE" eng2 >/dev/null 2>&1 || true
    ck "ENV-20: initial staging created $LIST" '[ -f "$P/$LIST" ] && [ "$(grep -c . "$P/$LIST")" = 4 ]'
    # Simulate a copied prefix whose .titania-proton-dlls-* was lost (or erased by a pre-812a43ec9 runtime)
    command rm -f "$P/$LIST"
    # Replace d3d9.dll with a user's custom file (different content)
    echo "user custom d3d9" >"$P/drive_c/windows/$SYS/d3d9.dll"
    # Run once with the same DXVK version 1: the 3 identical DLLs should be re-adopted into $LIST, user d3d9 stays untouched
    TITANIA_PROTON="$T/proton" TITANIA_PREFIX="$P" "$R" "$EXE" eng2 >/dev/null 2>&1 || true
    ck "ENV-20: lost manifest re-adopted the 3 matching staged DLLs" '[ -f "$P/$LIST" ] && [ "$(grep -c . "$P/$LIST")" = 3 ]'
    # Now upgrade DXVK to version 2: the 3 re-adopted DLLs MUST update, user d3d9 MUST stay custom
    dxvk 2
    TITANIA_PROTON="$T/proton" TITANIA_PREFIX="$P" "$R" "$EXE" eng2 >/dev/null 2>&1 || true
    ck "ENV-20: d3d11 updated to v2 after re-adoption" 'grep -q "version 2" "$P/drive_c/windows/$SYS/d3d11.dll"'
    ck "ENV-20: dxgi updated to v2 after re-adoption" 'grep -q "version 2" "$P/drive_c/windows/$SYS/dxgi.dll"'
    ck "ENV-20: d3d8 updated to v2 after re-adoption" 'grep -q "version 2" "$P/drive_c/windows/$SYS/d3d8.dll"'
    ck "ENV-20: user custom d3d9 stayed untouched" 'grep -q "user custom d3d9" "$P/drive_c/windows/$SYS/d3d9.dll"'
}

case_eng2_stale() {
    P="$T/eng2stale"
    mkdir -p "$P"
    TITANIA_PREFIX="$P" "$R" "$EXE" eng2-write-stale
    ck "ENG-2 stale: wrote stale DriverDesc" '[ $? -eq 0 ]'
    TITANIA_PREFIX="$P" "$R" "$EXE" eng2-check-fresh
    ck "ENG-2 stale: DriverDesc refreshed on next process start" '[ $? -eq 0 ]'
}

case_lazy_dup() {
    P="$T/lazydup"
    mkdir -p "$P"
    # Seed prefix hives first
    TITANIA_PREFIX="$P" "$R" "$EXE" eng2 >/dev/null 2>&1 || true
    # Append duplicate/case-variant [Key] sections + embedded-NUL section header to user.reg,
    # and an unmaterialized HKCR pair across system.reg + user.reg
    printf '\n[Software\\\\TitaniaDup] 131000000000000000\n"a"="from_first"\n\n[Software\\\\TitaniaMiddle] 131000000000000000\n"m"="must_not_leak"\n\n[software\\\\titaniadup] 131000000000000000\n"b"="from_second"\n\n[Software\\\\TitaniaNul\000Tail] 131000000000000000\n"x"="ignored"\n\n[Software\\\\Classes\\\\TitaniaLazyCrDel] 131000000000000000\n"uv"="user_only"\n' >>"$P/user.reg"
    printf '\n[Software\\\\Classes\\\\TitaniaLazyCrDel] 131000000000000000\n"mv"="mach_only"\n' >>"$P/system.reg"
    # Remove any logs so the fresh process reads the modified snapshots directly via lazy load_text
    command rm -f "$P/user.reg.log" "$P/system.reg.log"
    TITANIA_PREFIX="$P" "$R" "$EXE" lazy-dup-check
    ck "ST2-1/STF-6: duplicate/case-variant sections, NUL header, and unmaterialized HKCR delete_key" '[ $? -eq 0 ]'

    # Also test WINE REGISTRY format with duplicate/case-variant sections and Wine-escaped value names
    PW="$T/lazywine"
    mkdir -p "$PW/drive_c"
    printf 'WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n\n[Software\\\\TitaniaWineDup] 1700000000\n"a\\x00e9\\t1"="w1"\n\n[Software\\\\TitaniaWineMid] 1700000000\n"mid"="no_leak"\n\n[software\\\\titaniawinedup] 1700000000\n"b"="w2"\n' >"$PW/user.reg"
    TITANIA_PREFIX="$PW" "$R" "$EXE" lazy-wine-check
    ck "ST2-1/STF-6: WINE REGISTRY duplicate section mid-loop materialize preserves wine escapes" '[ $? -eq 0 ]'
}

case "$CASE" in
    regsp1) case_regsp1 ;;
    env20) case_env20 ;;
    eng2-stale) case_eng2_stale ;;
    lazy-dup) case_lazy_dup ;;
    all) case_regsp1; case_env20; case_eng2_stale; case_lazy_dup ;;
    *) echo "FAIL: unknown case $CASE"; fails=1 ;;
esac

[ $fails -eq 0 ] && echo "START PERF SH OK"
exit $fails
