#!/bin/sh
# Anti-cheat runtimes (src/anticheat.cpp) without any anti-cheat file: a scratch "game" with stand-in client DLLs, a
# scratch Steam installation with a stand-in "Proton EasyAntiCheat Runtime" laid out like the real one
# (steamapps/libraryfolders.vdf, appmanifest_1826330.acf, common/<installdir>/v2/lib64|lib32), a stand-in BattlEye
# runtime, and tests/anticheat.c for the checks. What must hold: Easy Anti-Cheat is on by default (TITANIA_EAC=0 turns
# it off), BattlEye too (TITANIA_BATTLEYE=0 turns it off), TITANIA_ANTICHEAT=0|1 sets both; a program without
# anti-cheat sees nothing of it (no notice, no belauncher stub); the
# bridge replaces the game's DLL only when the game ships the Linux library next to it and a valid runtime is found;
# the legacy launcher keeps the game's DLL; the EOS bootstrapper starts in its directory with the two variables.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/anticheat.sh [build-dir]. Prints ANTICHEAT SH OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
T=$(mktemp -d "$(cd "$B" && pwd)/anticheat-test.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); printf '%s\n' "$out" | tail -6; tail -4 "$T/err"; fi; }
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 TITANIA_BUNDLED=0 TITANIA_MSGBOX=auto
unset TITANIA_TEST_HOOKS TITANIA_DLL_PATH TITANIA_ANTICHEAT TITANIA_EAC TITANIA_BATTLEYE EAC_LAUNCHERDIR TITANIA_LOG PROTON_EAC_RUNTIME PROTON_BATTLEYE_RUNTIME PROTON_EAC_LAUNCHER_PROCESS TITANIA_DLLOVERRIDES UPLAY_ARGUMENTS UPC_GAME_STARTER_RUNNING WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
export TITANIA_PREFIX="$T/prefix"; mkdir -p "$TITANIA_PREFIX"
FIX=$(cd "$B" && pwd)/tests/anticheat_fix
X=x64; LIB=lib64; WARCH=x86_64; BE=BEClient_x64; BELIB=lib64
[ "$("$R" --version | grep -c i386)" -eq 1 ] && { X=x86; LIB=lib32; WARCH=i386; BE=BEClient; BELIB=lib; }
w() { printf 'Z:%s' "$1" | tr / '\\'; }
# run HOME-DIR [VAR=value...] -- program args...: in the tests directory, with that home and those variables
run() { _h=$1; shift; _e=; while [ "$1" != -- ]; do _e="$_e $1"; shift; done; shift
    (cd "$B/tests" && env HOME="$_h" $_e "$R" "$@" 2>"$T/err"); }

# ---- the game: EasyAntiCheat/EasyAntiCheat_<arch>.dll with the Linux library (the opt-in); another without it
G=$T/game/EasyAntiCheat; N=$T/game-no-optin/EasyAntiCheat; mkdir -p "$G" "$N" "$T/elsewhere"
cp "$FIX/game.dll" "$G/EasyAntiCheat_$X.dll"; cp "$FIX/client.so" "$G/easyanticheat_$X.so"
cp "$FIX/game.dll" "$N/EasyAntiCheat_$X.dll"
cp "$FIX/game.dll" "$T/game/$BE.dll"
DLL=$(w "$G/EasyAntiCheat_$X.dll"); NDLL=$(w "$N/EasyAntiCheat_$X.dll"); BEDLL=$(w "$T/game/$BE.dll")
# ---- a runtime directory laid out like Steam app 1826330
runtime() { mkdir -p "$1/v2/$LIB"; cp "$FIX/bridge.dll" "$1/v2/$LIB/easyanticheat_$X.dll"; cp "$FIX/bridge.so" "$1/v2/$LIB/easyanticheat_$X.so"; }
RT=$T/runtime; runtime "$RT"
# ---- Steam: the first library holds only the list, the runtime is installed in a second library
steam() {  # HOME STATEFLAGS INSTALLDIR
    _s=$1/.local/share/Steam/steamapps; _l=$1/library2/steamapps; mkdir -p "$_s" "$_l/common"
    printf '"libraryfolders"\n{\n\t"0"\n\t{\n\t\t"path"\t\t"%s"\n\t\t"apps"\n\t\t{\n\t\t\t"228980"\t\t"0"\n\t\t}\n\t}\n\t"1"\n\t{\n\t\t"path"\t\t"%s"\n\t\t"label"\t\t"a \\"quoted\\" label"\n\t}\n}\n' \
        "$1/.local/share/Steam" "$1/library2" >"$_s/libraryfolders.vdf"
    printf '"AppState"\n{\n\t"appid"\t\t"1826330"\n\t"name"\t\t"Proton EasyAntiCheat Runtime"\n\t"StateFlags"\t\t"%s"\n\t"installdir"\t\t"%s"\n\t"UserConfig"\n\t{\n\t\t"installdir"\t\t"nested keys are not the app\x27s"\n\t}\n}\n' \
        "$2" "$3" >"$_l/appmanifest_1826330.acf"; }
H=$T/home; steam "$H" 4 "Proton EasyAntiCheat Runtime"; runtime "$H/library2/steamapps/common/Proton EasyAntiCheat Runtime"
EMPTY=$T/home-empty; mkdir -p "$EMPTY"
BR0=$T/be-runtime0; mkdir -p "$BR0/v1/$BELIB/wine"; cp "$FIX/bridge.dll" "$BR0/v1/$BELIB/wine/$(printf %s "$BE" | tr A-Z a-z).dll"

# 1. the switches (maintainer decision 33). Off: the game's own DLL, whatever is installed (review 88 L4: silent, no
#    stub in the prefix, no notice)
out=$(run "$H" TITANIA_EAC=0 PROTON_EAC_RUNTIME="$RT" -- anticheat.exe load "$DLL" native)
ck "TITANIA_EAC=0: nothing is redirected, nothing is said, no belauncher stub is installed" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && ! grep -qi "anti.\?cheat" "$T/err" && [ ! -e "$TITANIA_PREFIX/drive_c/windows/system32/belauncher.exe" ] && [ ! -e "$TITANIA_PREFIX/.titania-anticheat-notice" ]'
# both on by default, a program without anti-cheat: nothing is said, looked up or installed for it
out=$(run "$EMPTY" TITANIA_PREFIX="$T/prefix-plain" -- anticheat.exe maps 1)
ck "defaults, a program without anti-cheat: no notice, no belauncher stub" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && ! grep -qi "battleye\|anti.\?cheat" "$T/err" && [ ! -e "$T/prefix-plain/drive_c/windows/system32/belauncher.exe" ] && [ ! -e "$T/prefix-plain/drive_c/windows/SysWOW64/belauncher.exe" ] && [ ! -e "$T/prefix-plain/.titania-anticheat-notice" ]'
out=$(run "$H" TITANIA_ANTICHEAT=0 PROTON_EAC_RUNTIME="$RT" -- anticheat.exe load "$DLL" native)
ck "TITANIA_ANTICHEAT=0 turns Easy Anti-Cheat off" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
out=$(run "$H" TITANIA_ANTICHEAT=1 TITANIA_EAC=0 PROTON_EAC_RUNTIME="$RT" -- anticheat.exe load "$DLL" native)
ck "TITANIA_EAC=0 wins over TITANIA_ANTICHEAT=1" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
# on by default: no variable set, the bridge; the first bridge in a prefix tells the user once (stderr and TITANIA_LOG)
# and records that in the prefix; the next process says nothing
out=$(run "$H" PROTON_EAC_RUNTIME="$RT" -- anticheat.exe load "$DLL" bridge)
ck "no variable set: Easy Anti-Cheat's bridge, the notice once" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "is served by the Proton EasyAntiCheat Runtime" "$T/err" && [ "$(grep -c "Easy Anti-Cheat bridging is active.*own risk.*docs/ANTICHEAT.md" "$T/err")" -eq 1 ] && [ -f "$TITANIA_PREFIX/.titania-anticheat-notice" ]'
out=$(run "$H" PROTON_EAC_RUNTIME="$RT" TITANIA_LOG="$T/log" -- anticheat.exe load "$DLL" bridge)
ck "the notice is not repeated in that prefix" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && ! grep -q "bridging is active" "$T/err" "$T/log"'
out=$(run "$H" TITANIA_PREFIX="$T/prefix-log" TITANIA_LOG="$T/log" PROTON_EAC_RUNTIME="$RT" -- anticheat.exe load "$DLL" bridge)
ck "the notice in a new prefix: on stderr and in TITANIA_LOG" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "bridging is active" "$T/err" && grep -q "bridging is active" "$T/log" && [ -f "$T/prefix-log/.titania-anticheat-notice" ]'
out=$(run "$H" TITANIA_PREFIX="$T/prefix-emptylog" TITANIA_LOG= PROTON_EAC_RUNTIME="$RT" -- anticheat.exe load "$DLL" bridge)
ck "an empty TITANIA_LOG is stderr: the notice once (review 126 I1)" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && [ "$(grep -c "bridging is active" "$T/err")" -eq 1 ]'
for v in TITANIA_ANTICHEAT=yes TITANIA_EAC=yes TITANIA_EAC= TITANIA_EAC=1 TITANIA_ANTICHEAT=1; do
    out=$(run "$H" $v PROTON_EAC_RUNTIME="$RT" -- anticheat.exe load "$DLL" bridge)
    ck "$v: Easy Anti-Cheat on (only 0 and 1 count)" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
done
# 1c. review 88 L2: the old bare TITANIA_SPAWN_FD=<fd> form on a descriptor that is not a CreateProcess page: said in
# one line, the program starts on its own and descriptor 3 stays open (eos-game checks it with a Linux fcntl, so
# Syscall User Dispatch is off: review 127; exit 42, 1 when it cannot tell the descriptor open)
echo data >"$T/fd3"
if [ $X = x64 ]; then   # with dispatch on its "syscall" is NtCreateEvent: the check must fail, not pass vacuously
    out=$(cd "$B/tests" && HOME="$EMPTY" "$R" anticheat.exe eos-game 0 3<"$T/fd3" 2>"$T/err"; echo "rc=$?")
    ck "eos-game's descriptor check does not take a Windows system call's status for open" 'printf "%s" "$out" | grep -q "rc=1" && printf "%s" "$out" | grep -q "descriptor 3 was closed"'
fi
export TITANIA_SYSCALL_DISPATCH=0
out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_SPAWN_FD=3 "$R" anticheat.exe eos-game 0 3<"$T/fd3" 2>"$T/err"; echo "rc=$?")
ck "bare TITANIA_SPAWN_FD on a plain file: one line, ignored" 'printf "%s" "$out" | grep -q "rc=42" && grep -q "TITANIA_SPAWN_FD=3 names no CreateProcess page" "$T/err"'
out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_SPAWN_FD=3:12345 "$R" anticheat.exe eos-game 0 3<"$T/fd3" 2>"$T/err"; echo "rc=$?")
ck "TITANIA_SPAWN_FD with a foreign inode: ignored silently" 'printf "%s" "$out" | grep -q "rc=42" && ! grep -q "TITANIA_SPAWN_FD" "$T/err"'
if command -v python3 >/dev/null; then   # the bare form on a memfd named like the page: taken as the page (a bad one: no line)
    out=$(cd "$B/tests" && HOME="$EMPTY" python3 -I -c 'import os,sys
f=os.memfd_create("titania-spawn", 0); os.write(f, b"\0"*4096); os.dup2(f, 3); os.environ["TITANIA_SPAWN_FD"]="3"
os.execv(sys.argv[1], sys.argv[1:])' "$R" anticheat.exe eos-game 0 2>"$T/err"; echo "rc=$?")
    ck "bare TITANIA_SPAWN_FD on a titania-spawn memfd is taken as the page" 'printf "%s" "$out" | grep -q "rc=42" && ! grep -q "TITANIA_SPAWN_FD" "$T/err"'
fi
unset TITANIA_SYSCALL_DISPATCH
# 1b. Public Wine APIs (wine_get_version/build_id/host_version) always resolve & appear in ntdll EAT;
#     internal __wine_* exports stay gated to EOS EAC processes and omitted from export directories
for v in "" TITANIA_ANTICHEAT=1 TITANIA_EAC=1 TITANIA_EAC=0 "TITANIA_EAC=0 EAC_LAUNCHERDIR=/nowhere"; do
    out=$(run "$EMPTY" $v -- anticheat.exe winever 0)
    ck "public Wine APIs present, internal __wine_* hidden with \"$v\"" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
done
for v in "" TITANIA_ANTICHEAT=1; do
    out=$(run "$EMPTY" $v EAC_LAUNCHERDIR=/nowhere -- anticheat.exe winever 1)
    ck "public Wine APIs + internal __wine_* in an EOS EAC process (\"$v\")" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
done
# 1c. the test hooks (Titania* exports, DECISIONS 35): without TITANIA_TEST_HOOKS=1 GetProcAddress does not find them and
#     no export directory lists them; with it they resolve (GetProcAddress; still no directory lists them)
out=$(run "$EMPTY" -- anticheat.exe hooks 0)
ck "no test-hook export without TITANIA_TEST_HOOKS" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
out=$(run "$EMPTY" TITANIA_TEST_HOOKS=0 -- anticheat.exe hooks 0)
ck "no test-hook export with TITANIA_TEST_HOOKS=0" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
out=$(run "$EMPTY" TITANIA_TEST_HOOKS=1 -- anticheat.exe hooks 1)
ck "the test hooks resolve with TITANIA_TEST_HOOKS=1" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
# 2. on, runtime from PROTON_EAC_RUNTIME: the bridge, its Linux half beside it, the game's Linux library through it
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_EAC_RUNTIME="$RT/" -- anticheat.exe load "$DLL" bridge)
ck "bridge from PROTON_EAC_RUNTIME" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "is served by the Proton EasyAntiCheat Runtime" "$T/err"'
# 3. on, runtime found in the Steam libraries (second library, through libraryfolders.vdf and the app manifest)
out=$(run "$H" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$DLL" bridge)
ck "bridge from the Steam library" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "library2/steamapps/common/Proton EasyAntiCheat Runtime" "$T/err"'
# 4. the developer did not opt in (no Linux library next to the DLL): the game's own DLL, as on Windows
out=$(run "$H" TITANIA_ANTICHEAT=1 PROTON_EAC_RUNTIME="$RT" -- anticheat.exe load "$NDLL" native)
ck "no Linux library next to the game's DLL: no bridge" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && ! grep -q "is served by" "$T/err"'
# 5. opted in but no runtime anywhere: the game's own DLL and a hint
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$DLL" native)
ck "no runtime: no bridge, a hint" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "Proton EasyAntiCheat Runtime not found" "$T/err"'
# 6. runtimes that are not accepted
mkdir -p "$T/not-a-runtime/v2/$LIB"; echo "not a PE file" >"$T/not-a-runtime/v2/$LIB/easyanticheat_$X.dll"
for bad in "$T/not-a-runtime" "$T/nowhere" "relative/path" "$G"; do
    out=$(run "$H" TITANIA_ANTICHEAT=1 PROTON_EAC_RUNTIME="$bad" -- anticheat.exe load "$DLL" native)
    ck "PROTON_EAC_RUNTIME=$bad is not a runtime (and the Steam copy is not taken instead)" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "is not a Proton EasyAntiCheat Runtime" "$T/err"'
done
H2=$T/home-partial; steam "$H2" 1026 "Proton EasyAntiCheat Runtime"; runtime "$H2/library2/steamapps/common/Proton EasyAntiCheat Runtime"
out=$(run "$H2" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$DLL" native)
ck "a runtime Steam has not fully installed (StateFlags without 4)" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
H3=$T/home-escape; steam "$H3" 4 "../../../outside"; runtime "$H3/outside"
out=$(run "$H3" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$DLL" native)
ck "an installdir that is a path out of steamapps/common" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
H4=$T/home-nofiles; steam "$H4" 4 "Proton EasyAntiCheat Runtime"; mkdir -p "$H4/library2/steamapps/common/Proton EasyAntiCheat Runtime/v2"
out=$(run "$H4" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$DLL" native)
ck "a manifest whose directory holds no bridge" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "has no Proton EasyAntiCheat Runtime" "$T/err"'
H5=$T/home-garbage; steam "$H5" 4 "Proton EasyAntiCheat Runtime"; printf '"AppState" { "appid" "1826330" "StateFlags" "4" "installdir" "unterminated' >"$H5/library2/steamapps/appmanifest_1826330.acf"
head -c 3000 /dev/urandom >"$H5/.local/share/Steam/steamapps/libraryfolders.vdf"
out=$(run "$H5" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$DLL" native)
ck "damaged Steam files" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
# review 88 L5: the pre-2021 libraryfolders.vdf layout ("1" "/path" at depth 1) lists libraries too
H6=$T/home-oldvdf; steam "$H6" 4 "Proton EasyAntiCheat Runtime"; runtime "$H6/library2/steamapps/common/Proton EasyAntiCheat Runtime"
printf '"LibraryFolders"\n{\n\t"TimeNextStatsReport"\t\t"1"\n\t"ContentStatsID"\t\t"2"\n\t"1"\t\t"%s"\n}\n' "$H6/library2" >"$H6/.local/share/Steam/steamapps/libraryfolders.vdf"
out=$(run "$H6" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$DLL" bridge)
ck "old libraryfolders.vdf layout" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "library2/steamapps/common/Proton EasyAntiCheat Runtime" "$T/err"'
# L5: FIFOs where Steam's files or a program are expected never block (were: open() without O_NONBLOCK)
H7=$T/home-fifo; mkdir -p "$H7/.local/share/Steam/steamapps"; mkfifo "$H7/.local/share/Steam/steamapps/libraryfolders.vdf" "$H7/.local/share/Steam/steamapps/appmanifest_1826330.acf"
out=$(timeout 30 sh -c "cd '$B/tests' && HOME='$H7' TITANIA_ANTICHEAT=1 '$R' anticheat.exe load '$DLL' native" 2>"$T/err"; echo "rc=$?")
ck "FIFOs named like Steam's files do not block" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && ! printf "%s" "$out" | grep -q "rc=124"'
mkfifo "$T/fifo.exe"
out=$(timeout 30 sh -c "cd '$B/tests' && HOME='$EMPTY' TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME='$BR0' '$R' '$T/fifo.exe'" 2>"$T/err"; echo "rc=$?")
ck "a FIFO as the program does not block: cannot read it" 'printf "%s" "$out" | grep -q "rc=2" && grep -q "cannot read" "$T/err"'
# L5: a launcher whose resource section is cut off: not a launcher, no crash (the version resource is read, not mapped)
head -c 3000 "$FIX/anticheat_belauncher.exe" >"$T/cut_launcher.exe"
out=$(timeout 30 sh -c "cd '$B/tests' && HOME='$EMPTY' TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME='$BR0' '$R' '$T/cut_launcher.exe'" 2>"$T/err"; echo "rc=$?")
ck "a truncated launcher image: no signal, no hang" 'printf "%s" "$out" | grep -qE "rc=[0-9]+" && ! printf "%s" "$out" | grep -qE "rc=(124|13[0-9])"'
# 7. TITANIA_DLLOVERRIDES=...=n keeps the game's own DLL
out=$(run "$H" TITANIA_ANTICHEAT=1 TITANIA_DLLOVERRIDES="easyanticheat_$X=n" -- anticheat.exe load "$DLL" native)
ck "a native override wins" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
# 8. the legacy launcher (by its version resource) runs the game's own DLL; the game it starts gets the bridge.
#    Another launcher's name changes nothing; PROTON_EAC_LAUNCHER_PROCESS in the environment marks a launcher too
cp "$FIX/anticheat_launcher.exe" "$FIX/anticheat_other.exe" "$T/game/"; cp "$B/tests/anticheat.exe" "$T/game/game.exe"
out=$(run "$H" TITANIA_ANTICHEAT=1 -- "$T/game/anticheat_launcher.exe" load "$DLL" native launch "game.exe load $DLL bridge")
ck "EasyAntiCheat Launcher: own DLL in the launcher, bridge in the game" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
out=$(run "$H" TITANIA_ANTICHEAT=1 -- "$T/game/anticheat_other.exe" load "$DLL" bridge)
ck "another product name is not the launcher" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
out=$(run "$H" TITANIA_ANTICHEAT=1 PROTON_EAC_LAUNCHER_PROCESS=1 -- anticheat.exe load "$DLL" native)
ck "PROTON_EAC_LAUNCHER_PROCESS in the environment" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
# 9. the EOS bootstrapper, by file name and by version resource: its own directory, the two variables in its Linux
#    environment, Linux system calls from its code, the game started by fork+execve sees the variables. Off: none of it
cp "$B/tests/anticheat.exe" "$T/game/start_protected_game.exe"; cp "$FIX/anticheat_eos.exe" "$T/game/eos_by_resource.exe"
for boot in start_protected_game.exe eos_by_resource.exe; do
    out=$(run "$H" TITANIA_ANTICHEAT=1 -- anticheat.exe eos-parent "\"$(w "$T/game/$boot")\" eos-boot 1 1" -)
    ck "EOS bootstrapper $boot" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
done
out=$(run "$H" TITANIA_ANTICHEAT=1 -- anticheat.exe eos-parent "\"$(w "$T/game/start_protected_game.exe")\" eos-boot 1 0" "$(w "$T/elsewhere")")
ck "EOS bootstrapper: a directory the caller names stays (review 88 L3)" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
# an ordinary program's "syscall" is a Windows system call (src/syscall.cpp): the ordinary-program runs below make
# Linux ones as test tooling, with Syscall User Dispatch off (the bootstrapper itself has it off by itself)
out=$(run "$H" TITANIA_EAC=0 TITANIA_SYSCALL_DISPATCH=0 -- anticheat.exe eos-parent "\"$(w "$T/game/start_protected_game.exe")\" eos-boot 0 0" -)
ck "EOS bootstrapper with TITANIA_EAC=0: an ordinary program" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
out=$(run "$H" TITANIA_ANTICHEAT=1 TITANIA_SYSCALL_DISPATCH=0 -- anticheat.exe eos-parent "\"$(w "$T/game/anticheat_other.exe")\" eos-boot 0 0" -)
ck "another program is not the bootstrapper" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
# on by default: the bootstrapper by its version resource with no variable set; only BattlEye on: an ordinary program
out=$(run "$H" -- anticheat.exe eos-parent "\"$(w "$T/game/eos_by_resource.exe")\" eos-boot 1 1" -)
ck "EOS bootstrapper with no variable set" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
out=$(run "$H" TITANIA_EAC=0 TITANIA_BATTLEYE=1 TITANIA_SYSCALL_DISPATCH=0 -- anticheat.exe eos-parent "\"$(w "$T/game/eos_by_resource.exe")\" eos-boot 0 0" -)
ck "EOS bootstrapper with only BattlEye on: an ordinary program" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
# a bootstrapper by version resource without the "EasyAntiCheat" directory beside it (all its real ones have it) is
# not looked at: an ordinary program pays one stat(), not a read of its resources
mkdir -p "$T/game-nodir"; cp "$FIX/anticheat_eos.exe" "$T/game-nodir/eos_by_resource.exe"
out=$(run "$H" TITANIA_SYSCALL_DISPATCH=0 -- anticheat.exe eos-parent "\"$(w "$T/game-nodir/eos_by_resource.exe")\" eos-boot 0 0" -)
ck "a bootstrapper image without the EasyAntiCheat directory: an ordinary program" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
# the same with BattlEye on as well (games ship both runtimes): the directory is still needed (review 126 L1), and
# the bootstrapper beside it is still one
out=$(run "$H" TITANIA_BATTLEYE=1 TITANIA_SYSCALL_DISPATCH=0 -- anticheat.exe eos-parent "\"$(w "$T/game-nodir/eos_by_resource.exe")\" eos-boot 0 0" -)
ck "with BattlEye on too: a bootstrapper image without the EasyAntiCheat directory is an ordinary program" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
out=$(run "$H" TITANIA_BATTLEYE=1 -- anticheat.exe eos-parent "\"$(w "$T/game/eos_by_resource.exe")\" eos-boot 1 1" -)
ck "with BattlEye on too: the EOS bootstrapper" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
# regression: >64 KiB Linux environment (e.g. large TITANIA_TEST_ONLY) must not truncate /proc/self/environ (TITANIA_SPAWN_FD)
out=$(TT_BIG_ENV=$(printf '%080000d' 0) run "$H" TITANIA_ANTICHEAT=1 -- anticheat.exe eos-parent "\"$(w "$T/game/start_protected_game.exe")\" eos-boot 1 1" -)
ck "EOS bootstrapper with >64 KiB Linux environment" '[ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
# 10. BattlEye: the runtime's beclient bridge (laid out like Steam app 1161040: v1/lib64/wine/beclient_x64.dll and
#     .so, the Linux client at the top) is preferred whenever the runtime is there (Proton's beclient=b,n); its Linux
#     half finds the client through PROTON_BATTLEYE_RUNTIME, which Titania sets when it found the runtime in Steam
BEL=$(printf %s "$BE" | tr A-Z a-z)
beruntime() { mkdir -p "$1/v1/$BELIB/wine"; cp "$FIX/bridge.dll" "$1/v1/$BELIB/wine/$BEL.dll"; cp "$FIX/be_bridge.so" "$1/v1/$BELIB/wine/$BEL.so"; cp "$FIX/client.so" "$1/$BE.so"; }
BR=$T/be-runtime; beruntime "$BR"
HB=$T/home-be; mkdir -p "$HB/.local/share/Steam/steamapps/common"
printf '"AppState"\n{\n\t"appid"\t\t"1161040"\n\t"StateFlags"\t\t"4"\n\t"installdir"\t\t"Proton BattlEye Runtime"\n}\n' >"$HB/.local/share/Steam/steamapps/appmanifest_1161040.acf"
beruntime "$HB/.local/share/Steam/steamapps/common/Proton BattlEye Runtime"
for v in TITANIA_BATTLEYE=0 "TITANIA_ANTICHEAT=1 TITANIA_BATTLEYE=0" TITANIA_ANTICHEAT=0 "TITANIA_ANTICHEAT=0 TITANIA_EAC=1"; do
    out=$(run "$HB" $v PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe load "$BEDLL" native)
    ck "BattlEye: off with \"$v\"" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && ! grep -qi "battleye\|anti.\?cheat" "$T/err"'
done
for v in "" TITANIA_EAC=0 TITANIA_BATTLEYE=yes TITANIA_BATTLEYE=1; do
    out=$(run "$EMPTY" $v PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe load "$BEDLL" bridge)
    ck "BattlEye: on with \"$v\" (the default)" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "is served by the Proton BattlEye Runtime" "$T/err"'
done
# a BattlEye title without the runtime: the game's own DLL, as before, and one line naming the runtime
out=$(run "$EMPTY" -- anticheat.exe load "$BEDLL" native)
ck "BattlEye: on by default, no runtime: the game's DLL and one hint" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && ! grep -q "is served by" "$T/err" && [ "$(grep -c "Proton BattlEye Runtime not found.*1161040" "$T/err")" -eq 1 ]'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe load "$BEDLL" bridge)
ck "BattlEye: the bridge of PROTON_BATTLEYE_RUNTIME" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "is served by the Proton BattlEye Runtime" "$T/err"'
out=$(run "$HB" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$BEDLL" bridge)
ck "BattlEye: the runtime in the Steam library (no manifest list: the default library)" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && grep -q "steamapps/common/Proton BattlEye Runtime" "$T/err"'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$BEDLL" native)
ck "BattlEye: no runtime, the game's DLL" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && ! grep -q "is served by" "$T/err"'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" TITANIA_DLLOVERRIDES="beclient*=n" -- anticheat.exe load "$BEDLL" native)
ck "BattlEye: a native override wins" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe load "$(w "$T/elsewhere/$BE.dll")" none)
ck "BattlEye: a DLL the game does not have stays not found" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
# 11. a game's "BattlEye Launcher" (by version resource): the builtin belauncher runs in its place, reads
#     BattlEye/BELauncher.ini, starts the game with the launcher's arguments and BEArg, writes the status bytes 3 and 9;
#     the original launcher never runs. Without the switch or without a runtime the game's launcher runs as it is
mkdir -p "$T/game/BattlEye"; cp "$FIX/anticheat_belauncher.exe" "$T/game/be_launcher.exe"; cp "$B/tests/anticheat.exe" "$T/game/be_game.exe"
printf '32BitExe=be_game.exe\r\n64BitExe=be_game.exe\r\nBEArg=-be 7\r\n' >"$T/game/BattlEye/BELauncher.ini"
LCMD="\"$(w "$T/game/be_launcher.exe")\" be-game one \"two words\""
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe launch-rc 33 "$LCMD")
ck "BattlEye launcher: builtin belauncher starts the game" 'printf "%s" "$out" | grep -q "BE GAME via belauncher" && ! printf "%s" "$out" | grep -q "BE GAME direct" && [ "$(printf "%s" "$out" | tr -d "\n" | tr "\003\011" "ST" | grep -c "S.*T.*BE GAME")" -eq 1 ] && [ "$(printf "%s" "$out" | grep -c "ANTICHEAT OK")" -eq 1 ]'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- "$T/game/be_launcher.exe" be-game one "two words")
ck "BattlEye launcher as the program Titania is started with (Steam's launch option)" 'printf "%s" "$out" | grep -q "BE GAME via belauncher" && ! printf "%s" "$out" | grep -q "BE GAME direct"'
# review 88 L6: the launcher's exit code is the game's; Titania's options survive the redirect; a game that restarts
# through its launcher (the variable inherited) gets belauncher again, not the real launcher
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe launch-rc 33 "$LCMD")
ck "belauncher ends with the game's exit code" 'printf "%s" "$out" | grep -q "BE GAME via belauncher" && printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- "$T/game/be_launcher.exe" be-game one "two words"; echo "rc=$?")
ck "top-level launcher: the exit code is the game's" 'printf "%s" "$out" | grep -q "rc=33"'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- --debug "$T/game/be_launcher.exe" be-game one "two words")
ck "top-level launcher: --debug survives the redirect" 'printf "%s" "$out" | grep -q "BE GAME via belauncher" && grep -q "CreateProcess: pid .*be_game.exe" "$T/err"'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" TT_BE_RELAUNCH=1 -- anticheat.exe launch-rc 33 "$LCMD")
ck "a game restarting through its launcher gets belauncher again" '[ "$(printf "%s" "$out" | grep -c "BE GAME via belauncher")" -eq 2 ] && ! printf "%s" "$out" | grep -q "FAIL"'
# on by default: a fresh prefix gets belauncher.exe only now
command rm -rf "$T/prefix-be"
out=$(run "$EMPTY" TITANIA_PREFIX="$T/prefix-be" PROTON_BATTLEYE_RUNTIME="$BR" -- "$T/game/be_launcher.exe" be-game one "two words")
ck "BattlEye launcher: belauncher by default (no variable set), its stub installed then" 'printf "%s" "$out" | grep -q "BE GAME via belauncher" && ! printf "%s" "$out" | grep -q "BE GAME direct" && [ -f "$T/prefix-be/drive_c/windows/system32/belauncher.exe" ]'
out=$(run "$EMPTY" TITANIA_PREFIX="$T/prefix-be" PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe launch-rc 33 "$LCMD")
ck "BattlEye launcher started by a program: belauncher by default" 'printf "%s" "$out" | grep -q "BE GAME via belauncher" && printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
out=$(run "$EMPTY" TITANIA_BATTLEYE=0 PROTON_BATTLEYE_RUNTIME="$BR" -- "$T/game/be_launcher.exe" be-game one "two words")
ck "... and untouched with TITANIA_BATTLEYE=0 (Easy Anti-Cheat on by default)" 'printf "%s" "$out" | grep -q "BE GAME direct be_launcher.exe"'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=0 PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe launch "$LCMD")
ck "BattlEye launcher: untouched with TITANIA_ANTICHEAT=0" 'printf "%s" "$out" | grep -q "BE GAME direct be_launcher.exe" && printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
out=$(run "$EMPTY" -- anticheat.exe launch "$LCMD")
ck "BattlEye launcher: untouched without a runtime" 'printf "%s" "$out" | grep -q "BE GAME direct be_launcher.exe"'
# the same launcher where nothing says BattlEye (no BattlEye directory, an ordinary name): an ordinary program
command cp -f "$T/game/be_launcher.exe" "$T/elsewhere/launcher.exe"
out=$(run "$EMPTY" PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe launch "\"$(w "$T/elsewhere/launcher.exe")\" be-game")
ck "a program outside a BattlEye layout: not a BattlEye launcher" 'printf "%s" "$out" | grep -q "BE GAME direct launcher.exe"'
# review 203 L1: a lower-case "battleye" directory is BattlEye's too (Windows ignores case)
mkdir -p "$T/lc/battleye"; command cp -f "$T/game/be_launcher.exe" "$T/lc/be_launcher.exe"; command cp -f "$T/game/be_game.exe" "$T/lc/be_game.exe"
command cp -f "$T/game/BattlEye/BELauncher.ini" "$T/lc/battleye/BELauncher.ini"
out=$(run "$EMPTY" PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe launch-rc 33 "\"$(w "$T/lc/be_launcher.exe")\" be-game one \"two words\"")
ck "a launcher beside a lower-case battleye directory: belauncher" 'printf "%s" "$out" | grep -q "BE GAME via belauncher" && ! printf "%s" "$out" | grep -q "BE GAME direct"'
# review 203 M1: a prefix that cannot take belauncher.exe: the game's launcher runs as before, said in the log
out=$(run "$EMPTY" TITANIA_PREFIX="$T/prefix-ro" -- anticheat.exe maps 1)
chmod a-w "$T/prefix-ro/drive_c/windows/system32" "$T/prefix-ro/drive_c/windows/SysWOW64"
out=$(run "$EMPTY" TITANIA_PREFIX="$T/prefix-ro" PROTON_BATTLEYE_RUNTIME="$BR" -- "$T/game/be_launcher.exe" be-game one)
chmod u+w "$T/prefix-ro/drive_c/windows/system32" "$T/prefix-ro/drive_c/windows/SysWOW64"
ck "a prefix that cannot take belauncher.exe: the game's launcher runs" 'printf "%s" "$out" | grep -q "BE GAME direct be_launcher.exe" && grep -q "cannot install belauncher.exe" "$T/err"'
printf 'BEArg=-be 7\r\n' >"$T/game/BattlEye/BELauncher.ini"
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe launch "$LCMD")
ck "belauncher: an ini that names no game: status 4, nothing started" '! printf "%s" "$out" | grep -q "BE GAME" && printf "%s" "$out" | tr "\004" "F" | grep -q "F" && grep -q "names no game executable" "$T/err"'
printf '64BitExe=missing.exe\r\n32BitExe=missing.exe\r\n' >"$T/game/BattlEye/BELauncher.ini"
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe launch "$LCMD"); 
ck "belauncher: a game that is not there: the launch fails, the error is the exit code" '! printf "%s" "$out" | grep -q "BE GAME" && grep -q "cannot start" "$T/err"'
command mv -f "$T/game/BattlEye/BELauncher.ini" "$T/game/BattlEye/BELauncher.ini.away"
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 PROTON_BATTLEYE_RUNTIME="$BR" -- anticheat.exe launch "$LCMD")
ck "belauncher: no BELauncher.ini: status 4" '! printf "%s" "$out" | grep -q "BE GAME" && grep -q "BELauncher.ini not found" "$T/err"'

# 12. EOS Easy Anti-Cheat's Linux module finds the process's executable in /proc/self/maps: the image's header pages
#     come from its file (as under Windows and Wine), content unchanged (bug: anonymous, "Failed to get the process' path")
out=$(run "$EMPTY" -- anticheat.exe maps 1)
ck "the image file is named at the image base in /proc/self/maps" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
# review 102 F3: from a noexec mount the header stays the laid-out copy, so VirtualProtect(PAGE_EXECUTE_*) over the
# whole image still works (a file mapping there could not become executable). Needs an unprivileged mount namespace.
NX=$T/noexec; mkdir -p "$NX"
if unshare -rm sh -c "mount -t tmpfs -o noexec tt '$NX'" 2>/dev/null; then
    out=$(cd "$B/tests" && HOME="$EMPTY" unshare -rm sh -c "mount -t tmpfs -o noexec tt '$NX' && cp anticheat.exe '$NX/' && '$R' '$NX/anticheat.exe' maps 0" 2>"$T/err")
    ck "an image on a noexec mount: laid-out header, the whole image can become executable" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
else echo "  (skipped: no unprivileged mount namespace for the noexec case)"; fi
# 13. a game the EOS bootstrapper starts (EAC_LAUNCHERDIR in its environment) records its Windows pid in
#     /tmp/eac_wine_pid_<pid %X> (Proton's ntdll) and removes it at exit; only with the switch on (bug: no record, the
#     bootstrapper could not map the game's Linux pid to a Windows one)
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere -- anticheat.exe eacpid 1); f=$(printf "%s" "$out" | sed -n 's/^EACPID //p')
ck "EOS game: the pid record exists while it runs and is gone after the exit" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && [ -n "$f" ] && [ ! -e "$f" ]'
for what in fifo link; do   # review 102 F4: a FIFO or a hard link under the record's name
    # (the planting is done with Linux system calls from the test program: Syscall User Dispatch off)
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere TITANIA_SYSCALL_DISPATCH=0 -- anticheat.exe eacpid-plant $what)
    ck "EOS game: a $what under the record's name is replaced, nothing hangs, nothing else is written" '! printf "%s" "$out" | grep -q FAIL && [ "$(printf "%s" "$out" | grep -c "^ANTICHEAT OK")" -eq 2 ]'
done
out=$(run "$EMPTY" EAC_LAUNCHERDIR=/nowhere -- anticheat.exe eacpid 1); f=$(printf "%s" "$out" | sed -n 's/^EACPID //p')
ck "EOS game: the pid record with no variable set" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && [ -n "$f" ] && [ ! -e "$f" ]'
out=$(run "$EMPTY" TITANIA_EAC=0 EAC_LAUNCHERDIR=/nowhere -- anticheat.exe eacpid 0)
ck "EOS game: no pid record with TITANIA_EAC=0" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 -- anticheat.exe eacpid 0)
ck "no pid record for a program the bootstrapper did not start" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
# 13b. ... and its original thread names the process after the program once the image is mapped, as Wine's main thread
#     does (prctl PR_SET_NAME): a 32-bit bootstrapper's module traces that thread and waits for the call (bug: never
#     made, the module killed the game after a second, "Unexpected error. (#1)"); only for such a game
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere -- anticheat.exe comm | tr -d '\r')
ck "EOS game: the process is named after its program" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
#     The module counts the traced thread's prctl calls and sets up at the third: Wine's preloader names the process,
#     PR_SET_PTRACER, the program's name. Titania's Syscall User Dispatch probe on that thread (on, off) made the
#     module read the game's maps before the image was there (bug: BattleBit looped on /tmp/eac_wine_pid_*)
out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere python3 -I ../../tests/prctl_trace.py "$R" anticheat.exe comm 2>"$T/err" | tr -d '\r')
ck "EOS game: the traced thread's prctl calls are Wine's (name, ptracer, the program's name, +x64 SUD)" '([ "$X" = x64 ] && printf "%s" "$out" | grep -qE "^PRCTLS 15 1499557217 15( 59)?$" || printf "%s" "$out" | grep -q "^PRCTLS 15 1499557217 15$") && printf "%s" "$out" | grep -q "^COMM anticheat.exe$"'
#     The first name is the loader's, as Wine's preloader sets it (bug: the runtime's own, "wine64-preloade"), and
#     SuspendThread's libc scan (dlsym, dl_iterate_phdr) is done before it (bug: after it, in the traced window)
LDR=wine64; PRE=wine64-preloader; [ "$WARCH" = x86_64 ] || { LDR=wine; PRE=wine-preloader; }
out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere TITANIA_DEBUG=1 TITANIA_LOG="$T/prctl.log" python3 -I ../../tests/prctl_trace.py "$R" anticheat.exe comm 2>"$T/err" | tr -d '\r')
ck "EOS game: the first name is $LDR, the third the program's, SuspendThread's setup before them" '([ "$X" = x64 ] && printf "%s" "$out" | grep -qE "^PRCTLS 15 1499557217 15( 59)?$" || printf "%s" "$out" | grep -q "^PRCTLS 15 1499557217 15$") && printf "%s" "$out" | grep -q "^NAMES $LDR anticheat.exe$" && printf "%s" "$out" | grep -q "^LOG@NAME1 1$"'
#     Through the static -nostdlib preloader: PRCTL #1 happens BEFORE ld-linux maps libc.so.6 (matching Wine/Proton
#     preloader.c:1385 so 64-bit EOS EAC v1.9.0 sees wine64-preloader + wine64 + ld-linux and zero libc.so.6), cmdline
#     is shifted to <dir>/<ldr>, and titania does not emit a duplicate 4th prctl.
out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere python3 -I ../../tests/prctl_trace.py "$(dirname "$R")/$PRE" "$(dirname "$R")/$LDR" anticheat.exe comm 2>"$T/err" | tr -d '\r')
ck "EOS game via static $PRE $LDR: 3 prctls (+x64 SUD), no libc.so at PRCTL #1, $LDR mapped, cmdline shifted" '([ "$X" = x64 ] && printf "%s" "$out" | grep -qE "^PRCTLS 15 1499557217 15( 59)?$" || printf "%s" "$out" | grep -q "^PRCTLS 15 1499557217 15$") && printf "%s" "$out" | grep -q "^NAMES $LDR anticheat.exe$" && printf "%s" "$out" | grep -q "^EXECS 0$" && printf "%s" "$out" | grep -q "^MAPS@NAME1 libc=0 ldr=1 pre=1$" && printf "%s" "$out" | grep -q "^CMDLINE@NAME1 $(dirname "$R")/$LDR$" && printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && ([ "$X" != x64 ] || (printf "%s" "$out" | grep -q "^MAPS@PTRACER ntso=1 ntso_x=1 pe=0$" && printf "%s" "$out" | grep -q "^PTRACER_ORDER pid_ok=1 pipe_after=1 pipe_flags=0x4000000 pipe_mask=0x0 alt_after=1$" && printf "%s" "$out" | grep -q "^PRE_NTSO_REG_GEN_MMAP 0$" && printf "%s" "$out" | grep -q "^PRE_P2_KUSER_RESERVE 1$" && printf "%s" "$out" | grep -q "^KUSER_MMAP after_alt=1 before_p3=1 shared_fixed=1 pidfile=1$" && printf "%s" "$out" | grep -q "^PRE_P3_LIBC_MPROTECT 0$" && printf "%s" "$out" | grep -qE "^NTDLL_MPROT 1,5,3,1(,1)* order_ok=1$" && printf "%s" "$out" | grep -q "^POST_P3_SIGS 2,8,6,3,10,5,11,4,7,31 ok=1$" && printf "%s" "$out" | grep -q "^PRE_SIGSYS_OACT 0$" && printf "%s" "$out" | grep -q "^SIGSYS_OACT 1$" && printf "%s" "$out" | grep -q "^SUD4 gs_off=0x340 libc_base_ok=1 libc_full_ok=1 libc_exact_ok=1$" && printf "%s" "$out" | grep -q "^POST_P4_UNBLOCK how=1 mask=0x10012a07$" && printf "%s" "$out" | grep -q "^DISP_PAGE munmap=0 mmap_fixed=1$"))'
# ELF contract for <arch>-unix/ntdll.so: PT_LOAD PF_X, __wine_main + __wine_unix_call_dispatcher + __wine_unix_call_funcs + __tt_ntdll_* exports, DT_NEEDED libc.so.6 (no libstdc++), SYMBOLIC, lazy PLT/GOT (no BIND_NOW), zero TEXTREL
out=$(LC_ALL=C readelf -lWd --dyn-syms "$(dirname "$R")/$WARCH-unix/ntdll.so" 2>&1)
ck "$WARCH-unix/ntdll.so has PT_LOAD PF_X, __wine_main/__wine_unix_call_dispatcher/__wine_unix_call_funcs/__tt_ntdll_{mmap,mprotect,sigprocmask,prctl,sigaction} exports, SYMBOLIC, lazy PLT/GOT (no BIND_NOW), libc.so.6 DT_NEEDED, zero libstdc++/TEXTREL" 'printf "%s\n" "$out" | grep -qE "^[[:space:]]*LOAD[[:space:]].*R E" && printf "%s\n" "$out" | grep -qE "[[:space:]]GLOBAL[[:space:]].*[[:space:]]__wine_main$" && printf "%s\n" "$out" | grep -qE "[[:space:]]GLOBAL[[:space:]].*[[:space:]]__wine_unix_call_dispatcher$" && printf "%s\n" "$out" | grep -qE "[[:space:]]GLOBAL[[:space:]].*[[:space:]]__wine_unix_call_funcs$" && printf "%s\n" "$out" | grep -qE "[[:space:]]GLOBAL[[:space:]].*[[:space:]]__tt_ntdll_mmap$" && printf "%s\n" "$out" | grep -qE "[[:space:]]GLOBAL[[:space:]].*[[:space:]]__tt_ntdll_mprotect$" && printf "%s\n" "$out" | grep -qE "[[:space:]]GLOBAL[[:space:]].*[[:space:]]__tt_ntdll_sigprocmask$" && printf "%s\n" "$out" | grep -qE "[[:space:]]GLOBAL[[:space:]].*[[:space:]]__tt_ntdll_prctl$" && printf "%s\n" "$out" | grep -qE "[[:space:]]GLOBAL[[:space:]].*[[:space:]]__tt_ntdll_sigaction$" && printf "%s\n" "$out" | grep -qE "\(SYMBOLIC\)|SYMBOLIC" && printf "%s\n" "$out" | grep -qE "\(PLTGOT\)" && printf "%s\n" "$out" | grep -qE "\(JMPREL\)" && ! printf "%s\n" "$out" | grep -q "BIND_NOW" && printf "%s\n" "$out" | grep -qE "\(NEEDED\).*\[libc\.so\.6\]" && ! printf "%s\n" "$out" | grep -q "libstdc++" && ! printf "%s\n" "$out" | grep -q "TEXTREL"'
if [ "$X" = x64 ]; then
    rm -f "$T/dlhook.log"
    out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere TT_TRACE_LD_PRELOAD="$FIX/dlopen_hook.so" TT_DLHOOK_LOG="$T/dlhook.log" python3 -I ../../tests/prctl_trace.py "$(dirname "$R")/$PRE" "$(dirname "$R")/$LDR" anticheat.exe comm 2>"$T/err" | tr -d '\r')
    ck "EOS game via static $PRE $LDR + LD_PRELOAD: no libc.so at PRCTL #1, ntdll.so preloaded before PRCTL #2, and kernel32/kernelbase hooks fire after PRCTL #3" 'printf "%s" "$out" | grep -qE "^PRCTLS 15 1499557217 15( 59)?$" && printf "%s" "$out" | grep -q "^MAPS@NAME1 libc=0 ldr=1 pre=1$" && printf "%s" "$out" | grep -q "^MAPS@PTRACER ntso=1 ntso_x=1 pe=0$" && printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && [ "$(head -n 1 "$T/dlhook.log")" = "DLHOOK x86_64-unix/ntdll.so orig=1 teb=0 ldr=0 maps=0 pro=0 ntso=0" ] && [ "$(grep -c "ntdll\.so" "$T/dlhook.log")" -eq 1 ] && grep -q "^DLHOOK kernel32.so orig=1 teb=1 ldr=1 maps=1 pro=1 ntso=1$" "$T/dlhook.log"'
fi
out=$(run "$EMPTY" EAC_LAUNCHERDIR=/nowhere -- anticheat.exe comm | tr -d '\r')
ck "EOS game, no variable set: named after its program" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$"'
out=$(run "$EMPTY" TITANIA_EAC=0 EAC_LAUNCHERDIR=/nowhere -- anticheat.exe comm | tr -d '\r')
ck "EOS game with TITANIA_EAC=0: named after its program without EOS EAC sequence" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$"'
out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 -- anticheat.exe comm | tr -d '\r')
ck "ordinary program: named after its program (ananicy-cpp identity)" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$"'
LC_ALL=C sed 's/KERNEL32\.dll/NOSUCH32.dll/g' "$B/tests/anticheat.exe" >"$T/noload.exe"   # an import that is nowhere
out=$(cd "$B/tests" && timeout 30 env HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere "$R" "$T/noload.exe" comm 2>"$T/err"; echo "rc=$?")
ck "EOS game whose image does not load: it ends (STATUS_DLL_NOT_FOUND), nothing waits for the name" 'printf "%s" "$out" | grep -q "^rc=53$"'
# 13c. A game the EOS bootstrapper starts must get through its start quickly: the bootstrapper's module gives up after
#     about a second, and every system call of the thread it traces stops twice. A scan of the builtin tables (each lookup of a name a
#     DLL's own table lacks, at the start already) asked whether GameInput's redistributable was installed, a walk of
#     "C:\Program Files\Microsoft GameInput\x64\GameInputRedist.dll" each time (bug: 664 opens of "Program Files" at
#     every program start without GameInput). Not one now, also for 20 names no builtin has.
mkdir -p "$TITANIA_PREFIX/drive_c/Program Files"
out=$(cd "$B/tests" && HOME="$EMPTY" python3 -I ../../tests/dir_opens.py "$TITANIA_PREFIX/drive_c/Program Files" "$R" anticheat.exe lookups 20 2>&1 | tr -d '\r')
ck "builtin lookups do not walk the file system for GameInput" 'printf "%s" "$out" | grep -q "^OPENS 0$" && printf "%s" "$out" | grep -q "^ANTICHEAT OK"'

# 13d. EOS game on x86-64: after the naming prctl, the traced original thread borrows the main thread's TEB in %gs and
#      makes Wine's failed dlopens of x86_64-unix/{kernel32,kernelbase}.so so EOS EAC's dlopen hook sees TEB->PEB->Ldr,
#      file-backed readable/executable system32 base DLLs in /proc/self/maps, and a hookable GetProcAddress prologue.
#      Ordinary processes and TITANIA_EAC=0 pay none of it.
if [ $X = x64 ]; then
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere -- anticheat.exe eos-exit-main | tr -d '\r')
    ck "EOS game: main thread ExitThread keeps TEB+0x340 SUD selector pinned for TID==PID" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK$"'
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere -- anticheat.exe eos-maps 1 ntdll-so 1)
    ck "EOS game: ntdll/kernelbase/kernel32 headers, export dirs, GetProcAddress and ntdll.so are mapped in /proc/self/maps" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
    # a differing x86_64-windows/kernel32.dll (another runtime's, stale) is never mapped over the module (review 257e H1)
    RT_DIR=$(dirname "$R")
    if [ -d "$RT_DIR/x86_64-windows" ]; then
        TB=$T/tamper-rt; mkdir -p "$TB/x86_64-unix" "$TB/x86_64-windows"
        ln -f "$R" "$TB/titania" 2>/dev/null || cp "$R" "$TB/titania"
        ln -f "$RT_DIR/ntdll.so" "$TB/ntdll.so" 2>/dev/null || cp "$RT_DIR/ntdll.so" "$TB/ntdll.so"
        ln -f "$TB/ntdll.so" "$TB/x86_64-unix/ntdll.so"
        cp "$RT_DIR/x86_64-windows/ntdll.dll" "$TB/x86_64-windows/ntdll.dll"
        cp "$RT_DIR/x86_64-windows/kernelbase.dll" "$TB/x86_64-windows/kernelbase.dll"
        cp "$RT_DIR/x86_64-windows/kernel32.dll" "$T/k32-other.dll"
        printf '\220' | dd of="$T/k32-other.dll" bs=1 seek=4096 conv=notrunc 2>/dev/null   # .text (0x1000): inside mapped [0, data_rva)
        ln -s "$T/k32-other.dll" "$TB/x86_64-windows/kernel32.dll"
        out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere "$TB/titania" anticheat.exe eos-maps 2 2>"$T/err" | tr -d '\r')
        ck "EOS game: a differing x86_64-windows kernel32.dll is not mapped, the others are, and it is said once" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && [ "$(grep -c "differs from this runtime" "$T/err")" = 1 ]'
    else
        S32=$TITANIA_PREFIX/drive_c/windows/system32
        mv "$S32/kernel32.dll" "$T/k32-ours.dll"; cp "$T/k32-ours.dll" "$T/k32-other.dll"
        printf '\220' | dd of="$T/k32-other.dll" bs=1 seek=4096 conv=notrunc 2>/dev/null   # .text (0x1000): inside mapped [0, data_rva)
        ln -s "$T/k32-other.dll" "$S32/kernel32.dll"   # a link: kept as "not ours", never rewritten
        out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere -- anticheat.exe eos-maps 2)
        ck "EOS game: a differing system32 kernel32.dll is not mapped, the others are, and it is said once" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && [ "$(grep -c "differs from this runtime" "$T/err")" = 1 ]'
        rm -f "$S32/kernel32.dll"; mv "$T/k32-ours.dll" "$S32/kernel32.dll"
    fi
    out=$(run "$EMPTY" -- anticheat.exe eos-maps 1 ntdll-so 0)
    ck "ordinary process: x64 base DLLs are file-backed and ntdll.so is not preloaded" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
    out=$(run "$EMPTY" TITANIA_EAC=0 EAC_LAUNCHERDIR=/nowhere -- anticheat.exe eos-maps 1 ntdll-so 0)
    ck "EOS game with TITANIA_EAC=0: x64 base DLLs remain file-backed and ntdll.so is not preloaded" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
    rm -f "$T/dlhook.log"
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere LD_PRELOAD="$FIX/dlopen_hook.so" TT_DLHOOK_LOG="$T/dlhook.log" -- anticheat.exe comm | tr -d '\r')
    ck "EOS game: original thread preloads x86_64-unix/ntdll.so first (no unexpected dlopen), then kernel32.so and kernelbase.so with TEB, PEB->Ldr, file-backed maps and hookable GetProcAddress" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && ! grep -q "^EARLY_DLOPEN " "$T/dlhook.log" && [ "$(head -n 1 "$T/dlhook.log")" = "DLHOOK x86_64-unix/ntdll.so orig=1 teb=0 ldr=0 maps=0 pro=0 ntso=0" ] && [ "$(grep -c "ntdll\.so" "$T/dlhook.log")" -eq 1 ] && grep -q "^DLHOOK kernel32.so orig=1 teb=1 ldr=1 maps=1 pro=1 ntso=1$" "$T/dlhook.log" && grep -q "^DLHOOK kernelbase.so orig=1 teb=1 ldr=1 maps=1 pro=1 ntso=1$" "$T/dlhook.log"'
    rm -f "$T/dlhook.log"
    out=$(run "$EMPTY" TITANIA_PREFIX="$T/prefix-fresh-dl" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere LD_PRELOAD="$FIX/dlopen_hook.so" TT_DLHOOK_LOG="$T/dlhook.log" -- anticheat.exe comm | tr -d '\r')
    ck "EOS game on fresh prefix: x86_64-unix/ntdll.so preloaded first (zero unexpected dlopen), kernel32/kernelbase hooks ready, and Fonts still synced" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && ! grep -q "^EARLY_DLOPEN " "$T/dlhook.log" && [ "$(head -n 1 "$T/dlhook.log")" = "DLHOOK x86_64-unix/ntdll.so orig=1 teb=0 ldr=0 maps=0 pro=0 ntso=0" ] && [ "$(grep -c "ntdll\.so" "$T/dlhook.log")" -eq 1 ] && grep -q "^DLHOOK kernel32.so orig=1 teb=1 ldr=1 maps=1 pro=1 ntso=1$" "$T/dlhook.log" && grep -q "^DLHOOK kernelbase.so orig=1 teb=1 ldr=1 maps=1 pro=1 ntso=1$" "$T/dlhook.log" && [ -d "$T/prefix-fresh-dl/drive_c/windows/Fonts" ]'
    # fallback when x86_64-unix/ntdll.so is absent: falls back cleanly to bare ntdll.so
    FB=$T/fb-unix; mkdir -p "$FB"; cp "$R" "$FB/titania"; cp "$(dirname "$R")/ntdll.so" "$FB/"
    rm -f "$T/dlhook.log"
    out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere LD_PRELOAD="$FIX/dlopen_hook.so" TT_DLHOOK_LOG="$T/dlhook.log" "$FB/titania" anticheat.exe ntdll-so 2 2>"$T/err" | tr -d '\r')
    ck "EOS game without x86_64-unix/ntdll.so falls back to bare ntdll.so" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK$" && [ "$(head -n 1 "$T/dlhook.log")" = "DLHOOK ntdll.so orig=1 teb=0 ldr=0 maps=0 pro=0 ntso=0" ] && [ "$(grep -c "ntdll\.so" "$T/dlhook.log")" -eq 1 ] && grep -q "^DLHOOK kernel32.so orig=1 teb=1 ldr=1 maps=1 pro=1 ntso=2$" "$T/dlhook.log"'
    rm -f "$T/v19.log"
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere LD_PRELOAD="$FIX/eac_v19_hook.so" TT_V19_LOG="$T/v19.log" TT_V19_TARGET=kernel32 -- anticheat.exe comm | tr -d '\r')
    ck "EOS game (ROLE=5 EAC v1.9.0): arms on x86_64-unix/ntdll.so before PE mmaps, maps kuser/mprotect/sigprocmask via ntdll.so, zero pre-P3 mprotect/image munmap/reg_gen, non-FF25 dispatchers + unixlib_handle + nt2unix + TEB stack, and hooks kernel32.dll after PRCTL #3" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && grep -q "^V19_ARMED ntdll.so pfx=1 wine_main=1 libc=1 stdcxx=0 pre_pe=0 .* ucall=1$" "$T/v19.log" && ! grep -q "^V19_PE_BEFORE_NTSO " "$T/v19.log" && ! grep -q "^V19_REG_GEN_BEFORE_NTSO " "$T/v19.log" && ! grep -q "^V19_MUNMAP_IMG " "$T/v19.log" && ! grep -q "^V19_PRE_P3_MPROTECT " "$T/v19.log" && grep -q "^V19_KUSER_MMAP .* caller_ntso=1 prot=1 shared_fixed=1 orig=1 p3=0 pidfile=1$" "$T/v19.log" && grep -q "^V19_PRCTL3 orig=1 " "$T/v19.log" && grep -q "^V19_NTDLL_DISPATCHERS ucall_in_ntso=1 ucall_eq_sym=1 scall_in_ntso=1 scall_eq_sym=1 ucall_jmp=1 non_ff25=1 uh_eq_ntso=1 nt2u_stub=1 gs_stk=1$" "$T/v19.log" && [ "$(awk "/^V19_MPROTECT ntdll\\.dll /{ if (\$0 !~ /caller_ntso=1$/) exit 2; sub(/.*prot=/,\"\"); sub(/ .*/,\"\"); printf \"%s,\", \$0 }" "$T/v19.log" | grep -cE "^1,5,3,(1,)+$")" -eq 1 ] && grep -q "^V19_SIGPROCMASK how=1 mask=0x10012a07 caller_ntso=1$" "$T/v19.log" && grep -q "^V19_MMAP kernel32.dll off=0x0 .* caller_ntso=1 libwine=1 prot=3 fixed=1 orig=1 p3=1 pidfile=1 gs=1$" "$T/v19.log" && grep -q "^V19_MMAP kernel32.dll off=0x1000 .* caller_ntso=1 libwine=1 prot=3 fixed=1 orig=1 p3=1 pidfile=1 gs=1$" "$T/v19.log" && grep -q "^V19_HOOKED kernel32 " "$T/v19.log"'
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere -- anticheat.exe nt2unix | tr -d '\r')
    ck "EOS game: ntdll!wine_nt_to_unix_file_name works via NT_DATA_UNIXCALL_OFF and direct unixcall 0xd" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK$"'
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere TITANIA_RELAY=1 -- anticheat.exe nt2unix | tr -d '\r')
    ck "EOS game (TITANIA_RELAY=1): ntdll!wine_nt_to_unix_file_name works with relay thunk and intact .pdata" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK$"'
    rm -f "$T/dlhook.log"
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere TITANIA_TEST_HOOKS=1 -- anticheat.exe eos-altstack-susp | tr -d '\r')
    ck "EOS game (x64): ALTSTACK busy-retry defers SuspendThread until off signal stack" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK$"'
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere TITANIA_TEST_HOOKS=1 TITANIA_SYSCALL_DISPATCH=0 -- anticheat.exe eos-altstack-susp | tr -d '\r')
    ck "EOS game (x64, SUD=0): ALTSTACK busy-retry still defers SuspendThread until off signal stack" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK$"'
    out=$(run "$EMPTY" LD_PRELOAD="$FIX/dlopen_hook.so" TT_DLHOOK_LOG="$T/dlhook.log" -- anticheat.exe comm | tr -d '\r')
    ck "ordinary process: no dlopen on the original thread" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && [ ! -s "$T/dlhook.log" ]'
    rm -f "$T/dlhook.log"
    out=$(run "$EMPTY" TITANIA_EAC=0 EAC_LAUNCHERDIR=/nowhere LD_PRELOAD="$FIX/dlopen_hook.so" TT_DLHOOK_LOG="$T/dlhook.log" -- anticheat.exe comm | tr -d '\r')
    ck "EOS game with TITANIA_EAC=0: no dlopen on the original thread" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && [ ! -s "$T/dlhook.log" ]'
else
    out=$(run "$EMPTY" -- anticheat.exe ntdll-so 0)
    ck "ordinary process (i386): ntdll.so is not preloaded" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
    out=$(run "$H" TITANIA_ANTICHEAT=1 -- anticheat.exe load "$DLL" bridge ntdll-so 1)
    ck "i386 unixlib load maps i386-unix/ntdll.so" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
    FB32=$T/fb32-unix; mkdir -p "$FB32"; cp "$R" "$FB32/titania"; cp "$(dirname "$R")/ntdll.so" "$FB32/"
    out=$(cd "$B/tests" && HOME="$H" TITANIA_ANTICHEAT=1 "$FB32/titania" anticheat.exe load "$DLL" bridge ntdll-so 2 2>"$T/err")
    ck "i386 unixlib load without i386-unix/ntdll.so falls back to bare ntdll.so" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
    rm -f "$T/dlhook.log"
    out=$(run "$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere LD_PRELOAD="$FIX/dlopen_hook.so" TT_DLHOOK_LOG="$T/dlhook.log" -- anticheat.exe comm | tr -d '\r')
    ck "EOS game (i386): no dlopen on the original thread" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && [ ! -s "$T/dlhook.log" ]'
    rm -f "$T/dlhook.log"
    out=$(run "$EMPTY" TITANIA_PREFIX="$T/prefix-fresh-dl" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere LD_PRELOAD="$FIX/dlopen_hook.so" TT_DLHOOK_LOG="$T/dlhook.log" -- anticheat.exe comm | tr -d '\r')
    ck "EOS game on fresh prefix (i386): no dlopen on original thread and Fonts still synced" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && [ ! -s "$T/dlhook.log" ] && [ -d "$T/prefix-fresh-dl/drive_c/windows/Fonts" ]'
fi

# 14. Wine's command line: EOS Easy Anti-Cheat starts its game as "<dir>/wine64-preloader <dir>/wine64 Z:\...\game.exe"
#     (the names from /proc/self/exe, as Wine's preloader is started). Under a "*-preloader" name the "wine64" loader
#     argument is skipped and the DOS path names the program (bug: "cannot read .../wine64", the game never started)
WL=$T/wine/lib/wine/$WARCH-unix; mkdir -p "$WL"; ln "$R" "$WL/wine64-preloader" 2>/dev/null || cp "$R" "$WL/wine64-preloader"; cp "$(dirname "$R")/ntdll.so" "$WL/"
EXE=$(w "$(cd "$B/tests" && pwd)/anticheat.exe")
# (cmdline reads /proc/self/exe with a Linux system call from the program: Syscall User Dispatch off for ordinary programs)
out=$(cd "$T" && HOME="$EMPTY" TITANIA_SYSCALL_DISPATCH=0 "$WL/wine64-preloader" "$WL/wine64" "$EXE" cmdline one "two words" 2>"$T/err" | tr -d '\r')
ck "wine64-preloader wine64 Z:\\...\\x.exe: the program runs with its own arguments" 'printf "%s" "$out" | grep -qi "^MODULE Z:.*anticheat.exe$" && printf "%s" "$out" | grep -q "^ARGC 2$" && ! printf "%s" "$out" | grep -q "wine64[^-]"'
for l in wine wine64; do
    out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_SYSCALL_DISPATCH=0 "$WL/wine64-preloader" "$WL/$l" anticheat.exe cmdline x 2>"$T/err" | tr -d '\r')
    ck "preloader + $l + a Linux path" 'printf "%s" "$out" | grep -q "^ARGC 1$"'
done
# only a preloader name drops a loader argument; "titania wine64 ..." still names a program called wine64
out=$(cd "$B/tests" && HOME="$EMPTY" "$R" "$WL/wine64" anticheat.exe cmdline 2>"$T/err"; echo "rc=$?")
ck "titania under its own name: argv[1] is the program" 'printf "%s" "$out" | grep -q "rc=2" && grep -q "cannot read $WL/wine64" "$T/err"'
out=$(cd "$B/tests" && HOME="$EMPTY" "$WL/wine64-preloader" "$WL/notwine" anticheat.exe cmdline 2>"$T/err"; echo "rc=$?")
ck "preloader + a program that is not Wine's loader runs that program" 'printf "%s" "$out" | grep -q "rc=2" && grep -q "cannot read $WL/notwine" "$T/err"'
out=$(cd "$B/tests" && HOME="$EMPTY" "$R" "Z:\\no\\such\\dir\\x.exe" 2>"$T/err"; echo "rc=$?")
ck "a DOS path that names no file: cannot read" 'printf "%s" "$out" | grep -q "rc=2" && grep -q "cannot read" "$T/err"'
# 15. ... which works only when the bootstrapper's own /proc/self/exe is a preloader: with the switch on it runs as
#     the runtime's hard link beside it, "wine64-preloader" (64-bit) or "wine-preloader" (32-bit, as Proton's
#     i386-unix/wine-preloader; bug: it ran as .../titania, EAC's module exited instead of starting the game and the
#     launcher hung; a 32-bit bootstrapper always did). Never without the switch, never another program, never a
#     different file under that name.
BOOT=$T/game/start_protected_game.exe
PRE=wine64-preloader; [ "$WARCH" = x86_64 ] || PRE=wine-preloader
out=$(cd "$T/game" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 "$R" "$BOOT" cmdline a 2>"$T/err" | tr -d '\r')
ck "EOS bootstrapper with the switch: runs as $PRE, same program and arguments" 'printf "%s" "$out" | grep -q "^SELF $(dirname "$R")/$PRE$" && printf "%s" "$out" | grep -q "^ARGC 1$" && printf "%s" "$out" | grep -qi "^MODULE Z:.*start_protected_game.exe$"'
out=$(cd "$T/game" && HOME="$EMPTY" "$R" "$BOOT" cmdline a 2>"$T/err" | tr -d '\r')
ck "EOS bootstrapper with no variable set: runs as $PRE" 'printf "%s" "$out" | grep -q "^SELF $(dirname "$R")/$PRE$" && printf "%s" "$out" | grep -q "^ARGC 1$"'
out=$(cd "$T/game" && HOME="$EMPTY" TITANIA_EAC=0 TITANIA_SYSCALL_DISPATCH=0 "$R" "$BOOT" cmdline 2>"$T/err" | tr -d '\r')
ck "EOS bootstrapper with TITANIA_EAC=0: the runtime's own name" 'printf "%s" "$out" | grep -q "^SELF $R$"'
out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_SYSCALL_DISPATCH=0 "$R" anticheat.exe cmdline 2>"$T/err" | tr -d '\r')
ck "another program (Easy Anti-Cheat on by default): the runtime's own name" 'printf "%s" "$out" | grep -q "^SELF $R$"'
RD=$T/rt; mkdir -p "$RD"; cp "$R" "$RD/titania"; cp "$(dirname "$R")/ntdll.so" "$RD/"
out=$(cd "$T/game" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 "$RD/titania" "$BOOT" cmdline 2>"$T/err" | tr -d '\r')
ck "no $PRE beside the runtime: said, the bootstrapper runs as it is" 'printf "%s" "$out" | grep -q "^SELF $RD/titania$" && grep -q "$PRE is missing" "$T/err"'
printf '#!/bin/sh\necho IMPOSTOR\n' >"$RD/$PRE"; chmod +x "$RD/$PRE"
out=$(cd "$T/game" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 "$RD/titania" "$BOOT" cmdline 2>"$T/err" | tr -d '\r')
ck "a different file named $PRE is not run" '! printf "%s" "$out" | grep -q IMPOSTOR && printf "%s" "$out" | grep -q "^SELF $RD/titania$" && grep -q "not this runtime" "$T/err"'
rm -f "$RD/$PRE"; cp "$RD/titania" "$RD/$PRE"   # review 117 L5: a copy (zip, cp -r), not a link
out=$(cd "$T/game" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 "$RD/titania" "$BOOT" cmdline 2>"$T/err" | tr -d '\r')
ck "a byte-identical copy named $PRE is run" 'printf "%s" "$out" | grep -q "^SELF $RD/$PRE$" && ! grep -q "not this runtime" "$T/err"'
rm -f "$RD/$PRE" "$RD/$LDR"; cp "$(dirname "$R")/$PRE" "$RD/$PRE"; cp "$RD/titania" "$RD/$LDR"
out=$(cd "$T/game" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 "$RD/titania" "$BOOT" cmdline 2>"$T/err" | tr -d '\r')
ck "copied static $PRE + copied $LDR beside runtime: runs as $PRE" 'printf "%s" "$out" | grep -q "^SELF $RD/$PRE$" && ! grep -q "not this runtime" "$T/err"'
printf '#!/bin/sh\necho IMPOSTOR\n' >"$RD/$LDR"; chmod +x "$RD/$LDR"
out=$(cd "$T/game" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 "$RD/titania" "$BOOT" cmdline 2>"$T/err" | tr -d '\r')
ck "genuine $PRE with impostor $LDR is refused" '! printf "%s" "$out" | grep -q IMPOSTOR && printf "%s" "$out" | grep -q "^SELF $RD/titania$" && grep -q "not this runtime" "$T/err"'
# 15b. A 32-bit bootstrapper started through the 64-bit runtime (Steam's entry point) is handed to the 32-bit runtime
#     and runs as its wine-preloader there (review 117 L3: it ran as i386/titania), and the game it starts from there
#     ("<i386>/wine-preloader <i386>/wine Z:\...\game.exe", here a 64-bit one) goes on to the 64-bit runtime.
B32=$(dirname "$R")32
if [ "$WARCH" = x86_64 ] && [ -x "$B32/titania" ] && [ -f "$B32/tests/anticheat.exe" ]; then
    mkdir -p "$T/game32"; cp "$B32/tests/anticheat.exe" "$T/game32/start_protected_game.exe"
    out=$(cd "$T/game32" && HOME="$EMPTY" "$R" "$T/game32/start_protected_game.exe" cmdline a 2>"$T/err" | tr -d '\r')
    ck "32-bit EOS bootstrapper through the 64-bit runtime: runs as the 32-bit wine-preloader" 'printf "%s" "$out" | grep -q "^SELF $B32/wine-preloader$" && printf "%s" "$out" | grep -q "^ARGC 1$" && printf "%s" "$out" | grep -qi "^MODULE Z:.*start_protected_game.exe$"'
    PT=$PWD/tests/prctl_trace.py
    out=$(cd "$T" && HOME="$EMPTY" TITANIA_SYSCALL_DISPATCH=0 python3 -I "$PT" "$B32/wine-preloader" "$B32/wine" "$EXE" cmdline one 2>"$T/err" | tr -d '\r')
    ck "32-bit wine-preloader wine Z:\\...\\x64.exe: single handoff exec directly to 64-bit runtime" 'printf "%s" "$out" | grep -q "^EXECS 1$" && printf "%s" "$out" | grep -q "^SELF $R$" && printf "%s" "$out" | grep -qi "^MODULE Z:.*anticheat.exe$" && printf "%s" "$out" | grep -q "^ARGC 1$"'
    # ... and a 32-bit program that game starts runs as the 32-bit titania, not as Wine's preloader (review 184 L1)
    EXE32=$(w "$(cd "$B32/tests" && pwd)/anticheat.exe")
    out=$(cd "$T" && HOME="$EMPTY" TITANIA_SYSCALL_DISPATCH=0 "$B32/wine-preloader" "$B32/wine" "$EXE" launch "\"$EXE32\" cmdline" 2>"$T/err" | tr -d '\r')
    ck "a 32-bit child of that game runs as the 32-bit titania" 'printf "%s" "$out" | grep -q "^SELF $B32/titania$" && ! printf "%s" "$out" | grep -q "^SELF .*preloader$"'
    # 15c. What a 32-bit bootstrapper really runs for a 64-bit game (traced with BattleBit Remastered): "<i386>/wine64-preloader
    #     <i386>/wine64 Z:\...\game.exe", as Proton's i386-unix holds its 64-bit preloader too (bug: no such file, the
    #     launcher waited forever). It is the 64-bit runtime, and its unix libraries get the 64-bit ntdll.so, not the
    #     32-bit one beside it (bug: "wrong ELF class", no unix library loaded).
    out=$(cd "$T" && HOME="$EMPTY" TITANIA_SYSCALL_DISPATCH=0 "$B32/wine64-preloader" "$B32/wine64" "$EXE" cmdline one 2>"$T/err" | tr -d '\r')
    ck "32-bit dir's wine64-preloader wine64 Z:\\...\\x64.exe: runs in the 64-bit runtime under that name" 'printf "%s" "$out" | grep -q "^SELF $B32/wine64-preloader$" && printf "%s" "$out" | grep -qi "^MODULE Z:.*anticheat.exe$" && printf "%s" "$out" | grep -q "^ARGC 1$"'
    out=$(cd "$T" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere python3 -I "$PT" "$B32/wine64-preloader" "$B32/wine64" "$EXE" comm 2>"$T/err" | tr -d '\r')
    ck "32-bit dir's wine64-preloader wine64: 3 prctls (+x64 SUD), no libc.so at PRCTL #1, ntdll.so before PRCTL #2, wine64 mapped, cmdline shifted" 'printf "%s" "$out" | grep -qE "^PRCTLS 15 1499557217 15( 59)?$" && printf "%s" "$out" | grep -q "^NAMES wine64 anticheat.exe$" && printf "%s" "$out" | grep -q "^EXECS 0$" && printf "%s" "$out" | grep -q "^MAPS@NAME1 libc=0 ldr=1 pre=1$" && printf "%s" "$out" | grep -q "^MAPS@PTRACER ntso=1 ntso_x=1 pe=0$" && printf "%s" "$out" | grep -q "^CMDLINE@NAME1 $B32/wine64$" && printf "%s" "$out" | grep -q "^COMM anticheat.exe$"'
    rm -f "$T/dlhook.log"
    out=$(cd "$T" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere LD_PRELOAD="$FIX/dlopen_hook.so" TT_DLHOOK_LOG="$T/dlhook.log" "$B32/wine64-preloader" "$B32/wine64" "$EXE" comm 2>"$T/err" | tr -d '\r')
    ck "32-bit dir's wine64-preloader wine64 preserves ROLE=4 dlopen hook delivery" 'printf "%s" "$out" | grep -q "^COMM anticheat.exe$" && [ "$(head -n 1 "$T/dlhook.log")" = "DLHOOK x86_64-unix/ntdll.so orig=1 teb=0 ldr=0 maps=0 pro=0 ntso=0" ] && grep -q "^DLHOOK kernel32.so orig=1 teb=1 ldr=1 maps=1 pro=1 ntso=1$" "$T/dlhook.log" && grep -q "^DLHOOK kernelbase.so orig=1 teb=1 ldr=1 maps=1 pro=1 ntso=1$" "$T/dlhook.log"'
    out=$(cd "$T" && HOME="$EMPTY" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere "$B32/wine64-preloader" "$B32/wine64" "$EXE" eos-maps 1 ntdll-so 1 2>"$T/err" | tr -d '\r')
    ck "32-bit dir's wine64-preloader wine64 EOS child maps 64-bit x86_64-unix/ntdll.so" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'
    if [ -f "$B/tests/process.exe" ]; then
        PROC=$(cd "$B/tests" && pwd)/process.exe
        HB=$T/hb; mkdir -p "$HB"
        (cd "$HB" && HOME="$EMPTY" "$B32/wine64-preloader" "$B32/wine64" "$(w "$PROC")" hbhold >"$HB/hold.log" 2>&1) &
        HBP=$!
        i=0; while [ ! -s "$HB/hbhold.txt" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
        hb_rc=1
        if [ -s "$HB/hbhold.txt" ]; then
            read -r hpid hval <"$HB/hbhold.txt"
            (cd "$HB" && HOME="$EMPTY" "$R" "$PROC" hbfetch "$hpid" "$hval" >"$HB/fetch.log" 2>&1); hb_rc=$?
        fi
        : >"$HB/hbhold.done"; wait "$HBP"; hbh_rc=$?
        out=$(cat "$HB/hold.log" "$HB/fetch.log" 2>/dev/null)
        ck "32-bit dir's wine64-preloader accepts hbroker peer IPC from x86_64 titania" '[ "$hb_rc" -eq 0 ] && [ "$hbh_rc" -eq 0 ]'
    fi
    if [ -f "$B/tests/unixcall.exe" ]; then
        UC=$(w "$(cd "$B/tests" && pwd)/unixcall.exe")
        out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 "$B32/wine64-preloader" "$B32/wine64" "$UC" 2>"$T/err" | tr -d '\r')
        ck "... and its unix libraries load (the 64-bit ntdll.so)" 'printf "%s" "$out" | grep -q "^UNIXCALL OK"'
        # the same with a copy, not a hard link (a tool directory copied without links): the 64-bit ntdll.so by
        # its ELF class (review 207 M1: the 32-bit one beside it loaded)
        CP=$T/Copied; mkdir -p "$CP/i386" "$CP/x86_64"
        cp "$B/titania" "$CP/i386/wine64-preloader"; cp "$B32/ntdll.so" "$CP/i386/"
        cp "$B/titania" "$CP/x86_64/titania"; cp "$B/ntdll.so" "$CP/x86_64/"
        out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 "$CP/i386/wine64-preloader" "$CP/i386/wine64" "$UC" 2>"$T/err" | tr -d '\r')
        ck "... and from a copied tool directory (no hard link)" 'printf "%s" "$out" | grep -q "^UNIXCALL OK"'
        CP2=$T/CopiedPre; mkdir -p "$CP2/i386" "$CP2/x86_64"
        cp "$B/wine64-preloader" "$CP2/i386/wine64-preloader"; cp "$B/titania" "$CP2/i386/wine64"; cp "$B32/ntdll.so" "$CP2/i386/"
        cp "$B/titania" "$CP2/x86_64/titania"; cp "$B/ntdll.so" "$CP2/x86_64/"
        out=$(cd "$B/tests" && HOME="$EMPTY" TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 "$CP2/i386/wine64-preloader" "$CP2/i386/wine64" "$UC" 2>"$T/err" | tr -d '\r')
        ck "... and from a copied tool directory with static wine64-preloader + wine64" 'printf "%s" "$out" | grep -q "^UNIXCALL OK"'
    fi
    # ... and a 64-bit program that game's 32-bit child starts runs as the 64-bit titania, not as the 32-bit
    # directory's wine64-preloader (review 207 L1)
    if [ -f "$B32/tests/anticheat.exe" ]; then
        EXE32=$(w "$(cd "$B32/tests" && pwd)/anticheat.exe")
        out=$(cd "$T" && HOME="$EMPTY" TITANIA_SYSCALL_DISPATCH=0 "$B32/wine64-preloader" "$B32/wine64" "$EXE" launch "\"$EXE32\" launch \"\\\"$EXE\\\" cmdline\"" 2>"$T/err" | tr -d '\r')
        ck "a 64-bit grandchild through a 32-bit child of that game runs as the 64-bit titania" 'printf "%s" "$out" | grep -q "^SELF $R$" && ! printf "%s" "$out" | grep -q "^SELF .*preloader$"'
    fi
fi
# 16. Processes running under a preloader name, or as this runtime's file under another name, stay in the process
#     list in a dev tree whose path has no "titania" (review 117 M2: .../Titania/build/wine64-preloader counted as
#     dead, its record was removed, the bootstrapper could not get its game's path). The parent runs under that
#     name and its child must find it in a snapshot.
case "$T" in
*titania*) echo "  (skipped: the test directory's path contains \"titania\")" ;;
*)  DV=$T/Dev/build; mkdir -p "$DV"; cp "$(dirname "$R")/ntdll.so" "$DV/"
    if ln "$R" "$DV/wine64-preloader" 2>/dev/null && ln "$R" "$DV/Runtime" 2>/dev/null; then
        for n in wine64-preloader Runtime; do
            out=$(cd "$B/tests" && HOME="$EMPTY" "$DV/$n" anticheat.exe launch "anticheat.exe parent-listed" 2>"$T/err" | tr -d '\r')
            ck "a parent running as .../Dev/build/$n is in its child's process list" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK" && ! printf "%s" "$out" | grep -q FAIL'
        done
    else echo "  (skipped: no hard link in $T)"; fi ;;
esac

[ $fails -eq 0 ] && echo "ANTICHEAT SH OK"
