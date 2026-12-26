#!/bin/sh
# The Steam tool as a Lutris "Proton version" (docs/STEAM.md, "Lutris"): files/bin/wine and its siblings (Wine's
# command line into the tool's runtime, packaging/steam/wine + the proton script's `wine` verb), Wine's program
# names through the proton verbs (as umu passes them on), and Lutris' own code (util/wine/proton.py and the prefix
# handling of runners/commands/wine.py) against the built tool, when Lutris is installed.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/lutris_tool.sh [build-dir [CASE...]] (no case: all).
# Prints LUTRIS TOOL OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
CASES="versions lutris winekill registry killed wine programs stops service verbs wineprefix"
B=${1:-build}; [ $# = 0 ] || shift
case $B in /*) ;; *) B=$PWD/$B ;; esac
T=$(mktemp -d "$B/lutris-tool-test.XXXXXX") || exit 1   # (beside the runtimes: their copies are clones there, in /tmp 1.6 GB of memory)
trap 'rm_prefixes "$B/titania" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
export HOME=$T/home XDG_DATA_HOME=$T/data XDG_CACHE_HOME=$T/cache XDG_CONFIG_HOME=$T/config TITANIA_VCREDIST=0 TITANIA_IMAGE_CACHE=0
unset TITANIA_SHORTCUTS TITANIA_PREFIX TITANIA_LOG PROTON_LOG UMU_ID PROTON_DISABLE_LSTEAMCLIENT STEAM_RUNTIME SteamAppId SteamGameId \
    STEAM_COMPAT_DATA_PATH WINEPREFIX TITANIA_USERNAME TITANIA_STEAM_WAIT
mkdir -p "$HOME"
B32=${B%/build}/build32
NAME=Titania-9.9-lutris
# where Lutris looks for Proton versions: its wine runner directory (settings.WINE_DIR)
OUT=$T/data/lutris/runners/wine
# (the runtimes without debug information are made once a day and after each build of them; the package is made of those)
make_fixtures() { for b in "$B" "$B32"; do [ ! -x "$b/titania" ] || { pre=wine64-preloader; case ${b##*/} in build32*) pre=wine-preloader ;; esac; mkdir -p "$S/${b##*/}" && command cp "$b/ntdll.so" "$b/$pre" "$S/${b##*/}/" && strip --strip-debug -o "$S/${b##*/}/titania" "$b/titania"; } || return 1; done; }
fixtures $(ls "$B/titania" "$B/wine64-preloader" "$B32/titania" "$B32/wine-preloader" 2>/dev/null)
BUILD=$S/${B##*/} BUILD32=$S/build32 DEPS=$T/deps ALLOW_PARTIAL=1 STRIP=0 VERSION=9.9-lutris sh packaging/steam/build.sh build "$OUT" >"$T/build.log" 2>&1
ck "build succeeds" '[ $? -eq 0 ] || { cat "$T/build.log"; false; }'
P=$OUT/$NAME
ck "files/bin/wine and its siblings (links to it)" '[ -x "$P/files/bin/wine" ] && for w in wine64 wineserver wineboot winepath msiexec regedit winecfg; do
    [ -L "$P/files/bin/$w" ] && [ "$(readlink "$P/files/bin/$w")" = wine ] || exit 1; done'
W=$P/files/bin

# ---- Lutris' own code (python3 -I, HOME and XDG in scratch; umu-run is a stand-in handing the tool what umu does:
# STEAM_COMPAT_DATA_PATH=WINEPREFIX, pfx -> ., `proton $PROTON_VERB EXE ARGS`, createprefix as EXE "") ----
mkdir -p "$T/bin"
cat >"$T/bin/umu-run" <<'EOF'
#!/bin/sh
export STEAM_COMPAT_DATA_PATH=$WINEPREFIX UMU_ID=${GAMEID:-umu-default}
mkdir -p "$WINEPREFIX" && { [ -e "$WINEPREFIX/pfx" ] || ln -s . "$WINEPREFIX/pfx"; }
exe=${1-}; [ "$exe" = createprefix ] && exe=
[ $# -gt 0 ] && shift
printf '%s [%s] %s\n' "${PROTON_VERB:-waitforexitandrun}" "$exe" "$*" >>"$UMU_TRACE"
exec "$PROTONPATH/proton" "${PROTON_VERB:-waitforexitandrun}" "$exe" "$@"
EOF
chmod 755 "$T/bin/umu-run"
cat >"$T/lutris.py" <<'EOF'
import os, sys
import gi
gi.require_version("Gtk", "3.0"); gi.require_version("Gdk", "3.0")
from lutris.util.wine import proton
name, prefix, step = sys.argv[1], sys.argv[2], sys.argv[3]
if step == "versions":
    print("version=%s" % (proton.get_proton_versions().get(name) or ""))
    wine = proton.get_proton_wine_path(name)   # the maintainer's bug: MissingExecutableError
    print("wine=%s proton=%s" % (wine, proton.is_proton_path(wine)))
elif step == "prefix":
    from lutris.runners.commands.wine import create_prefix
    wine = proton.get_proton_wine_path(name)
    create_prefix(prefix, wine_path=wine, arch="win64")
    print("prefix done")
elif step == "winekill":
    from lutris.runners.commands.wine import winekill
    winekill(prefix, wine_path=proton.get_proton_wine_path(name))
    print("winekill done")
elif step == "registry":   # what a launch's prelaunch writes into the prefix (Wine's registry format, user.reg)
    from lutris.util.wine.prefix import WinePrefixManager
    m = WinePrefixManager(prefix)
    m.set_dpi(120)
    m.clear_registry_subkeys("HKEY_CURRENT_USER/Software/Wine/Drivers", ["Audio", "Graphics"])
    m.set_crash_dialogs(False)
    m.create_user_symlinks()
    m.set_registry_key("HKEY_CURRENT_USER/Environment", "RE_LUTRIS", "lutris-set")   # a string in Wine's syntax
    print("registry done")
elif step == "prelaunch":   # what runners/wine.py prelaunch() does with a prefix (defaults: no desktop integration, DLL managers off)
    from lutris.util.wine.prefix import WinePrefixManager
    from lutris.util.wine.d3d_extras import D3DExtrasManager
    from lutris.util.wine.dgvoodoo2 import dgvoodoo2Manager
    from lutris.util.wine.dxvk import DXVKManager
    from lutris.util.wine.dxvk_nvapi import DXVKNVAPIManager
    from lutris.util.wine.vkd3d import VKD3DManager
    m = WinePrefixManager(prefix)
    m.cleanup_broken_symlinks()
    m.create_user_symlinks()
    m.remove_desktop_integration()   # configure_desktop_integration (which only logs its exceptions): Shell Folders
    print("folders=%s" % ",".join(m.get_desktop_folders()))
    print("appdata=%s" % os.path.relpath(m.appdata_dir, prefix))
    for c in (DXVKManager, VKD3DManager, DXVKNVAPIManager, D3DExtrasManager, dgvoodoo2Manager):
        c(prefix, arch="win64", version="none").setup(False)   # dgvoodoo2: its file under AppData (Shell Folders\AppData)
    print("prelaunch done")
EOF
G=$T
xreg() { printf "REGEDIT4\n\n[HKEY_CURRENT_USER\\\\Software\\\\LutrisToolTest]\n\"v\"=\"imported\"\n" >"$T/x.reg"; }
lut() { timeout 120 env PATH="$G/bin:$PATH" UMU_TRACE=$T/umu.trace python3 -I "$G/lutris.py" "$NAME" "$@" 2>"$T/lutris.err"; }
have_lutris() { python3 -I -c 'import lutris.util.wine.proton' >/dev/null 2>&1; }
no_lutris() { echo "skip: Lutris is not installed (python3 -I cannot import lutris): its path rules checked by hand"; }
# each case has prefixes of its own
versions() {
L=$T/lutris-pfx
if have_lutris; then
    out=$(lut "$L" versions)
    ck "Lutris lists the tool as a Proton version (util/wine/proton.py)" 'printf "%s\n" "$out" | grep -qx "version=$P" || { echo "$out"; tail -5 "$T/lutris.err"; false; }'
    ck "Lutris finds its wine (files/bin/wine), a Proton path (maintainer bug: MissingExecutableError)" 'printf "%s\n" "$out" | grep -qx "wine=$P/files/bin/wine proton=True"'
else
    no_lutris
    ck "Lutris' path rules: <tool>/proton is a file, <tool>/files/bin/wine exists" '[ -f "$P/proton" ] && [ -e "$P/files/bin/wine" ]'
fi
}
lutris() {   # beside the service hosts (fast_looks: 0.3 s idle exit instead of 3 s)
L=$T/lutris-pfx
have_lutris || { no_lutris; return; }
    TITANIA_PREFIX=$L fast_looks; unset TITANIA_PREFIX
    out=$(lut "$L" prefix)
    ck "Lutris makes the prefix through umu (createprefix: run \"\"), Titania's system.reg, user.reg (setup_defaults then rewrites it in Wine's format)" 'grep -qx "run \[\] " "$T/umu.trace" && head -1 "$L/system.reg" | grep -q "^TITANIA REGISTRY" &&
        [ -f "$L/user.reg" ] && [ -f "$L/userdef.reg" ] && [ -d "$L/drive_c/windows/system32" ] || { cat "$T/umu.trace"; tail -5 "$T/lutris.err"; false; }'
    ck "Lutris takes the prefix as made (userdef.reg: no wait, no error)" 'printf "%s\n" "$out" | grep -q "prefix done" && ! grep -q "exited unexpectedly\|No user.reg" "$T/lutris.err"'
}
winekill() {   # beside the service hosts
L=$T/lutris-pfx
have_lutris || { no_lutris; return; }
env WINEPREFIX="$L" "$W/wineboot" -u
running "$L"; _r=$?
out=$(lut "$L" winekill)
ck "Lutris' winekill: umu-run wineboot -k, ends without error" 'grep -qx "runinprefix \[wineboot\] -k" "$T/umu.trace" && printf "%s\n" "$out" | grep -q "winekill done"'
ck "Lutris' winekill ended the programs of the prefix" '[ $_r = 0 ] && n=0 && while running "$L" && [ $n -lt 20 ]; do sleep 0.1; n=$((n+1)); done; ! running "$L"'
}
registry() {
L=$T/lutris-pfx
have_lutris || { no_lutris; return; }
alone "$L"; lut "$L" prefix >/dev/null
env WINEPREFIX="$L" "$W/wine" "$B/tests/regenv.exe" setuser >/dev/null 2>&1
ck "Lutris rewrites user.reg in Wine's format (prelaunch)" 'lut "$L" registry >/dev/null && head -1 "$L/user.reg" | grep -q "^WINE REGISTRY"'
ck "Titania still reads the user's registry after Lutris rewrote it" '[ "$(env WINEPREFIX="$L" "$W/wine" "$B/tests/regenv.exe" get RE_DIR 2>/dev/null | tr -d "\r")" = "RE_DIR=C:\\re" ]'
env WINEPREFIX="$L" "$W/wine" "$B/tests/regenv.exe" setuser >/dev/null 2>&1
ck "Lutris reads Titania's user.reg again (after Titania wrote it), Titania after that" 'head -1 "$L/user.reg" | grep -q "^TITANIA REGISTRY" && lut "$L" registry >/dev/null &&
    [ "$(env WINEPREFIX="$L" "$W/wine" "$B/tests/regenv.exe" get RE_DIR 2>/dev/null | tr -d "\r")" = "RE_DIR=C:\\re" ]'
out=$(lut "$L" prelaunch)
ck "Lutris' prelaunch reads the prefix's string values (Shell Folders: desktop folders, AppData; DLL managers)" 'printf "%s\n" "$out" | grep -qx "prelaunch done" &&
    printf "%s\n" "$out" | grep -q "^folders=Desktop,Documents," && printf "%s\n" "$out" | grep -qx "appdata=drive_c/users/.*/AppData/Roaming" &&
    grep -q "^\"AppData\"=\"C:\\\\\\\\users\\\\\\\\" "$L/user.reg" || { echo "$out"; tail -5 "$T/lutris.err"; false; }'
ck "a string value Lutris wrote in Wine's syntax is read" '[ "$(env WINEPREFIX="$L" "$W/wine" "$B/tests/regenv.exe" get RE_LUTRIS 2>/dev/null | tr -d "\r")" = "RE_LUTRIS=lutris-set" ]'
}
killed() {
L=$T/lutris-pfx
have_lutris || { no_lutris; return; }
env WINEPREFIX="$L" "$W/wineboot" -u   # beside the service hosts: they are killed too
# a key's security descriptor: a meta line Lutris' parser keeps (an "@sd" line made it fail: ValueError)
sd() { env WINEPREFIX="$L" "$W/wine" "$B/tests/regenv.exe" getsd 2>/dev/null | tr -d "\r"; }
env WINEPREFIX="$L" "$W/wine" "$B/tests/regenv.exe" setsd >/dev/null 2>&1; sd0=$(sd)
ck "a key's security descriptor survives Lutris' rewrite of user.reg" 'case $sd0 in "SD=D:"*";;;AN)"*) ;; *) echo "sd0=$sd0"; false ;; esac &&
    grep -q "^#sd=" "$L/user.reg" && lut "$L" registry >/dev/null && head -1 "$L/user.reg" | grep -q "^WINE REGISTRY" && [ "$(sd)" = "$sd0" ] ||
    { tail -3 "$T/lutris.err"; false; }'
# a session that does not exit cleanly (Lutris' Stop is `wineboot -k`: SIGKILL; or a crash) left its changes in
# user.reg.log only; Lutris then rewrites user.reg without Titania's header (its epoch must survive that)
env WINEPREFIX="$L" "$W/wine" "$B/tests/regenv.exe" hold >"$T/hold.out" 2>/dev/null & hp=$!
n=0; until grep -q "SET OK" "$T/hold.out" 2>/dev/null || [ $n -ge 300 ]; do sleep 0.1; n=$((n+1)); done
env WINEPREFIX="$L" "$W/wineboot" -k; wait $hp
ck "HKCU changes of a killed session survive Lutris' rewrite of user.reg" 'grep -q "SET OK" "$T/hold.out" && lut "$L" registry >/dev/null &&
    head -1 "$L/user.reg" | grep -q "^WINE REGISTRY" &&
    [ "$(env WINEPREFIX="$L" "$W/wine" "$B/tests/regenv.exe" get RE_HELD 2>/dev/null | tr -d "\r")" = "RE_HELD=held" ]'
}

# ---- Wine's command line, in scratch prefixes ----
wine() {
X=$T/pfx
ck "wine --version: Wine's form (winetricks), Titania's version, exit 0" 'env WINEPREFIX="$X" "$W/wine" --version | grep -qx "wine-10.0 (Titania 9.9-lutris)"'
mkdir -p "$T/elsewhere" && ln -s "$W/wine" "$T/elsewhere/wine" && ln -s "$W/winepath" "$T/elsewhere/winepath"
ck "files/bin/wine and winepath through links elsewhere (~/bin/wine)" '"$T/elsewhere/wine" --version | grep -q "^wine-" && [ "$(env WINEPREFIX="$X" "$T/elsewhere/winepath" -w /usr)" = "Z:\\usr" ]'
ck "wine without a program: usage, exit 1, no prefix" '! env WINEPREFIX="$X" "$W/wine" 2>/dev/null && [ ! -e "$X" ]'
ck "wineserver/winepath/wineboot -k on a missing prefix create nothing" 'env WINEPREFIX="$X" "$W/wineserver" -k && env WINEPREFIX="$X" "$W/wineserver" -w &&
    env WINEPREFIX="$X" "$W/wineboot" -k && env WINEPREFIX="$X" "$W/winepath" -w /tmp >/dev/null && [ ! -e "$X" ]'
ck "wineboot -u sets the prefix up (WINEPREFIX itself, Titania's registry)" 'env WINEPREFIX="$X" "$W/wineboot" -u && head -1 "$X/system.reg" | grep -q "^TITANIA REGISTRY" &&
    [ -f "$X/user.reg" ] && [ -f "$X/drive_c/windows/system32/msiexec.exe" ] && [ -f "$X/.titania-prefix" ]'
ck "a 64-bit prefix as winetricks and Lutris tell it: windows/syswow64, #arch=win64 in system.reg and user.reg" '[ -d "$X/dosdevices/c:/windows/syswow64" ] &&
    grep -qx "#arch=win64" "$X/system.reg" && grep -qx "#arch=win64" "$X/user.reg"'
ck "wine wineboot -k from files/bin: Wine's wineboot, not the file there" '(cd "$W" && env WINEPREFIX="$X" "$W/wine" wineboot -k)'
ck "wineboot with an unknown option fails" '! env WINEPREFIX="$X" "$W/wineboot" --frob 2>/dev/null'
if [ -f "$B/tests/hello.exe" ]; then
    out=$(env WINEPREFIX="$X" "$W/wine" "$B/tests/hello.exe" "a b" c 2>"$T/err"); rc=$?
    ck "wine PROGRAM ARGS: exit code, arguments, Windows user steamuser (as the proton verbs)" '[ $rc -eq 7 ] && printf "%s\n" "$out" | grep -q "arg\[1\]=a b" &&
        printf "%s\n" "$out" | grep -q "arg\[2\]=c" && printf "%s\n" "$out" | grep -q "user=steamuser " || { echo "rc=$rc"; cat "$T/err"; false; }'
    dos=Z:$(printf '%s' "$B/tests/hello.exe" | tr / '\\')
    out=$(env WINEPREFIX="$X" "$W/wine64" "$dos" x 2>"$T/err"); rc=$?
    ck "wine64 with a DOS path" '[ $rc -eq 7 ] && printf "%s\n" "$out" | grep -q "arg\[1\]=x"'
    out=$(cd "$B/tests" && env WINEPREFIX="$X" "$W/wine" hello.exe y 2>"$T/err"); rc=$?
    ck "wine NAME.exe in the current directory" '[ $rc -eq 7 ] && printf "%s\n" "$out" | grep -q "arg\[1\]=y"'
    out=$(env WINEPREFIX="$X" "$W/wine" start /wait /unix "$B/tests/hello.exe" z 2>"$T/err"); rc=$?
    ck "wine start /wait /unix: runs, exit code" '[ $rc -eq 7 ] && printf "%s\n" "$out" | grep -q "arg\[1\]=z"'
    out=$(env -u WINEPREFIX "$W/wine" "$B/tests/hello.exe" 2>"$T/err")
    ck "no WINEPREFIX: Titania's default prefix (not ~/.wine)" '[ -d "$HOME/.local/share/titania/default/drive_c" ] && [ ! -e "$HOME/.wine" ]'
fi
}
programs() {
X=$T/pfx; alone "$X"; env WINEPREFIX="$X" "$W/wineboot" -u
ck "winepath -w / -u: the prefix's drive_c is C:" '[ "$(env WINEPREFIX="$X" "$W/winepath" -w "$X/drive_c/a b")" = "C:\\a b" ] &&
    [ "$(env WINEPREFIX="$X" "$W/winepath" -u "C:\\windows")" = "$X/drive_c/windows" ] && [ "$(env WINEPREFIX="$X" "$W/wine" winepath -w /usr)" = "Z:\\usr" ]'
ck "regedit /S with a Linux path (as Lutris passes it): imported" 'xreg && env WINEPREFIX="$X" timeout 30 "$W/regedit" /S "$T/x.reg" && env WINEPREFIX="$X" timeout 30 "$W/wine" reg query "HKCU\\Software\\LutrisToolTest" /v v 2>/dev/null | grep -q "REG_SZ    imported"'
ck "dosdevices/c: and z: as Wine has them (winetricks reaches C: through them)" '[ "$(readlink "$X/dosdevices/c:")" = ../drive_c ] && [ "$(readlink "$X/dosdevices/z:")" = / ]'
ck "regedit without arguments (no editor window): a message, exit 1, never hangs" '! env WINEPREFIX="$X" timeout 30 "$W/regedit" 2>"$T/err" && grep -q "editor window is not available" "$T/err"'
ck "wine reg add / query / delete" 'env WINEPREFIX="$X" timeout 30 "$W/wine" reg add "HKCU\\Software\\LutrisToolTest" /v d /t REG_DWORD /d 5 /f >/dev/null &&
    env WINEPREFIX="$X" timeout 30 "$W/wine" reg query "HKCU\\Software\\LutrisToolTest" /v d | grep -q "REG_DWORD    0x5" &&
    env WINEPREFIX="$X" timeout 30 "$W/wine" reg delete "HKCU\\Software\\LutrisToolTest" /f >/dev/null &&
    ! env WINEPREFIX="$X" timeout 30 "$W/wine" reg query "HKCU\\Software\\LutrisToolTest" 2>/dev/null'
ck "winecfg: message, exit 0" 'env WINEPREFIX="$X" timeout 10 "$W/winecfg" 2>"$T/err" && grep -q "nothing to do" "$T/err"'
ck "wine cmd /c (winetricks' probe): the variable expanded" '[ "$(env WINEPREFIX="$X" timeout 30 "$W/wine" cmd.exe /c "chcp 65001 > nul & echo %AppData%" | tr -d "\r")" = "C:\\users\\steamuser\\AppData\\Roaming" ]'
ck "wine of a missing program: exit 1" '! env WINEPREFIX="$X" "$W/wine" nosuchprogram 2>/dev/null && ! env WINEPREFIX="$X" "$W/wine" /nonexistent/x.exe 2>/dev/null'
ck "wine netsh: the builtin program by name" 'env WINEPREFIX="$X" timeout 30 "$W/wine" netsh interface show interface 2>/dev/null | grep -q "Interface Name"'
ck "wine netsh: its stub deleted from the prefix is put back" 'rm -f "$X/drive_c/windows/system32/netsh.exe" && env WINEPREFIX="$X" timeout 30 "$W/wine" netsh interface show interface 2>/dev/null | grep -q "Interface Name"'
ck "titania --builtin: an unknown or internal name refused" '! "$P/titania/x86_64/titania" --builtin nosuch 2>/dev/null && ! "$P/titania/x86_64/titania" --builtin titaniasetup 2>/dev/null &&
    ! "$P/titania/x86_64/titania" --builtin 2>/dev/null'
}
wineprefix() { export HOME=$T/home; mkdir "$HOME"
ck "WINEPREFIX=~/.wine (Wine's default, winetricks'): Titania's prefix in titania-pfx inside, none of Wine's files" 'env WINEPREFIX="$HOME/.wine" "$W/wineboot" -u 2>/dev/null &&
    [ -f "$HOME/.wine/titania-pfx/system.reg" ] && [ ! -e "$HOME/.wine/system.reg" ] && [ ! -e "$HOME/.wine/drive_c" ] &&
    [ "$(env WINEPREFIX="$HOME/.wine/" "$W/winepath" -u "C:\\x")" = "$HOME/.wine/titania-pfx/drive_c/x" ]'
ck "WINEPREFIX=~/.wine: winetricks' C: (\$WINEPREFIX/dosdevices/c:) is Titania's, a 64-bit prefix" '[ "$(readlink "$HOME/.wine/dosdevices/c:")" = ../titania-pfx/drive_c ] &&
    [ "$(readlink "$HOME/.wine/dosdevices/z:")" = / ] && [ -d "$HOME/.wine/dosdevices/c:/windows/syswow64" ] && [ "$(readlink "$HOME/.wine/titania-pfx/dosdevices/c:")" = ../drive_c ]'
# a Wine/Proton prefix in WINEPREFIX (a Lutris game that ran with Wine before) is left alone, as the proton verbs do
WP=$T/wine-pfx; alone "$WP/titania-pfx"; mkdir -p "$WP/drive_c" "$WP/dosdevices" && printf 'WINE REGISTRY Version 2\n' >"$WP/system.reg" && ln -s ../drive_c "$WP/dosdevices/c:"
WP2=$T/wine-pfx2; alone "$WP2/titania-pfx"; mkdir -p "$WP2/drive_c" && printf 'WINE REGISTRY Version 2\n' >"$WP2/system.reg"
ck "WINEPREFIX holding a Wine prefix: titania-pfx, Wine's registry untouched" 'env WINEPREFIX="$WP" "$W/wineboot" -u 2>/dev/null && [ -f "$WP/titania-pfx/system.reg" ] &&
    [ "$(cat "$WP/system.reg")" = "WINE REGISTRY Version 2" ] && [ ! -e "$WP/user.reg" ]'
ck "winepath follows the same mapping" '[ "$(env WINEPREFIX="$WP" "$W/winepath" -u "C:\\x")" = "$WP/titania-pfx/drive_c/x" ]'
ck "WINEPREFIX holding a Wine prefix: Wine's dosdevices/c: left alone; without one, c: is titania-pfx's drive_c" '[ "$(readlink "$WP/dosdevices/c:")" = ../drive_c ] &&
    [ ! -e "$WP/dosdevices/z:" ] && env WINEPREFIX="$WP2" "$W/wineboot" -u 2>/dev/null && [ "$(readlink "$WP2/dosdevices/c:")" = ../titania-pfx/drive_c ]'
}

# Wine's program names through the proton verbs (umu passes them on as the program)
verbs() {
U=$T/umu-pfx; mkdir -p "$U" && ln -s . "$U/pfx"
ck "proton run \"\" (umu-run createprefix) sets the prefix up" 'env STEAM_COMPAT_DATA_PATH="$U" "$P/proton" run "" && [ -f "$U/system.reg" ] && [ -f "$U/userdef.reg" ]'
ck "proton runinprefix wineboot -k / run wineserver -w on a missing prefix (Lutris' Stop): nothing created" 'env STEAM_COMPAT_DATA_PATH="$T/none" "$P/proton" runinprefix wineboot -k &&
    env STEAM_COMPAT_DATA_PATH="$T/none" "$P/proton" run wineserver -w && [ ! -e "$T/none" ]'
ck "proton runinprefix wineboot -k / wineserver -w: exit 0" 'env STEAM_COMPAT_DATA_PATH="$U" "$P/proton" runinprefix wineboot -k && env STEAM_COMPAT_DATA_PATH="$U" "$P/proton" run wineserver -w'
xreg
ck "proton run regedit /S (Lutris' set_regedit): imported" 'env STEAM_COMPAT_DATA_PATH="$U" timeout 30 "$P/proton" run regedit /S "$T/x.reg" &&
    env STEAM_COMPAT_DATA_PATH="$U" timeout 30 "$P/proton" run reg query "HKCU\\Software\\LutrisToolTest" /v v 2>/dev/null | grep -q "REG_SZ    imported"'
ck "proton run winetricks (umu without protonfixes): exit 1" '! env STEAM_COMPAT_DATA_PATH="$U" timeout 10 "$P/proton" waitforexitandrun winetricks -q vcrun2019 2>/dev/null'
ck "the wrapper and umu's layout name the same prefix" '[ "$(env WINEPREFIX="$U" "$W/winepath" -u "C:\\x")" = "$U/drive_c/x" ]'
}

# wineserver -k / -w and wineboot -k act on the programs of the prefix only
running() { for d in /proc/[0-9]*; do tr '\0' '\n' <"$d/environ" 2>/dev/null | grep -qx "TITANIA_PREFIX=$1" && return 0; done; return 1; }
stops() {
X=$T/pfx
if [ -f "$B/tests/process.exe" ]; then
    O=$T/other-pfx
    env WINEPREFIX="$O" "$W/wine" start /unix "$B/tests/process.exe" child sleep
    env WINEPREFIX="$X" "$W/wine" start /unix "$B/tests/process.exe" child sleep; rc=$?
    ck "wine start: returns at once" '[ $rc -eq 0 ]'
    n=0; until running "$X" && running "$O" || [ $n -ge 100 ]; do sleep 0.1; n=$((n+1)); done   # both started (10 s at most)
    t0=$(date +%s)
    env WINEPREFIX="$X" TITANIA_STEAM_WAIT=1 "$W/wineserver" -w 2>"$T/err"; rc=$?
    ck "wineserver -w waits for a running program, gives up after TITANIA_STEAM_WAIT, logged" '[ $rc -eq 1 ] && [ $(( $(date +%s) - t0 )) -ge 1 ] && grep -q "still run" "$T/err"'
    ck "wineserver -k ends it, -w then returns" 'env WINEPREFIX="$X" "$W/wineserver" -k && env WINEPREFIX="$X" TITANIA_STEAM_WAIT=10 "$W/wineserver" -w'
    ck "another prefix's program is untouched" '! env WINEPREFIX="$O" TITANIA_STEAM_WAIT=1 "$W/wineserver" -w 2>/dev/null'
    env WINEPREFIX="$O" "$W/wineboot" -k
    ck "wineboot -k ends that one" 'env WINEPREFIX="$O" TITANIA_STEAM_WAIT=10 "$W/wineserver" -w'
fi
}
service() {
X=$T/pfx
# an installed service runs until stopped: as in Wine, `wineserver -w` does not wait for it (-k still ends it)
if [ -f "$B/tests/services.exe" ]; then
    out=$(env WINEPREFIX="$X" timeout 60 "$W/wine" "$B/tests/services.exe" install-svc 2>"$T/err")
    t0=$(date +%s)
    ck "wineserver -w returns at once while only a service of the prefix runs" 'printf "%s\n" "$out" | grep -q "RUNNING" && running "$X" &&
        env WINEPREFIX="$X" TITANIA_STEAM_WAIT=20 "$W/wineserver" -w && [ $(( $(date +%s) - t0 )) -lt 10 ] || { echo "$out"; tail -3 "$T/err"; false; }'
    ck "wineserver -k ends the service" 'env WINEPREFIX="$X" "$W/wineserver" -k && n=0 && while running "$X" && [ $n -lt 50 ]; do sleep 0.1; n=$((n+1)); done && ! running "$X"'
fi
}
cases "$@"

[ $fails -eq 0 ] && echo "LUTRIS TOOL OK"
exit $fails
