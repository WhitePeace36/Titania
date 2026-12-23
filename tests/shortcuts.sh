#!/bin/sh
# Desktop integration (src/shortcuts.cpp): shortcuts saved by a Windows program become menu entries
# with icons when it exits, and go away with the .lnk (deleted or renamed), with the prefix (sweep
# script), with --remove-shortcuts, and when the runtime is gone; titania --open runs a .lnk's
# target with its arguments and working directory, and a .msi in msiexec. Everything under a temporary XDG_DATA_HOME /
# XDG_CONFIG_HOME. Usage: sh tests/sandbox.sh -w "$PWD/build" sh tests/shortcuts.sh BUILD-DIR [BUILD32-DIR] (absolute). Prints SHORTCUTS OK.
. "$(dirname "$0")/in_sandbox.sh"
B=$1
B32=${2:-}   # the 32-bit build (optional): its sync must give the same entries
TT=$B/titania
S=$B/tests/shelllink.exe
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
export XDG_DATA_HOME=$T/data XDG_CONFIG_HOME=$T/config TITANIA_SHORTCUTS=1 TITANIA_PREFIX=$T/pfx
unset TITANIA_STRICT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
win() { printf 'Z:%s' "$1" | tr / '\\'; }   # a unix path as Z:\...
A=$XDG_DATA_HOME/applications
U=${USER:-$(id -un)}   # as the prefix does
MENU='C:\users\'$U'\AppData\Roaming\Microsoft\Windows\Start Menu\Programs'
mk() { "$TT" "$S" mk "$@" >"$T/mk.out" 2>&1 && grep -q "MK OK" "$T/mk.out"; }
entries() { ls "$A"/titania-*.desktop 2>/dev/null | wc -l; }
entry_of() { grep -l "^X-Titania-Lnk=.*/$1\$" "$A"/titania-*.desktop 2>/dev/null | head -n 1; }
mkdir -p "$T/work dir"

# a program shortcut in a Start Menu folder, its icon from cursoricon.exe (a 48x48 PNG icon)
ck "save a shortcut" 'mk "$MENU\\Test Suite\\Test App.lnk" "$(win "$S")" "args --flag \"two words\"" "$(win "$T/work dir")" "$(win "$B/tests/cursoricon.exe")"'
LNK=$TITANIA_PREFIX/drive_c/users/$U/AppData/Roaming/Microsoft/Windows/Start\ Menu/Programs/Test\ Suite/Test\ App.lnk
ck "the .lnk exists" '[ -f "$LNK" ]'
E=$(entry_of "Test App.lnk")
ck "menu entry made at exit" '[ -n "$E" ] && [ -f "$E" ]'
ck "entry name, comment, ownership keys" 'grep -qx "Name=Test App" "$E" && grep -qx "Comment=made by shelllink.exe" "$E" && grep -qx X-Titania-Owned=true "$E" && grep -qx "X-Titania-Prefix=$(cd "$TITANIA_PREFIX" && pwd -P)" "$E"'
ck "entry runs titania --open on the .lnk" 'grep -q "^Exec=\".*/titania\" --open \".*/Test App.lnk\"$" "$E"'
ck "entry passes desktop-file-validate" '! command -v desktop-file-validate >/dev/null || desktop-file-validate "$E"'
ICON=$(sed -n 's/^Icon=//p' "$E")
ck "icon extracted as PNG into hicolor" 'case $ICON in "$XDG_DATA_HOME"/icons/hicolor/48x48/apps/titania-*.png) head -c 8 "$ICON" | od -An -c | grep -q "P   N   G";; *) false;; esac'
ck "sweep script and autostart entry installed" '[ -x "$XDG_DATA_HOME/titania/shortcut-sweep.sh" ] && grep -q "shortcut-sweep.sh" "$XDG_CONFIG_HOME/autostart/titania-shortcut-sweep.desktop"'

# --open: the target with the shortcut's arguments (verbatim) and working directory
out=$("$TT" --open "$LNK" 2>&1)
ck "--open runs the target with its arguments" 'printf "%s" "$out" | grep -q "ARGS \[.*shelllink.exe\"* args --flag \"two words\"\]"'
ck "--open uses the working directory" 'printf "%s" "$out" | grep -q "CWD \[Z:.*work dir\]"'
out=$("$TT" --open "$S" 2>&1 | grep -v "^\([0-9.]* \)\?\[titania" | head -n 1)   # (runtime notes such as "no Wayland compositor" come first)
ck "--open runs a program directly" 'printf "%s" "$out" | grep -q "SHELLLINK OK\|ARGS"'
# --open (and plain titania) on a Windows Installer package: msiexec /i in the prefix
if [ -f "$B/tests/msi.exe" ] && "$TT" "$B/tests/msi.exe" write "$T/pkg.msi" >/dev/null 2>&1; then
    out=$("$TT" --open "$T/pkg.msi" 2>&1); rc=$?
    ck "--open of a .msi runs msiexec /i" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "msiexec: installing .*pkg.msi"'
    ck "the prefix has msiexec.exe (64- and 32-bit stubs)" '[ -f "$TITANIA_PREFIX/drive_c/windows/system32/msiexec.exe" ] && [ -f "$TITANIA_PREFIX/drive_c/windows/SysWOW64/msiexec.exe" ]'
fi
out=$("$TT" --open "$T/nothing.lnk" 2>&1); rc=$?
ck "--open of a missing/broken .lnk fails" '[ $rc -ne 0 ] && printf "%s" "$out" | grep -q "not a Windows shortcut"'
out=$("$TT" --open "$T/x.msi" 2>&1); rc=$?
ck "--open of a missing .msi fails" '[ $rc -ne 0 ]'

# Startup folder shortcuts are not menu entries; desktop shortcuts are; a document gets xdg-open's icon
ck "save a Startup shortcut" 'mk "$MENU\\Startup\\Autorun.lnk" "$(win "$S")"'
ck "no entry for Startup" '[ -z "$(entry_of Autorun.lnk)" ]'
echo hello >"$T/readme.txt"
ck "save a desktop shortcut to a document" 'mk "C:\\users\\Public\\Desktop\\Readme.lnk" "$(win "$T/readme.txt")"'
D=$(entry_of Readme.lnk)
ck "desktop document entry" '[ -n "$D" ] && grep -qx Icon=text-x-generic "$D"'
ck "a shortcut to a missing target is skipped" 'mk "$MENU\\Gone.lnk" "C:\\no\\such\\program.exe" && [ -z "$(entry_of Gone.lnk)" ]'

# rename: the old entry goes, the new one comes
NEW='C:\users\'$U'\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Test Suite\Renamed App.lnk'
"$TT" "$S" mv "$MENU\\Test Suite\\Test App.lnk" "$NEW" >/dev/null 2>&1
ck "rename removes the old entry" '[ -z "$(entry_of "Test App.lnk")" ] && [ ! -e "$E" ] && [ ! -e "$ICON" ]'
ck "rename makes the new entry" '[ -n "$(entry_of "Renamed App.lnk")" ]'
# delete: the entry goes
"$TT" "$S" rm "$NEW" >/dev/null 2>&1
ck "delete removes the entry" '[ -z "$(entry_of "Renamed App.lnk")" ]'
ck "other entries stay" '[ -n "$(entry_of Readme.lnk)" ]'

# TITANIA_SHORTCUTS=0: no automatic sync
TITANIA_SHORTCUTS=0 mk "$MENU\\Quiet.lnk" "$(win "$S")"
ck "TITANIA_SHORTCUTS=0 makes no entry" '[ -z "$(entry_of Quiet.lnk)" ]'
out=$("$TT" --sync-shortcuts "$TITANIA_PREFIX" 2>&1)
ck "--sync-shortcuts makes it" '[ -n "$(entry_of Quiet.lnk)" ] && printf "%s" "$out" | grep -q "menu entr"'

# a second prefix; --remove-shortcuts PREFIX removes only its entries, a foreign file stays
P2=$T/pfx2
TITANIA_PREFIX=$P2 mk "$MENU\\Other.lnk" "$(win "$S")"
ck "second prefix entry" '[ -n "$(entry_of Other.lnk)" ]'
printf '[Desktop Entry]\nType=Application\nName=not ours\nExec=true\n' >"$A/titania-0123456789abcdef.desktop"
"$TT" --remove-shortcuts "$P2" >/dev/null 2>&1
ck "--remove-shortcuts PREFIX removes that prefix's entries" '[ -z "$(entry_of Other.lnk)" ] && [ -n "$(entry_of Quiet.lnk)" ]'
ck "a file without X-Titania-Owned is never removed" '[ -f "$A/titania-0123456789abcdef.desktop" ]'

# the prefix deleted behind Titania's back: the sweep script removes the entries, then itself
TITANIA_PREFIX=$P2 mk "$MENU\\Other.lnk" "$(win "$S")"
rm -rf "$P2"
sh "$XDG_DATA_HOME/titania/shortcut-sweep.sh"
ck "sweep removes entries of a deleted prefix" '[ -z "$(entry_of Other.lnk)" ] && [ -n "$(entry_of Quiet.lnk)" ]'
ck "sweep keeps itself while entries are left" '[ -f "$XDG_DATA_HOME/titania/shortcut-sweep.sh" ]'
# a sync also drops entries whose .lnk was removed outside Titania
rm -f "$TITANIA_PREFIX/drive_c/users/Public/Desktop/Readme.lnk"
"$TT" --sync-shortcuts "$T/empty-prefix" >/dev/null 2>&1
ck "any sync drops entries whose .lnk is gone" '[ -z "$(entry_of Readme.lnk)" ]'
# Titania uninstalled: entries whose runtime is gone are swept, then the sweep removes itself
for f in "$A"/titania-*.desktop; do grep -q X-Titania-Owned "$f" && sed -i "s|^X-Titania-Runtime=.*|X-Titania-Runtime=$T/uninstalled/titania|" "$f"; done
sh "$XDG_DATA_HOME/titania/shortcut-sweep.sh"
ck "sweep removes entries whose runtime is gone" '[ -z "$(entry_of Quiet.lnk)" ]'
ck "sweep removes itself and its autostart entry when none is left" '[ ! -e "$XDG_DATA_HOME/titania/shortcut-sweep.sh" ] && [ ! -e "$XDG_CONFIG_HOME/autostart/titania-shortcut-sweep.desktop" ]'
ck "no icons left behind" '[ -z "$(find "$XDG_DATA_HOME/icons" -name "titania-*.png" 2>/dev/null)" ]'
# --remove-shortcuts without a prefix: all of them
mk "$MENU\\Last.lnk" "$(win "$S")"
"$TT" --remove-shortcuts >/dev/null 2>&1
ck "--remove-shortcuts removes every entry and the sweep" '[ -z "$(entry_of Last.lnk)" ] && [ ! -e "$XDG_DATA_HOME/titania/shortcut-sweep.sh" ]'

# review 79 F6: a shortcut's %ProgramFiles% is the 64-bit folder whichever runtime syncs (Windows resolves it in the
# 64-bit shell): the same entry from the 64-bit and the 32-bit runtime (bug: the 32-bit sync looked in (x86))
if [ -n "$B32" ] && [ -x "$B32/titania" ]; then
    mkdir -p "$TITANIA_PREFIX/drive_c/Program Files/EnvApp"
    command cp -f "$S" "$TITANIA_PREFIX/drive_c/Program Files/EnvApp/envapp.exe"
    ck "save a %ProgramFiles% shortcut" 'mk "$MENU\\EnvApp.lnk" "%ProgramFiles%\\EnvApp\\envapp.exe"'
    E=$(entry_of EnvApp.lnk)
    ck "64-bit sync: %ProgramFiles% is C:\\Program Files" '[ -n "$E" ]'
    "$TT" --remove-shortcuts "$TITANIA_PREFIX" >/dev/null 2>&1
    ck "removed before the 32-bit sync" '[ -z "$(entry_of EnvApp.lnk)" ]'
    "$B32/titania" --sync-shortcuts "$TITANIA_PREFIX" >/dev/null 2>&1
    ck "32-bit sync: the same entry" '[ -n "$(entry_of EnvApp.lnk)" ] && [ ! -e "$TITANIA_PREFIX/drive_c/Program Files (x86)/EnvApp" ]'
    "$TT" --remove-shortcuts >/dev/null 2>&1
fi

[ $fails -eq 0 ] && echo "SHORTCUTS OK"
