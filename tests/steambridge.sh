#!/bin/sh
# Steam bridge setup (src/steam.cpp) with a scratch Steam installation: legacycompat/steamclient(64).dll stand-ins
# (tests/steamclient_dll.c), ~/.steam/steam.pid naming a stand-in "steam" process, and tests/steambridge.c for the
# checks. What must hold: a Steam game (SteamAppId/SteamGameId/SteamOverlayGameId, or steam_appid.txt beside it)
# gets HKCU\Software\Valve\Steam(\ActiveProcess) and C:\Program Files (x86)\Steam\steamclient*.dll; "pid" is the
# running Steam client and follows a Steam restart, 0 when Steam does not run or the pid file is stale/garbage;
# nothing for other programs, without a Steam installation or with PROTON_DISABLE_LSTEAMCLIENT=1.
# Run from the repository root: tests/steambridge.sh [build-dir]. Prints STEAMBRIDGE SH OK.
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
BT=$(cd "$B" && pwd)/tests
R=$(cd "$B" && pwd)/titania
T=$(mktemp -d "$(cd "$B" && pwd)/steambridge-test.XXXXXX") || exit 1
SPID=
trap '[ -n "$SPID" ] && kill $SPID 2>/dev/null; [ -n "$KEEP" ] || rm -rf "$T"' EXIT
fails=0; n=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); printf '%s\n' "$out" | tail -6; tail -4 "$T/err"; fi; }
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 TITANIA_BUNDLED=0 TITANIA_MSGBOX=auto
unset WAYLAND_DISPLAY TITANIA_DLL_PATH SteamAppId SteamGameId SteamOverlayGameId STEAM_COMPAT_CLIENT_INSTALL_PATH PROTON_DISABLE_LSTEAMCLIENT
SC=steamclient64.dll; [ -f "$BT/$SC" ] || SC=steamclient.dll
# run HOME [VAR=value...] -- program args...: in prefix $P, from the tests directory. np: next fresh prefix (or $PFX)
np() { n=$((n+1)); P=${PFX:-$T/prefix$n}; mkdir -p "$P"; }
run() { _h=$1; shift; _e=; while [ "$1" != -- ]; do _e="$_e $1"; shift; done; shift
    (cd "$BT" && env HOME="$_h" TITANIA_PREFIX="$P" $_e "$R" "$@" 2>"$T/err"); }
start_steam() { "$T/bin/steam" 300 & SPID=$!; echo "$SPID" >"$H/.steam/steam.pid"; }

mkdir -p "$T/bin"; command cp -f "$(command -v sleep)" "$T/bin/steam"
H=$T/home; mkdir -p "$H/.local/share/Steam/legacycompat" "$H/.steam"
for f in steamclient.dll steamclient64.dll GameOverlayRenderer.dll GameOverlayRenderer64.dll; do command cp -f "$BT/$SC" "$H/.local/share/Steam/legacycompat/$f"; done
start_steam

# 1. a game Steam started: the keys, Steam's pid, the client DLL loads through them
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID")
ck "SteamAppId: ActiveProcess names the running Steam and the client" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && [ -L "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll" ]'
for v in SteamGameId SteamOverlayGameId; do
    np; out=$(run "$H" $v=4000 -- steambridge.exe set "$SPID")
    ck "$v marks a Steam game too" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
done
# 2. steam_appid.txt beside the program (a game started outside Steam, as the Steamworks SDK allows)
mkdir -p "$T/game"; command cp -f "$BT/steambridge.exe" "$T/game/"; echo 4000 >"$T/game/steam_appid.txt"
out=$(cd "$BT" && HOME="$H" TITANIA_PREFIX="$T/pgame" "$R" "$T/game/steambridge.exe" set "$SPID" 2>"$T/err")
ck "steam_appid.txt beside the program" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
# 3. same prefix, Steam restarted (new pid): the stale pid is replaced; a dangling DLL link is replaced
PFX=$T/pkeep
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID")
kill $SPID; wait $SPID 2>/dev/null; start_steam
rm -f "$PFX/drive_c/Program Files (x86)/Steam/steamclient64.dll"; ln -s "$T/gone/steamclient64.dll" "$PFX/drive_c/Program Files (x86)/Steam/steamclient64.dll"
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID")
ck "a restarted Steam's new pid; a dangling link is renewed" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
# 4. Steam not running: pid 0 (what Windows Steam leaves at exit), also over a stored live pid
kill $SPID; wait $SPID 2>/dev/null; DEAD=$SPID; SPID=
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set 0)
ck "steam.pid names a process that ended: pid 0" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
unset PFX
sh -c 'sleep 300' & OTHER=$!; echo "$OTHER" >"$H/.steam/steam.pid"
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set 0)
ck "steam.pid names a live process that is not Steam (a recycled pid): pid 0" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
kill $OTHER; wait $OTHER 2>/dev/null
for bad in "" "abc" "12x" "-5" "1" "99999999999999999999" "$DEAD
$DEAD"; do
    printf '%s' "$bad" >"$H/.steam/steam.pid"
    np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set 0)
    ck "steam.pid \"$bad\": pid 0" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
done
rm -f "$H/.steam/steam.pid"; mkfifo "$H/.steam/steam.pid"
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set 0)
ck "steam.pid is a FIFO: not read (no hang), pid 0" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
rm -f "$H/.steam/steam.pid"
# 5. nothing for: a program that is not a Steam game, no Steam installation, PROTON_DISABLE_LSTEAMCLIENT=1
start_steam
np; out=$(run "$H" -- steambridge.exe none)
ck "not a Steam game: nothing" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
np; out=$(run "$H" SteamAppId= -- steambridge.exe none)
ck "an empty SteamAppId is not a Steam game" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
mkdir -p "$T/nosteam"
np; out=$(run "$T/nosteam" SteamAppId=4000 -- steambridge.exe none)
ck "no Steam installation: nothing" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
np; out=$(run "$H" SteamAppId=4000 PROTON_DISABLE_LSTEAMCLIENT=1 -- steambridge.exe none)
ck "PROTON_DISABLE_LSTEAMCLIENT=1: nothing" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
# 6. STEAM_COMPAT_CLIENT_INSTALL_PATH (Steam's compat-tool launch) names the installation
np; out=$(run "$T/nosteam" SteamAppId=4000 STEAM_COMPAT_CLIENT_INSTALL_PATH="$H/.local/share/Steam" -- steambridge.exe set 0)
ck "STEAM_COMPAT_CLIENT_INSTALL_PATH" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && [ -L "$P/drive_c/Program Files (x86)/Steam/steamclient.dll" ]'
[ $fails -eq 0 ] && echo "STEAMBRIDGE SH OK"
