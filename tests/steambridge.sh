#!/bin/sh
# Steam bridge setup (src/steam.cpp) with a scratch Steam installation: legacycompat/steamclient(64).dll stand-ins
# (tests/steamclient_dll.c), ~/.steam/steam.pid naming a stand-in "steam" process, and tests/steambridge.c for the
# checks. What must hold: a Steam game (SteamAppId/SteamGameId/SteamOverlayGameId, or steam_appid.txt beside it)
# gets HKCU\Software\Valve\Steam(\ActiveProcess) and C:\Program Files (x86)\Steam\steamclient*.dll; "pid" is the
# running Steam client and follows a Steam restart, 0 when Steam does not run or the pid file is stale/garbage;
# nothing for other programs, without a Steam installation or with PROTON_DISABLE_LSTEAMCLIENT=1.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/steambridge.sh [build-dir [CASE...]] (no case: all). Prints
# STEAMBRIDGE SH OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
CASES="game host marks restart badpid badpid_edge nothing compat links kept nols proton parent stages xproc perf"
B=${1:-build}; [ $# = 0 ] || shift
BT=$(cd "$B" && pwd)/tests
R=$(cd "$B" && pwd)/titania
T=$(mktemp -d "$(cd "$B" && pwd)/steambridge-test.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0; n=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); printf '%s\n' "$out" | tail -6; tail -4 "$T/err"; fi; }
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 TITANIA_BUNDLED=0 TITANIA_MSGBOX=auto
unset TITANIA_DLL_PATH SteamAppId SteamGameId SteamOverlayGameId STEAM_COMPAT_APP_ID STEAM_COMPAT_CLIENT_INSTALL_PATH PROTON_DISABLE_LSTEAMCLIENT WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
SC=steamclient64.dll; [ -f "$BT/$SC" ] || SC=steamclient.dll
# run HOME [VAR=value...] -- program args...: in prefix $P, from the tests directory. np: next fresh prefix, its programs run beside the
# service hosts, as a game does for the user; op: one that was there before, without them (what src/steam.cpp writes needs no service)
np() { n=$((n+1)); P=$T/prefix$n; mkdir -p "$P"; }
op() { n=$((n+1)); P=$T/prefix$n; old_prefix "$P"; }
run() { _h=$1; shift; _e=; while [ "$1" != -- ]; do _e="$_e $1"; shift; done; shift
    (cd "$BT" && env HOME="$_h" TITANIA_PREFIX="$P" $_e "$R" "$@" 2>"$T/err"); }
# (bug: until it is the program, it is a bash that swallows SIGTERM: a kill at once was lost, and wait lasted 300 s)
start_steam() { "$BIN/steam" 300 & SPID=$!; await '[ "$(cat /proc/$SPID/comm)" = steam ]'; echo "$SPID" >"$H/.steam/steam.pid"; }

# each case has a home directory and a stand-in Steam of its own
BIN=$T/bin; mkdir -p "$BIN"; command cp -f "$(command -v sleep)" "$BIN/steam"
steam_home() {
H=$T/home; mkdir -p "$H/.local/share/Steam/legacycompat" "$H/.steam"
for f in steamclient.dll steamclient64.dll GameOverlayRenderer.dll GameOverlayRenderer64.dll; do command cp -f "$BT/$SC" "$H/.local/share/Steam/legacycompat/$f"; done
command cp -f "$BT/steambridge.exe" "$H/.local/share/Steam/legacycompat/SteamService.exe"
mkdir -p "$T/nosteam"
trap '[ -z "$SPID" ] || kill $SPID 2>/dev/null' EXIT
start_steam
}

game() { steam_home
# 1. a game Steam started: the keys, Steam's pid, the client DLL loads through them, steam.exe and HKLM InstallPath
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID" exe)
ck "SteamAppId: ActiveProcess names the running Steam, HKLM InstallPath, steam.exe" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && [ -f "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll" ] && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll" ] && [ -f "$P/drive_c/Program Files (x86)/Steam/steam.exe" ] && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steam.exe" ] && cmp -s "$H/.local/share/Steam/legacycompat/steamclient64.dll" "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll"'
}

host() { steam_home
# the Steam client is a process to the game: it can be asked, and nothing the game does reaches it (topic 581)
np; out=$(run "$H" SteamAppId=4000 -- procscope_581.exe host "$SPID")
ck "the game sees Steam as a process and cannot change it" 'printf "%s" "$out" | grep -q "^HOST OK" && kill -0 $SPID && [ "$(sed -n "s/^State:[^A-Z]*\([A-Z]\).*/\1/p" /proc/$SPID/status)" = S ]'
}

marks() { steam_home
for v in SteamGameId SteamOverlayGameId STEAM_COMPAT_APP_ID; do
    op; out=$(run "$H" $v=4000 -- steambridge.exe set "$SPID" exe)
    ck "$v marks a Steam game too" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
done
# 2. steam_appid.txt beside the program (a game started outside Steam, as the Steamworks SDK allows)
mkdir -p "$T/game"; command cp -f "$BT/steambridge.exe" "$T/game/"; echo 4000 >"$T/game/steam_appid.txt"
op; out=$(cd "$BT" && HOME="$H" TITANIA_PREFIX="$P" "$R" "$T/game/steambridge.exe" set "$SPID" exe 2>"$T/err")
ck "steam_appid.txt beside the program" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
}

restart() { steam_home
# 3. same prefix, Steam restarted (new pid): the stale pid is replaced (our steam.exe link is not mistaken for a
#    Windows Steam install); dangling DLL and steam.exe links are replaced
op; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID" exe)
kill $SPID; wait $SPID 2>/dev/null; start_steam
rm -f "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll" "$P/drive_c/Program Files (x86)/Steam/steam.exe"
ln -s "$T/gone/steamclient64.dll" "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll"
ln -s "$T/gone/SteamService.exe" "$P/drive_c/Program Files (x86)/Steam/steam.exe"
out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID" exe)
ck "a restarted Steam's new pid; dangling DLL and steam.exe links are renewed" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && [ -f "$P/drive_c/Program Files (x86)/Steam/steam.exe" ] && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steam.exe" ] && [ -f "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll" ] && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll" ]'
# 4. Steam not running: pid 0 (what Windows Steam leaves at exit), also over a stored live pid
kill $SPID; wait $SPID 2>/dev/null; SPID=
out=$(run "$H" SteamAppId=4000 -- steambridge.exe set 0)
ck "steam.pid names a process that ended: pid 0" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
}

badpid() { steam_home
kill $SPID; wait $SPID 2>/dev/null; SPID=
sh -c 'sleep 300' & OTHER=$!; echo "$OTHER" >"$H/.steam/steam.pid"
op; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set 0)
ck "steam.pid names a live process that is not Steam (a recycled pid): pid 0" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
kill $OTHER; wait $OTHER 2>/dev/null
for bad in "" "abc" "12x" "-5"; do
    printf '%s' "$bad" >"$H/.steam/steam.pid"
    op; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set 0)
    ck "steam.pid \"$bad\": pid 0" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
done
}

badpid_edge() { steam_home
kill $SPID; wait $SPID 2>/dev/null; DEAD=$SPID; SPID=
for bad in "1" "99999999999999999999" "$DEAD
$DEAD"; do
    printf '%s' "$bad" >"$H/.steam/steam.pid"
    op; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set 0)
    ck "steam.pid \"$bad\": pid 0" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
done
rm -f "$H/.steam/steam.pid"; mkfifo "$H/.steam/steam.pid"
op; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set 0)
ck "steam.pid is a FIFO: not read (no hang), pid 0" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
}

nothing() { steam_home
# 5. nothing for: a program that is not a Steam game, no Steam installation, PROTON_DISABLE_LSTEAMCLIENT=1
op; out=$(run "$H" -- steambridge.exe none)
ck "not a Steam game: nothing" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
op; out=$(run "$H" SteamAppId= -- steambridge.exe none)
ck "an empty SteamAppId is not a Steam game" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
op; out=$(run "$T/nosteam" SteamAppId=4000 -- steambridge.exe none)
ck "no Steam installation: nothing" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
op; out=$(run "$H" SteamAppId=4000 PROTON_DISABLE_LSTEAMCLIENT=1 -- steambridge.exe none)
ck "PROTON_DISABLE_LSTEAMCLIENT=1: nothing" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
}

compat() { steam_home
# 6. STEAM_COMPAT_CLIENT_INSTALL_PATH (Steam's compat-tool launch) names the installation (also without SteamAppId,
#    as when Steam runs legacycompat/iscriptevaluator.exe)
op; out=$(run "$T/nosteam" SteamAppId=4000 STEAM_COMPAT_CLIENT_INSTALL_PATH="$H/.local/share/Steam" -- steambridge.exe set 0 exe)
ck "STEAM_COMPAT_CLIENT_INSTALL_PATH" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && [ -f "$P/drive_c/Program Files (x86)/Steam/steamclient.dll" ] && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steamclient.dll" ] && [ -f "$P/drive_c/Program Files (x86)/Steam/steam.exe" ] && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steam.exe" ]'
op; out=$(run "$T/nosteam" STEAM_COMPAT_CLIENT_INSTALL_PATH="$H/.local/share/Steam" -- steambridge.exe set 0 exe)
ck "STEAM_COMPAT_CLIENT_INSTALL_PATH alone (install script helper)" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && [ -f "$P/drive_c/Program Files (x86)/Steam/steam.exe" ] && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steam.exe" ]'
op; out=$(run "$H" STEAM_COMPAT_CLIENT_INSTALL_PATH="$T/nosteam" -- steambridge.exe none)
ck "bogus STEAM_COMPAT_CLIENT_INSTALL_PATH without SteamAppId: nothing" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
}

links() { steam_home
# 7. re-check N1: links in the prefix are not followed: nothing is created or removed outside it
np; alone "$P"; mkdir -p "$P/drive_c" "$T/outside"; ln -s "$T/outside" "$P/drive_c/Program Files (x86)"
out=$(run "$H" SteamAppId=4000 -- steambridge.exe none)
ck "\"Program Files (x86)\" a link out of the prefix: nothing created there" '[ -z "$(ls -A "$T/outside")" ]'
np; alone "$P"; mkdir -p "$P/drive_c/Program Files (x86)" "$T/outside2"; ln -s "$T/outside2" "$P/drive_c/Program Files (x86)/Steam"; ln -s "$T/gone" "$T/outside2/steamclient64.dll"
out=$(run "$H" SteamAppId=4000 -- steambridge.exe none)
ck "\"Steam\" a link out of the prefix: nothing created or removed there" '[ "$(ls -A "$T/outside2")" = steamclient64.dll ] && [ -L "$T/outside2/steamclient64.dll" ]'
}

kept() { steam_home
# 8. re-check N2/M3: a Windows Steam client (or a migrated Proton prefix's copied steam.exe) keeps SteamExe, HKLM
#    InstallPath and its regular steam.exe, but still gets the client DLL links and the ActiveProcess pid; a SteamExe that names nothing does not
op; mkdir -p "$P/drive_c/Steam2"; echo x >"$P/drive_c/Steam2/steam.exe"
out=$(run "$H" -- steambridge.exe preset 'C:\Steam2\steam.exe'); out=$(run "$H" SteamAppId=4000 -- steambridge.exe kept "$SPID" 'C:\Steam2\steam.exe')
ck "a Windows Steam in the prefix keeps SteamExe/InstallPath, still gets client DLLs and the pid" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && [ -f "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll" ] && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steamclient64.dll" ] && [ ! -e "$P/drive_c/Program Files (x86)/Steam/steam.exe" ]'
op; mkdir -p "$P/drive_c/Program Files (x86)/Steam"; printf 'user-steam' >"$P/drive_c/Program Files (x86)/Steam/steam.exe"
out=$(run "$H" -- steambridge.exe preset 'C:\Program Files (x86)\Steam\steam.exe'); out=$(run "$H" SteamAppId=4000 -- steambridge.exe kept "$SPID" 'C:\Program Files (x86)\Steam\steam.exe')
ck "a regular C:\\Program Files (x86)\\Steam\\steam.exe is never overwritten" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steam.exe" ] && [ "$(cat "$P/drive_c/Program Files (x86)/Steam/steam.exe")" = user-steam ]'
op; out=$(run "$H" -- steambridge.exe preset 'C:\Nowhere\steam.exe'); out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID" exe)
ck "a SteamExe naming no file is replaced" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
}

nols() { steam_home
# 9. re-check N3 + Topic 523 (x86-64: the stand-in imports tier0_s64.dll and ttnosuch.dll): without lsteamclient the
#    client is not redirected, tier0_s64.dll is NOT rewritten to ntdll.dll stubs, and its load fails cleanly on tier0_s64.dll
if [ "$SC" = steamclient64.dll ]; then
    mkdir -p "$T/nols"; command cp -f "$BT/steambridge.exe" "$BT/$SC" "$T/nols/"
    op; out=$(cd "$T/nols" && HOME="$T/nosteam" TITANIA_PREFIX="$P" TITANIA_DEBUG=1 "$R" "$T/nols/steambridge.exe" load-fails "$SC" 2>"$T/err")
    ck "an unredirected Windows Steam client does not rewrite tier0_s64.dll to ntdll stubs" \
        'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && grep -q "lsteamclient.dll not found" "$T/err" && grep -q "cannot load dependency tier0_s64.dll" "$T/err" && ! grep -q "tier0_s64.dll!Plat_DebugString unresolved" "$T/err"'
fi
}

proton() { steam_home
# 10. Topic 523: Proton discovery via STEAM_COMPAT_CLIENT_INSTALL_PATH + libraryfolders.vdf (preferring a Proton that
#     ships lsteamclient.dll over a newer one without it), plus LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR on steamclient(64).dll
ARCH_WINE=x86_64-windows; ARCH_UNIX=x86_64-unix; [ "$SC" = steamclient.dll ] && { ARCH_WINE=i386-windows; ARCH_UNIX=i386-unix; }
mkdir -p "$T/sc523/steamapps/common/Proton - NoLsteam/files/lib/wine/dxvk" \
         "$T/lib523/steamapps/common/Proton - Secondary/files/lib/wine/$ARCH_WINE" \
         "$T/lib523/steamapps/common/Proton - Secondary/files/lib/wine/$ARCH_UNIX" \
         "$T/alone523"
command cp -f "$BT/lsteamclient.dll" "$T/lib523/steamapps/common/Proton - Secondary/files/lib/wine/$ARCH_WINE/lsteamclient.dll"
command cp -f "$BT/$ARCH_UNIX/unixtest.so" "$T/lib523/steamapps/common/Proton - Secondary/files/lib/wine/$ARCH_UNIX/lsteamclient.so"
command cp -f "$BT/steambridge.exe" "$BT/$SC" "$T/alone523/"
# Give the no-lsteamclient Proton a strictly newer mtime to verify lsteamclient preference wins over mtime
touch -t 203001010000 "$T/lib523/steamapps/common/Proton - Secondary/files/lib/wine"
touch -t 203501010000 "$T/sc523/steamapps/common/Proton - NoLsteam/files/lib/wine"
cat >"$T/sc523/steamapps/libraryfolders.vdf" <<EOF
"libraryfolders"
{
	// comment line
	"0"
	{
		"path"		"$T/sc523"
	}
	"1"
	{
		"path"		"$T/lib523"
	}
}
EOF
np; out=$(cd "$T/alone523" && env -u TITANIA_PROTON HOME="$T/nosteam" STEAM_COMPAT_CLIENT_INSTALL_PATH="$T/sc523" TITANIA_PREFIX="$P" "$R" "$T/alone523/steambridge.exe" load-dll-dir "$SC" 2>"$T/err")
ck "Proton multi-library discovery (STEAM_COMPAT_CLIENT_INSTALL_PATH + libraryfolders.vdf + lsteamclient preference + LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR)" \
    'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
ck "the stubs of the redirected client are not in the default log" '! grep -q "unresolved, stubbing" "$T/err"'
if [ "$SC" = steamclient64.dll ]; then
    out=$(cd "$T/alone523" && env -u TITANIA_PROTON HOME="$T/nosteam" STEAM_COMPAT_CLIENT_INSTALL_PATH="$T/sc523" TITANIA_PREFIX="$P" TITANIA_DEBUG=1 "$R" "$T/alone523/steambridge.exe" load-dll-dir "$SC" 2>"$T/err")
    ck "with TITANIA_DEBUG=1 they are" 'grep -q "tier0_s64.dll!Plat_DebugString unresolved, stubbing" "$T/err"'
fi
}

parent() { steam_home
# 11. Topic 438 (P0-2): Proton-model Windows steam.exe parent launcher (--builtin steam)
#     (timeout: steam.exe never waits for the service hosts, which run while it does; it ended with the game)
np; out=$(cd "$BT" && HOME="$H" TITANIA_PREFIX="$P" SteamAppId=4000 timeout 60 "$R" --builtin steam -- "$BT/steambridge.exe" parent 42 "arg with spaces" 2>"$T/err"); rc=$?
ck "--builtin steam: parent is C:\\Program Files (x86)\\Steam\\steam.exe, ActiveProcess pid==ppid, exit code 42" '[ $rc -eq 42 ] && printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && [ -f "$P/drive_c/Program Files (x86)/Steam/steam.exe" ] && [ ! -L "$P/drive_c/Program Files (x86)/Steam/steam.exe" ]'
# After steam.exe parent exits, ActiveProcess\pid is cleared to 0 (no stale pid)
out=$(run "$T/nosteam" -- steambridge.exe check-pid 0)
ck "--builtin steam clears ActiveProcess\\pid to 0 on exit" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
}

stages() { steam_home
# 12. Wave 643: multi-stage --builtin steam launcher (PR_SET_CHILD_SUBREAPER) keeps steam.exe alive
#     and ActiveProcess\pid valid while a detached grandchild outlives the bootstrapper, then clears pid on exit
np; out=$(cd "$BT" && HOME="$H" TITANIA_PREFIX="$P" SteamAppId=4000 timeout 60 "$R" --builtin steam -- "$BT/steambridge.exe" spawn-grandchild 42 'C:\gc_ok.txt' 2>"$T/err"); rc=$?
ck "--builtin steam multi-stage: stays alive + keeps ActiveProcess\\pid for detached grandchild, returns bootstrapper code 42" \
    '[ $rc -eq 42 ] && printf "%s" "$out" | grep -q "^STEAMBRIDGE OK" && grep -q "^GRANDCHILD OK$" "$P/drive_c/gc_ok.txt"'
out=$(run "$T/nosteam" -- steambridge.exe check-pid 0)
ck "--builtin steam multi-stage: ActiveProcess\\pid cleared to 0 after grandchild exits" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
}

xproc() { steam_home
# 13. Wave 643: cross-process lazy tt_steam_presented_pid allows OpenProcess(ActiveProcess\pid) from a
#     process without Steam env vars in the same prefix, while rejecting arbitrary host PIDs
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID" exe)
ck "xproc setup: Steam process publishes ActiveProcess\\pid" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
sleep 300 & OTHER=$!
out=$(run "$H" -- steambridge.exe xproc-open "$SPID" "$OTHER")
kill $OTHER 2>/dev/null; wait $OTHER 2>/dev/null
ck "cross-process OpenProcess(ActiveProcess\\pid) without Steam env succeeds and rejects host PIDs" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
}

perf() { steam_home
# 14. BDO Steam/proclist perf: negative/positive TTL + reg_gen caching in tt_steam_presented_pid
#     (a) --builtin steam: repeated non-Steam & Linux-Steam PID probes stay fast and keep ppid openable
sleep 300 & OTHER=$!
np; out=$(cd "$BT" && HOME="$H" TITANIA_PREFIX="$P" SteamAppId=4000 timeout 60 "$R" --builtin steam -- "$BT/test_bdo_steam_perf_1440.exe" probe-builtin "$SPID" "$OTHER" 2>"$T/err")
ck "--builtin steam rapid non-Steam PID probes stay fast and reject non-prefix PIDs" 'printf "%s" "$out" | grep -q "^TEST_BDO_STEAM_PERF_1440 OK"'

#     (b) xproc: probing OTHER first caches SPID before returning 0, so deleting steam.pid + 1000 OTHER probes still lets OpenProcess(SPID) succeed
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID" exe)
ck "perf xproc setup" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
out=$(run "$H" -- test_bdo_steam_perf_1440.exe probe-xproc "$SPID" "$OTHER" "$H/.steam/steam.pid")
ck "xproc caches SPID before only_if check and does not re-read steam.pid on bogus probes" 'printf "%s" "$out" | grep -q "^TEST_BDO_STEAM_PERF_1440 OK"'
echo "$SPID" >"$H/.steam/steam.pid"

#     (c) mid-run ActiveProcess\pid update invalidates negative cache immediately via tt_reg_generation()
np; out=$(run "$H" -- test_bdo_steam_perf_1440.exe probe-regupdate "$SPID" "$OTHER")
ck "mid-run ActiveProcess\\pid write invalidates negative presented_steam cache immediately" 'printf "%s" "$out" | grep -q "^TEST_BDO_STEAM_PERF_1440 OK"'

#     (d) killing Linux Steam is observed immediately with zero 1 s stale window
np; out=$(run "$H" SteamAppId=4000 -- steambridge.exe set "$SPID" exe)
ck "perf exit setup" 'printf "%s" "$out" | grep -q "^STEAMBRIDGE OK"'
rm -f "$T/exit_ready" "$T/exit_killed" "$T/exit_out"
run "$H" -- test_bdo_steam_perf_1440.exe probe-exit "$SPID" "$T/exit_ready" "$T/exit_killed" >"$T/exit_out" &
PROBER=$!
await '[ -f "$T/exit_ready" ] || ! kill -0 $PROBER 2>/dev/null'
kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
: >"$T/exit_killed"
wait $PROBER 2>/dev/null
out=$(cat "$T/exit_out")
SPID=
kill $OTHER 2>/dev/null; wait $OTHER 2>/dev/null
ck "killing Linux Steam invalidates OpenProcess(SPID) immediately with zero stale window" 'printf "%s" "$out" | grep -q "^TEST_BDO_STEAM_PERF_1440 OK"'
}

cases "$@"
[ $fails -eq 0 ] && echo "STEAMBRIDGE SH OK"
