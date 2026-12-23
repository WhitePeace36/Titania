#!/bin/sh
# The .NET runtime entries of src/redist.cpp (dotnet<major>[x86], aspnet<major>[x86]) and their trigger,
# src/redist_dotnet.cpp, without network: a signed stand-in for Microsoft's runtime bundles (tests/vcredist_fake.c, the
# windowsdesktop-runtime/aspnetcore-runtime mode) behind file:// links, and a stand-in apphost (tests/netcore_apphost.c,
# with the apphost's bundle placeholder) next to a runtimeconfig.json. Checks: the framework and roll-forward policy
# pick the major (Minor, LatestPatch, Disable, Major, LatestMajor, the older rollForwardOnNoCandidateFx,
# DOTNET_ROLL_FORWARD), a version already in the prefix installs nothing, self-contained programs and plain programs
# need nothing, NETCore + AspNetCore install both in one run, a single-file bundle's embedded runtimeconfig.json,
# `dotnet.exe app.dll` (and --roll-forward, --fx-version), the x86 runtime for a 32-bit apphost, and IL-only assemblies in
# a 32-bit CoreCLR process (src/loader.cpp, coreclr_il_image).
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/redist_netcore.sh [build-dir [build32-dir [CASE...]]]
# (no case: all). Prints REDIST NETCORE OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
CASES="policy groups aspnet order others both empty nothing bundle dotnet failure x86"
B=${1:-build}
B32=${2:-}; [ $# -lt 2 ] && set -- || shift 2
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "SKIP: no openssl command"; exit 0; }
T=$(mktemp -d "$(cd "$B" && pwd)/redist-netcore.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
make_fixtures() {
    python3 -I tests/authenticode_sign.py "$B/tests/vcredist_fake.exe" "$S/good.exe" --ca "$S/ca" --subject "/O=Microsoft Corporation/CN=.NET" &&
    python3 -I tests/authenticode_sign.py "$B/tests/vcredist_fake.exe" "$S/corp.exe" --ca "$S/ca" --subject "/O=Microsoft Corporation/CN=Microsoft Corporation"
}
fixtures "$B/tests/vcredist_fake.exe" tests/authenticode_sign.py
export TITANIA_VCREDIST_TEST_ROOT=$S/ca/root.pem TITANIA_TEST_HOOKS=1 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 TITANIA_REDIST_UI=0
unset TITANIA_VCREDIST TITANIA_PREFIX DOTNET_ROLL_FORWARD WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
for m in 6 8 9 10; do
    for a in X64 X86; do
        x=; [ $a = X86 ] && x=X86
        export TITANIA_REDIST_URL_DOTNET$m${x}_$a="file://$S/good.exe" TITANIA_REDIST_SHA256_DOTNET$m${x}_$a=-
        f=good.exe; [ $m = 8 ] || [ $m = 9 ] && f=corp.exe   # ASP.NET Core 8 and 9: signed by "Microsoft Corporation"
        export TITANIA_REDIST_URL_ASPNET$m${x}_$a="file://$S/$f" TITANIA_REDIST_SHA256_ASPNET$m${x}_$a=-
    done
done
old() { old_prefix "$@"; }   # an existing prefix: no VC++ install of a new one. The case policy runs beside the service hosts, as for the user
state() { grep -q "^state=$2\$" "$1/redist-$3.state" 2>/dev/null; }
fw() { [ -f "$1/drive_c/$2/dotnet/shared/$3/$4/$3.deps.json" ]; }
# each case has a program, prefixes and a cache of its own
app() { export XDG_CACHE_HOME=$T/cache; A=$T/app; mkdir -p "$A"; cp "$B/tests/netcore_apphost.exe" "$A/Game.exe"; }
rc() { printf '%s\n' "$1" >"$A/Game.runtimeconfig.json"; }
desk() { rc "{ \"runtimeOptions\": { \"tfm\": \"net$1\", $2 \"framework\": { \"name\": \"Microsoft.WindowsDesktop.App\", \"version\": \"$1\" } } }"; }
run() { TITANIA_PREFIX=$1 "$R" "${2:-$A/Game.exe}" >"$T/out" 2>&1; }
ran() { grep -q "^APPHOST RAN 0 dotnet=1" "$T/out"; }

policy() { app
# the default policy (Minor): the program waits for its major's runtime, then starts
P=$T/p1; old "$P" hosts; desk 8.0.0
run "$P"
ck "Minor: .NET 8 installed before the program starts" 'state "$P" installed dotnet8 && fw "$P" "Program Files" Microsoft.WindowsDesktop.App 8.0.34 && fw "$P" "Program Files" Microsoft.NETCore.App 8.0.34 && ran || { cat "$T/out"; false; }'
ck "the notice names the runtime" 'grep -q "the .NET runtime the program needs is not in this prefix: installing Microsoft.s .NET Desktop Runtime 8 now" "$T/out"'
ck "only the program's architecture" '[ ! -e "$P/redist-dotnet8x86.state" ] && [ ! -d "$P/drive_c/Program Files (x86)/dotnet" ]'
ck "silent command line" 'grep -q "^windowsdesktop-runtime-8.0.34-win.x64.exe: /install /quiet /norestart /log " "$P/drive_c/netfake_x64.txt"'
run "$P"
ck "second start: nothing installed" 'ran && [ "$(wc -l <"$P/drive_c/netfake_x64.txt")" -eq 1 ] && ! grep -q installing "$T/out"'
desk 8.0.20
run "$P"
ck "an older patch is satisfied by 8.0.34" 'ran && [ "$(wc -l <"$P/drive_c/netfake_x64.txt")" -eq 1 ]'
desk 8.0.40
run "$P"
ck "a newer patch than Titania's installer: said, nothing installed" 'grep -q "needs Microsoft.WindowsDesktop.App 8.0.40 (roll forward: Minor); Titania has no installer" "$T/out" && [ "$(wc -l <"$P/drive_c/netfake_x64.txt")" -eq 1 ]'
desk 6.0.0
run "$P"
ck "Minor does not roll 6 to 8: .NET 6 installed" 'state "$P" installed dotnet6 && fw "$P" "Program Files" Microsoft.WindowsDesktop.App 6.0.36 && ran'
# the policies against what is there (8.0.34 and 6.0.36)
desk 7.0.0
run "$P"
ck "Minor: no .NET 7 installer" 'grep -q "needs Microsoft.WindowsDesktop.App 7.0.0 (roll forward: Minor); Titania has no installer" "$T/out" && [ ! -e "$P/redist-dotnet9.state" ]'
desk 7.0.0 '"rollForward": "Major",'
run "$P"
ck "Major: 7 rolls to the 8.0.34 there" 'ran && ! grep -q "Titania has no installer" "$T/out" && [ ! -e "$P/redist-dotnet9.state" ]'
desk 6.0.30 '"rollForward": "Disable",'
run "$P"
ck "Disable: 6.0.30 exactly, Titania has 6.0.36 only" 'grep -q "needs Microsoft.WindowsDesktop.App 6.0.30 (roll forward: Disable)" "$T/out"'
desk 8.0.34 '"rollForward": "Disable",'
run "$P"
ck "Disable: 8.0.34 exactly is there" 'ran && ! grep -q "roll forward" "$T/out"'
desk 8.1.0 '"rollForward": "LatestPatch",'
run "$P"
ck "LatestPatch: 8.1 is no 8.0" 'grep -q "needs Microsoft.WindowsDesktop.App 8.1.0 (roll forward: LatestPatch)" "$T/out"'
desk 7.0.0 '"rollForwardOnNoCandidateFx": 2,'
run "$P"
ck "rollForwardOnNoCandidateFx 2 is Major" 'ran && ! grep -q "Titania has no installer" "$T/out"'
desk 7.0.0
DOTNET_ROLL_FORWARD=LatestMajor run "$P"
ck "DOTNET_ROLL_FORWARD" 'ran && ! grep -q "Titania has no installer" "$T/out"'
# DOTNET_ROLL_FORWARD over the runtimeconfig.json's settings (bug: below them, review 135 F2)
desk 7.0.0 '"rollForward": "Minor",'
DOTNET_ROLL_FORWARD=Major run "$P"
ck "DOTNET_ROLL_FORWARD over the runtimeconfig.json's policy" 'ran && ! grep -q "Titania has no installer" "$T/out"'
desk 8.0.0 '"rollForward": "Minor",'
DOTNET_ROLL_FORWARD=Disable run "$P"
ck "DOTNET_ROLL_FORWARD=Disable over the runtimeconfig.json's Minor" 'grep -q "8.0.0 (roll forward: Disable)" "$T/out"'
}
empty() { app
# Major in an empty prefix: the lowest major Titania has at or above the request
P=$T/p2; old "$P"; desk 7.0.0 '"rollForward": "LatestMajor",'
run "$P"
ck "LatestMajor in an empty prefix: .NET 8" 'state "$P" installed dotnet8 && [ ! -e "$P/redist-dotnet9.state" ] && ran'
}
both() { app
# NETCore.App and AspNetCore.App: both entries in one run; NETCore alone is the Desktop Runtime's
P=$T/p3; old "$P"
rc '{"runtimeOptions":{"tfm":"net9.0","frameworks":[{"name":"Microsoft.NETCore.App","version":"9.0.0"},{"name":"Microsoft.AspNetCore.App","version":"9.0.0"}]}}'
run "$P"
ck "NETCore + AspNetCore 9" 'state "$P" installed dotnet9 && state "$P" installed aspnet9 && fw "$P" "Program Files" Microsoft.AspNetCore.App 9.0.23 && ran || { cat "$T/out"; false; }'
}
aspnet() { app
# AspNetCore.App alone: the ASP.NET Core Runtime has no NETCore.App, the Desktop Runtime of its major comes first (bug: the
# program got ASP.NET Core only and still did not start, review 135 F1)
P=$T/p3a; old "$P"
rc '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.AspNetCore.App","version":"8.0.0"}}}'
run "$P"
ck "AspNetCore 8 alone: the Desktop Runtime 8 first, then ASP.NET Core 8" 'state "$P" installed dotnet8 && state "$P" installed aspnet8 && fw "$P" "Program Files" Microsoft.NETCore.App 8.0.34 &&
    [ "$(cut -d- -f1 "$P/drive_c/netfake_x64.txt" | tr "\n" " ")" = "windowsdesktop aspnetcore " ] && ran || { cat "$T/out"; false; }'
run "$P"
ck "AspNetCore 8 alone, second start: nothing installed" 'ran && [ "$(wc -l <"$P/drive_c/netfake_x64.txt")" -eq 2 ]'
}
order() { app
# --install-redist: aspnet8 alone is refused while its Desktop Runtime is missing; with it, in order; the groups
P=$T/p3b; old "$P"
"$R" --install-redist aspnet8 "$P" >"$T/out" 2>&1; rc=$?
ck "--install-redist aspnet8 alone: refused, names what it needs" '[ $rc -ne 0 ] && grep -q "it needs the Microsoft .NET Desktop Runtime 8 first (titania --install-redist dotnet8)" "$T/out" && [ ! -e "$P/drive_c/netfake_x64.txt" ]'
"$R" --install-redist aspnet8,dotnet8 "$P" >"$T/out" 2>&1; rc=$?
ck "--install-redist aspnet8,dotnet8: the Desktop Runtime first" '[ $rc -eq 0 ] && state "$P" installed aspnet8 && [ "$(head -1 "$P/drive_c/netfake_x64.txt" | cut -d- -f1)" = windowsdesktop ] || { cat "$T/out"; false; }'
}
others() { app
# any Microsoft.NETCore.App of the major will do for ASP.NET Core (review 135 R1): another patch of the Desktop Runtime, or
# the plain .NET Runtime; the pinned Desktop Runtime is not installed then
netrt() { d="$1/drive_c/Program Files/dotnet"; mkdir -p "$d/shared/$2/$3"; : >"$d/dotnet.exe"; echo '{}' >"$d/shared/$2/$3/$2.deps.json"; }
P=$T/p3d; old "$P"; netrt "$P" Microsoft.NETCore.App 8.0.20; netrt "$P" Microsoft.WindowsDesktop.App 8.0.20
"$R" --install-redist aspnet8 "$P" >"$T/out" 2>&1; rc=$?
ck "--install-redist aspnet8 with Desktop Runtime 8.0.20: installed, no other Desktop Runtime" '[ $rc -eq 0 ] && state "$P" installed aspnet8 && [ ! -e "$P/redist-dotnet8.state" ] || { cat "$T/out"; false; }'
P=$T/p3e; old "$P"; netrt "$P" Microsoft.NETCore.App 8.0.10
rc '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.AspNetCore.App","version":"8.0.0"}}}'
run "$P"
ck "AspNetCore 8 alone with the plain .NET Runtime 8.0.10: ASP.NET Core only" 'state "$P" installed aspnet8 && [ ! -e "$P/redist-dotnet8.state" ] && [ "$(cat "$P/drive_c/netfake_x64.txt" | wc -l)" -eq 1 ] && ran || { cat "$T/out"; false; }'
}
groups() { app
P=$T/p3c; old "$P"
timeout 300 "$R" --install-redist dotnet,aspnet,dotnet "$P" >"$T/out" 2>&1; rc=$?
n=0; for m in 6 8 9 10; do for x in "" x86; do state "$P" installed dotnet$m$x && state "$P" installed aspnet$m$x && n=$((n+1)); done; done
ck "--install-redist dotnet,aspnet,dotnet: all 16, each once (bug: a duplicate never ended)" '[ $rc -eq 0 ] && [ $n -eq 8 ] && [ "$(cat "$P"/drive_c/netfake_*.txt | wc -l)" -eq 16 ] || { tail -5 "$T/out"; false; }'
rc '{"runtimeOptions":{"framework":{"name":"Microsoft.Bogus.App","version":"9.0.0"}}}'
run "$P"
ck "an unknown framework: said" 'grep -q "needs the .NET framework Microsoft.Bogus.App 9.0.0, which Titania cannot install" "$T/out"'
}
nothing() { app
# nothing to do
P=$T/p4; old "$P"
rc '{"runtimeOptions":{"tfm":"net8.0","includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.0"}]}}'
run "$P"
ck "self-contained: nothing" '[ ! -e "$P/redist-dotnet8.state" ] && grep -q "^APPHOST RAN 0 dotnet=0" "$T/out"'
rc '{"runtimeOptions": {"framework": ['
run "$P"
ck "broken JSON: said, nothing" 'grep -q "is not valid JSON" "$T/out" && grep -q "^APPHOST RAN" "$T/out" && ! ls "$P"/redist-*.state >/dev/null 2>&1'
desk 8.0.0; cp "$B/tests/hello.exe" "$A/Game.exe"
run "$P"
ck "not an apphost: the runtimeconfig.json beside it is not read" '! ls "$P"/redist-*.state >/dev/null 2>&1'
cp "$B/tests/netcore_apphost.exe" "$A/Game.exe"
TITANIA_VCREDIST=0 run "$P"
ck "TITANIA_VCREDIST=0: nothing" '! ls "$P"/redist-*.state >/dev/null 2>&1 && grep -q "^APPHOST RAN 0 dotnet=0" "$T/out"'
# an apphost whose .dll has another name: the one runtimeconfig.json of its directory
mv "$A/Game.runtimeconfig.json" "$A/Game.Core.runtimeconfig.json"
run "$P"
ck "the directory's only runtimeconfig.json" 'state "$P" installed dotnet8 && ran'
rm -f "$A/Game.Core.runtimeconfig.json"
}
bundle() { app
# a single-file bundle: the runtimeconfig.json inside it (bundle header v6: offset/size of deps.json and runtimeconfig.json)
P=$T/p5; old "$P"
python3 -I - "$B/tests/netcore_apphost.exe" "$A/Single.exe" <<'EOF'
import struct, sys
d = bytearray(open(sys.argv[1], 'rb').read())
sig = bytes.fromhex('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae')
at = d.find(sig)
assert at > 8
rc = b'{"runtimeOptions":{"tfm":"net10.0","framework":{"name":"Microsoft.WindowsDesktop.App","version":"10.0.0"}}}'
rc_off = len(d)
d += rc
bid = b'abcdefgh'
hdr = struct.pack('<IIi', 6, 0, 1) + bytes([len(bid)]) + bid + struct.pack('<qqqqQ', 0, 0, rc_off, len(rc), 0)
hoff = len(d)
d += hdr
struct.pack_into('<q', d, at - 8, hoff)
open(sys.argv[2], 'wb').write(d)
EOF
run "$P" "$A/Single.exe"
ck "single-file bundle: .NET 10" 'state "$P" installed dotnet10 && grep -q "^APPHOST RAN" "$T/out" || { cat "$T/out"; false; }'
}
dotnet() { app
# dotnet.exe app.dll: the app's runtimeconfig.json; options before it
P=$T/p6; old "$P"
cp "$B/tests/netcore_apphost.exe" "$A/dotnet.exe"
printf '{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":"9.0.0"}}}\n' >"$A/Tool.runtimeconfig.json"
TITANIA_PREFIX=$P "$R" "$A/dotnet.exe" --list-runtimes >"$T/out" 2>&1
ck "dotnet --list-runtimes: nothing" '! ls "$P"/redist-*.state >/dev/null 2>&1'
TITANIA_PREFIX=$P "$R" "$A/dotnet.exe" --roll-forward Major "$A/Tool.dll" >"$T/out" 2>&1
ck "dotnet --roll-forward Major Tool.dll: .NET 9 in an empty prefix" 'state "$P" installed dotnet9 && [ ! -e "$P/redist-dotnet10.state" ]'
TITANIA_PREFIX=$P "$R" "$A/dotnet.exe" exec --fx-version 9.0.10 "$A/Tool.dll" >"$T/out" 2>&1
ck "dotnet exec --fx-version 9.0.10: exactly, not there" 'grep -q "needs Microsoft.NETCore.App 9.0.10 (roll forward: Disable)" "$T/out"'
}
failure() { app
# failure: said with the reason; the apphost starts without the runtime and reports it itself, as on Windows
P=$T/p7; old "$P"; desk 8.0.0
VCFAKE_EXIT=1603 run "$P"
ck "a failed install: said, the apphost finds no runtime" 'state "$P" failed dotnet8 && grep -q "installer failed with exit code 1603" "$T/out" && grep -q "^APPHOST RAN 0 dotnet=0" "$T/out"'
run "$P"
# within a minute: said, not installed again (review 267 M1: not again in every process of a launcher chain)
ck "the next start within a minute does not install again (headless): the reason" 'grep -q "could not be installed into this prefix earlier: x64 installer failed with exit code 1603" "$T/out" &&
    state "$P" failed dotnet8 && [ "$(wc -l <"$P/drive_c/netfake_x64.txt")" -eq 1 ] || { cat "$T/out"; false; }'
sed -i "s/^time=.*/time=$(( $(date +%s) - 120 ))/" "$P/redist-dotnet8.state"
run "$P"
# the program needs it now: tried again, whatever the per-day limit (that holds for background retries only)
ck "a minute later the start tries again (headless), the installer works now" 'grep -q "could not be installed into this prefix earlier (x64 installer failed with exit code 1603.*trying again now" "$T/out" &&
    state "$P" installed dotnet8 && [ "$(wc -l <"$P/drive_c/netfake_x64.txt")" -eq 2 ] || { cat "$T/out"; false; }'
}
x86() { app
# a 32-bit apphost: the x86 runtime, into Program Files (x86)
if [ -n "$B32" ] && [ -x "$B32/titania" ] && [ -f "$B32/tests/netcore_apphost.exe" ]; then
    P=$T/p8; old "$P"; desk 8.0.0
    cp "$B32/tests/netcore_apphost.exe" "$A/Game.exe"
    TITANIA_PREFIX=$P "$(cd "$B32" && pwd)/titania" "$A/Game.exe" >"$T/out" 2>&1
    ck "x86 apphost: the x86 runtime" 'state "$P" installed dotnet8x86 && [ ! -e "$P/redist-dotnet8.state" ] && fw "$P" "Program Files (x86)" Microsoft.WindowsDesktop.App 8.0.34 && ran || { cat "$T/out"; false; }'
    # an IL-only assembly mapped by CoreCLR in a 32-bit process: no mscoree.dll import or entry point (bug: mscorlib.dll
    # did not load in a prefix without the .NET Framework); outside a CoreCLR process its mscoree.dll import stays
    P=$T/p9; old "$P"
    python3 -I tests/mk_ilonly.py "$A/il.dll" && cp "$B32/tests/fakedll.dll" "$A/coreclr.dll"
    TITANIA_VCREDIST=0 TITANIA_PREFIX=$P "$(cd "$B32" && pwd)/titania" "$B32/tests/dllpath.exe" "$A/il.dll" >"$T/out" 2>&1
    ck "x86 IL-only image without CoreCLR: mscoree.dll is wanted" 'grep -q "^FAILED 126" "$T/out"'
    TITANIA_VCREDIST=0 TITANIA_PREFIX=$P "$(cd "$B32" && pwd)/titania" "$B32/tests/dllpath.exe" "$A/coreclr.dll" "$A/il.dll" >"$T/out" 2>&1
    ck "x86 IL-only image in a CoreCLR process loads" '[ "$(grep -c "^LOADED" "$T/out")" -eq 2 ] || { cat "$T/out"; false; }'
fi
}
cases "$@"
if [ $fails -eq 0 ]; then echo "REDIST NETCORE OK"; else echo "$fails failures"; exit 1; fi
