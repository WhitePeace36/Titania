#!/bin/sh
# DirectStorage on Microsoft's own runtime: the Microsoft.Direct3D.DirectStorage NuGet packages (pinned versions and
# sha256 below) put dstorage.dll + dstoragecore.dll next to tests/dstorage.c's program, as games ship them, and it runs
# there: files, queues, fences, status arrays, error records, cancellation, GDeflate on the CPU and on the GPU
# (VKD3D-Proton's metacommand), the CPU fallback (dstorage.exe nogpu). Needs a D3D12 device (VKD3D-Proton in
# TITANIA_DLL_PATH, the runner checks). The packages come from $XDG_CACHE_HOME/titania/redist (downloaded once from
# nuget.org and checked against the pinned hash), or TITANIA_TEST_DSTORAGE_NUPKG (a local copy of the newest pinned
# package); without either and without network this prints a SKIP line.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/redist_dstorage.sh [build-dir]. Prints REDIST DSTORAGE OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
[ -d "$B" ] || { echo "REDIST DSTORAGE FAIL: no build directory $B"; exit 1; }   # (bug: rm -rf got a folder of /)
R=$(cd "$B" && pwd)/titania
C=${XDG_CACHE_HOME:-$HOME/.cache}/titania/redist
W=$(cd "$B" && pwd)/dstorage-test
case "$B" in *32) A=x86 ;; *) A=x64 ;; esac
# version sha256: the newest first (TITANIA_TEST_DSTORAGE_NUPKG stands for it); 1.2.3 is what many shipped games carry
PKGS="1.4.0:0838e7f71b14acfbd1ac7ecc5e943f6c95e4f4e679e8a67f8ff6e7c102414321
1.2.3:00a555cbb5734b35b67f63c2c0a3878e3ab4a25fbef44351090721f4941867c0"
fetch() {  # version sha256 -> path of the verified package, BAD (hash mismatch: a cached copy is deleted), or nothing
    f=$C/microsoft.direct3d.directstorage.$1.nupkg
    if [ "$1" = 1.4.0 ] && [ -n "$TITANIA_TEST_DSTORAGE_NUPKG" ]; then f=$TITANIA_TEST_DSTORAGE_NUPKG
    elif [ ! -f "$f" ] && command -v curl >/dev/null; then
        mkdir -p "$C" && curl -fsSL --max-time 60 -o "$f.part" \
            "https://api.nuget.org/v3-flatcontainer/microsoft.direct3d.directstorage/$1/microsoft.direct3d.directstorage.$1.nupkg" 2>/dev/null &&
            mv -f "$f.part" "$f"
        rm -f "$f.part"
    fi
    [ -f "$f" ] || return 0
    if [ "$(sha256sum "$f" | cut -d' ' -f1)" != "$2" ]; then
        [ "$f" = "$TITANIA_TEST_DSTORAGE_NUPKG" ] || rm -f "$f"   # downloaded again next time
        echo BAD; return 0
    fi
    printf '%s\n' "$f"
}
[ -f "$B/tests/dstorage.exe" ] || { echo "REDIST DSTORAGE SKIP: $B/tests/dstorage.exe is not built"; exit 0; }
export TITANIA_VCREDIST=0
unset WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
fails=0 ran=0
for e in $PKGS; do
    v=${e%%:*}; h=${e#*:}
    p=$(fetch "$v" "$h")
    [ -n "$p" ] || continue
    [ "$p" = BAD ] && { echo "FAIL: $v: the package does not match the pinned sha256"; fails=$((fails+1)); ran=$((ran+1)); continue; }
    d=$W/$v
    rm -rf "${d:?}"; mkdir -p "$d"
    # the two DLLs of this architecture, beside the program (dstorage.dll finds dstoragecore.dll there)
    python3 -I -c 'import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
for n in ("dstorage.dll", "dstoragecore.dll"):
    open(sys.argv[3] + "/" + n, "wb").write(z.read("native/bin/%s/%s" % (sys.argv[2], n)))' "$p" "$A" "$d" || { echo "FAIL: $v: cannot unpack $p"; fails=$((fails+1)); continue; }
    cp "$B/tests/dstorage.exe" "$d/"
    ran=$((ran+1))
    o=$(cd "$d" && timeout 100 "$R" dstorage.exe 2>&1)
    case "$o" in
    *"DSTORAGE SKIP"*) echo "REDIST DSTORAGE SKIP: $(printf '%s' "$o" | sed -n 's/.*DSTORAGE SKIP: //p')"; rm -rf "${W:?}"; exit 0 ;;
    *"DSTORAGE OK"*) ;;
    *) echo "FAIL: $v: dstorage.exe"; printf '%s\n' "$o" | grep -v '^[0-9a-f]*:info:' | tail -12; fails=$((fails+1)) ;;
    esac
    o=$(cd "$d" && timeout 100 "$R" dstorage.exe nogpu 2>&1)
    case "$o" in
    *"DSTORAGE NOGPU OK"*) ;;
    *) echo "FAIL: $v: dstorage.exe nogpu"; printf '%s\n' "$o" | grep -v '^[0-9a-f]*:info:' | tail -12; fails=$((fails+1)) ;;
    esac
done
rm -rf "${W:?}"
[ $ran -gt 0 ] || { echo "REDIST DSTORAGE SKIP: no DirectStorage package (no network and none in $C)"; exit 0; }
[ $fails -eq 0 ] && echo "REDIST DSTORAGE OK ($ran packages)"
