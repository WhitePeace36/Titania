#!/bin/sh
# A real WPF program on Microsoft's .NET Framework 4.8: `titania --install-redist dotnet48` into a fresh prefix (the
# offline installer, downloaded once into ~/.cache/titania/redist), the framework's own csc.exe builds tests/wpf/WpfProbe.cs
# there, and the program runs on a private headless Weston twice: milcore's hardware path (Direct3D 9; required to be
# tier 2 when TITANIA_DLL_PATH has a d3d9.dll) and RenderMode.SoftwareOnly. It checks managed exceptions from hardware
# faults, a window from XAML, layout, text, a click and typing through SendInput, the clipboard through TextBox
# Copy/Paste, a modal dialog, WPF's DPI against the window's pixels and a clean exit (WpfProbe.cs prints the checks).
# Without network and cache, without weston or without the 32-bit runtime (the installer is a 32-bit program) this prints
# a SKIP line. Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/wpf_native.sh [build-dir]. Prints WPF NATIVE OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
[ -d "$B" ] || { echo "WPF NATIVE FAIL: no build directory $B"; exit 1; }   # (bug: the prefix became /wpf-prefix, then rm -rf)
R=$(cd "$B" && pwd)/titania
P=$(cd "$B" && pwd)/wpf-prefix
command -v weston >/dev/null || { echo "WPF NATIVE SKIP: weston is not installed"; exit 0; }
rm -rf "${P:?}"
unset TITANIA_PREFIX TITANIA_REDIST_URL_DOTNET48_X64 TITANIA_REDIST_SHA256_DOTNET48_X64 TITANIA_VCREDIST_TEST_ROOT WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
export TITANIA_VCREDIST=0 TITANIA_LOCALE=en-US TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
out=$("$R" --install-redist dotnet48 "$P" 2>&1); rc=$?
if [ $rc -ne 0 ]; then
    case "$out" in
    *"the download failed"*|*"curl is not installed"*|*"curl could not be started"*)
        echo "WPF NATIVE SKIP: Microsoft's .NET Framework 4.8 installer cannot be downloaded and is not cached"; exit 0 ;;
    *"is a 32-bit program and the 32-bit runtime was not found"*|*"32-bit runtime installed?"*)
        echo "WPF NATIVE SKIP: the installer is a 32-bit program and the 32-bit runtime is not built (make all32)"; exit 0 ;;
    esac
    printf '%s\n' "$out" | tail -5; echo "FAIL: --install-redist dotnet48 (rc=$rc)"; exit 1
fi
export TITANIA_PREFIX=$P
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
wpath() { printf 'Z:%s' "$1" | tr / '\\'; }
FW='C:\windows\Microsoft.NET\Framework64\v4.0.30319'
D=$P/drive_c/wpfprobe; mkdir -p "$D"
out=$("$R" "$P/drive_c/windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe" /nologo /target:exe "/out:C:\\wpfprobe\\WpfProbe.exe" \
      "/r:$FW\\WPF\\PresentationFramework.dll" "/r:$FW\\WPF\\PresentationCore.dll" "/r:$FW\\WPF\\WindowsBase.dll" "/r:$FW\\System.Xaml.dll" \
      "$(wpath "$PWD/tests/wpf/WpfProbe.cs")" 2>&1); rc=$?
ck "csc.exe builds the WPF program" '[ $rc -eq 0 ] && [ -f "$D/WpfProbe.exe" ] || { printf "%s\n" "$out" | tail -10; false; }'
[ -f "$D/WpfProbe.exe" ] || { echo "WPF NATIVE FAILED"; exit 1; }
# a private headless Weston (GL first, as the runner: hardware Vulkan presents through linux-dmabuf; then pixman)
WPID=
trap '[ -n "$WPID" ] && kill $WPID 2>/dev/null' EXIT
for r in ${TITANIA_WESTON_RENDERER:-gl pixman}; do
    weston --backend=headless --renderer=$r --width=1280 --height=720 --socket=titania-wpf-$$ --idle-time=0 >/dev/null 2>&1 &
    WPID=$!; sleep 2
    if kill -0 $WPID 2>/dev/null; then break; fi
    WPID=
done
[ -n "$WPID" ] || { echo "FAIL: weston failed to start"; exit 1; }
HW=0
for d in $(printf '%s' "$TITANIA_DLL_PATH" | tr : ' '); do [ -f "$d/d3d9.dll" ] && HW=1; done
probe() {   # mode: the probe's checks, its exit status and whether it ended by itself
    o=$(cd "$D" && WAYLAND_DISPLAY=titania-wpf-$$ WPF_EXPECT_HW=$HW TITANIA_STRICT=1 timeout -k 5 180 "$R" WpfProbe.exe $1 2>&1); prc=$?
    ck "WPF ${1:-hardware}: every check, exit status 0 (rc=$prc)" 'printf "%s" "$o" | grep -q "^WPF OK" && [ $prc -eq 0 ] || { printf "%s\n" "$o" | grep -v "^ok " | tail -15; false; }'
    ck "WPF ${1:-hardware}: no unhandled exception, no unimplemented import" '! printf "%s" "$o" | grep -q "unhandled exception\|unimplemented"'
    printf '%s\n' "$o" | grep "^render tier"
}
probe ""
probe software
[ -n "$KEEP" ] || rm -rf "${P:?}"
[ $fails -eq 0 ] && echo "WPF NATIVE OK" || { echo "WPF NATIVE FAILED ($fails)"; exit 1; }
