# Wine parity

How Titania's builtin DLLs compare with Wine (upstream and Proton's fork), how to measure it, and
what to implement next. Titania does not copy Wine: where Wine is wrong or a stub, implement what
Windows does (Wine's `dlls/*/tests` record Windows-observed values), and faster where possible.
Nothing X11 is ported: Titania is Wayland-native.

## Measuring

```sh
make                                                  # the measurement asks the built runtime
gen/wine_gap.py ~/Projects/titania-deps/wine-upstream/src/dlls --summary     # per DLL
gen/wine_gap.py ~/LunarProton/src/wine/dlls --names > proton.txt             # Proton's fork
gen/import_census.py DIR... > census.txt              # which imports real PE files use
cut -f2 census.txt | build/titania --resolve          # the used ones Titania does not resolve
cut -f2 census.txt | build32/titania --resolve        # the same for the 32-bit runtime
```

- `wine_gap.py` lists every function Wine implements (spec entries that are not `stub`) for the
  DLLs Titania serves as builtins and asks `titania --resolve` which ones the loader resolves, so
  groups, ntdll's C runtime, kernelbase's shlwapi part and generated tables all count.
- Coverage of Wine's export list is a weak signal (most Wine exports are rarely used). Rank work by
  the census: how many real binaries import a missing function.
- 32-bit-only names (stdcall/thiscall manglings, `Interlocked*`) only resolve in `build32/titania`.

### Behaviour: Wine's conformance tests

`make conformance` ([CONFORMANCE.md](CONFORMANCE.md)) runs the tests imported into `tests/conformance/` and compares with
the expected results. The scripts here build the tests of any Wine checkout, with Wine's own configure and make:

```sh
gen/wtest/build.sh [dll ...]                          # cross-compiles dlls/<dll>/tests, default gen/wtest/core.txt
gen/wtest/run.py run --titania build/titania --arch x86_64 --out DIR [dll[:unit] ...]
gen/wtest/run.py run --titania build32/titania --arch i386 --out DIR
gen/wtest/run.py run ... --hosts FILE ws2_32:protocol    # FILE as /etc/hosts: units that resolve public names (no DNS in the sandbox)
gen/wtest/run.py compare OLD/results-x86_64.tsv DIR/results-x86_64.tsv       # regressions and fixes only
```

- `build.sh` configures the Wine checkout (`WTEST_WINE`)
  out of tree with mingw in `WTEST_OUT` (default `~/.cache/titania-wtest`) and builds only the test executables.
  `build.sh` and `run.py` must see the same `WTEST_OUT`.
- One process per unit with `WINETEST_PLATFORM=windows`: `todo_wine` is off, so a failure is a difference from
  Windows, not from Wine. Each unit runs in a bwrap sandbox (read-only host, tmpfs prefix, no network, private
  headless Weston, lavapipe) with a timeout; results are `results-<arch>.tsv`, `summary-<arch>.md` and one
  output file per unit. Results stay out of the repository.

## Current Conformance & Oracle Snapshot (2026-12-14, Wave 1000 / `777d477f`)

- **OS identity**: Windows 11 24H2 (`10.0.26100.3775`, `BuildBranch = ge_release`, `winbrand.dll` Windows 11,
  legacy `19045` prefix migration; `CurrentVersion\ProductName` stays `"Windows 10 Pro"` as on real Win11 24H2).
- **Live Windows 11 `10.0.26100` Ground-Truth Oracle & Sweep Packs 1–24 (47,602 dual-arch probes)**:
  - **All 24 Sweep Packs:** **38,735 / 38,873 (99.64%) x64** · **38,682 / 38,862 (99.54%) x86** · **0 Titania `OK->EXC`** (10 packs at literal 100.00%).
  - **Oracle Passes 1–30:** **8,451 / 8,729 (96.82%) x64** · **8,394 / 8,718 (96.28%) x86** · **0 Titania `OK->EXC`**.
  - **Combined Grand Total:** **47,186 / 47,602 (99.13%) x64** · **47,076 / 47,580 (98.94%) x86**.
- **Wine conformance**: full 878-unit x64 `post797` baseline reached `437` OK (`122/247` vs Wine 11.23 `100/247` on non-GUI core, `0` missing core OS DLLs); Waves 807–809 eliminated all 10 Titania-side crashes and all 3 Titania-side timeouts; a Wave 1000 (`777d477f`) re-run across the 9 core DLLs (133 units) improved **`57/133` → `66/133` OK** (+13 newly passing units, 48 more with reduced failures).
- **Export coverage & roadmap**: see [missing/COVERAGE.md](missing/COVERAGE.md) and [ROADMAP.md](ROADMAP.md).

## State (2026-11-29, Wine 11.23, Proton Wine a47c73f5)

| | start (11-28) | round 1 | round 2 |
|---|---|---|---|
| Wine exports resolved (14976 for Titania's builtin DLLs) | 46.1% | 47.3% | 48.2% |
| Proton's fork (14903) | 46.2% | 47.4% | 48.4% |
| Proton-only exports unresolved | 22 | 13 | 0 |
| Missing functions imported by the 5300-file census | 2489 | 2383 | 2208 |
| Import references to missing functions | 8941 | 7944 | 6950 |

The per-program census (`gen/import_gaps.py`) is in [IMPORT_GAPS.md](IMPORT_GAPS.md); on 2026-12-03:
775 binaries of 19 programs, 390 gaps (253 missing, 137 argument-ignoring stubs; 295 without the
D3D12 Agility SDK's dxcore sets).

Round 1: AppModel package identity; ntdll Rtl helpers; dialog manager with BUTTON/STATIC/EDIT, caret
and window z-order; winmm waveOut on WASAPI; msvcrt C++ entry points and 32-bit Interlocked exports.

Round 2: no wined3d (d3dcompiler_33-47 on vkd3d-shader); Proton's extra exports for real (unix
environment, NT->Linux paths, ftrace, UTF-8, tokens, GL->dmabuf export); the Wine/Proton unix-library
host (lsteamclient, vrclient, wineopenxr load and resolve) and Proton's steamclient trampolines;
real kernel32 file locks, attributes, file times, priorities, affinity, version checks and stack back
traces; a scanf engine with MSVC's rules and ~80 CRT functions; console input events. Bugs found on
the way: a WASAPI stream started right after Initialize could stall; host threads shared their
creator's TEB; i386 msvcrt stat structures had GCC's layout.

Round 3: builtin vcruntime140/vcruntime140_1 (fallback: a shipped copy wins; removed again on 2026-12-03
with every builtin VC++ runtime DLL, see Next item 1), so MSVC programs ran without the redistributable: x64 C++ exceptions (`__CxxFrameHandler3/4`, `_CxxThrowException` raised
from the caller's context, consolidated unwinds into catch funclets, nested and rethrown exceptions),
RTTI (`__RTDynamicCast` honours the vfptr offset Wine ignores), `type_info` helpers with a type-name
undecorator, `std::exception` data, `__vcrt_*`. `tests/msvceh64.cpp` is clang-built MSVC-ABI code;
`__CxxFrameHandler4` (MSVC 2019+ x64 default) follows the documented FH4 format but has not run against
MSVC output yet (no FH4 binary on the test machines).
COM activation: in-process servers registered in HKCU/HKLM `Software\Classes\CLSID` (TreatAs,
aggregation, CoFreeUnusedLibraries), `CoRegisterClassObject` per apartment (revoked with it),
`CoLockObjectExternal`, MTA usage cookies, `CreateBindCtx` and a process-wide running object table.
Before, only Titania's builtin classes could be created.
DirectInput 8 and 7 (dinput8.dll, dinput.dll; fallback builtins so mod proxies still load): keyboard
and mouse from Titania's Wayland input, joysticks/gamepads/wheels/flight sticks from evdev through the
joystick layer shared with XInput, every data format, buffered data, properties, cooperative levels,
event notification and evdev force feedback (constant, ramp, periodic, conditions). `SendInput`,
`keybd_event` and `mouse_event` were fakes; injected input now takes the path of real input (messages,
raw input, DirectInput). Action mapping (`BuildActionMap` and friends) is not implemented.
Icons and cursors are real objects (they were all the stock arrow): resources, .ico/.cur/.ani files,
DIB and PNG images (libpng), CreateIconIndirect/CreateIcon/CreateCursor, GetIconInfo(Ex), copies with
scaling, DrawIconEx with alpha and AND/XOR masks, and custom cursors on a Wayland cursor surface.
Window hierarchy: EnumWindows/EnumChildWindows (all descendants)/EnumThreadWindows in z-order,
FindWindowEx with parent, "after" and HWND_MESSAGE, WindowFromPoint and ChildWindowFromPoint(Ex) hit-test
(they returned the active window), GetLastActivePopup, TrackMouseEvent leave/hover (was a no-op),
and injected mouse input goes to the window under the cursor.
RegNotifyChangeKeyValue watches keys and subtrees (it returned success and never signalled).
dbghelp: symbol handler with export symbols (PE exports, builtin entry points), module information,
StackWalk64/StackWalkEx over the unwind tables (x64) or the EBP chain (x86), PE image helpers, and
MiniDumpWriteDump writing real dumps (threads, stacks, modules with CodeView records, exception,
user streams). Line numbers would need PDB/DWARF parsing.
HID devices (hid.dll, setupapi, cfgmgr32; all three were stubs that reported no devices): hidraw
nodes split per top-level collection as Windows does, preparsed data in Windows' layout (hidapi rebuilds
report descriptors from it), every `HidP_*` function, `HidD_*` and `IOCTL_HID_*` on hidraw (feature,
input and output reports, strings, per-handle input rings), overlapped `ReadFile`/`WriteFile`, a
device tree shaped like Windows' (USB composite parents with `&MI_`, `BTHENUM` for Bluetooth) so
hidapi/SDL find bus types, interface numbers and serials, `SetupDi*` sets, interfaces and properties,
`CM_*` device nodes, interface lists and properties, and hotplug through `CM_Register_Notification`
and `WM_DEVICECHANGE` (`RegisterDeviceNotification` returned a handle and never notified, so SDL2
never re-scanned). Not available through hidraw: indexed string descriptors and physical descriptors.
Display devices: `EnumDisplayDevices` reported canned IDs ("MONITOR\HCN0001", "PCI\VEN_0000"),
`QueryDisplayConfig` no paths and `DisplayConfigGetDeviceInfo` failed. Now monitors carry their EDID
(from the DRM connector of the Wayland output) and the adapter its PCI IDs, the same across
EnumDisplayDevices (IDs, keys, interface names), QueryDisplayConfig/DisplayConfigGetDeviceInfo (paths,
modes with EDID timings, monitor names, device paths, D3DKMT's LUID) and setupapi/cfgmgr32 (Monitor
and Display devices, EDID in the hardware key, monitor interface notifications).
COMBOBOX: simple, drop-down and drop-down list combo boxes (dialog templates referenced the class,
nothing implemented it) from an EDIT and a ComboLBox child, every CB_* message, CBN_* notifications,
keyboard and mouse, owner-draw through the parent, GetComboBoxInfo. On the way: GetWindowText now
asks the window (WM_GETTEXT) as on Windows, and LB_INSERTSTRING past the end fails.
File dialogs on xdg-desktop-portal's FileChooser (libdbus loaded at run time): GetOpenFileName/
GetSaveFileName (filters and chosen filter, initial folder and name, multiple selection in Explorer
format, default extensions, buffer-size errors, the working directory), SHBrowseForFolder,
IFileOpenDialog/IFileSaveDialog (types, options, folders, names, labels, events with OnFileOk refusals,
results), with real shell items and file system item ID lists (all were stubs or missing; comdlg32 did
not exist).
Console screen buffers: the Windows cell model of the terminal (size, the cursor the terminal reports,
text written through WriteConsole/WriteFile followed with processed output and wrapping) drawn with
escape sequences: Fill/Read/WriteConsoleOutput*, ScrollConsoleScreenBuffer, cursor position and info,
text attributes, buffer and window sizes, ScreenBufferInfoEx, off-screen buffers on the alternate
screen, titles (OSC 0). Before, only the size was reported and the rest was missing or ignored.
DLL unloading: the last FreeLibrary/LdrUnloadDll runs DLL_PROCESS_DETACH (TLS callbacks, DllMain and
so the DLL's atexit handlers), releases the DLLs it imports, frees its TLS slot for reuse and unmaps
it; GetModuleHandleEx takes a reference (PIN pins). FreeLibrary only dropped a reference before.
Media Foundation, builtin (mfplat and mfreadwrite came from Wine's PE DLLs, which need winegstreamer):
attribute stores, media types and WAVEFORMATEX conversion, memory buffers, samples, async results,
work items and queues on the thread pool, event queues and media events, MFTRegister/MFTUnregister in
the registry, the legacy IMediaBuffer; the source reader on FFmpeg (loaded at run time with the build's
sonames): native types of every audio/video stream, RGB32/ARGB32/RGB24/NV12/YUY2/I420/YV12 and PCM/float
output through libswscale/libswresample, seeking, duration, stream selection, flushing, the
asynchronous callback mode, URLs and application byte streams. propsys PropVariantTo{Int,UInt}{32,64}/
Double/Boolean. Fixed on the way: PropVariantClear freed CoTaskMemAlloc'd values with free(). Not yet:
the media session and media sources as objects (MFCreateMediaSession, MFCreateSourceResolver), sink
writers, MFTs (decoders as transforms). (All of these landed later; 32-bit programs decode too since
topic 131: the system's multilib FFmpeg or Titania's own minimal 32-bit build.)
COM marshalling: CoMarshalInterface/CoUnmarshalInterface/CoReleaseMarshalData write OBJREFs
(OBJREF_CUSTOM) for the object's own IMarshal or the standard marshaller (a process table: normal data
unmarshals once, table data until released, CoDisconnectObject), a real aggregatable free-threaded
marshaller (it was an E_NOTIMPL stub), CoGetStandardMarshal, CoGetMarshalSizeMax, CoGetPSClsid/
CoRegisterPSClsid. The wire marshallers in the Windows layouts: BSTR/VARIANT/LPSAFEARRAY_User*,
HWND/HMENU/HACCEL/HBRUSH/HDC/HICON, HGLOBAL, HBITMAP, HPALETTE, CLIPFORMAT and WdtpInterfacePointer.
The runtime of MIDL proxy/stub DLLs: NdrDllGetClassObject (the PS factory buffer, CreateStub/
CreateProxy, delegating stubs), NdrDllRegisterProxy/UnregisterProxy, NdrDllCanUnloadNow, CStdStubBuffer_*,
IUnknown_*_Proxy, NdrOleAllocate/Free, RpcRaiseException. The NDR format-string engine (NdrClientCall2/3,
NdrStubCall2/3, NdrServerCall2/All: stubless proxies, interpreted stubs, every /Oicf type class) and plain
RPC over ncalrpc/ncacn_np (RpcServer*, string bindings, a local endpoint mapper, context handles with
rundown, impersonation). Not yet: the /Os per-type exports (NdrXxxMarshall/Unmarshall..., NdrProxyInitialize
and friends), NdrMesType* encoding services, other protocol sequences, SEH around server routines.
Fixed on the way: the marshal functions called Titania's own IStream implementation on application
streams (the interface had internal linkage, so GCC devirtualised the calls; now `src/istream.h`).

Not exported on purpose: `wine_get_version` (Titania is not Wine; programs that detect Wine change
behaviour); ntdll's GetProcAddress resolves it only in EOS Easy Anti-Cheat's bootstrapper and the processes it
starts (`TITANIA_EAC`, on by default; docs/ANTICHEAT.md). The other `wine_*`/`__wine_*` helpers resolve through
GetProcAddress only for Wine's/Proton's modules, the shipped translation layers and anti-cheat processes (decision 46). The `wglWineHwndDmaBuf*` producer channel answers "no channel": it is the wire protocol
between Proton's wined3d and its Wayland driver, and Titania composes GL/Vulkan windows itself.

## Next, by census weight (import references / missing functions)

1. **The VC++ runtime is Microsoft's, not a builtin** (since 2026-12-03, e95f4a12): `msvcp140*`,
   `vcruntime140*` and `msvcr80`-`msvcr120` resolve only from the redistributable Titania installs
   (docs/arch/crt.md). What a program gets is all of Microsoft's `msvcp140.dll`: 1,515 named exports
   in 14.51.36231 x64 (counted from the DLL's export table, 2026-12-03); `titania --resolve`
   resolves none of them by itself. Open on Titania's side (msvcrt/UCRT): `_popen`/`_wpopen`, full
   `__unDName` (function symbols; type names are done), `__pioinfo`.
2. **NDR /Os exports** (`NdrXxxMarshall`/`Unmarshall`/`BufferSize`/`Free`, `NdrProxyInitialize`...,
   for MIDL `/Os` stubs; the stubless engine and plain RPC are done) and `NdrMesType*`.
3. **kernel32/kernelbase**: `VerFindFile*`, `EnumDynamicTimeZoneInformation` (LZ* and OpenFile: done); pseudo
   consoles (`CreatePseudoConsole`), console fonts.
4. **setupapi beyond HID and displays**: audio endpoints (MMDevices as devnodes), installer functions
   (`SetupDiCallClassInstaller`, INF queues); `SetDisplayConfig`; the adapter's Video registry key
   contents (`HardwareInformation.*`).
5. **user32 (306)**: `InvalidateRgn`, clipboard viewer; drawn scroll bars and menus.
6. **gdi32 metafiles + usp10 (235)**, **dbghelp symbols (213)**, **winspool (184)**,
   **shell32 shell items (215)**, **advapi32 crypto/registry hives (214)**, **imm32 (129)**.
7. Locale data: GetLocaleInfo/number formats are en-US only; a real NLS table is its own project.
8. (waveIn on capture endpoints and MIDI synthesis, FluidSynth or a builtin GM synthesiser: done,
   `src/winmm_wave.cpp`, `src/midi_synth.cpp`.)
9. Stubs that still fake success (`python3 gen/... stub scan` in this round's notes):
   `ChooseColor`/`ChooseFont`/`PrintDlg` (no portal equivalent except printing); `IFileDialogCustomize` (extra controls the portal cannot show).
10. Loader: forwarded exports keep their target DLL loaded for good (a reference per resolution).
    (Out-of-process COM, `LocalServer32` with cross-process marshalling: done 2 Dec, `src/orpc.cpp`,
    `tests/comlocal.c`.)
11. DirectDraw: 2D done (3 Dec, `src/ddraw.cpp`, `tests/ddraw.c`, GDI presentation). Part 2 (3 Dec): Titania
    ships d7vk 2.4 (D3D3/5/6/7 as a proxy on our builtin, `tests/d7vk.sh`) and the builtin has mipmap chains and
    z-buffers, plus the Direct3D shells d7vk needs from it (texture loads). Open: cube maps, per-interface reference counts.
