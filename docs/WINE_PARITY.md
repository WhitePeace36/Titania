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

## State (2026-11-28, Wine 11.23, Proton Wine a47c73f5)

| | before | after |
|---|---|---|
| Wine exports resolved (14976 for Titania's builtin DLLs) | 46.1% | 47.3% |
| Proton's fork (14903) | 46.2% | 47.4% |
| Missing functions imported by the 5300-file census | 2489 | 2383 |
| Import references to missing functions | 8941 | 7944 |

Done in this round (one commit each, every function with an error and a success test):
AppModel package identity and the Proton-only kernel32/version/setupapi/user32 exports; ntdll Rtl
helpers (Ldr, bitmaps, CRC32, GUIDs, NT time, image, IPv4, number formats); the dialog manager with
BUTTON/STATIC/EDIT, caret and window z-order; winmm waveOut on WASAPI; msvcrt C++ entry points and
32-bit Interlocked exports.

Proton-only exports left on purpose: `__wine_*`/`wine_nt_to_unix_file_name` (Wine's unix-call
bridge, used only by Wine's own DLLs) and `wglWine*DmaBuf*` (Proton's private GL/wined3d interop).

## Next, by census weight (import references / missing functions)

1. **msvcr\*/ucrtbase (1616 / 450)**: `__stdio_common_vswscanf`, the rest of the msvcr100-120 C++
   runtime for builtin fallback, x64 C++ EH (`__CxxFrameHandler3`, `_CxxThrowException`) in the
   builtin-only msvcrt.dll (32-bit already has them in `msvcrt_eh32.cpp`).
2. **rpcrt4 NDR proxies/stubs (715 / 55)** and **oleaut32/ole32 marshalling (1052)**:
   `NdrDllGetClassObject`, `CStdStubBuffer_*`, `IUnknown_*_Proxy`, `BSTR/VARIANT/HWND_User*`,
   `CoRegisterClassObject`, `CreateBindCtx`. Needed by MIDL-generated proxy DLLs (installers,
   launchers, out-of-process COM).
3. **kernel32/kernelbase (939)**: console input (`ReadConsoleInputW/A`, `PeekConsoleInput*`),
   volume enumeration (`FindFirstVolumeW`, `GetVolumePathNamesForVolumeNameW`), `VerFindFile*`,
   `EnumDynamicTimeZoneInformation`, `_lclose`/LZ*.
4. **hid (300 / 25)**: `HidD_*` on hidraw and `HidP_*` report-descriptor parsing; with setupapi
   device enumeration (today `SetupDiGetClassDevs` returns no devices). Game controllers and
   launchers probe these.
5. **user32 (306)**: `DeferWindowPos` family, `InvalidateRgn`, `GetGUIThreadInfo`, clipboard viewer;
   COMBOBOX (dialog templates use it; LISTBOX exists).
6. **gdi32 metafiles + usp10 (235)**, **dbghelp symbols (213)**, **winspool (184)**,
   **shell32 shell items (215)**, **advapi32 crypto/registry hives (214)**, **imm32 (129)**.
7. Locale data: GetLocaleInfo/number formats are en-US only; a real NLS table is its own project.
8. waveIn needs capture endpoints in `src/audio.cpp`; MIDI needs a synthesiser (e.g. FluidSynth).
