# Compatibility corpus

Real Windows programs that Titania is checked against, how to run them, how far each gets, and
what blocks the rest. The unit tests (`make check`) pin APIs down one by one; the corpus catches
what real programs need and in which order they call it.

## Running

```sh
make && make ARCH=i386                     # the 64-bit and 32-bit runtimes
T=30 sh gen/corpus.sh run-name             # every program, 30 s each
ONLY="vlc chromium" sh gen/corpus.sh x     # a subset
```

- Programs live in the prefix (`~/.local/share/titania/default`, unpacked by
  `~/Projects/titania-games/corpus/install.sh`) and in `~/Projects/titania-games`. Logs and
  `results.tsv` go to `~/Projects/titania-games/corpus/logs/<run-name>`.
- The script starts its own headless Weston on the socket `tt-corpus` and never touches the desktop
  session. DXVK and VKD3D-Proton come from `~/Projects/titania-deps` (override with
  `TITANIA_DLL_PATH`).
- Status per program: `exits cleanly` (exit 0), `renders` (a frame was presented: Titania's
  milestones for GDI and OpenGL, DXVK/VKD3D-Proton's presenter for Direct3D), `window shown`,
  `runs, no window` (still running at the time limit), `exit N`, `crash` (unhandled exception).
  The first unimplemented import that was called, or else the first error line, is recorded.
- `TITANIA_MILESTONES=1` (set by the script) logs `milestone: window`, `milestone: frame (GDI)`
  and `milestone: frame (OpenGL)` the first time each happens.
- Delay-loaded imports are the usual silent killer: Chromium-based programs crash in their
  delay-load hook (breakpoint `0x80000003`) right after `GetProcAddress(..) -> NULL` in a
  `TITANIA_DEBUG=1` log. `gen/import_census.py` lists delay imports too:
  `gen/import_census.py DIR | cut -f2 | build/titania --resolve`.

## State (2026-11-29)

`before` is origin/main 7312690, `after` is the compat round (this document's commit series).

| program | before | after | notes |
|---|---|---|---|
| Python 3.14 (`python.exe -c ...`) | exits cleanly | exits cleanly | |
| 7-Zip CLI (add, list) | exits cleanly | exits cleanly | |
| 7-Zip File Manager | renders | renders | |
| Notepad++ | renders, 3 stub calls (first `GetApplicationRestartSettings`) | renders, 0 stubs | |
| SumatraPDF 3.6.1 | renders | renders | |
| paint.net | exit 36 | exit 36 | no d2d1, see Open |
| VLC (dummy interface, GUI) | exits cleanly / renders | exits cleanly / renders | |
| Chromium 160 headless `--dump-dom` | runs, never finishes (ANGLE EGL init failed, then FATAL) | exits cleanly, prints the DOM | GPU process still crashes, see Open |
| SuperTuxKart | renders | renders | |
| Chop Chop (Unity, D3D11) | renders | renders | |
| Unity Hub (Electron) | exit 3 after start-up | renders (multi-process, GDI/software compositing) | `CredReadW` stub; GPU process crashes |
| Godot 4.7.2 (`--version`, Vulkan, D3D12) | OK, `DisableProcessWindowsGhosting` stub | OK, 0 stubs | |
| .NET runtime probe | exits cleanly | exits cleanly | |
| Unigine Heaven 4.0 (32-bit, OpenGL) | exit 139 (`SetHandleCount` stub, shaders rejected by Mesa) | renders (OpenGL) | |
| 4Classic launcher / client (MFC, D3D9) | exits cleanly / renders | exits cleanly / renders | |

What changed for them:
- `GetApplicationRestartSettings` and a real restart registration, `LockWindowUpdate`
  (Notepad++); `DisableProcessWindowsGhosting`, `UiaLookupId` (Godot); `SetHandleCount` and Mesa's
  `allow_glsl_extension_directive_midshader` so `#extension` after code compiles like on Windows
  drivers (Heaven).
- Chromium/Electron: `GetBestRoute2` and `GetCurrentProcessExplicitAppUserModelID` were missing
  delay imports (immediate crash in the delay-load hook; Unity Hub's "crashpad not connected" and
  exit 3 were only the aftermath). ANGLE validates the native display it gets (`GetDC(NULL)`) with
  `WindowFromDC` and silently returned `EGL_NO_DISPLAY` because Titania gave no window for the
  screen DC; Windows returns the desktop window. Now `egl-display-type` is `angle:D3D11` on DXVK.
- The corpus runs Chromium without `--single-process`: Chromium only keeps that mode for debugging,
  and here it trips a `StoragePartition` CHECK in the browser (not verified on Windows); the normal
  multi-process mode works.

## Open

1. **paint.net: no Direct2D.** It creates an `ID2D1Factory7` (TerraFX interop) with a WARP D3D11
   device at start-up and exits with code 36 on `DllNotFoundException` for `d2d1.dll`. Titania has
   no d2d1 (nor DirectWrite rendering into D2D targets). This is a subsystem, not a stub: a d2d1 on
   top of D3D11 (DXVK) with geometry tessellation, brushes, bitmap/render targets and effects.
   Not started; the .NET side ("Error 0." in the exception text) suggests checking the last error
   .NET sees after a failed `LoadLibraryExW` when that work begins.
2. **Chromium/Electron GPU process crash.** With EGL working, the GPU process reads NULL+8 at
   `chrome.dll+0xbf3bb8` right after `DCompositionCreateDevice3` returns E_NOTIMPL
   (`src/hresult_stubs.cpp`); Chromium restarts it a few times and falls back to software
   compositing, so pages still render. Next: find which object is NULL (relay log of the GPU
   thread; try `--disable-direct-composition`), then either a minimal DirectComposition
   (`IDCompositionDevice*` with visuals bound to Wayland subsurfaces) or fixing whatever D3D11/DXGI
   call returns nothing.
3. **Unity Hub: `CredReadW`.** No credential store; it continues without one (not logged in).
   A real implementation would sit on the Secret Service (libsecret over D-Bus).
4. Chromium logs `WSALookupServiceBegin failed with: 10108` (NLA network list, harmless) and
   V8 rejects `--scavenger_direct_old_allocation` (a Chromium flag mismatch, not Titania).
