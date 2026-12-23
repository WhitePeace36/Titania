# Compatibility corpus

Real Windows programs that Titania is checked against, how to run them, how far each gets, and
what blocks the rest. The unit tests (`make check`) pin APIs down one by one; the corpus catches
what real programs need and in which order they call it.

## Running

```sh
make && make ARCH=i386                     # the 64-bit and 32-bit runtimes
export TITANIA_PREFIX=~/Projects/titania-games/corpus/prefix-copy   # a copy of the prefix, never the default one
T=30 sh gen/corpus.sh run-name             # every program, 30 s each
ONLY="vlc chromium" sh gen/corpus.sh x     # a subset
```

- Programs live in the prefix (`~/.local/share/titania/default`, unpacked by
  `~/Projects/titania-games/corpus/install.sh`) and in `~/Projects/titania-games`. Run the corpus in
  a copy of that prefix (`cp -a`, then `TITANIA_PREFIX`): the programs write to their prefix
  (registry, settings, credentials), and the default one is also the maintainer's test prefix. Logs and
  `results.tsv` go to `~/Projects/titania-games/corpus/logs/<run-name>`.
- The script runs everything in a sandbox: only the prefix copy and the run's logs are writable; no network, session bus or
  sound server.
- The script starts its own headless Weston on the socket `tt-corpus` and never touches the desktop
  session. DXVK and VKD3D-Proton come from `~/Projects/titania-deps` (override with
  `TITANIA_DLL_PATH`).
- Status per program: `exits cleanly` (exit 0), `renders` (a frame was presented: Titania's
  milestones for GDI and OpenGL, DXVK/VKD3D-Proton's presenter for Direct3D), `window shown`,
  `runs, no window` (still running at the time limit), `exit N`, `crash` (unhandled exception).
  The first unimplemented import that was called, or else the first error line, is recorded.
- `TITANIA_MILESTONES=1` (set by the script) logs `milestone: window`, `milestone: frame (GDI)`,
  `milestone: frame (OpenGL)` and `milestone: frame (another process)` (a frame another process
  presented into one of this process's windows, e.g. Chromium's GPU process) the first time each
  happens.
- The script sets `TITANIA_CREDENTIALS=file`: credentials the programs save (CredWrite) stay in the
  prefix instead of going to the desktop's Secret Service.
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
| Chromium 160 headless `--dump-dom` | runs, never finishes (ANGLE EGL init failed, then FATAL) | renders, exits cleanly, prints the DOM | GPU process stays up and presents (round 16-chromium) |
| SuperTuxKart | renders | renders | |
| Chop Chop (Unity, D3D11) | renders | renders | |
| Unity Hub (Electron) | exit 3 after start-up | renders, GPU compositing, 0 stubs | `CredReadW` and the GPU process fixed in round 16-chromium |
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
- Round 16-chromium (corpus run `r16-chromium`, no other changes against `after2`):
  - The GPU process crash was not DirectComposition. With DComp unavailable Chromium does what it
    does on Windows 7: its GPU process creates a plain DXGI swap chain on the *browser process's*
    HWND (ANGLE `NativeWindow11Win32` on the surface handle it gets over IPC). ANGLE checks that
    handle with `IsWindow`; Titania's HWNDs were per process, so it was FALSE, ANGLE built no native
    window (`UNREACHABLE()` returns NULL) and `SurfaceD3D::initialize` dereferenced it
    (`chrome.dll+0xbf3bb8` is `mNativeWindow->getNativeWindow()`). On Windows it would crash the
    same way with an invalid window. Fix: windows of other processes (`src/xwindow.cpp`,
    arch/window.md): session-wide HWND values, queries answered by the owner, and Vulkan
    swapchains on another process's HWND that hand dmabufs to the owner, which shows them on the
    window's content subsurface. Chromium and Unity Hub now composite on the GPU (ANGLE D3D11 on
    DXVK) into their windows; screenshots on private Weston show the pages.
  - `DCompositionCreateDevice3` still returns E_NOTIMPL and stays that way for now: Chromium treats
    it as "no DirectComposition" and is fully functional. Real DComp would only buy overlays and
    video planes, and Chromium's DComp path needs `SetParent` of a GPU-process child window into the
    browser's window across processes, which Titania did not have yet (both exist since topic 107).
  - Credential Manager (`src/credman.cpp`): CredRead/Write/Delete/Enumerate (W/A), CredFree,
    CredGetSessionTypes on the Secret Service through libsecret (dlopen), with an encrypted 0600
    file in the prefix when no Secret Service answers (`TITANIA_CREDENTIALS=file|secret-service`
    forces one). The file's key is `dpapi.key` beside it in the prefix, so the file fallback only
    obscures credentials (a copied `credentials.dat` alone is useless; anyone who can read the
    prefix can decrypt it): prefer a Secret Service. A file that does not decrypt (lost
    `dpapi.key`) is kept as `credentials.dat.bad-<time>` and the store starts empty. Unity Hub's `CredReadW` now gets `ERROR_NOT_FOUND` (not logged in) instead of a
    stub.
- The corpus runs Chromium without `--single-process`: Chromium only keeps that mode for debugging,
  and here it trips a `StoragePartition` CHECK in the browser (not verified on Windows); the normal
  multi-process mode works.

## Open

1. **paint.net: no Direct2D.** It creates an `ID2D1Factory7` (TerraFX interop) with a WARP D3D11
   device at start-up and exits with code 36 on `DllNotFoundException` for `d2d1.dll`. Titania
   has a d2d1 now (topic 142 part 1, [arch/graphics.md](arch/graphics.md)) with effects and the interface versions up to
   `ID2D1Factory7`/`ID2D1DeviceContext6` and SVG documents (no ink, sprite batches or image sources). Not retested; the .NET side ("Error 0." in the exception text) suggests checking the last error
   .NET sees after a failed `LoadLibraryExW` when that work begins.
2. **Cross-process windows, the rest.** Messages, `FindWindow`/`EnumWindows` and `SetParent`/
   `SetWindowPos`/`ShowWindow` across processes work (topic 104, arch/window.md "Windows of
   other processes"); an embedded child of another process is shown in its parent's surface (GDI
   and its own swapchains), gets mouse and keyboard input there and has screen coordinates (topic
   104b), and so is a third process's window under it (topic 107: Chromium's GPU process under the
   browser's window). Missing: swapchains on the child's descendants, custom cursor images over it,
   IME. WebView2 (runtime 158, `TITANIA_UAC=1`, `tests/webview2.c show`): the page is on screen
   (every pixel of the host's client area, compositor screenshot) on Chromium's GPU compositor and
   on its software one through DirectComposition (`--disable-gpu`: Edge's
   ForceSWDCompWhenDCompFallbackRequired path, which hit `CHECK_EQ(hr, E_ACCESSDENIED)` at the first
   resize while DComp was E_NOTIMPL); with topic 145's sandbox, `tests/webview2_sandbox.sh` 15 of 15
   runs without a GPU process failure. GDI and OpenGL on another process's window, and swapchains on a
   child HWND of another process (presentation goes to top-level windows only, like local Vulkan
   presentation). Remote swapchains are 64-bit only (the 32-bit Vulkan thunks would need the
   swapchain structures converted) and need dmabuf export + sync-fd import on the GPU.
   Verified on RADV (GCN1) with headless Weston (GL renderer); not yet on NVIDIA/ANV or KWin. The
   images are handed over after a CPU wait for the present's semaphores and without a
   `VK_QUEUE_FAMILY_FOREIGN_EXT` ownership transfer (fine with RADV's single-plane modifiers;
   multi-plane/DCC modifiers are skipped). A window that stops getting frame callbacks (occluded)
   is paced at 10 Hz so the presenter never blocks for good; frames for a window that is not shown
   are given back at once (unpaced).
3. **DirectComposition** (topic 107, arch/graphics.md): devices, targets, visual trees, surfaces and
   composition swapchains (Titania's own: DXVK has none), composed into the target window; Chromium's
   software and GPU compositors use it. Not done: effects, animations, 3D transforms,
   `IDCompositionDevice4`+ (composition textures, presentation manager: video overlays fall back).
4. Chromium logs `WSALookupServiceBegin failed with: 10108` (NLA network list, harmless) and
   V8 rejects `--scavenger_direct_old_allocation` (a Chromium flag mismatch, not Titania).
5. **Microsoft Edge WebView2** (round 79; runtime 158.0.4370.45, SDK 1.0.4370.26, `tests/webview2.c`).
   What works: Microsoft's own installers. The standalone installer (`titania --install-redist
   webview2`, also started by a program's WebView2Loader asking for the runtime) and the online
   bootstrapper (`MicrosoftEdgeWebview2Setup.exe /silent /install`, what 4Classic's setup runs) install
   EdgeUpdate and through it the Evergreen runtime per machine in 40-55 s, as on Windows.
   `GetAvailableCoreWebView2BrowserVersionString` and `CreateCoreWebView2EnvironmentWithOptions`
   succeed (3-7 ms) and the browser process (`msedgewebview2.exe`) starts. Fixed on the way: the
   32-bit EdgeUpdate and the runtime's setup used `Program Files` instead of `Program Files (x86)`
   (WOW64 folders and environment), `RtlGetDeviceFamilyInfoEnum` (setup CHECK), `SafeArrayRedim` of
   an empty array (a heap overrun that aborted every EdgeUpdate process), Microsoft's roots for TLS
   (EdgeUpdate's update service), `WinHttpCrackUrl` keeping the query in the path,
   `ExpandEnvironmentStringsForUserW`, the TEB's `ReservedForOle` (CO_E_NOTINITIALIZED from the
   environment), performance counter providers v2 (the browser's delay-load breakpoint), and the
   loader for programs with a large payload appended (4Classic's 1.6 GiB setup did not start in the
   32-bit runtime).
   What does not, in the order a program meets it:
   - Elevated hosts: fixed (topic 103). Programs still run elevated by default (`TITANIA_UAC=1`
     gives UAC's filtered token, so WebView2 starts its browser directly); an elevated host
     takes Chromium's de-elevation path through Explorer (`CLSID_ShellWindows`, out-of-process
     COM, `IShellDispatch2::ShellExecute`), which the builtin `explorer.exe` serves
     (`tests/comlocal.c` runs that sequence). Re-probed 2026-12-03: an elevated host's controller
     is created but its browser's process exits (next item); `TITANIA_UAC=1` avoids that path.
   - **Windowed hosting works with `--no-sandbox` (re-probed 2026-12-03 on e20ca8a1).** Runtime
     158.0.4370.45 installed offline from the cached standalone installer (`titania --install-redist
     webview2`, 86 s, in bwrap without network), headless Weston (GL), DXVK, `TITANIA_UAC=1`,
     `tests/webview2.c` (controller on a window, navigation to a data: URL, `ExecuteScript`):
     | `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` | result |
     |---|---|
     | `--no-sandbox --disable-direct-composition` | WEBVIEW2 OK: controller 1.1 s, script result 1.4 s |
     | `--no-sandbox` | WEBVIEW2 OK: controller 0.4 s, script result 1.0 s (the GPU process logs `DCompositionCreateDevice3` E_NOTIMPL and goes on without it) |
     | none | fails: `GPU process launch failed: error_code=49` (Chromium's sandbox), the controller is created, then its render process exits (`ProcessFailed` kind 1) after 0.3 s |
     | `--no-sandbox` without `TITANIA_UAC=1` (elevated host) | fails: the render process exits (kind 1) after 1.6 s |
     So cross-process `SetParent`/`SetWindowPos` (topic 104, 104b; `ERROR_INVALID_WINDOW_HANDLE` and
     controller `0x80070578` in round 79) are no longer the blocker. Since topic 107 (nested
     embedding of the GPU process's window, DirectComposition) the page is on screen (item 2).
     Still open: the elevated-host path; visual hosting (`CreateCoreWebView2CompositionController`)
     needs DComp visuals across processes (`CreateSurfaceFromHandle`), not implemented.
   - Chromium's sandbox (topic 145): works with the default sandbox, no `--no-sandbox`
     (`tests/webview2_sandbox.sh`: controller, navigation and script result in under 1 s on Weston).
     Fixed for it: token handles duplicated with their rights, `TokenIntegrityLevel`,
     `CreateProcessAsUser` giving the child its token, `SetThreadToken` on a suspended child's
     thread, `VirtualAllocEx`/`VirtualProtectEx`/`VirtualQueryEx`/`VirtualFreeEx` on the child (they
     acted on the caller), `WriteProcessMemory` to read-only pages, `ProcessHandleTable`. Still not
     enforced: the restricted token, integrity level, job and mitigation policies are recorded, not
     Linux isolation; the targets are as able as any process of the user. With topic 107's own DComp swapchain the GPU process
     CHECK seen before (msedge.dll+0xc30f041) did not occur (0 in 15 runs with the sandbox, 3 Dec). The 32-bit runtime's Nt exports are its own code,
     mapped where the system puts it in each process: Chromium's interceptions of ntdll (the same
     address in broker and target) would not hold for 32-bit WebView2 (not cached, not tried).
   - EdgeUpdate's service and scheduled tasks are registered but do not run (`Install task failed
     0x80040154`: no Task Scheduler COM; `Start service failed 0x80070435`): no automatic updates.
   - Smaller: `MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)` on a directory is `ERROR_ACCESS_DENIED`
     (setup logs it and goes on), Windows Firewall COM is missing (setup goes on; 4Classic's
     `netsh advfirewall` rules exit with 1), crashpad's handler pipe (`TransactNamedPipe:
     ERROR_PIPE_NOT_CONNECTED`, crash reports only), `edputil.dll` absent, the user32 ordinal 2665
     the host asks for.
