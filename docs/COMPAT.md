# Real programs

The unit tests check functions one by one. Real programs show what is needed together, and in which order.

## Running the corpus

`gen/corpus.sh` starts a set of installed programs under Titania, each for some seconds, and records how far it gets:

```sh
make && make all32
TITANIA_PREFIX=/path/to/a/copy/of/the/prefix T=30 gen/corpus.sh run-name        # every program, 30 s each
TITANIA_PREFIX=... ONLY="vlc chromium" gen/corpus.sh run-name                   # some of them
```

- The head of the script lists its variables (`CORPUS`, `GAMES`, `TITANIA`, `TITANIA32`, `TITANIA_DLL_PATH`, `T`, `ONLY`) and their
  defaults. The programs are not part of this repository.
- `TITANIA_PREFIX` has to be a copy: programs write to their prefix. The script refuses the default prefix.
- Everything runs in a sandbox: only the copy and the logs can be written; no network, session bus or sound server; a private
  headless Weston.
- Result per program: `exits cleanly`, `renders` (a frame was presented), `window shown`, `runs, no window` (still running at the time
  limit), `exit N` or `crash`, with the first missing import that was called or else the first error line.
- `TITANIA_MILESTONES=1` (the script sets it) logs `milestone: window` and `milestone: frame (GDI)`, `(OpenGL)`, `(another process)` the
  first time each happens.

## Last run

2026-11-29. These rendered or ended as they should: Python 3.14, 7-Zip (command line and File Manager), Notepad++,
SumatraPDF, VLC, Chromium 160, SuperTuxKart, Chop Chop (Unity, D3D11), Unity Hub (Electron), Godot 4.7.2, a .NET program, Unigine
Heaven 4.0 (32-bit, OpenGL) and the 4Classic launcher and client (MFC, D3D9). paint.net ended with code 36, because there was
no `d2d1.dll` then; it was not run again since Titania has one.

## Chromium, Electron and CEF

- The GPU process presents into the browser process's window: window handles are valid in every process and frames are handed
  over as dmabufs ([arch/window.md](arch/window.md), "Windows of other processes").
- Its sandbox works with the default switches. The restricted token, the integrity level, the job and the mitigation
  policies are recorded and reported as on Windows, but they are not an isolation by Linux: a sandboxed process can do
  what every program of the user can.
- `--single-process` ends in a `CHECK` of the browser. Chromium has this mode for debugging only; not checked on Windows.

## WebView2

- Microsoft's installers run: the standalone one (`titania --install-redist webview2`) and the online bootstrapper that programs ship.
  `tests/webview2.c` creates a controller in a window, loads a page and runs a script; `tests/webview2_sandbox.sh` does it with
  Chromium's sandbox.
- **Failure of the GPU process** (`ProcessFailed`, kind 6): it sometimes stops at a `CHECK` in `msedge.dll` after it has made its
  Vulkan device, with the sandbox (4 runs in 10) more often than without (1 in 10). WebView2 then starts it again. With
  Titania's own composition swapchain it was not seen in 15 runs (2026-12-03). The test tries twice more for this failure only.
- **A host with an administrator token** (Titania's default): WebView2 starts its browser through Explorer to lose the elevation. The
  controller was created, but its render process ended (2026-12-03, not repeated since). `TITANIA_UAC=1` avoids that path.
- **Visual hosting** (`CreateCoreWebView2CompositionController`): the surface handles exist
  (`DCompositionCreateSurfaceHandle`, `CreateSurfaceFromHandle`), but a surface made from one shows nothing yet.
- 32-bit WebView2 is untested. Chromium's interception of ntdll expects the same addresses in both processes, which the 32-bit
  runtime does not guarantee.

## Messages that mean nothing

- `WSALookupServiceBegin failed with: 10108` (Chromium's network list).
- V8 refusing `--scavenger_direct_old_allocation` (a switch of the program, not of Titania).
