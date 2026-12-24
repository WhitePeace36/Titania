# Roadmap

What is still to be done, in order. What works is in [arch/status.md](arch/status.md); what Titania will NEVER implement is in
[UNSUPPORTED.md](UNSUPPORTED.md); permanent intentional decisions (NEVER revert or copy plain-wrong Windows behaviors) are in
[DECISIONS.md](DECISIONS.md). A finished item is removed here; git has the history.

The goal: programs behave as on Windows 11 (`10.0.26100`) — EXCEPT NEVER implementing Windows bugs, security holes, or plain-wrong behaviors ([DECISIONS.md](DECISIONS.md)) — at the best possible speed, without a bug.

## Now

1. **Performance.** Benchmarks for the calls that games, engines and protectors make most (exceptions, virtual memory, waits, handles,
   loader, messages, heap, files, registry, sockets, COM, GDI, DirectWrite), with one and with many threads, normally and with
   `TITANIA_DEBUG=1`. Every slow or badly scaling path is profiled and repaired, and the benchmark stays in the tree. Then whole
   games: the slowest frames, stutter, start-up time, memory. Method and numbers: [BENCHMARKS.md](BENCHMARKS.md).
2. **A systematic audit of the whole code**, one topic at a time: hot paths, general speed, deadlocks and lock order, lock
   contention, clocks and timers, duplicated code, wrong logic and unchecked pointers.
3. **A sibling scan** for every kind of bug the audit finds: the same mistake in the rest of the code.

Every finding is fixed, gets a test in both architectures and is reviewed.

## Compatibility with Windows 11

- The conformance tests that still fail: table in [CONFORMANCE.md](CONFORMANCE.md), ranked by
  `gen/conformance/conformance.py classify` against the results of Windows 11.
- The open boxes in [missing/](missing/README.md). What is left of Windows' export lists there is almost only `win32u`, the
  system-call stubs below user32 and gdi32, which programs do not call directly.
- COM methods that answer `E_NOTIMPL` where Windows does something (search the source; many are right, because Windows
  answers the same).

## Open items by subsystem

**Windows and desktop**
- Window borders on compositors without `xdg-decoration` (GNOME): such windows have none.
- A child window embedded in a window of another process: swapchains on its own children, custom cursor images, IME, and GDI
  drawing into another process's window ([arch/window.md](arch/window.md)).
- WebView2: visual hosting, and hosts that run elevated ([COMPAT.md](COMPAT.md)).

**Graphics**
- OpenGL: `PFD_DRAW_TO_BITMAP` beyond 16-bit formats, `WGL_ARB_pbuffer`, layer planes, `wglUseFontOutlines`.
- DirectComposition: drawing of the filter effects, visuals that share one 3D space, `CreateSurfaceFromHwnd`, `IDCompositionDevice4` and later.
- Direct2D: ClearType, ICC profiles (they count as sRGB), 3D lookup tables, colour bitmap and SVG glyph images, and the built-in
  effects that are not registered yet, the constants, further inputs and other shaders of a program's own effects, `ID2D1PrintControl`
  (takes the pages, prints nothing) ([arch/graphics.md](arch/graphics.md)).
- Printing as text and vectors instead of images.
- `SetDeviceGammaRamp` accepts a ramp but does not apply it: Wayland has no such interface; it would have to be done in the swapchain.
- To be tested on real hardware: NVIDIA (DLSS, Reflex, frames of other processes), HDR, variable refresh rate, more than 144 Hz.

**Audio, video and input**
- WASAPI process loopback, lowering of other streams during a call ("ducking"), PipeWire device routes, MCI recording into a file.
- DirectMusic: the objects take everything and nothing is heard.
- Windows Media Format SDK: the writer, its sinks and the indexer accept every call and write nothing.
- Media engine: windowless swap chain mode, media source extensions and media keys (accepted, nothing is played or decrypted); the balance
  is stored but not applied.
- DirectShow: frame stepping and the mixer settings of the video renderers are accepted and have no effect; `IAMStreamSelect` on more
  splitters.
- DirectInput: action mapping and custom forces; raw input from devices other than game pads.

**System**
- Line numbers from PDB files in `dbghelp`.
- Task Scheduler: COM handler actions, event and idle triggers; tasks of the 1.0 interfaces (`mstask`) are stored and never run.
- HTTP server API: `https` URLs.
- The system call `NtSubmitIoRing` moves no data (the functions of kernelbase do).
- OLE: `OleCreateLinkFromData` does not read "Link Source", so the link has no source.
- Compound files: two programs that commit the same file (`STGM_SHARE_DENY_NONE`) at the same moment are not locked against each other.
- Windows Installer and .NET: `lodctr.exe` and `mofcomp.exe` (performance counters and WMI of the .NET Framework's setup), .NET Framework 3.5.

## Finished phases

Source files and tests name them: 1 conformance of the x86-64 build, 2 i386 and the rest of COM, 3 the boundary to kernel drivers, 4 USB, HID and
serial devices, 5 display, video, audio and desktop, 6 sign-in, storage, mods and languages, 7.1 GPU and compute libraries, 7.2 sequence
fuzzing against Windows 11, 7.4 packaging and prefix tools, 7.5 the tests from real launchers, engines and installers. 7.4's
benchmarks and 7.3 (the audit) are "Now" above.
