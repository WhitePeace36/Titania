# Status and roadmap

**Working and tested** (`make check`: 79 headless tests; 92 with a Wayland session, which adds
the window, GDI, OpenGL, Vulkan and Direct3D tests, with screenshot pixel checks on Weston):
- PE loading and CRT.
- Threads and all sync primitives.
- Files and case-insensitive paths.
- C++ exceptions, and SEH including hardware faults.
- Persistent registry.
- Winsock TCP/UDP/IPv6/DNS.
- Audio ([com-audio.md](com-audio.md)) on native PipeWire, with the PulseAudio protocol as fallback: WASAPI render,
  capture, loopback, endpoint volume, sessions and device hotplug; waveOut/waveIn and
  PlaySound; builtin XAudio2 2.7-2.9 and X3DAudio. Verified by recording the sink.
- XInput with hotplug and rumble.
- Win32 windows and message loops, Wayland toplevels. user32 draws the non-client area (frames,
  scroll bars, menu bars) and popup menus; comctl32 has the list view, header and tree view.
- Microsoft's VC++ redistributable installed into new prefixes (verified download, silent install, [crt.md](crt.md));
  builtin `msvcp140` (x86-64; 1310 of 1515 exports) as the fallback.
- Child processes (`spawn.cpp`): `CreateProcess` starts another titania with posix_spawn.
  A shared memfd page carries the exact command line, the environment block, the
  `CREATE_SUSPENDED` gate and the 32-bit exit code. A native epoll thread on pidfds signals
  process objects and job completion ports. Only the three standard handles are inherited.
- I/O completion ports and overlapped I/O (`iocp.cpp`): seekable files complete at once and
  still queue packets; pipes of overlapped handles pend on a worker (poll on the fd and a
  cancel eventfd). A port hands each packet to its most recent waiter (LIFO) through the
  thread's wake word, the futex alertable waits sleep on, so APCs end an alertable
  `GetQueuedCompletionStatusEx`; waiters spin briefly before sleeping like kernel-object waits.
  The last `CloseHandle` of an object cancels its pending operations (objects count handles apart
  from references); `CancelIo` cancels only the calling thread's operations. Named pipes
  (`pipe.cpp`) are Unix-domain sockets (SEQPACKET for message pipes), one listening socket per
  instance, under `$XDG_RUNTIME_DIR/titania-pipes`; a shared namespace page per pipe name holds
  the instances' states (listening, connected, disconnected) for all processes, each slot kept
  alive by an OFD lock of its server, so `ERROR_PIPE_BUSY`, `nMaxInstances`, `WaitNamedPipe`
  and `DisconnectNamedPipe` behave as on Windows across processes. Partial message reads keep the
  rest per pipe end (`ERROR_MORE_DATA`). ntdll has the NT side (`NtCreateNamedPipeFile`,
  `\Device\NamedPipe\`, `FSCTL_PIPE_*`, synchronous).
- Share modes and delete semantics (`share.cpp`): per inode a lock file in
  `$XDG_RUNTIME_DIR/titania-share` whose OFD locks record, per process, opens that read, write
  or delete, opens that deny them, any open, and running images; byte 0 guards
  check-and-register. A crashed process's locks vanish with it. `DeleteFile`/`RemoveDirectory`
  use POSIX semantics (Windows 10 1809+); dispositions and `DELETE_ON_CLOSE` make the file
  delete-pending until its last open anywhere closes. The C runtime's `fopen`/`_open` still open
  files directly (no share check).
- `SuspendThread`: a real-time signal stops the thread in a handler that saves its CONTEXT
  (`GetThreadContext`/`SetThreadContext` work on it) until `ResumeThread`.
- ntdll system calls (`ntdll.cpp`), MSXML (`msxml.cpp`), OLE Automation, security, CNG,
  crypt32, DPAPI, shlwapi, rpcrt4. `GetProcAddress(kernel32, ...)` refuses names Windows
  exports only from kernelbase/API sets (`kernelbase_only.inc`, generated from Wine's specs).
- Overlapped sockets: one epoll reactor drives `WSAEventSelect`, overlapped operations
  (event, IOCP, APC completion), `AcceptEx`/`ConnectEx`/`DisconnectEx` and IP Helper.
- Cross-process kernel objects:
  - inherited handles of every type;
  - named objects across processes;
  - `DuplicateHandle` into and out of other processes through a per-process handle broker
    (`hbroker.cpp`, SCM_RIGHTS);
  - access rights of sections and of files (a read-only duplicate cannot write).
- GDI rendering into window surfaces; OpenGL/WGL on EGL ([graphics.md](graphics.md)).
- Directory change notifications on inotify (`dirwatch.cpp`); pdh CPU/memory counters.
- `KUSER_SHARED_DATA` at 0x7FFE0000 (`kuser.cpp`); lock-free handle lookups; named objects
  and builtin exports looked up through hash tables (BENCHMARKS.md has the numbers).
- Direct3D 8/9/10/11 through DXVK (`tests/d3dbench.c`), Unity (Chop Chop) and Unigine
  Superposition start; SuperTuxKart runs on the OpenGL path.
- Chromium (headless, multi-process): `--dump-dom` of local pages and of HTTPS sites (TLS,
  certificate verification against the system CA store). Windowed, the GPU process composites
  on the GPU (ANGLE/D3D11/DXVK) into the browser's window (session-wide HWNDs, [window.md](window.md)).
- Credential Manager (`credman.cpp`) on the Secret Service (libsecret), encrypted file fallback.
- Vulkan presentation via `VK_KHR_win32_surface`, display-mode emulation,
  **Direct3D 11 through DXVK** and **Direct3D 12 through VKD3D-Proton** (validated on a
  GCN1 GPU with RADV, on headless Weston and in a Plasma session on a physical DisplayPort
  monitor at 2560x1440, 144 Hz: frames paced at the refresh rate, `wp_presentation` feedback,
  VKD3D-Proton's `VK_KHR_present_wait` does not block).

**Not yet implemented** (priority order for running real games):
1. The rest of comctl32: toolbar, status bar, tab, trackbar, up-down and progress controls are
   plain windows; list/tree view label editing, groups, tooltips and drag images. Popup menus are
   drawn into the owner's surface (clipped to it) instead of `xdg_popup`. Mouse routing sends no
   `WM_SETCURSOR`/`WM_MOUSEACTIVATE` yet.
2. The rest of `msvcp140`: `time_get`, the money/messages/collate facets, named locales (only
   "C"), the experimental filesystem functions, a 32-bit build, msvcp140_2's special math.
   kernel32's `FormatMessage` has no system message table (it returns "Error N.").
3. DirectSound on the WASAPI layer; XAudio2 xWMA/XMA voices and xapofx (Proton's Wine xaudio2
   is no longer a fallback); `IAudioMeterInformation`; PipeWire route volume for hardware sinks.
4. An io_uring backend for overlapped files.
5. Windows.Gaming.Input; `winmm` joysticks.
6. 32-bit: ray tracing and descriptor-heap extensions (union selectors in the Vulkan conversion).
7. Media Foundation beyond the source reader (media session, source resolver, sink writer, MFTs;
   `src/mfplat.cpp`, `src/mfreader.cpp` on FFmpeg), IME (`text-input-v3`), Wayland clipboard
   (`wl_data_device`), custom cursor images, GL in child windows at their offset, `WGL_ARB_pbuffer`.
8. Per-object locks for waits and signals (`tt_sync_lock` is global; BENCHMARKS.md).
9. Host-frame DWARF unwinding ([process.md](process.md)), ntsync backend ([sync.md](sync.md)), libdecor fallback for
   decorations on GNOME.
10. Display validation beyond the test VM's GCN1 GPU: VRR/FreeSync (amdgpu has none for GCN1),
    refresh rates above DisplayPort 1.2's 144 Hz at 1440p, HDR.
