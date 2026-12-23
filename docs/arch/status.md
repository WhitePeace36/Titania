# Status and roadmap

**Working and tested** (`make check`: **611** test programs, **837** checks in `tests/run_tests.sh` as of 2026-12-14 / Wave 1000, plus **47,602** live Windows 11 `10.0.26100` Oracle & Sweep Pack 1–24 probes at **99.64% x64 / 99.54% x86** across all 24 Sweep Packs; a Wayland session adds the window, GDI, OpenGL, Vulkan and Direct3D tests with screenshot pixel checks on Weston/KWin; `make check32` runs the suite as 32-bit programs):
- PE loading and CRT.
- Threads and all sync primitives.
- Files and case-insensitive paths.
- C++ exceptions, and SEH including hardware faults.
- Persistent registry.
- Winsock TCP/UDP/IPv6/DNS; IP Helper, NLA and the Network List Manager agree on the network state (carrier) and its change events.
- Audio ([com-audio.md](com-audio.md)) on PipeWire (the only backend): WASAPI render,
  capture, loopback, endpoint volume, sessions and device hotplug; ActivateAudioInterfaceAsync and
  Windows.Media.Devices.MediaDevice; waveOut/waveIn and
  PlaySound; builtin XAudio2 2.8/2.9, X3DAudio and hrtfapo (2.0-2.7: Microsoft's DirectX runtime). Verified by recording the sink.
- XInput with hotplug and rumble.
- Win32 windows and message loops, Wayland toplevels. user32 draws the non-client area (frames,
  scroll bars, menu bars) and popup menus; comctl32 has the list view, header and tree view.
- Microsoft's redistributables (VC++, DirectX June 2010, MSXML 4, .NET 4.8, .NET 6-10, ...) installed before a program that
  needs them starts, with a progress window (verified download, silent install, [crt.md](crt.md)); no builtins of them.
- Child processes (`spawn.cpp`): `CreateProcess` starts another titania with posix_spawn.
  A shared memfd page carries the exact command line, the environment block, the
  `CREATE_SUSPENDED` gate and the 32-bit exit code. A native epoll thread on pidfds signals
  process objects and job completion ports. Only the three standard handles are inherited.
- The Windows debugger API (`debugapi.cpp`, [process.md](process.md)): debugging a child or an attached process
  with all debug events, first/second chance exceptions, thread contexts, single steps, hardware breakpoints,
  remote minidumps; debugger checks answer truthfully.
- I/O completion ports and overlapped I/O (`iocp.cpp`): seekable files complete at once and
  still queue packets, except `FILE_FLAG_NO_BUFFERING` handles, whose transfers always report pending
  (cached data is still read inline) and must be sector-aligned, as on Windows; a port is waitable while packets are queued; pipes of overlapped handles pend on a worker (poll on the fd and a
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
  delete-pending until its last open anywhere closes. The C runtime's opens (`fopen`, `_open`,
  `_sopen`, `_fsopen` and the wide forms, msvcrt and the UCRT) are CreateFile opens with the CRT's
  share flags (`fopen` `_SH_DENYNO`, `fopen_s` `_SH_SECURE`, `_O_TEMPORARY` with DELETE access).
- `SuspendThread`: a real-time signal stops the thread in a handler that saves its CONTEXT
  (`GetThreadContext`/`SetThreadContext` work on it) until `ResumeThread`.
- System calls the program makes itself (`syscall.cpp`): a `syscall`/`int 0x2e` with Windows 11 `10.0.26100` numbers
  in the program's code (Syscall User Dispatch, Linux 5.11+), ntdll's `Nt`/`Zw` exports as Windows' stubs
  (numbers readable, copies and indirect calls work), WOW64's `call fs:[0xC0]` in 32-bit programs.
- ProcessInstrumentationCallback (`instrcb.cpp`, x86-64): called after ntdll's system call stubs, direct system
  calls, exception and APC dispatch and a new thread's start, matching Windows 10/11; also set in another process.
- ntdll system calls (`ntdll.cpp`), MSXML (`msxml.cpp`), OLE Automation, security, CNG,
  crypt32, DPAPI, shlwapi, rpcrt4. `GetProcAddress(kernel32, ...)` refuses names Windows
  exports only from kernelbase/API sets (`kernelbase_only.inc`, generated from the export tables of Windows 10.0.26100).
- Overlapped sockets: one epoll reactor drives `WSAEventSelect`, overlapped operations
  (event, IOCP, APC completion), `AcceptEx`/`ConnectEx`/`DisconnectEx` and IP Helper.
- Cross-process kernel objects:
  - inherited handles of every type;
  - named objects across processes;
  - `DuplicateHandle` into and out of other processes through a per-process handle broker
    (`hbroker.cpp`, SCM_RIGHTS);
  - access rights of sections and of files (a read-only duplicate cannot write).
- GDI rendering into window surfaces; OpenGL/WGL on EGL; 2D DirectDraw on GDI ([graphics.md](graphics.md)).
- DirectWrite (`dwrite*.cpp`, no Microsoft redistributable exists): fonts on fontconfig/FreeType up to the
  DirectWrite 2 interfaces (font fallback, COLR v0 color glyph runs; layouts are version 0 plus
  IDWriteTextFormat1), the text analyzer (ICU scripts, bidi, line breaks, vertical glyph orientation;
  HarfBuzz shaping and placements, sideways (TTB) too, a cmap fallback without it), number substitution,
  typography, text formats and layouts (wrapping, bidi reordering, alignment, trimming, font fallback, hit
  testing, drawing through IDWriteTextRenderer/IDWriteTextRenderer1; horizontal and vertical text).
- Directory change notifications on inotify (`dirwatch.cpp`); pdh CPU/memory counters.
- `KUSER_SHARED_DATA` at 0x7FFE0000 (`kuser.cpp`); lock-free handle lookups; named objects
  and builtin exports looked up through hash tables (BENCHMARKS.md has the numbers).
- Direct3D 8/9/10/11 through DXVK (`tests/d3dbench.c`), Unity (Chop Chop) and Unigine
  Superposition start; SuperTuxKart runs on the OpenGL path.
- Chromium (headless, multi-process): `--dump-dom` of local pages and of HTTPS sites (TLS,
  certificate verification against the system CA store). Windowed, the GPU process composites
  on the GPU (ANGLE/D3D11/DXVK) into the browser's window (session-wide HWNDs, [window.md](window.md)).
- Credential Manager (`credman.cpp`) on the Secret Service (libsecret), encrypted file fallback.
- Task Scheduler 2.0 (`taskschd*.cpp`): the COM object model over task XML stored in the prefix's
  `system32\Tasks` (UTF-16, schema 1.2-1.4, import/export round trip); the Schedule service runs on demand
  (svchost.exe) while the prefix has a session: time, daily, weekly, monthly, registration, logon (once per host
  login) and boot (once per host boot) triggers; elevated runs only for tasks an administrator registered,
  Run/Stop, MultipleInstancesPolicy, ExecutionTimeLimit, RunLevel; `schtasks.exe` /create /delete /query /run
  /end /change. A task's program runs in a job: with `InteractiveToken` in the user's session 1 (windows, `Local\` names;
  the session lasts as long as it runs; its children are in the job too), every other one in session 0 (its children are not). Open: Task Scheduler 1.0 (mstask), COM handler actions, event/idle triggers, IDispatch.
- Vulkan presentation via `VK_KHR_win32_surface`, display-mode emulation,
  **Direct3D 11 through DXVK** and **Direct3D 12 through VKD3D-Proton** (validated on a
  GCN1 GPU with RADV, on headless Weston and in a Plasma session on a physical DisplayPort
  monitor at 2560x1440, 144 Hz: frames paced at the refresh rate, `wp_presentation` feedback,
  VKD3D-Proton's `VK_KHR_present_wait` does not block).
- NVAPI on NVIDIA GPUs through Titania's own dxvk-nvapi 0.9.3 (`proton.cpp`, Proton's enablement
  rules), DLSS's `nvngx` files linked from the driver into `system32` with the NGXCore registry
  path, Reflex through DXVK's/VKD3D-Proton's `VK_NV_low_latency2` path. Tested with stand-ins and
  the real dxvk-nvapi on AMD (hidden; forced: `NvAPI_Initialize` succeeds); unverified on NVIDIA hardware.
- **Structured storage** (`src/cfb.cpp`: one [MS-CFB] v3/v4 engine for ole32 and MSI): IStorage/
  IStream over files and ILockBytes, direct and transacted modes (copy-on-write overlay; a root
  commit is atomic: new sectors, header last; STGC_ONLYIFCURRENT between deny-none writers), STGM
  share modes across processes, DELETEONRELEASE/CONVERT/SIMPLE, damaged files rejected with
  STG_E_DOCFILECORRUPT/INVALIDHEADER; property sets ([MS-OLEPS], `src/ole32_propset.cpp`);
  OleCreate/OleCreateFromFile/OleLoad/OleSave; file, item, anti and composite monikers with ROT and
  class-object binding (`src/ole32_moniker.cpp`). Not done: STGFMT_FILE/NATIVE (NTFS property
  sets), LockRegion (returns STG_E_INVALIDFUNCTION as for docfiles), OLE links (OleCreateLink*).
  Two deny-none writers committing at the same moment are not locked against each other (Windows
  uses range locks); the header check catches only commits that finished first.
- **Windows Services (`services.cpp`)**: standard Windows services (`Winmgmt`, `RpcSs`, `EventLog`, `Audiosrv`, `Schedule`, etc.) plus real installed user-mode services (`CreateService`, MSI `InstallServices`/`StartServices`/`StopServices`/`DeleteServices`, `sc.exe`). Config persists in `<prefix>/services/<name>.conf` and `HKLM\SYSTEM\CurrentControlSet\Services`; `StartService` spawns the service's Windows `.exe` with `TITANIA_SERVICE=<name>`, `StartServiceCtrlDispatcher` runs `ServiceMain`, `ControlService` dispatches to `HandlerEx` over a private Unix socket, and `SetServiceStatus`/`QueryServiceStatusEx` share live state across processes. `SERVICE_AUTO_START` Win32 services start once per host boot, at the prefix's first session since then (its shared `svchost.exe -k netsvcs -p`, in the background; the running standard services live in one real `svchost.exe` per svchost group, whose command line is their `ImagePath`; a service stopped later stays stopped): dependencies (`DependOnService`) first, `DelayedAutoStart` ones 120 s later; a cycle (refused by `CreateService`/`ChangeServiceConfig` with `ERROR_CIRCULAR_DEPENDENCY`), a failed dependency, drivers and `svchost.exe` images are not started; `TITANIA_NO_AUTOSTART_SERVICES=1` turns it off. Caveat: `.sys` kernel/filesystem drivers cannot be loaded in user space.
- **DirectStorage**: Microsoft's own `dstorage.dll`/`dstoragecore.dll` (1.2.3 and 1.4.0, shipped
  beside the game) on Titania's file I/O and VKD3D-Proton, which decompresses GDeflate on the GPU
  (metacommand); the CPU fallback works too. Even on Windows 11 24H2 (`10.0.26100`), IoRing is not
  implemented yet so DirectStorage uses its threadpool/overlapped-I/O path. 1 GiB to memory: ~4.4 GB/s
  cold like `ReadFile`, ~8 GB/s warm (`ReadFile` ~14 GB/s).
- **Hardening & Windows 11 `10.0.26100` Parity (Waves 815–1000)**: 17 deep codebase audits fixed **184/184** verified P0/P1 concurrency, UAF, OOB, overflow, deadlock, and guest-pointer bugs across every major subsystem; real XOR+rotate `EncodePointer`/`DecodePointer`/`EncodeSystemPointer`/`DecodeSystemPointer`/`RtlEncodeRemotePointer`, complete `FileSystemObject` (`IFileSystem3`), MSXML6 XHR, URLMon/HTTPAPI/WebServices/ESENT/ODBC32, and bundled static `libxkbcommon` + OpenSSL in `make deps`. See [ROADMAP.md](../ROADMAP.md).

- comctl32 toolbar, status bar, tab, trackbar, up-down, progress and tooltip controls, label
  editing and drag images; popup menus and combo box lists as `xdg_popup`s.
- DirectSound (`dsound.cpp`); XAudio2 xWMA and XMA2 voices through FFmpeg (`xaudio2_codec.cpp`),
  xapofx; `IAudioMeterInformation`.
- Windows.Gaming.Input (`wgi.cpp`), DirectInput (`dinput.cpp`), winmm joysticks (`winmm_joy.cpp`).
- Media Foundation media session, sink writer and MFTs (`mfsession.cpp`, `mfsinks.cpp`,
  `mftransform.cpp`, `mfwriter.cpp`); 2D buffers, tracked samples and the video sample allocator
  (`mfbuffer.cpp`).
- Media Foundation for game cutscenes: the DXGI device manager, DXGI surface buffers, the source reader
  into D3D11 textures and the media engine in frame-server mode (`mfdxgi.cpp`, `mfengine.cpp`).
- DirectShow: filter graph manager, FFmpeg splitter, VMR-7/9 and EVR renderers, audio renderers,
  Sample Grabber, amstream multimedia streams (`quartz.cpp`, `dshow_*.cpp`, `qedit.cpp`).
- Windows Media Format SDK readers (`wmvcore.cpp`): sync and async WMV/WMA readers on FFmpeg.
- IME on `text-input-v3` (`imm.cpp`); the clipboard on `wl_data_device` (`clipboard.cpp`);
  custom cursor images.
- io_uring for overlapped file I/O (`uring.cpp`); per-object locks for waits and signals
  ([sync.md](sync.md)); `FormatMessage` with the system message table.
- 32-bit programs (`make all32`, [graphics.md](graphics.md)), including the Vulkan ray-tracing, deferred host operation and descriptor buffer/heap structure conversions.
- Printing ([graphics.md](graphics.md) "Printing"): winspool printers ("Microsoft Print to PDF" + CUPS queues),
  DEVMODE/forms/DeviceCapabilities, printer DCs rendered to PDF, raw jobs, PrintDlg/PrintDlgEx/PageSetupDlg.
- Direct2D on D3D11/DXVK (`d2d1*.cpp`): HWND/DXGI/DC/WIC/compatible targets, device contexts,
  geometry, strokes, gradients, bitmaps, clips, basic layers, glyph runs ([graphics.md](graphics.md)).
- Out-of-process COM: `LocalServer32` activation and cross-process marshalling (`orpc.cpp`,
  `tests/comlocal.c`).
- `SetParent`/`SetWindowPos`/`ShowWindow` across processes ([window.md](window.md), "Windows of
  other processes").

**Not yet implemented** (priority order for running real games and desktop apps):
1. DirectWrite/D2D1 features (sprite batches, ink, image sources) WPF / paint.net may need.
2. PipeWire route volume for hardware sinks (volume is the node's `Props` today).
3. GL in child windows at their offset, `WGL_ARB_pbuffer`.
4. Cross-process windows, the rest: custom cursor images and IME over an embedded child, GDI on
   another process's window; DirectComposition effects, animations and cross-process surfaces
   (`CreateSurfaceFromHandle`, WebView2's visual hosting); see [COMPAT.md](../COMPAT.md).
6. Host-frame DWARF unwinding ([process.md](process.md)), ntsync backend ([sync.md](sync.md)), libdecor fallback for
   decorations on GNOME, Windows 11 IoRing APIs.
7. Display validation beyond the test VM's GCN1 GPU: VRR/FreeSync (amdgpu has none for GCN1),
   refresh rates above DisplayPort 1.2's 144 Hz at 1440p, HDR.
