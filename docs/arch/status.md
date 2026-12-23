# Status

What works, by subsystem, and the known limits. Open work in order: [ROADMAP.md](../ROADMAP.md). What will never be done:
[UNSUPPORTED.md](../UNSUPPORTED.md). A commit that finishes or adds something changes this file with it.

How it is checked: the regression tests (`make check`, `make check32`), Wine's conformance tests
([CONFORMANCE.md](../CONFORMANCE.md)) and results recorded on Windows 11 `10.0.26100`; [testing.md](testing.md) has the details. The
exports that Windows has and Titania does not: [missing/](../missing/README.md).

## Programs and processes ([process.md](process.md), [loader.md](loader.md), [crt.md](crt.md))

- 64-bit and 32-bit PE programs, .NET Framework and .NET through Microsoft's own runtimes, C++ exceptions and SEH with hardware faults.
- Microsoft's redistributables (VC++, DirectX June 2010, MSXML 4, .NET, ...) are installed before a program that needs them
  starts: checked download, silent installation, progress window. There are no builtins of them.
- Child processes with exact command line, environment, inherited handles of every type, jobs (time and CPU rate limits are stored, not enforced), suspended start.
- The debugger API: child or attached process, all debug events, thread contexts, single steps, hardware breakpoints, minidumps.
- System calls that a program makes itself (Windows 11's numbers), ntdll's stubs readable as on Windows, WOW64's
  `call fs:[0xC0]`, the process instrumentation callback of 64-bit programs.
- Windows services (`CreateService`, MSI's service tables, `sc.exe`): real processes, dependencies, automatic start once per host boot.
- Task Scheduler: the 2.0 COM interfaces and `schtasks.exe`; triggers by time, day, week, month, registration,
  logon and boot. Not run: COM handler actions, event and idle triggers, and tasks made
  through the 1.0 interfaces (`mstask`), which only store them.

## Kernel objects, files, IPC ([sync.md](sync.md), [registry.md](registry.md), [identity.md](identity.md))

- All waitable objects, named and shared between processes, `DuplicateHandle` across processes, access rights and security descriptors.
- Files with case-insensitive names, share modes and delete semantics across processes, byte-range locks, change notifications,
  overlapped I/O on io_uring, completion ports, named pipes. DirectStorage (`src/dstorage.cpp`) and the IoRing functions.
- The registry with its files and transactions; Windows Installer packages, patches and transforms.
- Structured storage and property sets. Not done: NTFS property sets (`STGFMT_FILE`). `IStream::LockRegion` answers
  `STG_E_INVALIDFUNCTION`, as Windows' docfiles do.

## Windows and desktop ([window.md](window.md), [wayland.md](wayland.md), [setupapi.md](setupapi.md))

- user32 on Wayland toplevels, subsurfaces and popups; frames, menus, dialogs, comctl32, the clipboard, drag and drop, IME, cursors,
  touch and pen.
- Windows of other processes: one session-wide set of handles, messages, embedded children, presentation into another process's
  window. Not done: custom cursor images, IME and GDI over an embedded child.
- On a compositor without `xdg-decoration` (GNOME) windows have no border.

## Graphics ([graphics.md](graphics.md))

- Vulkan with Windows' surface extensions; Direct3D 8 to 11 through DXVK, 12 through VKD3D-Proton, both also 32-bit.
- OpenGL on EGL; DirectDraw on GDI; GDI, GDI+ and printing (PDF and CUPS); Direct2D, DirectWrite, WIC, DirectComposition.
- NVAPI, DLSS and Reflex on NVIDIA: installed and tested with stand-ins only, not on NVIDIA hardware.
- Not checked on hardware: HDR and variable refresh rate, refresh rates above 144 Hz.

## Audio, video, input ([com-audio.md](com-audio.md), [gamepads.md](gamepads.md))

- WASAPI, spatial audio, waveOut/waveIn, MIDI, MCI, DirectSound, XAudio2 2.8/2.9 and X3DAudio on PipeWire.
- Media Foundation, DirectShow and the Windows Media Format SDK's readers on FFmpeg, with hardware decoding.
- XInput, DirectInput, Windows.Gaming.Input, raw input and HID with hotplug and rumble; WinUSB and serial devices.

## COM, network, security ([com-audio.md](com-audio.md), [net.md](net.md))

- COM in the process and in other processes, OLE Automation, OLE documents, MSXML, the scripting engines.
- Winsock with overlapped sockets, WinHTTP, WinINet, the HTTP server API (no `https` URLs), IP Helper, WebSocket.
- CNG, CryptoAPI, certificates, Schannel, DPAPI, the Credential Manager on the Secret Service.
- TPM: `Tbsi_GetDeviceInfo` and WMI report the TPM of the host, but Titania sends no command to it: creating a context returns
  `TBS_E_TPM_NOT_FOUND`. The "Microsoft Platform Crypto Provider" can be opened and queried and has no keys; making or importing
  a key and claims return `NTE_NOT_SUPPORTED`. It never makes up an attestation.
- Line numbers from `dbghelp` (they need PDB files) are not available.
