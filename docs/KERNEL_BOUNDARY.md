# Ring-0 Kernel Boundary Specification & Driver Diagnostics

> **Architectural invariant:** Titania is a pure user-space Windows 11 (`10.0.26100`) compatibility runtime on Linux (pure Wayland + PipeWire). It **never** implements a Ring-0 `.sys` / `ntoskrnl` kernel driver emulator, **never** ships or loads a Linux Kernel Module (LKM), and **never** patches, hooks, bypasses, or fakes anti-cheat or third-party kernel drivers.

---

## 1. Architectural Boundary

Windows exposes two fundamentally different kinds of kernel interfaces to user-mode applications:

1. **Standard Windows subsystem device interfaces** — well-defined, documented Win32/NT device paths and IOCTLs (`\\.\Afd`, `\\.\Nsi`, `\\.\KsecDD`, `\\.\MountPointManager`, `\\.\PhysicalDrive*`, `\\.\Pipe\*`, HID, audio, input, serial, console) that ordinary Windows applications and Microsoft runtime DLLs open in user space. Titania implements these interfaces directly in user space on top of Linux user-space APIs (sockets/`epoll`, netlink, `/sys/block`, Unix domain sockets, `/dev/hidraw*`, `/dev/input/event*`, `termios`, PipeWire, Wayland/Vulkan).
2. **Arbitrary third-party Ring-0 `.sys` kernel drivers** — binary kernel-mode drivers (`SERVICE_KERNEL_DRIVER`, `SERVICE_FILE_SYSTEM_DRIVER`, `SERVICE_RECOGNIZER_DRIVER`) loaded via the Service Control Manager (`StartService`) or `NtLoadDriver` / `ZwLoadDriver` that expect to execute in Ring 0 against `ntoskrnl.exe` / `hal.dll` / `fltmgr.sys` / `ndis.sys` / hardware I/O ports / kernel memory.

Titania draws a **hard, permanent boundary** between (1) and (2):

- **Permanently excluded:**
  - Loading or executing Windows `.sys` PE images in Ring 0 or emulating `ntoskrnl.exe` / `hal.dll` / `Wdf*` / `Flt*` / `Ndis*` kernel-mode driver frameworks.
  - Shipping or requiring a custom Linux Kernel Module (LKM) or privileged host daemon to run Windows driver code.
  - Patching, bypassing, faking `SERVICE_RUNNING` / `STATUS_SUCCESS`, or spoofing telemetry for kernel-level anti-cheat or DRM drivers.
- **Examples of unsupported Ring-0 `.sys` drivers:**
  - **Kernel-level anti-cheat drivers:** Riot Vanguard (`vgk.sys`), FACEIT (`FACEIT.sys`), Call of Duty Ricochet (`atvi-randgrid_sr.sys`), Windows-path Easy Anti-Cheat (`EasyAntiCheat.sys`, `EasyAntiCheat_EOS.sys`), Windows-path BattlEye (`BEDaisy.sys`), nProtect GameGuard, XignCode3 (`xhunter1.sys`), HoYoKProtect / mhyprot.
  - **Third-party hardware, telemetry, DRM, and filter drivers:** `WinRing0x64.sys`, `RTCore64.sys`, `inpoutx64.sys`, `CPUZ*_x64.sys`, `dbutil_*.sys`, kernel-mode disc/DRM drivers (StarForce, SecuROM), virtual VPN/TUN `.sys` drivers, and custom filesystem minifilter drivers.

---

## 2. Legitimate User-Mode Virtual Windows Devices

Every virtual Windows device path Titania exposes is implemented strictly in user space and backed only by standard unprivileged Linux user-space interfaces:

| Category | Windows Device / Namespace Paths | Implementation | Linux User-Space Backing & Scope |
|---|---|---|---|
| **Networking (Winsock AFD)** | `\Device\Afd`, `\Device\Afd\*` | `src/ws2_32_afd.cpp`, `src/ntdll.cpp` | Linux sockets + `epoll`; supports `IOCTL_AFD_POLL` with sync/overlapped Event, APC, and IOCP completion. |
| **Networking (NSI Proxy)** | `\Device\Nsi`, `\\.\Nsi`, `\\?\Nsi`, `\??\Nsi` | `src/nsi.cpp`, `src/file.cpp`, `src/ntdll.cpp` | Linux netlink / `getifaddrs` (`tt_net`); supports `IOCTL_NSI_{GET,SET}_PARAMETER`, `{GET,SET}_ALL_PARAMETERS`, `ENUMERATE_OBJECTS_ALL_PARAMETERS`. |
| **Networking (NDIS Adapters)** | `\Device\{<AdapterGUID>}` | `src/ntdll.cpp`, `src/misc.cpp` | Host network interface metadata; supports `IOCTL_NDIS_QUERY_GLOBAL_STATS` (`OID_GEN_MEDIA_SUPPORTED`, `OID_GEN_MEDIA_IN_USE`, `OID_802_3_PERMANENT_ADDRESS`, `OID_802_3_CURRENT_ADDRESS`). |
| **Security (KsecDD)** | `\Device\KsecDD`, `\\.\KsecDD`, `\\?\KsecDD`, `\??\KsecDD` | `src/file.cpp`, `src/ntdll.cpp`, `src/misc.cpp` | Openable user-mode SSP probe handle; unsupported IOCTLs return `STATUS_INVALID_DEVICE_REQUEST` / `ERROR_INVALID_FUNCTION` (after access-mask check). |
| **PnP Config Manager (CMApi)** | `\Device\DeviceApi\CMApi` | `src/ntdll.cpp`, `src/misc.cpp` | Openable user-mode Win11 `cfgmgr32` handle; unsupported IOCTLs return `STATUS_INVALID_DEVICE_REQUEST` / `ERROR_INVALID_FUNCTION`. |
| **Mount Point Manager** | `\\.\MountPointManager`, `\\?\MountPointManager`, `\??\MountPointManager` | `src/diskdev.cpp`, `src/ntdll.cpp` | Prefix drive/volume mount table; supports `IOCTL_MOUNTMGR_QUERY_POINTS`. |
| **Physical Disks (Read-Only Metadata)** | `\\.\PhysicalDrive<N>`, `\\?\PhysicalDrive<N>`, `\??\PhysicalDrive<N>`, `\Device\Harddisk<N>\DR<N>` | `src/diskdev.cpp`, `src/fingerprint.cpp` | `/sys/block` metadata only. Raw data access (`GENERIC_READ`/`WRITE`/`FILE_*_DATA`) is rejected with `ERROR_ACCESS_DENIED`; attribute-only opens serve `IOCTL_STORAGE_QUERY_PROPERTY`, `IOCTL_STORAGE_GET_DEVICE_NUMBER`, `IOCTL_DISK_GET_DRIVE_GEOMETRY(_EX)`, and `IOCTL_DISK_GET_LENGTH_INFO` (requires read access). |
| **Volumes (Read-Only Metadata)** | `\\.\<X>:`, `\\?\Volume{<GUID>}`, `\Device\HarddiskVolume<N>` | `src/diskdev.cpp`, `src/ntdll.cpp` | Prefix volume metadata via `statvfs` + `/sys/block`; serves `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`, `FSCTL_GET_NTFS_VOLUME_DATA`, `IOCTL_MOUNTDEV_QUERY_UNIQUE_ID`, `IOCTL_MOUNTDEV_QUERY_DEVICE_NAME`, plus disk metadata forwarding. Raw sector `ReadFile`/`WriteFile` and file mappings are rejected (`ERROR_ACCESS_DENIED`). |
| **Null Device** | `\Device\Null`, `\\.\NUL`, `\\?\NUL`, `\??\NUL`, DOS `NUL` | `src/file.cpp`, `src/ntdll.cpp` | Linux `/dev/null`. |
| **UNC Namespace** | `\Device\Mup\*`, `\Device\LanmanRedirector\*` | `src/ntdll.cpp` | Mapped to `\\?\UNC\*` (unreachable remote shares return `ERROR_BAD_NETPATH`). |
| **Named Pipes** | `\Device\NamedPipe[\<name>]`, `\\.\pipe[\<name>]`, `\\?\pipe[\<name>]`, `\??\pipe[\<name>]` | `src/pipe.cpp`, `src/file.cpp`, `src/ntdll.cpp` | Unix domain sockets / pipes; supports `FSCTL_PIPE_*` (sync and overlapped). |
| **Mailslots** | `\Device\MailSlot[\<name>]`, `\\.\mailslot[\<name>]`, `\\?\mailslot[\<name>]`, `\??\mailslot[\<name>]` | `src/kernel32_p3_ext.cpp`, `src/file.cpp`, `src/ntdll.cpp` | User-space datagram IPC. |
| **Console (ConDrv)** | `\Device\ConDrv\{Input,Output,Server,CurrentIn,CurrentOut}`, `CON`, `CONIN$`, `CONOUT$` | `src/ntdll.cpp`, `src/file.cpp`, `src/console_*.cpp` | Host PTY / stdio and Titania's user-mode console host. |
| **HID Peripherals** | `\\?\hid#...`, `\\.\hid#...` | `src/hid.cpp`, `src/devenum.cpp` | Linux user-space `/dev/hidraw*`; supports `IOCTL_HID_*`, `HidD_*`, `HidP_*`, and report I/O. |
| **XUSB / XInput Gamepads** | `\\?\usb#...#{ec87f1e3-...}`, `\\?\hid#...&ig_00#...#{ec87f1e3-...}` | `src/xusb.cpp`, `src/devenum.cpp`, `src/xinput.cpp` | Linux user-space `/dev/input/event*` (`evdev`) + `/dev/hidraw*`; supports `IOCTL_XUSB_*` (sync and overlapped waits). |
| **Serial Ports** | `COM1`–`COM256`, `\\.\COM<n>`, `\\?\COM<n>` | `src/comm.cpp`, `src/file.cpp` | Linux TTY / serial nodes (`termios`). (`AUX`, `PRN`, `LPTn` return `ERROR_FILE_NOT_FOUND`.) |
| **WinUSB** | `winusb.dll` (`WinUsb_*`) | `src/winusb.cpp` | usbfs (`/dev/bus/usb`): opened only when a program opens a device of a WinUSB interface; an interface that a Linux driver holds is taken only with `TITANIA_WINUSB_DETACH=1`. Other handles fail with `ERROR_INVALID_FUNCTION`. |
| **Audio Endpoints** | `\\?\SWD#MMDEVAPI#<id>#{...}` | `src/audio.cpp`, `src/mmdevapi.cpp`, `src/audio_pw.cpp` | User-space PipeWire (or null endpoint when headless) via WASAPI / MMDevAPI / DirectSound / XAudio2 / WinMM. |
| **Display & GPU** | `\\.\DISPLAY<n>`, `\\?\DISPLAY#...`, `\\?\PCI#...` | `src/gdi_dc.cpp`, `src/d3dkmt.cpp`, `src/display.cpp`, `src/vulkan.cpp` | Pure Wayland + Vulkan / DRM-KMS user-space queries (no X11, no Windows WDDM kernel driver). |

In addition, SCM (`src/services.cpp`) reports built-in standard Windows driver services (`ACPI`, `AFD`, `ConDrv`, `Disk`, `KsecDD`, `MountMgr`, `Msfs`, `Mup`, `Npfs`, `nsiproxy`, `Ntfs`, `Null`, `Tcpip`, `volmgr` as running, plus demand-start `Serial` and `cdfs`) so `EnumServicesStatusEx(SERVICE_DRIVER)` matches Windows 11 expectations for built-in OS subsystems.

---

## 3. Official Linux-Enabled Anti-Cheat Bridges (User Space Only)

Titles whose developers have officially opted into Linux support via Valve's Proton anti-cheat runtimes run **strictly in user space** without loading any `.sys` kernel driver (see `docs/ANTICHEAT.md` for full details):

- **Easy Anti-Cheat (legacy client):** Discovers `PROTON_EAC_RUNTIME` (or Steam App `1826330`) when the game ships `easyanticheat_x64.so` / `_x86.so`, redirecting the client DLL to Valve's user-space bridge whose Linux half loads the vendor's native `.so`.
- **Easy Anti-Cheat for EOS (`start_protected_game.exe`):** Runs via the `wine64-preloader` / `wine-preloader` hard link so the vendor's native Linux EOS module initializes cleanly in user space without taking the Windows `.sys` kernel-driver path.
- **BattlEye:** Discovers `PROTON_BATTLEYE_RUNTIME` (or Steam App `1161040`), redirecting `BEClient_x64.dll` / `BEClient.dll` to Valve's user-space bridge (`BEClient_x64.so`) and replacing the launcher with Titania's user-space `belauncher.exe`.

Titles that do **not** opt into a Linux user-space anti-cheat runtime attempt to install and start a Ring-0 `.sys` driver via SCM or `NtLoadDriver`. Titania refuses those driver loads honestly at the Ring-0 boundary with authentic Windows error codes and a clear diagnostic log.

---

## 4. Authentic Windows Error Codes & Diagnostics

### 4.1 Service Control Manager (`src/services.cpp`)

| API / Scenario | Behavior & Return Code |
|---|---|
| `CreateService` (`SERVICE_KERNEL_DRIVER` / `SERVICE_FILE_SYSTEM_DRIVER` / `SERVICE_RECOGNIZER_DRIVER`) | Validates parameters (`BOOT`/`SYSTEM` start allowed only for drivers; `SERVICE_INTERACTIVE_PROCESS` rejected with `ERROR_INVALID_PARAMETER`), canonicalizes `ImagePath` per Windows `ScmCanonDriverImagePath` (`C:\Windows\...` → `\SystemRoot\...`, `<drive>:\...` → `\??\<drive>:\...`), persists registration honestly in `HKLM\SYSTEM\CurrentControlSet\Services\<Name>` with state `SERVICE_STOPPED` (no `LocalSystem` default `ObjectName`). |
| `OpenService` / `QueryServiceConfig` / `QueryServiceStatus(Ex)` / `DeleteService` | Full Windows 11 SCM parity on registered driver services. After a failed `StartService`, `QueryServiceStatus` reports `SERVICE_STOPPED` with `dwWin32ExitCode` set to the exact failure code and `dwProcessId == 0`. |
| `StartService` on disabled driver (`SERVICE_DISABLED`) | Fails with `ERROR_SERVICE_DISABLED` (`1058`). |
| `StartService` on driver with missing directory / unmapped NT path / `Sysnative` | Fails with `ERROR_PATH_NOT_FOUND` (`3`). |
| `StartService` on driver with missing `.sys` file in existing directory | Fails with `ERROR_FILE_NOT_FOUND` (`2`). |
| `StartService` on driver with non-PE, truncated PE, or 32-bit x86 PE image | Fails with `ERROR_BAD_EXE_FORMAT` (`193`). (Even from a 32-bit WOW64 caller, 64-bit Windows requires native x64 PE32+ drivers.) |
| `StartService` on valid x64 PE32+ third-party `.sys` driver | **Never hangs, never crashes, never fakes `SERVICE_RUNNING`.** Fails immediately with `ERROR_DRIVER_BLOCKED` (`1275`), records `SERVICE_STOPPED` + `dwWin32ExitCode = ERROR_DRIVER_BLOCKED`, and emits the deduplicated diagnostic log below. |

### 4.2 NT Driver Loader Syscalls (`NtLoadDriver` / `ZwLoadDriver`, `NtUnloadDriver` / `ZwUnloadDriver`, `src/ntdll_syscalls_ext.cpp`)

| API / Scenario | Return `NTSTATUS` | Mapped Win32 Error |
|---|---|---|
| `NULL` or unreadable `UNICODE_STRING` / buffer pointer | `STATUS_ACCESS_VIOLATION` (`0xC0000005`) | `ERROR_NOACCESS` (`998`) |
| Empty string, odd `Length`, `Length > MaximumLength`, or embedded NUL | `STATUS_OBJECT_NAME_INVALID` (`0xC0000033`) | `ERROR_INVALID_NAME` (`123`) |
| Caller does not have `SeLoadDriverPrivilege` (LUID `10`) enabled | `STATUS_PRIVILEGE_NOT_HELD` (`0xC0000061`) | `ERROR_PRIVILEGE_NOT_HELD` (`1314`) |
| Relative path (does not start with `\`) | `STATUS_OBJECT_PATH_SYNTAX_BAD` (`0xC000003B`) | `ERROR_BAD_PATHNAME` (`161`) |
| Non-registry NT object root (`\Device\...`, `\??\...`) | `STATUS_OBJECT_TYPE_MISMATCH` (`0xC0000024`) | `ERROR_INVALID_HANDLE` (`6`) |
| Registry service key does not exist | `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`) | `ERROR_FILE_NOT_FOUND` (`2`) |
| `NtLoadDriver`: built-in already-running virtual driver (`AFD`, `Null`, `KsecDD`, etc.) | `STATUS_IMAGE_ALREADY_LOADED` (`0xC000010E`) | `ERROR_SERVICE_ALREADY_RUNNING` / mapped |
| `NtLoadDriver`: driver image missing / parent dir missing / access denied | `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`) / `STATUS_OBJECT_PATH_NOT_FOUND` (`0xC000003A`) / `STATUS_ACCESS_DENIED` (`0xC0000022`) | `ERROR_FILE_NOT_FOUND` (`2`) / `ERROR_PATH_NOT_FOUND` (`3`) / `ERROR_ACCESS_DENIED` (`5`) |
| `NtLoadDriver`: invalid / truncated / wrong-architecture PE image | `STATUS_INVALID_IMAGE_FORMAT` (`0xC000007B`) | `ERROR_BAD_EXE_FORMAT` (`193`) |
| `NtLoadDriver`: valid x64 PE32+ third-party `.sys` driver | `STATUS_DRIVER_BLOCKED` (`0xC000036C`) + diagnostic log | `ERROR_DRIVER_BLOCKED` (`1275`) |
| `NtUnloadDriver`: built-in running virtual driver | `STATUS_INVALID_DEVICE_REQUEST` (`0xC0000010`) | `ERROR_INVALID_FUNCTION` (`1`) |
| `NtUnloadDriver`: registered third-party driver (never loaded) | `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`) | `ERROR_FILE_NOT_FOUND` (`2`) |

### 4.3 Device Open & IOCTL Calls (`src/file.cpp`, `src/misc.cpp`, `src/ntdll.cpp`)

| API / Scenario | Behavior & Return Code |
|---|---|
| `CreateFile` on unknown `\\.\<ThirdPartyDev>` or `\\?\<ThirdPartyDev>` | Fails with `ERROR_FILE_NOT_FOUND` (`2`) (or `ERROR_PATH_NOT_FOUND` (`3`) if the name contains sub-path separators or an unmapped `GLOBALROOT\Device\...` target). Never falls through to CWD and never creates a host file. |
| `NtCreateFile` / `NtOpenFile` on unknown `\Device\<ThirdPartyDev>` or `\??\<ThirdPartyDev>` | Fails with `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`) (or `STATUS_OBJECT_PATH_NOT_FOUND` (`0xC000003A`) with sub-path). |
| `DeviceIoControl` on invalid, pseudo, or non-file/non-socket handle | Fails with `ERROR_INVALID_HANDLE` (`6`). |
| `NtDeviceIoControlFile` / `NtFsControlFile` on pseudo or non-file/non-socket handle | Fails with `STATUS_OBJECT_TYPE_MISMATCH` (`0xC0000024`); invalid handle returns `STATUS_INVALID_HANDLE` (`0xC0000008`). |
| `DeviceIoControl` / `NtDeviceIoControlFile` with unreadable input, unwritable output, bad `lpBytesReturned`, bad `OVERLAPPED`, or bad `IO_STATUS_BLOCK` pointer | Probed before dispatch; fails cleanly with `ERROR_NOACCESS` (`998`) / `STATUS_ACCESS_VIOLATION` (`0xC0000005`) without crashing or mutating `OVERLAPPED`. |
| Unsupported IOCTL on virtual device handles (`KsecDD`, `CMApi`, `MountPointManager`, `Disk`, `Pipe`, `HID`, `XUSB`, `NDIS`) | Fails cleanly with `ERROR_INVALID_FUNCTION` (`1`) / `STATUS_INVALID_DEVICE_REQUEST` (`0xC0000010`) (or `ERROR_ACCESS_DENIED` if required IOCTL access bits exceed the handle's granted access). Plain file handles with non-FSCTL codes return `ERROR_INVALID_PARAMETER` (`87`) per Win11 26100. |

### 4.4 Actionable Diagnostic Log

Whenever an application attempts to load an unsupported third-party Ring-0 `.sys` driver via SCM `StartService` or `NtLoadDriver`/`ZwLoadDriver`, Titania emits a single clean diagnostic line to `TITANIA_LOG` (or `stderr` when `TITANIA_LOG` is unset):

```text
[titania:<tid>] unsupported kernel driver requested: <name>.sys
```

- **Deduplicated:** Emitted once per unique driver filename (case-insensitive) per process, bounded in memory (`src/util/driver_diag.h`), so retry loops never flood logs or allocate unbounded state.
- **Zero fast-path cost:** Only reached on the cold error path when a real Ring-0 driver image load is rejected; adds zero overhead to normal process execution.
