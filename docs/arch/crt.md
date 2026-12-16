# CRT

## msvcrt and UCRT

`src/msvcrt.cpp` (with `msvcrt_file.cpp`, `msvcrt_str.cpp`, `msvcrt_time.cpp` and the other `msvcrt_*.cpp`) implements the msvcrt/UCRT subset mingw-w64 and MSVC programs import. That
covers LLP64-correct printf/scanf (including `__stdio_common_*`), msvcrt's 48-byte `FILE`
and 20-entry `_iob` (mingw's `_lock_file` depends on both), startup and exit tables,
16-bit `wchar_t` string functions, and `ms_abi` libm wrappers (libm clobbers xmm6–15).
MSVC-built games usually also need `vcruntime140`/`msvcp140` (or `msvcr80`..`msvcr120`). Titania has
no builtins of them: they are Microsoft's redistributables, installed before the program starts (below).
`msvcrt.dll` and `ucrtbase` stay builtin: the base layer (ntdll, kernel32, ucrtbase, SEH) is what
Microsoft's C++ runtime runs on. Its C++ support (RTTI helpers, `type_info`, C++ EH, `_set_se_translator`)
lives in `src/vcruntime.cpp`, `src/msvcrt_cxx.cpp`, `src/cxx_eh64.cpp` and serves `msvcrt.dll`; builtin
code throws MSVC exceptions through `src/cxx_throw.h`. `msvcr70`/`msvcr71` stay aliases of `msvcrt`:
Microsoft never shipped an installer for them (programs carried the DLL).

## Redistributables: the table and the generic installer

**Redistributables** (`src/redist.cpp`). Titania installs Microsoft's real runtimes into prefixes and
never ships them. The code is one generic installer driven by a table: each row of `ENTRIES` is one
redistributable and holds everything that is specific to it.

| field | meaning |
|---|---|
| `id`, `label`, `version` | the name on the command line and in file and variable names; a pinned installer's version (NULL: the file version of whatever the link serves) |
| `src[x64, x86]` | URL and SHA-256 per architecture (no URL: not for that architecture; no SHA-256: a link to the latest build) |
| `roots`, `signer` | the compiled-in roots its Authenticode chain may end at, and what the signer's subject must contain |
| `triggers` | DLL names (`msvcp100`, `mfc100*`): the loader not finding one starts the install |
| `new_prefix` | install into every new prefix |
| `args`, `log_opt`, `burn` | the silent command line, the option taking a log file, whether the log is Burn's (it has the 32-bit exit code; a Linux exit status keeps 8 bits) |
| `checks` | what must be in the prefix afterwards, per architecture: a registry key with a DWORD of 1 (`CHK_REG`, its `Version` is the installed version), a file in `system32`/`SysWOW64` (`CHK_FILE`), a file there with at least a given FileVersion (`CHK_FILEVER`), a side-by-side assembly in `winsxs` with its manifest (`CHK_SXS`), a key that must exist (`CHK_KEY`: a COM class's `InprocServer32`); an x86 key counts in either registry view (`Wow6432Node`, `Classes\Wow6432Node`) |
| `all_archs` | one installer (`src[x86]`, a 32-bit program) installs both architectures: it runs once and the checks must hold for x64 and x86 |
| `tmpdir`, `then` | an installer that only unpacks: `%TMP%` in `args` is `C:\windows\temp\<tmpdir>` (a fresh private directory: whatever is there, a link or a file too, is removed without being followed, and `drive_c\windows\temp` is opened one component at a time without following links, else the install is refused; removed after), and `then` is the setup program in it with its arguments |
| `classes` | COM classes (`{clsid}`, ProgID globs) that are the entry's: activation tries the class's registered server first; a class or ProgID that is not registered waits for the install like a trigger DLL and is then looked up again. One `*` per pattern (the matcher backtracks) |
| `cache_stem`, `state_stem` | file names in the cache and in the prefix |

Adding a redistributable (DirectX, .NET, MSXML, ...) is adding a row (and a root, when its signer chains
elsewhere); nothing below the table knows an entry by name. What the generic part does, for any entry:

- *Obtain*: the host's `curl` (https only, generic User-Agent) fetches the URL into
  `$XDG_CACHE_HOME/titania/redist/<cache_stem>.<arch>.exe`. Nothing runs before the file has the pinned
  SHA-256 (when the entry has one) and `tt_authenticode_check_file` (`src/crypt_msg.cpp`: WinVerifyTrust's
  image-hash and signer checks plus a chain that must end at one of the entry's roots, code-signing
  usage; validity periods are not checked because the signatures are timestamped) accepts it and names
  the entry's signer. Cached installers are shared by all prefixes and re-verified before every run. A
  pinned file is final; an unpinned one is compared with Microsoft's link after a week (its redirect
  names the file's SHA-256, so a HEAD request tells whether a newer one exists) and used as it is when
  offline. `TITANIA_REDIST_URL_<ID>_<X64|X86>` and `TITANIA_REDIST_SHA256_<ID>_<ARCH>` replace URL and
  pin (`-` drops the pin of an overridden URL only; every override is logged); `TITANIA_VCREDIST_TEST_ROOT`
  replaces the roots for the tests' fixtures, only with `TITANIA_TEST_HOOKS=1`. The signer's O and CN
  must equal the entry's signer exactly and its certificate must list code signing in its extended key
  usage; an unpinned entry has a version floor (`min_version`), for a download and a cached file alike. curl runs with `-q` (no `~/.curlrc`),
  `--url`, at most 5 https redirects and the entry's size limit (300 MiB; `webview2` 1 GiB), `file:` only for an overridden URL.
- *Install*: `titania <installer> <args>` in the prefix with `TITANIA_VCREDIST=0`, x64 then x86, run
  from a private copy (`C:\windows\temp\titania-redist.*`) made from one read of the cached file and
  verified again (SHA-256 and signature), so a cache file replaced after its check does not run (the
  copy goes on every exit, a signal included; a killed job's copy is removed by the next install); an
  architecture whose checks already hold at the installer's version is skipped. Success is an exit
  code of 0/3010/1641/1638 and the entry's checks.
- *State*: `<prefix>/<state_stem>.state` records pending/installed/failed with attempts and the reason,
  `<state_stem>.log` the job's output; flock on `<prefix>/vcredist.lock` serialises all installs of a
  prefix (installers do not run side by side). A failed automatic background install is retried after a
  day, five attempts at most (only background attempts count); a load that needs it now ignores the day (the
  window offers Retry; headless it is tried again once the failure is a minute old and while background attempts
  remain, else only said, so a chain of child processes does not rerun a failing install each). A background job
  also writes its events to `<state_stem>.progress` (removed before it unlocks, shared-flocked while the job
  lives, so a killed job's file is ignored): a foreground install that waits for the lock forwards the same entry's step and bytes events to
  its window or stderr and, when the job installed it meanwhile, ends without a second install.
- *Waiting in the program*: the loader asks with the loader lock released (`scan_install`); the window and
  the installer are processes of their own, so the waiting thread holds no lock of the program. Per process
  and entry the first thread that can wait claims the install (`fg_claim`); other threads that need it wait
  for its result (`fg_result`) after their own claims ended, so two threads never wait for each other. A
  load under the loader lock (a `DllMain`'s) only starts a background job and fails with 126; a later load
  that can wait still gets the window. After a Cancel later loads fail at once.
- *When*: `titania --install-redist ID[,ID...]|all [prefix]` in the foreground (`--list-redist` shows ids
  and state); entries with `new_prefix` once per new prefix (no registry hive yet) from `prefix_init`, as
  a detached job (`titania --vcredist-job PREFIX [ID]`, double fork, its own session; the program does
  not wait; not from Steam's own helpers such as `legacycompat/iscriptevaluator.exe`, which end at once: the
  next program starts it); entries with `triggers` when the loader misses one of their DLLs (`tt_redist_dll_missing`).
  `TITANIA_VCREDIST=0` turns everything automatic off.

## VC++ runtimes

The VC++ 2015-2022 runtime is the entry `vc2015` (`new_prefix`; `titania --install-vcredist [prefix]`,
`vcredist.state`, `vcredist.log` and `TITANIA_VCREDIST_URL_X64/_X86` are its names from before the
table): `aka.ms/vs/17/release/vc_redist.{x64,x86}.exe`, signed under Microsoft Root Certificate
Authority 2011, run as `vc_redist.<arch>.exe /install /quiet /norestart /log
C:\windows\temp\vcredist_<arch>.log`, a WiX Burn bundle (32-bit, so the 32-bit runtime is needed) that
caches itself in `C:\ProgramData\Package Cache`, registers the bundle and runs its Windows Installer
packages through Titania's `msi.dll`. Its checks are
`HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\{x64,x86}` with `Installed`=1 and the DLLs in
`system32` and `SysWOW64`. Without it (offline, no curl, refused signature) programs keep using the
builtins. A 32-bit installer writes its `Software` keys to the registry's 32-bit view (`WOW6432Node`,
as on Windows), so the registry checks look in both views.

The older VC++ runtimes are entries of the same table, installed when a program asks for one of their
DLLs (`triggers`), x64 and x86. Their installers no longer change, so each is pinned by SHA-256.

| id | runtime | installer and silent switches | signed under | checks |
|---|---|---|---|---|
| `vc2005` | 2005 SP1 MFC security update, 8.0.50727.6195 | IExpress + MSI: `/q:a /c:"msiexec /i vcredist.msi /qn"` | Root 2011 | `Microsoft.VC80.CRT` and `.MFC` in `winsxs` |
| `vc2008` | 2008 SP1 MFC security update, 9.0.30729.6161 | SFX + `install.exe` + MSI: `/q` | Root 2011 | `Microsoft.VC90.CRT` and `.MFC` in `winsxs` |
| `vc2010` | 2010 SP1, 10.0.40219.1 (the installer is the MFC security update: its `.msp` (KB2565063) takes MFC/ATL to .325) | VS setup engine: `/q /norestart` | Root 2011 | `10.0\VC\VCRedist\<arch>` `Installed`=1, msvcr100/msvcp100/mfc100 |
| `vc2012` | 2012 Update 4, 11.0.61030 | Burn: `/install /quiet /norestart /log` | Microsoft Root Certificate Authority (2001), SHA-1 chain | `11.0\VC\Runtimes\<arch>`, msvcr110/msvcp110/mfc110 |
| `vc2013` | 2013 Update 5, 12.0.40664 | Burn: the same | Root 2001 | `12.0\VC\Runtimes\<arch>`, msvcr120/msvcp120/mfc120 |
| `dotnet48` | .NET Framework 4.8 (4.8.03761) | the offline installer (`NDP48-x86-x64-AllOS-ENU.exe`) only unpacks (`/x:%DIR% /q`); its `netfx_Full_x64.msi` (+ `netfx_Full.mzz`), signature-checked like the installer, is installed with `/qn /norestart` | Root 2011 | `NDP\v4\Full` `Install`=1, `mscoreei.dll` and `clr.dll` in `Framework64` and `Framework\v4.0.30319` |

The five VC++ runtimes were installed from Microsoft's files in a sandbox (x64 and x86). What they needed from the
base layer: Authenticode of `.msi` and `.cab` payloads and chains to Microsoft's roots (Burn 3.7, the
2010 setup engine), LZX cabinets (2005, 2008, 2010), `MsiPublishAssemblies` and side-by-side binding
(2005, 2008), an export directory in the 32-bit builtin ntdll (the 2008 x86 `install.exe`).

## DirectX End-User Runtime

The DirectX End-User Runtime (June 2010, the last one) is the entry `directx`:
`download.microsoft.com/.../directx_Jun2010_redist.exe`, 96 MB, re-signed by Microsoft in 2025 (SHA-2,
Root 2011; the pin is that file, not the 2010 one other tools know). It is a 32-bit WEXTRACT archive
whose `RUNPROGRAM` is `<None>`: `/Q /C:"cmd"` alone opens the folder dialog, so it runs as
`/Q /T:C:\windows\temp\redist-directx /C` and then `DXSETUP.exe /silent` from there (`tmpdir`, `then`).
DXSETUP (dsetup32, dxupdate) runs once for both architectures (`all_archs`): it checks each component
cabinet's Authenticode signature (wintrust), unpacks it with `SetupIterateCabinet`, installs the x86
INFs' `x64_Install` sections (`DirectX_SysWOW64 = 10,SysWOW64`) with `SetupInstallFromInfSection`, runs
each x64 cabinet's 64-bit `infinst.exe`, and registers XAudio2/XACT with `regsvr32.exe` (64-bit, with
WOW64 redirection turned off) and in process (32-bit, where `%11%` is `SysWOW64`). It needed from the
base layer: setupapi's INF engine ([setupapi.md](setupapi.md)), `SetupDiSetDeviceRegistryProperty`, advpack (`IsNTAdmin`),
sfc, `regsvr32.exe` and WOW64 file-system redirection ([loader.md](loader.md)). Checks: the June 2010 FileVersions of
`d3dx9_43`, `d3dx10_43`, `d3dx11_43`, `d3dcompiler_43` (9.29.952.3111), `xaudio2_7` and `xactengine3_7`
(9.29.1962.0) in `system32` and `SysWOW64`; `HKLM\SOFTWARE\Microsoft\DirectX` `Version` is
`4.09.00.0904` afterwards, as on Windows. A full install takes about ten seconds.

Its triggers are the D3DX names (`d3dx9_*`, `d3dx10*`, `d3dx11_*`, `d3dcsx_42/43`), `d3dcompiler_33`
to `_43`, XACT (`xactengine2_*`, `xactengine3_*`), XAudio2 2.0-2.7, X3DAudio 1.0-1.7 and XAPOFX 1.0-1.5;
not the names Windows itself has (`d3dcompiler_47`, `xaudio2_8/9`, `x3daudio1_8`, `xinput1_4`,
`xinput9_1_0`), and the COM classes of XAudio2 2.4-2.7 and of the 2.0-2.7 AudioVolumeMeter/AudioReverb.
None of them has a builtin and Wine's PE copies are no fallback for them: Microsoft's DLLs only. Microsoft's
64-bit `xaudio2_7` keeps heap pointers in 43 bits in its lock-free lists (Windows 7's 8 TB user space); it
runs since Titania hands out low addresses like Windows (`src/kernel32_vm.cpp`, the address-space layout).
XInput 1.1-1.3 stay builtin-only and are no trigger: Microsoft's `xinput1_3` talks to the XUSB kernel driver
through `DeviceIoControl` on `\\.\` device paths Titania does not emulate; the builtin reads the pads through
Titania's input layer ([gamepads.md](gamepads.md)) for every XInput name.
`tests/redist_dx_native.sh` installs the real package (from the cache or `TITANIA_TEST_DIRECTX_REDIST`,
never the network) and runs `tests/redist_dx.c` on it: D3DX math and `D3DCompile` on Microsoft's
`d3dx9_43`/`d3dcompiler_43` and a buffer played through XAudio2 2.7 on Microsoft's `xaudio2_7`, in both architectures.

## MSXML

MSXML 4.0 SP3 is the entry `msxml4`: Microsoft's last package of it, the MS13-002 security update
`msxml4-KB2758694-enu.exe` (download.microsoft.com, pinned SHA-256, Microsoft Root Certificate Authority 2001), a
whole Windows Installer product (4.30.2117.0) behind Microsoft's cabinet stub, which runs `msiexec /i msxml.msi /l*v
%SYSTEMROOT%\msxml4-KB2758694-enu.LOG` with the entry's `/qn /norestart`. There never was a 64-bit MSXML 4: the entry
has only an x86 source; it puts `msxml4.dll`/`msxml4r.dll` into `SysWOW64`, the `Microsoft.MSXML2` assemblies into
`winsxs` and the classes into the registry. Triggers: an import or `LoadLibrary` of `msxml4`, `CoCreateInstance` of one
of its CLSIDs, `CLSIDFromProgID` of an `Msxml2.*.4.0` ProgID. Titania has no builtin MSXML 4: a 64-bit program starts
nothing (the install would not help it) and does not get the classes, as on 64-bit Windows. A program file loaded
with `LoadLibrary` is mapped as on Windows: no entry point, imports or TLS (decided once at load).

MSXML 6.0 has no entry. Windows Vista and later ship it as an operating system component (`system32\msxml6.dll`,
6.30), and Microsoft never offered a redistributable for them: the 6.0 SP1 packages (`msxml6_x64.msi`/`_x86.msi`) are
gone from Microsoft's servers, and the only ones still served, the 6.0 SP2 security update KB2758696 for Windows XP and
Server 2003, end at their first action (`SkipInstallCA`, "This package is not supported on this operating system")
on any `VersionNT > 502`, so also on the Windows 11 24H2 (`10.0.26100`) Titania reports. MSXML 6.0 is Titania's builtin.

## .NET Framework

**.NET Framework** (`dotnet48`, `src/mscoree.cpp`). On the Windows Titania reports (10.0.26100, Windows 11 24H2) the
framework is part of the OS: the offline installer's chainer (`ParameterInfo.xml`) answers "already
installed" for Windows 10 above build 17763, and its Windows 8-10 packages are servicing-stack `.cab`s.
The entry therefore uses the installer only to unpack (`/x:C:\windows\temp\redist-dotnet48 /q`,
`tmpdir`), the unpacked package and cabinet (`then_verify`) pass the installer's signature check, and
`then` installs the Windows Installer package the chainer applies on Windows 7 (with the entry's log
option, `then_log`); the directory is removed. The shim `mscoree.dll` is an OS file on Vista and later and in no redistributable;
Titania's builtin is a set of tail jumps to the same exports of the installed `mscoreei.dll`
(`Framework64`, or `Framework` in the 32-bit runtime, `\v4.0.30319`), present only while the framework is
installed (`builtin_group`), so that before the install `mscoree.dll` is a missing DLL that triggers it;
a native `mscoree.dll` still wins. The CLR's hosting classes Windows registers for the shim (`CorRuntimeHost`,
`CLRRuntimeHost` and the old `{...db01}`, `CorMetaDataDispenser`, `CorMetaDataDispenserRuntime`) activate through
`system32\mscoree.dll` when the registry lacks them (`system_class_server`, `src/com_runtime.cpp`). The registry gets the shim's `.NETFramework\InstallRoot`. A .NET
executable (CLR header, mapped without entry point) starts in `mscoree!_CorExeMain` like on Windows; at
that point the missing framework is installed in the foreground (bounded as above). IL-only AnyCPU images
run 64-bit (the 32-bit runtime hands them over), 32-bit-required/prefer-32-bit or mixed images 32-bit.
`system32\mscoree.dll` and `SysWOW64\mscoree.dll` are stub files with a version resource (the
framework's NGEN custom action checks it), never mapped as code: the loader serves the builtin for them.
The package mixes x86 and x64 DLL custom actions: the other architecture's run in `msiexec`'s custom action
server (`src/msi_remote.cpp`). Status (real installer, sandboxed): the install takes about 45 s; NGEN's
custom actions fail (`CO_E_OBJNOTCONNECTED`, the framework runs without native images, everything is
jitted), `lodctr.exe` and `mofcomp.exe` are missing (performance counters, WMI: not needed to run). Hello
world starts in about 110 ms (both architectures); console, globalization, `System.Security.Cryptography`
(SHA-2, AES, CNG, RSA), sockets, file IO and WinForms (with Wine's PE `gdiplus.dll`, which the loader prefers to the builtin, docs/IMPORT_GAPS.md) run on x64 and x86.
Open: `HttpListener` (needs the http.sys request queue: `HttpCreateServerSession` and the rest of
`httpapi`), the 64-bit `csc.exe /platform:x86` (`CS1577`, the 32-bit `csc.exe` works), .NET 3.5 SP1
(`dotnetfx35.exe`: its packages are RTM `.msi`s plus `.msp` patches, which Titania's `msiexec` cannot apply
yet; on Windows 8 and later it is a Windows feature from Windows Update) is no entry.

## .NET (Core)

**.NET (Core) 6, 8, 9, 10** (`dotnet<N>`, `dotnet<N>x86`, `aspnet<N>`, `aspnet<N>x86`; `src/redist_dotnet.cpp`).
Microsoft's Windows Desktop Runtime (which carries Microsoft.NETCore.App) and ASP.NET Core Runtime installers
(WiX Burn bundles, `builds.dotnet.microsoft.com`, pinned SHA-256; signer `Microsoft Corporation`/`.NET`, ASP.NET 8
and 9 `Microsoft Corporation`, Root 2011) run with `/install /quiet /norestart /log`. One entry per architecture;
the program's PE machine picks it (an x86 program gets `Program Files (x86)\dotnet`). Checks: `dotnet.exe` and
`shared\<framework>\<version>\<framework>.dll`. The trigger is the program itself, not an import: an apphost
(the `.exe` carries the host's bundle signature) or `dotnet.exe [exec] app.dll` (with `--runtimeconfig`,
`--roll-forward`, `--fx-version`). Its `runtimeconfig.json` (beside it, or embedded in a single-file bundle) names
the frameworks; each is checked against the installed `shared\<fw>\<ver>` directories with the host's
roll-forward rules (Disable, LatestPatch, Minor (default), LatestMinor, Major, LatestMajor; the older
`rollForwardOnNoCandidateFx`/`applyPatches`; precedence: command line, `DOTNET_ROLL_FORWARD` from the program's
Windows environment, the framework's, `runtimeOptions`), and the pinned installer is installed when it satisfies the
request and nothing installed does. The ASP.NET Core Runtime has Microsoft.AspNetCore.App only: its entries `need`
the Desktop Runtime of their major (any Microsoft.NETCore.App of that major will do), which a program's start
installs first when the prefix has none. Self-contained programs
(`includedFrameworks`) need nothing; a framework or version without an installer is said once. A failed install lets
the program start: the apphost reports the missing runtime itself. The apphost test costs other programs nothing
measurable: it looks at the mapped image only when it has no CLR header and is at most 2 MiB (memmem for the marker:
4-6 us for a 150 KB image, 0 for larger ones; reading 4 MiB of the file took 25 us-3.5 ms). `--install-redist all`
leaves the .NET runtimes out (about 530 MB); `--install-redist dotnet` installs the eight Desktop Runtimes, `aspnet`
the eight ASP.NET Core Runtimes with them, for a prefix prepared offline.
Verified with the real installers: all 16 install (x64 and x86, about 28 s), `dotnet --list-runtimes`, console
and WinForms programs on x64 and x86 (.NET 8 and 9, real NuGet apphosts). What it took in the OS layer: a builtin
`activeds.dll` (the WiX util custom action imports it, ordinal 3), `icu.dll`'s functions are `__cdecl` (32-bit
TimeZoneInfo crashed), `LoadLibraryEx` `LOAD_WITH_ALTERED_SEARCH_PATH` ([loader.md](loader.md)), IL-only images in a
32-bit CoreCLR process. WPF did not run when DirectWrite had no `IDWriteTextAnalyzer` (WPF's text layout failed, then the CLR
overflowed its stack); it has not been rechecked since the analyzer and `IDWriteTextAnalyzer1/2` landed.

### .NET assemblies in the global assembly cache

.NET assemblies that a Windows Installer package registers in the global assembly cache (`MsiAssembly`
Attributes 0, as the XNA Framework 4.0's) go there: `C:\Windows\Microsoft.NET\assembly\GAC_<32|64|MSIL>`
for runtime 4, `C:\Windows\assembly\GAC_*` for older runtimes (`src/msi_package.cpp`, `net_assembly`).

## When runtimes install: the loader trigger

The trigger is the loader. Before a load maps anything, it reads the import tables of the files it would map
(from the files) and installs the runtimes whose DLLs no search finds in one run (`tt_redist_start`), with the
loader lock free, so the program's other threads load DLLs and start meanwhile. At the program's start
(`redist_start_scan`) that covers the program, its delay-loaded imports and, through the files found, its DLLs;
a new prefix's VC++ 2015-2022 install, held back until then, joins it when the program needs it and goes to
the background otherwise. A running program's `LoadLibrary` scans the DLL's closure the same way. Each DLL's
imports bind through its own manifest (a private `Microsoft.VC90.CRT` beside it is no missing runtime), and the
load reuses the scan's search results. A load under the loader lock held deeper (a `DllMain`'s `LoadLibrary`,
a forwarder) does not wait: the install goes to the background and the load fails, as a missing DLL does on
Windows. A COM class or ProgID of an entry (`tt_redist_class`) waits for the install and is looked up again.
Only bare names count (a full path that does not exist is a missing file). A program that cannot start for a
missing DLL exits with `STATUS_DLL_NOT_FOUND` (0xC0000135).

## The install window

The install shows a window (`src/redist_ui.cpp`, the builtin program `titaniasetup.exe`, user32 dialog with
comctl32 progress bars on Titania's Wayland layer): one row per runtime with its state (waiting, downloading
with bytes and speed, checking the signature, installing with the installer's current Burn package or MSI
action from its log, done or failed with the reason) and an overall bar; it closes and the program starts
when all are done. A failure offers Retry (which ignores the one-day wait) and Cancel (the program does not
start). The window runs `titania --install-redist IDS` and reads its progress from a pipe
(`TITANIA_REDIST_PROGRESS_FD`: `item`, `step`, `bytes`, `done`, `fail` lines). Without a compositor (or when the
window cannot be shown: no compositor behind the socket, exit code 3; the window died) the same run writes one
line per step to stderr and waits 120 s at most, then goes on in the background
(`SIGUSR1`) and the program does not start this time; Ctrl-C ends it with the installer. `TITANIA_REDIST_UI=0|1`
chooses. A failed install is reported with its reason and the retry command, and not attempted again
automatically before a day has passed (five attempts). Offline, a cached installer is used.

## Other vendors' redistributables

Other vendors' redistributables are rows of the same table with their own signer and root. An installer whose
URL ends in `.msi` is cached and copied as `<stem>.<arch>.msi` and runs as `titania <file>.msi ARGS`, i.e.
`msiexec /i` (`args` `/qn /norestart`, `log_opt` `/l*v`); `CHK_PATH` checks a file anywhere below `C:\`; `needs`
names entries that must be installed first (the install is refused with their retry command, not chained:
it would wait for the prefix lock the install holds).

| id | what | source and signature | checks, triggers |
|---|---|---|---|
| `physx` | NVIDIA PhysX System Software 9.14.0702: PhysXLoader 2.8.4.9 and the engines 2.7.1-2.8.4 (PhysX 2.x games) | `us.download.nvidia.com/Windows/9.14.0702/PhysX-9.14.0702-SystemSoftware.msi`, pinned; NVIDIA Corporation under VeriSign Class 3 Public Primary CA - G5 (compiled in from Microsoft's root list) | `Program Files (x86)\NVIDIA Corporation\PhysX\Common\PhysXLoader{,64}.dll`; `physxloader`, `physxdevice`, `physxupdateloader` (and their `64` names) |
| `physxlegacy` | PhysX System Software Legacy 9.13.0604: the AGEIA engines 2.3.1-2.8.0 | `.../9.13.0604/PhysX-9.13.0604-SystemSoftware-Legacy.msi`, pinned; the same signer and root | on request only |
| `xna40` | Microsoft XNA Framework Redistributable 4.0 (4.0.20823.0) | `download.microsoft.com/.../xnafx40_redist.msi`, pinned; Root 2011 | `Software\Microsoft\XNA\Framework\v4.0` `Installed`=1; on request; `needs` `dotnet48` |
| `webview2` | Microsoft Edge WebView2 Runtime (Evergreen), x64 (serves 32-bit hosts too) | `go.microsoft.com/fwlink/?linkid=2124701` (the standalone EdgeUpdate installer, unpinned: re-checked against where the link leads after a week, EdgeUpdate 1.3.300 or newer and below 1.4, ProductName `Microsoft Edge Update`, OriginalFilename `MicrosoftEdgeUpdateSetup.exe`; waits for a program's own `MicrosoftEdge*` installer running in the prefix); Root 2011 | `EdgeUpdate\Clients\{F3017226-...}` `pv` and `ClientState\{F3017226-...}` (32-bit view, `CHK_REGSZ`/`CHK_KEY`); key trigger: WebView2Loader opening `ClientState\{F3017226-...}` |
| `gameinput` | Microsoft GameInput redistributable 4.1.315, x64 (installs both architectures) | `api.nuget.org/.../microsoft.gameinput.4.1.315.nupkg` (Microsoft ships it only in its NuGet package), pinned; the installer is the package's `redist/GameInputRedist.msi`, taken out (ZIP, CRC-checked) and pinned on its own, and its Authenticode signature checked; Root 2010 (Windows Code Signing PCA 2024) | `Program Files\Microsoft GameInput\{x64,x86}\GameInputRedist.dll`; `gameinput`, `gameinputredist`; key trigger `Software\Microsoft\GameInput` |

### PhysX

PhysX 9.14 is the last System Software that is a Windows Installer package (later ones, up to 9.23.1019, use
NVIDIA's own installer with its services); both packages are one 32-bit package with the 32- and 64-bit loaders
(their custom actions are 32-bit: the 32-bit runtime is needed). They install into Program Files and add
`...\PhysX\Common` to the system `Path` (Environment table), which is how games find `PhysXLoader.dll`. A
process started from Linux takes its environment from the registry as a logon does on Windows
(`tt_registry_environment`, `src/process.cpp`): the values of `HKLM\...\Session Manager\Environment`, overlaid
by those of `HKCU\Environment` (Path: the system's followed by the user's), per key the `REG_SZ` values before the
`REG_EXPAND_SZ` ones, which are expanded against what is known by then; values longer than 32767 characters and
names with `=` are skipped. Path directories are appended to `PATH`; other variables are set when the host and
Titania's defaults did not set them. A program whose import started a foreground install, and a process that
misses a trigger DLL of an installed entry (its environment is older than the install: a launcher started
before it), read the registry's Path again, once per entry, and the loader searches again; only PATH changes
then, under the environment lock. The read costs about 2 ms at start (5 ms with a 2 MB `system.reg`), almost
all of it the registry's load, which a program that uses the registry pays anyway. `--install-redist all` leaves
out an entry whose `needs` this Titania cannot install (one line, no state) and installs what an entry needs
before it. XNA 4.0's package refuses to install without the .NET Framework 4 (it publishes its
assemblies into the GAC and runs DirectX setup from a custom action), so it waits for the .NET entry.

### WebView2

WebView2's standalone installer (`MicrosoftEdgeWebView2RuntimeInstallerX64.exe /silent /install`, 32-bit) installs
EdgeUpdate, whose `/handoff` installs the x64 runtime per machine (Chromium's setup, into
`Program Files (x86)\Microsoft\EdgeWebView\Application\<version>`) and writes the keys WebView2Loader reads, in the
32-bit view. EdgeUpdate's service and scheduled tasks are registered but do not run (no Task Scheduler COM, services
that are not started): no automatic updates; `titania --install-redist webview2` after the weekly re-check brings a
newer runtime. Its link names no checksum: the cache keeps where the link led (`final=` in the `.meta` file) and a
re-check that leads to the same URL keeps the cached file. `key_triggers` are registry keys whose absence starts the
install as a trigger DLL does: `open_key` in `src/registry.cpp` calls `tt_redist_key_missing` (outside the registry
lock) when a key a program opened is not there; it compares the last path component's length and bytes first, so
other keys cost almost nothing. The program sees no runtime this time (as on Windows); the background install takes
about 40 s (1 GB unpacked). `pe_version` reads `RT_VERSION` through the resource directory (the installer keeps it
behind a 280 MiB payload).

## Not entries

Not entries, and why:
- OpenAL (`oalinst.exe` 2.0.7.0, signed by Creative Labs under VeriSign's 1996 Class 3 root): the only download
  left is `www.openal.org/downloads/oalinst.zip`, a zip on a community-run site (icculus.org), not a Creative
  server; Creative's own pages are gone.
- Microsoft's core fonts for the web (Arial, Times New Roman, Courier New, Verdana, Georgia, Trebuchet MS, Comic
  Sans MS, Impact, Webdings, Andale Mono): Microsoft withdrew them in 2002 and no Microsoft server has them (nor the
  PowerPoint Viewer or the euro font update that carried them); the copies left are third-party mirrors. Titania
  uses the host's fonts instead (GDI text, [graphics.md](graphics.md), `src/gdi_text.cpp`): a family installed under the Windows name (Arch's `ttf-ms-fonts`
  from the AUR installs the originals) is used as it is, else a metric-compatible one (Liberation or the
  ChromeOS fonts for Arial, Times New Roman and Courier New, Gelasio for Georgia, DejaVu Sans for Verdana and
  Tahoma; `ttf-liberation` is an optional dependency of the package), else fontconfig's alias for the name
  (Andale Mono to monospace) or the generic family of the LOGFONT. EnumFontFamilies reports the Windows core
  fonts under their own names with the face that CreateFont realizes for them. Webdings has no free
  substitute: its symbols need the original.
