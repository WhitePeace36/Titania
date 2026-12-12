# Anti-cheat: Easy Anti-Cheat and BattlEye through the Proton runtimes (experimental)

**Status: on by default for Easy Anti-Cheat and BattlEye, experimental** (maintainer decision 33: every supported
anti-cheat is on by default).

| Variable | Default | |
|---|---|---|
| `TITANIA_EAC` | `1` | both Easy Anti-Cheat variants (the legacy client's bridge, the EOS bootstrapper) |
| `TITANIA_BATTLEYE` | `1` | BattlEye's bridge and `belauncher.exe` |
| `TITANIA_ANTICHEAT` | unset | `0` or `1` sets both; `TITANIA_EAC`/`TITANIA_BATTLEYE` win over it |

Only the values `0` and `1` count; the variables are read once per process. A program without anti-cheat sees no
difference: nothing is redirected, searched, installed or presented differently for it. Each check of a program
start costs four `stat()`s of names beside the program (`EasyAntiCheat`, then `BattlEye`, `Battleye`, `battleye`; a
program named `*_BE.exe` or `*battleye*.exe` needs only the first); a program started with `CreateProcess` is checked
by its parent and by itself, one started from the command line once. A prefix that cannot take `belauncher.exe`
(read-only, full) runs the game's own BattlEye launcher, as before. A BattlEye title without the runtime runs with its own DLL and launcher, as
before, and the log names the missing runtime once. Verified live: Unturned
(BattlEye) and POLYGON (EOS Easy Anti-Cheat, 2026-12-03: "Easy Anti-Cheat successfully loaded in-game", main
menu), both offline in a sandbox; online play is untested. Read "Risks" before using it online.

Kernel-level anti-cheat cannot work in a user-space compatibility layer. What Epic (Easy Anti-Cheat)
and BattlEye built for Linux instead are native Linux client libraries plus, for Windows games running
on Proton, a small bridge that Valve ships through Steam: the game's Windows anti-cheat DLL is replaced
by a bridge DLL whose Linux half loads the vendor's Linux client. The game developer has to enable
this per title. Titania implements the loader side of exactly that mechanism and uses the user's own
Steam-installed runtime. It ships, downloads and modifies no anti-cheat or bridge file.

## What Titania does (`src/anticheat.cpp`)

| | Easy Anti-Cheat (legacy client) | BattlEye |
|---|---|---|
| Runtime | "Proton EasyAntiCheat Runtime", Steam app 1826330 | "Proton BattlEye Runtime", Steam app 1161040 |
| Found through | `PROTON_EAC_RUNTIME`, else the Steam libraries | `PROTON_BATTLEYE_RUNTIME`, else the Steam libraries |
| Developer opt-in | the game ships `easyanticheat_x64.so` (`_x86.so`) next to `EasyAntiCheat_x64.dll` (`_x86.dll`); plain `EasyAntiCheat.dll` looks for `easyanticheat_x64.so` | per title on BattlEye's side; nothing in the game files |
| Redirect | with the opt-in file present: `<runtime>/v2/lib64/easyanticheat_x64.dll` (`lib32/easyanticheat_x86.dll`) loads in place of the game's DLL | with a runtime installed: `<runtime>/v1/lib64/wine/beclient_x64.dll` (`lib/wine/beclient.dll`) loads in place of the game's `BEClient_x64.dll` (`BEClient.dll`) |
| Linux half | `easyanticheat_x64.so` beside the bridge DLL; loads the game's `.so` | `beclient_x64.so` beside the bridge DLL; loads `<runtime>/BEClient_x64.so` |
| Launcher | inside the legacy "EasyAntiCheat Launcher" process the game's own DLL loads; the game it starts gets the bridge | a game's "BattlEye Launcher" is replaced by the builtin `belauncher.exe`: reads `BattlEye\BELauncher.ini`, starts the game with `BEArg` |

- **Runtime discovery.** The environment variable if set (it must point at a directory holding a
  bridge for the process's architecture, else nothing is used), otherwise every Steam library listed
  in `steamapps/libraryfolders.vdf` of `~/.local/share/Steam`, `~/.steam/root`, `~/.steam/steam` or the
  Flatpak Steam: `appmanifest_<id>.acf` must say fully installed, its `installdir` under
  `steamapps/common` must hold the bridge. The search runs once per process, and only when a program
  loads an anti-cheat client DLL or starts a BattlEye launcher; a runtime in use is then named in the
  Linux environment (BattlEye's bridge reads `PROTON_BATTLEYE_RUNTIME` itself; child processes inherit it).
- **The bridge module** carries the game DLL's path (`GetModuleFileName`), as the game asked for it;
  its file and Linux half are the runtime's. `TITANIA_DLLOVERRIDES=easyanticheat_x64=n` keeps the
  game's own DLL.
- **With the switch of an anti-cheat off** nothing of it is redirected, no launcher is touched, nothing is searched or
  logged. A prefix gets `belauncher.exe` only when a BattlEye launcher is about to be replaced (BattlEye on, its
  runtime installed).
- **The user is told once.** The first time a bridge loads in a prefix (or the EOS bootstrapper runs), one line on
  stderr and in Titania's log (`TITANIA_LOG`; `PROTON_LOG=1` in the Steam tool) says that anti-cheat bridging is
  active, that online play is at the user's own risk, and links this file; `<prefix>/.titania-anticheat-notice`
  records that it was said.
- **How the runtimes get installed.** Steam installs "Proton EasyAntiCheat Runtime" (1826330) and "Proton BattlEye
  Runtime" (1161040) per game, not per compatibility tool: a game whose developer enabled the bridge lists the runtime
  in its store data (`appinfo` `extended/additional_dependencies`: `{"src_os" "windows", "dest_os" "linux", "appid"
  "1826330", "comment" "EAC runtime"}`; seen for 625340 and the BattlEye titles, 2026-12-03), and Steam installs it when
  the game runs translated from Windows to Linux (seen with Proton: the BattlEye runtime came with Unturned). Titania's tool declares exactly that translation
  (`compatibilitytool.vdf`: `from_oslist windows`, `to_oslist linux`); a tool manifest has no field to request extra
  apps (`require_tool_appid` names the runtime the tool itself runs in, and Titania runs without one). Whether
  Steam's (closed) client applies the dependency for a third-party tool as it does for Valve's Proton is not verified
  (it needs a game with the dependency that was never started under Proton). So when a game ships the opt-in file and
  no runtime is found, Titania names the app to install: "Proton EasyAntiCheat Runtime not found: install it with
  Steam (Library, Tools; or steam://install/1826330)". EOS Easy Anti-Cheat needs no runtime.
- **32-bit games**: the unix-library host (`src/unixlib.cpp`) loads i386 libraries in the 32-bit
  runtime, so the 32-bit bridges load too.

## What the runtimes need from the host (static listing, runtime builds of 2026-12)

Listed with `nm -D` / `objdump -p` from the Steam-installed files; nothing was executed.

- EAC bridge Linux half (`v2/lib64/easyanticheat_x64.so`, `lib32/easyanticheat_x86.so`): needs a
  library named `ntdll.so` but imports no symbol from it (libc, libdl, libpthread only); exports
  `__wine_unix_call_funcs`.
- (The names Proton's components look up, such as `__wine_unix_call` or `wine_get_unix_file_name`, are
  resolved by `GetProcAddress` but are not listed in the builtin DLLs' export directories.)
- EAC bridge DLL: `kernel32` (`GetModuleFileNameW`, `GetModuleHandleA`, `GetProcAddress`, heap, timers,
  `wine_get_unix_file_name`), `ntdll` (`NtQueryVirtualMemory`, `_vsnprintf`; by name `__wine_unix_call`
  and, optionally, the `__wine_dbg_*` helpers), `ucrtbase` string functions.
- BattlEye bridge Linux half: from `ntdll.so` only `__wine_dbg_header` and `__wine_dbg_output`; reads
  `PROTON_BATTLEYE_RUNTIME`. Bridge DLL: `LdrGetDllHandle`, `RtlFindExportedRoutineByName`,
  `NtQueryVirtualMemory`, `ucrtbase`.

All of these existed in Titania already (they are the generic unix-library interface Proton's Steam
client bridge uses too). None identifies the host as Wine.

## Easy Anti-Cheat for Epic Online Services (EOS)

Newer EAC titles use the EOS variant: the game starts through "Easy Anti-Cheat Bootstrapper (EOS)"
(`start_protected_game.exe`, usually renamed to the game's name) and ships `EOSSDK-Win64-Shipping.dll`;
there is no `EasyAntiCheat_x64.dll` and no `.so` in the game directory, and the Proton runtime's
bridge is not involved. The bootstrapper and the EOS SDK decide by themselves whether they run on Wine:
both look for ntdll's `wine_get_version`. Without it the bootstrapper takes its Windows path, which needs
the EAC Windows service and kernel driver, and that cannot work. So (maintainer decisions 19 and 33), with
`TITANIA_EAC` on (the default) and only in the bootstrapper (detected by its file name `start_protected_game.exe`, or by
its version resource when an `EasyAntiCheat` directory is beside it) and in the processes it starts (`EAC_LAUNCHERDIR` in
their environment), `GetProcAddress(ntdll, "wine_get_version")` resolves to a function that returns `"10.0 (Titania)"`
(and `wine_get_build_id` to `"wine-10.0 (Titania)"`, the form `wine --version` prints);
neither is ever listed in an export directory and kernel32 does not resolve them. Every other program keeps "Titania is not
Wine": ntdll returns NULL for those names.

The other Wine-named exports (`wine_*`, `__wine_*`: kernel32's `wine_get_unix_file_name`/`wine_get_dos_file_name`,
ntdll's `__wine_unix_call`, `__wine_get_unix_env`, `wine_nt_to_unix_file_name`, ...) exist for Proton's components.
GetProcAddress and LdrGetProcedureAddress resolve them only (decision 46, src/loader_api.cpp) for code of a module loaded from a
Wine/Proton directory (Wine's `<arch>-windows` layout, `TITANIA_WINE_DLLS`), for the translation layers Titania ships
(DXVK, VKD3D-Proton, dxvk-nvapi, d7vk, winevulkan: by module name, as before), for modules of the Steam client install
(`STEAM_COMPAT_CLIENT_INSTALL_PATH`, outside `steamapps/`) in a process whose main executable is one too (Steam's helpers
such as `legacycompat/iscriptevaluator.exe`, never the overlay DLL inside a game), for Titania's own code, and for every
caller in an anti-cheat process (EOS Easy Anti-Cheat, BattlEye). Any other program gets NULL and
`ERROR_PROC_NOT_FOUND`, as on Windows: a program that tests `kernel32!wine_get_unix_file_name` for Wine does not find
it (Guild Wars 2 logged "OSVersion: Wine 0.0-unknown" before). Behind a GetProcAddress hook (Steam's overlay, ReShade,
RTSS, Discord's overlay) the hook DLL is the caller: up to 8 frames above a caller DLL that is not allowed are walked, and a
frame in an allowed module allows the lookup (never for a caller in the main executable). Delay-load imports
(ResolveDelayLoadedAPI) are decided on the module whose descriptor it is. Static imports of these names still bind (a Windows
program does not have them). The same scope holds for everything else in this section: the reserved page,
the run as `wine64-preloader` / `wine-preloader`, the pid record.


What the bootstrapper's Linux module needs from the process (observed in a live run with Polygon, bootstrapper
1.6.5; Proton's side in Valve's Wine): it is mapped into the bootstrapper from a memfd, then looks for the
executable of the process in `/proc/self/maps` (Wine maps every image's headers from its file; Titania now does
too, `docs/arch/loader.md` "Image headers from the file"; without it: "Failed to get the process' path", launcher
code 208). A game it starts gets `EAC_LAUNCHERDIR` and, as under Proton (`ntdll/unix/server.c`), writes its Windows
pid to `/tmp/eac_wine_pid_<Linux pid, %X>` (4 bytes) and removes the file at exit; with `TITANIA_EAC` on only. The
path is fixed (`TMPDIR` does not apply): launcher and game must see the same `/tmp`, so a sandbox that gives each
process a private `/tmp` breaks the handshake. A game that crashes or is killed leaves its record behind, as under
Proton; the next process with that pid replaces it. Such a game is also named after its program once its image is
mapped (`prctl(PR_SET_NAME, "game.exe")` on the process's original thread, before any of its code runs), as Wine names
every process: a 32-bit bootstrapper (BattleBit Remastered's) traces that thread and sets the anti-cheat up in the game
at that call (traced under Proton 11); without it, it killed the game after a second ("Unexpected error. (#1)"). Every
other process keeps the runtime's name.
The module the bootstrapper loads into the game is a Linux library with its own static libstdc++ that exports
`__once_proxy` (and `__cxa_*`) but keeps the `__once_call` it reads to itself. ELF symbol lookup tries the process's
global scope first, so with the host `libstdc++.so` there its `std::call_once` ran the host's `__once_proxy` and called
address 0 at the game's first `dlopen` afterwards (BattleBit Remastered, at DXVK's Vulkan start). Wine's `wine64` has
no libstdc++ in that scope, and neither has Titania: the runtime links libstdc++ statically (unexported), and ICU and
libxml2, which need `libstdc++.so`, load with `dlopen(RTLD_LOCAL)` on first use (`src/hostlibs.cpp`,
`gen/gen_hostlibs.py`); nothing Titania loads with `RTLD_GLOBAL` needs libstdc++ (tests/unixcall checks the scope).
`NtQueryInformationProcess` (`ProcessImageFileName`, `ProcessBasicInformation`) describes the process the handle
names.

Then the module starts the game the way it does under Proton (traced under Proton 11): it forks a child that it
traces, the child writes a payload to a sealed memfd, reads the game's PE header and `readlink("/proc/self/exe")`,
which under Proton is Wine's preloader (`.../lib/wine/<arch>-unix/wine64-preloader`), and runs
`execve(<that path>, [<that path>, <same directory>/wine64, "Z:\...\game.exe"], environment)`; the bootstrapper
follows the new process with ptrace and sets up the anti-cheat in it. When `/proc/self/exe` is not a preloader
(Titania's `.../titania`), the child exits instead and the launcher waits forever. So, as shipped:

- `make` (`build/wine64-preloader`), `make install` (`<libdir>/titania/x86_64/wine64-preloader`) and the Steam tool
  (`titania/x86_64/wine64-preloader`) put a hard link of the 64-bit runtime under that name next to it (a hard link:
  `/proc/self/exe` resolves symbolic links). It is the same file; nothing else is installed. The 32-bit runtime has
  `wine-preloader` the same way (`build32/`, `i386/`): a 32-bit bootstrapper (BattleBit Remastered's `EasyAntiCheat.exe`)
  is handed to the 32-bit runtime first, then runs as that link, as under Proton as `.../i386-unix/wine-preloader`. It
  starts a 64-bit game as `<same directory>/wine64-preloader <same directory>/wine64 Z:\...\game.exe` (traced live with
  BattleBit, 2026-12-03; Proton's `i386-unix` holds its 64-bit preloader too), so `build32/` and `i386/` also hold the
  64-bit runtime as `wine64-preloader` (a hard link; `make` of either architecture makes it when both runtimes exist).
  Run from there it takes its `ntdll.so` from the directory whose `titania` is this file (`src/unixlib.cpp`), not the
  32-bit one beside it (its 32-bit children run as `i386/titania`).
- With `TITANIA_EAC` on (the default), a process whose program is the EOS bootstrapper re-executes itself through that link
  before anything is set up (`src/process.cpp`, `eos_bootstrapper_as_preloader`; only a file with the same inode as
  the running runtime is used; without it Titania says so and the bootstrapper runs as before). Every other program,
  and everything with `TITANIA_EAC=0`, runs as `titania` as always: no lookup, no re-exec.
- Wine's command line: started under a `*-preloader` name, a following `wine`/`wine64` argument is the loader and is
  dropped; a program named by a DOS path (`Z:\...`, `C:\...`) runs from its Linux path in the prefix. The game then
  starts as an ordinary Titania process (Linux environment inherited from the bootstrapper).

Nothing of the anti-cheat is changed or bypassed: Titania only has the loader name and command line that EAC uses
under Proton. In the game itself, two Titania gaps blocked the menu and are fixed: `qwave.dll` (Discord's SDK) and
overlapped `ReadFile` on io_uring returning only the cached part of a range (pak checksum errors).
A child that exits in the bootstrapper (an EAC failure path) can hang in Mesa RADV's exit handler (a fork-child
problem in Mesa), so such a failure shows no error; see `titania-patches/upstream/mesa-radv-atexit-fork.md`.
The 32-bit bootstrapper's Windows code calls its Linux module straight, so the module calls libc with whatever
stack the program has (4-byte aligned). A libc built for x86-64-v3 (CachyOS lib32-glibc) keeps SSE values on a
16-byte aligned stack in some functions and crashed in `fork` (topic 270). The executable therefore exports the
libc functions the module imports that do so and calls libc's on a realigned stack (`src/process.cpp`,
`src/unixlib.dynlist`; i386 only, other functions and x86-64 untouched): `fork`, `getaddrinfo`, `gmtime`,
`localtime_r`. Found with `tools/v3scan.py` on CachyOS lib32-glibc 2.44 (70 exports affected, 4 of them among the
module's 157 imports, dumped from a live BattleBit run, 2026-12-04; ld.so, NSS and the gconv modules it uses are
clean; Arch's lib32-glibc has none). CachyOS lib32-gcc-libs 16.2.1's `libgcc_s.so.1`, whose `_Unwind_*` the module
also imports, is clean for them (only its `__*tf*`/`__*hc3` soft-float helpers spill; rescanned 2026-12-04 with the
tool counting accesses ahead of a realign too). A new glibc or gcc build or module can move this: rerun the tool on all.

What Titania does for the bootstrapper (it is detected by product name or file name) is only what is
true of Titania anyway: Linux system calls issued by Windows code run as Linux system calls, a game the
bootstrapper starts with `fork`/`execve` of the host program is an ordinary Titania process, the
bootstrapper runs in its own directory and gets `UPLAY_ARGUMENTS`/`UPC_GAME_STARTER_RUNNING` in its
Linux environment (as under Proton).

## The Steam client bridge (`src/steam.cpp`, needed by every Steamworks game)

Anti-cheat games are Steam games: `steam_api(64).dll` must reach the running Linux Steam client before
the game gets anywhere. On Windows it reads `HKCU\Software\Valve\Steam\ActiveProcess`: `pid` (Steam
must be running: `OpenProcess` + `GetExitCodeProcess == STILL_ACTIVE`) and `SteamClientDll64`
(`SteamClientDll`), the client it loads. Proton provides that with its prefix (wine.inf values, Steam's
`legacycompat` client DLLs copied into `C:\Program Files (x86)\Steam`) and its `steam.exe` (the game's
parent, whose pid it stores). `tt_steam_bridge_setup(unix_exe)` does the same at process start, before
any DLL or entry point of the program runs (Steam's DRM wrapper reads the key from the entry point):

- only for a Steam game (`SteamAppId`, `SteamGameId` or `SteamOverlayGameId` non-empty, as Steam sets
  them for a game it starts, or `steam_appid.txt` beside the program), only with a Steam installation
  (`STEAM_COMPAT_CLIENT_INSTALL_PATH`, `~/.steam/root`, `~/.local/share/Steam`, `~/.steam/steam`; it must
  have `legacycompat/`), never with `PROTON_DISABLE_LSTEAMCLIENT=1`;
- `C:\Program Files (x86)\Steam\{steamclient,steamclient64,GameOverlayRenderer,GameOverlayRenderer64}.dll`
  are symlinks to Steam's `legacycompat` copies (a dangling link is renewed);
- `Software\Valve\Steam`: `SteamPath`, `SteamExe`; `...\ActiveProcess`: `SteamClientDll`, `SteamClientDll64`,
  `SteamPath`, and `pid` = the Linux Steam client (`~/.steam/steam.pid`, accepted only if that process's
  name is `steam`), 0 when Steam is not running (what Windows Steam leaves at exit). Titania's process
  ids are Linux pids, so `OpenProcess` on it works (pidfd). A pid namespace that hides Steam
  (`bwrap --unshare-pid`) therefore makes `SteamAPI_Init` fail;
- values are written only when they differ.

The DLLs then load through the existing redirect (`src/loader.cpp` `steam_redirect`: exports jump into
Proton's `lsteamclient`, whose Linux half loads `~/.steam/sdk64/steamclient.so`; without an installed Proton
that has one, Titania's own build from Proton's source, `packaging/deps.sh`). A DLL the Windows client
imports that Titania lacks (`imagehlp.dll`) is stubbed, as its code never runs. The Steam package
(topic 93) reuses the function. Test: `tests/steambridge.sh` (scratch Steam, stand-in `steam` process).
Verified live: Unturned (Windows depot, no BattlEye) gets past `SteamAPI_Init` to "Launching main menu".

## Known limits

- x86-64 base DLL export directories point at thunks that jump to the functions GetProcAddress and
  the import tables use (docs/arch/loader.md, "Builtin images"): an anti-tamper check that compares
  an IAT entry with the export table, or hooks through the export table, sees a mismatch. Whether a
  runtime does so is not known; it is not changed because it would cost every base-DLL call a jump.
- Unturned (plain, no BattlEye) reaches the main menu, then a Mono `DynamicMethod` getter
  (Newtonsoft.Json `DynamicValueProvider`) throws `NullReferenceException` (Status.json, preferences),
  so parts of the menu are not built. Open, not anti-cheat specific.

## Risks

- The agreement behind these runtimes is between the anti-cheat vendor, Valve and the game developer,
  for Proton. Whether a title's anti-cheat accepts a process that is neither Windows nor Wine is
  decided by the vendor's closed Linux client and by its servers. It may work, fail with an integrity
  error, or be accepted locally and rejected remotely.
- **Playing online with it is at your own risk.** A kick or an account sanction is the game
  operator's decision; Titania cannot appeal it. Do not test with an account you care about.
- With `TITANIA_EAC` on (the default), and for EOS Easy Anti-Cheat's processes only, Titania presents itself the way Proton's Wine
  does where EAC looks (maintainer decision 35): ntdll resolves `wine_get_version` ("10.0 (Titania)"), a game it starts is named after its program, the
  bootstrapper runs as `wine64-preloader` (32-bit: `wine-preloader`), and the runtime accepts Wine's preloader command line (above). It
  does not patch, hook or work around any anti-cheat code or check. If a check fails, that title is unsupported.
- The runtimes are Valve's and change with Steam updates; expect breakage.

## Tests

`tests/anticheat.sh` (in `make check`) builds stand-ins with the real file names and layout (a "game"
DLL with and without the opt-in file, bridge DLLs with Linux halves, scratch Steam libraries, programs
with the launchers' version resources) and checks every rule above on both architectures, including the
cases that must not redirect, the switches and their defaults, the notice, and the EOS start: the bootstrapper's re-exec as `wine64-preloader` / `wine-preloader` (also a
32-bit one started through the 64-bit runtime, and when it must not happen) and Wine's preloader command line. `tests/install.sh` and `tests/steam_tool.sh` check
the hard link. No anti-cheat file is used.
