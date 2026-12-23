# Titania in Steam, umu-launcher and Lutris

Titania ships as a Steam compatibility tool, like Valve's Proton or GE-Proton: a self-contained
directory `Titania-<version>/` in Steam's `compatibilitytools.d`. Steam then offers "Titania <version> (g<commit>)" per
game (Properties > Compatibility > "Force the use of a specific Steam Play compatibility tool").
The same directory works as `PROTONPATH` for umu-launcher and Lutris.

## Build, install, remove

```sh
make all                     # build/ and build32/ runtimes + deps/ (Titania's DXVK and VKD3D-Proton)
make steam-tool              # -> build/steam/Titania-<version>/
make steam-tool-install      # -> ~/.local/share/Steam/compatibilitytools.d/Titania-<version>/
make steam-tool-uninstall    # removes that directory again (same <version>)
```

Restart Steam after installing or removing. `STEAM_TOOLS_DIR=/path/to/compatibilitytools.d` picks
another Steam (Flatpak: `~/.var/app/com.valvesoftware.Steam/data/Steam/compatibilitytools.d`).
`VERSION=...` names the build (default: the runtime's version and the git commit, so each build is a
new directory; `make steam-tool-uninstall VERSION=<old>` removes an older one). Install names the
older `Titania-*` tool directories it finds next to the new one (they show under the same name in
Steam); `make steam-tool-install STEAM_TOOL_REPLACE=1` removes them, but only ones carrying the
build's marker. `DISPLAY_NAME` changes what Steam's menu shows (default `Titania <version> (g<commit>)`, e.g.
`Titania 0.1.0 (g54192bd)`; `Titania <VERSION>` for a `VERSION=` without a commit). Steam keeps a
game's tool choice by the internal name `Titania-<version>`: a new build is a new entry, and a game
set to an older build keeps it while that directory is installed (removed: Steam's default).

Removing is deleting the directory: the tool installs nothing outside it. Install and uninstall
replace or delete only a directory the build made (it carries a `.titania-steam-tool` marker); they
refuse any other directory of that name. Games that used the tool fall back to Steam's default; their
`compatdata` stays (Steam deletes it when the game is uninstalled).

Layout:

| Path | What |
|---|---|
| `proton` | entry point (POSIX `sh`): Steam's verbs, see below |
| `compatibilitytool.vdf` | registers internal name `Titania-<version>`, display name `Titania <version> (g<commit>)`, windows -> linux |
| `toolmanifest.vdf` | `"/proton %verb%"`, layer `proton`; no `require_tool_appid` (see "Steam Linux Runtime") |
| `files/bin/wine` | Wine's command line (Lutris, winetricks; see "Lutris"), with `wine64`, `wineserver`, `wineboot`, `winepath`, `msiexec`, `regedit`, `winecfg` as links to it |
| `titania/{x86_64,i386}/` | the runtimes with their `ntdll.so` (the `make install` layout) |
| `titania/{dxvk,vkd3d-proton}/` | Titania's own DXVK and VKD3D-Proton (`make deps`) |
| `titania/dxvk-nvapi/` | Titania's own dxvk-nvapi (NVIDIA GPUs) with its MIT `LICENSE` (`make deps`) |
| `titania/d7vk/` | Titania's own d7vk (32-bit `ddraw.dll`, Direct3D 3-7) with its Zlib `LICENSE` (`make deps`) |
| `titania/{vkd3d,ffmpeg,lib,fonts,lsteamclient}/` | Titania's own HLSL compiler, FFmpeg, ICU/libxml2/libxslt/libturbojpeg, Liberation fonts and Steam client bridge, with their licences (`make deps`; required unless `ALLOW_PARTIAL=1`) |
| `titania/LICENSE.openssl` | the licence of the OpenSSL linked into the runtimes |
| `titania/LICENSE.xkbcommon` | the licence of the libxkbcommon linked into the runtimes |
| `version`, `VERSIONS`, `LICENSE` | build version, pins of everything Titania ships, licence |

## The `proton` entry point

The verb contract is Proton's (`proton <verb> args`):

| Verb | Titania |
|---|---|
| `waitforexitandrun EXE ARGS` | waits until the programs an earlier verb started in this prefix exited (Proton: `wineserver -w`), then runs `titania -- EXE ARGS` |
| `run EXE ARGS`, `runinprefix EXE ARGS` | runs at once (Steam's install scripts, tools); EXE may be a Windows path (`C:\...`) |
| `getcompatpath PATH` | Linux -> Windows path: inside the prefix's `drive_c` `C:\...`, else `Z:\...` (Z: is `/`) |
| `getnativepath PATH` | Windows -> Linux path (`C:`, `Z:`, other letters from `dosdevices/`), case resolved by the runtime (`titania --native-path`) |
| `destroyprefix` | accepted, does nothing |
| `wine NAME ARGS` | Wine's command line as `files/bin/NAME` takes it (below); not one of Steam's verbs |

`run`/`runinprefix` resolve a Windows program path the same way (`C:\Windows\System32\x.exe` is
`drive_c/windows/system32/x.exe`). The path verbs and `destroyprefix` create nothing.

- `STEAM_COMPAT_DATA_PATH` is required (as in Proton). The prefix is `$STEAM_COMPAT_DATA_PATH/pfx`,
  where Steam Cloud looks for saves; a `pfx` Titania made carries the marker file `.titania-prefix`.
- When `pfx` already holds a Wine/Proton prefix (the game ran with Proton before), it is left alone
  and Titania uses `$STEAM_COMPAT_DATA_PATH/titania-pfx`: both keep their registry in
  `system.reg`/`user.reg`, in different formats. The script logs that **Steam Cloud does not sync
  saves in `titania-pfx`** (it only looks at `pfx`). Switching back to Proton keeps working.
- **Running Proton on a Titania `pfx` converts it**: Proton finds no prefix of its own, copies its
  default prefix over `pfx` and Wine rewrites the registry files. Switching back to Titania then
  starts over in an empty `titania-pfx`, with a warning (the marker shows `pfx` was Titania's);
  Titania's earlier state stays in `pfx` as Proton left it. To try Proton on a game that ran with
  Titania, copy its `compatdata/<appid>` first, or delete it to start clean in either.
- The Windows user is `steamuser`, as in Proton, so Steam Cloud finds saves under
  `pfx/drive_c/users/steamuser/...` (`TITANIA_USERNAME`; the runtime takes letters, digits and
  `. _ -`, at most 20 characters, and falls back to `$USER` otherwise). A prefix an earlier version
  of the tool made under the login name (`drive_c/users/<login>` and no `steamuser`) keeps that
  name, logged, since its saves and registry point there; Steam Cloud does not see those saves. To
  move it: rename `drive_c/users/<login>` to `steamuser` while the game is not running and replace
  `<login>` by `steamuser` in the profile paths of the prefix's `user.reg`
  (`Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`), or start over with a
  fresh compatdata.
- `SteamAppId`, `SteamGameId`, `STEAM_COMPAT_*` pass through. The runtime itself connects a Steam
  game to the running Linux Steam client (`src/steam.cpp`: the registry keys Proton's `steam.exe`
  writes, the client DLLs redirected to the tool's own `lsteamclient`, built from Proton's source
  (`titania/lsteamclient`, `packaging/deps.sh`), else to an installed Proton's).
- Steam without a container runs tools with its scout runtime in `LD_LIBRARY_PATH`. Titania is built
  against the host's libraries, so the script restores `SYSTEM_LD_LIBRARY_PATH`/`SYSTEM_PATH` (the
  user's values the Steam runtime keeps). `LD_PRELOAD` (the Steam overlay) stays. With
  `STEAM_RUNTIME` set but no `SYSTEM_LD_LIBRARY_PATH` (a wrapper, not steam.sh) `LD_LIBRARY_PATH`
  stays as it is, logged.
- Shortcuts games save do not become menu entries (`TITANIA_SHORTCUTS=0`, as Proton disables
  winemenubuilder).
- `waitforexitandrun` waits for the programs an earlier verb started in this prefix (a lock
  `pfx/.titania-steam.lock`, inherited by them) at most `TITANIA_STEAM_WAIT` seconds (default 120,
  0 = no limit), and logs that it waits and when it gives up. A lock that cannot be opened (read-only
  prefix) is logged and the program runs without it. Log lines go to stderr (Steam's console) and,
  with `PROTON_LOG=1`, to the log file.

Knobs (Steam launch options, e.g. `PROTON_LOG=1 TITANIA_DEBUG=1 %command%`):

| Variable | Meaning |
|---|---|
| `PROTON_LOG=1` | Titania's log (`TITANIA_LOG`) goes to `$PROTON_LOG_DIR` (default `$HOME`)`/steam-<appid>.log` |
| `TITANIA_FRAME_TRACE=1` | with `PROTON_LOG=1`: what made a frame long, for a game that stutters (the lines: `docs/arch/testing.md`) |
| `TITANIA_PREFIX` | use this prefix instead of the one under compatdata |
| `TITANIA_STEAM_KEEP_LDPATH=1` | keep the Steam runtime's `LD_LIBRARY_PATH` |
| `TITANIA_SHORTCUTS=1` | menu entries for the prefix's Windows shortcuts |
| `TITANIA_USERNAME` | the Windows user (default `steamuser`) |
| `TITANIA_STEAM_WAIT` | seconds `waitforexitandrun` waits for earlier programs (default 120, 0 = no limit) |
| `PROTON_DISABLE_LSTEAMCLIENT=1` | no Steam client bridge |
| every other `TITANIA_*` / `PROTON_*` variable | [OPTIONS.md](OPTIONS.md) |

## umu-launcher

```sh
PROTONPATH=~/.local/share/Steam/compatibilitytools.d/Titania-<version> \
WINEPREFIX=~/Games/mygame GAMEID=umu-0 umu-run /path/to/game.exe
```

umu reads `toolmanifest.vdf`: without `require_tool_appid` it runs the tool on the host (no Steam
Linux Runtime download), as `<tool>/proton waitforexitandrun game.exe` through its shim. The layer
name `proton` makes umu create the prefix and its `pfx -> .` link; the script then uses the prefix
itself. Without Steam (`UMU_ID` set, `UMU_USE_STEAM` not 1) the script sets
`PROTON_DISABLE_LSTEAMCLIENT=1`, as Proton disables `lsteamclient` there.

umu-protonfixes: the fixes live in GE-Proton's own `proton` script (`protonfixes.execute()`), which
Titania's script does not run, so they are never applied to Titania. `PROTONFIXES_DISABLE=1` is
harmless and documents the intent in a Lutris game's environment; umu's `winetricks` verbs
(`umu-run winetricks ...`) need Proton's `protonfixes/winetricks` and are not supported.

## Lutris

Lutris 0.5.22 (checked against its `util/wine/proton.py`, `runners/wine.py`, `runners/commands/wine.py`) lists
as a "Proton version" every directory with a `proton` file in its wine runner directory
(`~/.local/share/lutris/runners/wine`) and in Steam's `steamapps/common`, and needs umu-launcher and the
version's `files/bin/wine` (or `dist/bin/wine`). Steam's `compatibilitytools.d` is not searched: link the tool
there (`ln -s ~/.local/share/Steam/compatibilitytools.d/Titania-<version> ~/.local/share/lutris/runners/wine/`),
then pick it as the game's Wine version. What Lutris then does with it:

- The game, `wineboot -k` (stop), `regedit`, `winecfg`, `control`, `taskmgr`, `eject`, the installer's
  `wineexec` tasks and prefix creation (`umu-run createprefix`, i.e. `proton run ""`) all go through `umu-run`
  with `PROTONPATH=<tool>`: the `proton` script takes Wine's program names as the program of its verbs and
  runs them as `files/bin/wine` does (below). Lutris waits for `user.reg`, `system.reg` and `userdef.reg`; the
  prefix gets an empty `userdef.reg` for that (Titania has no such hive).
- Lutris edits the prefix itself before every launch: it rewrites `user.reg` in Wine's format (DPI, its
  `Software\Wine` keys; the values and key descriptors Titania wrote stay, and so does the change log of a session
  that was killed, as Lutris' Stop does; Titania reads the file and writes its own format back)
  and links `drive_c/users/<login>` to `steamuser`. DXVK, VKD3D-Proton and dxvk-nvapi from Lutris are off
  with any Proton (Titania brings its own); dgvoodoo2 and "d3d extras" are linked into `system32` when enabled.
- winetricks (Lutris' own or the system's) runs with `WINE=<tool>/files/bin/wine`: verbs that only import registry
  settings (checked: `fontsmooth=rgb`, `sound=alsa`) work through Titania's `cmd`, `reg` and `regedit`; it reaches
  C: through `$WINEPREFIX/dosdevices/c:`, which the tool makes as Wine does; with Titania's prefix a `titania-pfx`
  inside `WINEPREFIX`, it points there to `titania-pfx/drive_c` (what winetricks copies and then runs must be in
  Titania's C:), but only when Wine has no `c:` there: a Wine prefix's own links are left alone, and winetricks then
  works on Wine's C:, not Titania's. Without a Wine prefix there yet (a fresh `~/.wine`), the tool makes the links and
  logs it: a Wine prefix made there later finds them and shares Titania's C:. It tells a 64-bit prefix by `windows/syswow64` there: each prefix has that
  name as a link to `SysWOW64` (Windows programs' directory listings do not show it). The Windows version verbs (`win10`, `win11`, ...) run `winecfg -v`, which does nothing
  (Titania's prefix reports Windows 11 24H2, `10.0.26100`); verbs that install DLLs or runtimes are not checked (Titania installs
  runtimes itself).
- Lutris' `WINEDLLOVERRIDES` is read; `TITANIA_DLLOVERRIDES` wins for the same DLL.

`files/bin/wine` and its links run the tool's `proton` script (`proton wine NAME ARGS`). The prefix is
`WINEPREFIX`, mapped as umu's (a Wine/Proton prefix there is left alone: `titania-pfx` inside it), else
`STEAM_COMPAT_DATA_PATH`'s, else Titania's default prefix (never `~/.wine`); `WINEPREFIX=~/.wine` (winetricks'
default) gets Titania's prefix in `~/.wine/titania-pfx`, so Wine can still make its own there. Any other `WINEPREFIX`
that does not exist yet becomes a Titania prefix, as Wine would make one there. The Windows user is `steamuser`.

| Command | Titania |
|---|---|
| `wine PROGRAM ARGS`, `wine64 ...` | runs PROGRAM (a Linux or DOS path, or a name in the current directory or the prefix's `C:\windows\system32`) |
| `wine --version` / `--help` | `wine-10.0 (Titania <version>)` (Wine's form, for winetricks) / usage |
| `wine start [/wait] [/unix] [/d DIR] PROGRAM ARGS` | in the background unless `/wait` |
| `msiexec`, `regsvr32`, `explorer`, `netsh`, `schtasks`, `reg`, `cmd`, `regedit` | Titania's builtin programs (`titania --builtin NAME ARGS`); `regedit` takes Linux paths too (Lutris' `regedit /S /tmp/x.reg`), and has no editor window (no arguments: a message, exit 1) |
| `wineboot`, `-u`, `-i`, `-r`, `proton run ""` | sets the prefix up (directories, registry, builtin programs) |
| `wineboot -k` / `-e`, `-s` | SIGKILL / SIGTERM to the prefix's programs |
| `wineserver -k[n]` | signal n (default SIGKILL) to the prefix's programs: this tool's runtimes whose `TITANIA_PREFIX` is the prefix (programs an older `Titania-<version>` tool started are not matched) |
| `wineserver -w` | waits until they exited, the prefix's services excepted as in Wine, `TITANIA_STEAM_WAIT` seconds at most (default 120, 0 = no limit; then exit 1) |
| `wineserver` (other options) | accepted, exit 0: Titania has no server |
| `winepath -u` / `-w PATH` | Windows -> Linux / Linux -> Windows path of the prefix |
| `winecfg`, `control`, `taskmgr`, `wineconsole`, `eject`, `notepad`, ... | Wine's programs: a message, exit 0 |
| `winetricks` (as a program name) | a message, exit 1 |

## Steam Linux Runtime (container build)

Valve's Proton and GE-Proton 11 build in the `steamrt4` SDK container and require the matching
runtime (`"require_tool_appid" "4183110"`), so Steam runs them inside pressure-vessel. Titania needs
wayland-protocols >= 1.45 at build time (staging `fifo-v1`, `commit-timing-v1`, `pointer-warp-v1`,
`xdg-toplevel-icon-v1`, ...). The SDK image
`registry.gitlab.steamos.cloud/proton/steamrt4/sdk/x86_64:4.0.20260714.251823-0` (checked 2026-12-02)
has no wayland-protocols at all (wayland 1.23.1, libxml2 2.9.14, ICU 76, PipeWire 1.4.2, no FFmpeg
headers), so the container build is left for when it does, and the tool is the native build: it runs
on the host, without a runtime requirement, and needs the host libraries Titania was built against
(the same as `make install`). Inside a runtime container it would not start (Arch's libxml2/ICU
sonames differ from the runtime's).
