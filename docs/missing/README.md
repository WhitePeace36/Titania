# What Titania still lacks for Windows parity

Generated on Titania 8e9f8c30 against Windows' export lists (Wine's spec files, commented entries included), the COM/WinRT classes Wine registers, and the COM interfaces of Microsoft's headers for the APIs in the P1/P2 files. A function counts as implemented when the loader finds it and its body does real work; stubs that ignore their arguments and return a fixed value are listed as work.

## Priorities

1. **P1 Gaming**: graphics, audio, input, video playback, networking and multiplayer, anti-cheat and DRM (DRM here means copy protection, such as Denuvo or Steam's DRM), .NET for managed games, and the core functions games call. Work here first.
2. **P2 Launchers**: UI rendering, embedded browsers, installers and updaters, sign-in and network security.
3. **P3 Core Windows**: the rest of kernel32/ntdll, user32/gdi32, COM, shell, security, the OS C runtime.
4. **P4 Everything else.**

## Rules for whoever works on this

- Wayland only, native PipeWire only: no X11, XWayland, GLX, PulseAudio, ALSA or JACK path, ever.
- Where Microsoft ships a redistributable (VC++, DirectX June 2010, .NET, XNA, GameInput, WebView2, PhysX, MSXML 4), Titania installs Microsoft's DLL; do not write a builtin for it.
- Every supported anti-cheat is on by default. Never expose Linux or Titania details to a program (no host modules, no Titania names in exports).
- Work top-down: a file's groups, then within a group stubs first, then the "documented and implemented in Wine" tier.
- Implement in the Titania file the item names (→ link), add or extend a test under tests/, then tick the box. Do not tick without a test.
- Open only the file you work on, and inside it jump to a group or grep for a DLL or function name: the lists are long, and reading them whole costs a lot of context.
- Wine's code is a reference for behaviour (LGPL); Titania is its own code base, so reimplement rather than copy.

## Files

| File | Functions missing | Stubs | Interfaces | Classes | Other tasks |
|---|---:|---:|---:|---:|---:|
| [P1 Gaming: graphics](p1-1-graphics.md) | 334 | 5 | 0 | 1 | 2 |
| [P1 Gaming: audio](p1-2-audio.md) | 22 | 16 | 0 | 49 | 0 |
| [P1 Gaming: input devices](p1-3-input.md) | 369 | 24 | 5 | 1 | 0 |
| [P1 Gaming: video playback and cutscenes](p1-4-video.md) | 346 | 0 | 77 | 64 | 1 |
| [P1 Gaming: networking and multiplayer](p1-5-network.md) | 967 | 15 | 0 | 23 | 0 |
| [P1 Gaming: anti-cheat, DRM and system calls](p1-6-anticheat-drm.md) | 1271 | 3 | 0 | 0 | 6 |
| [P1 Gaming: .NET, XNA and managed games](p1-7-dotnet.md) | 124 | 1 | 0 | 0 | 3 |
| [P1 Gaming: core functions games call, and stubs that report success](p1-8-game-core.md) | 19 | 90 | 0 | 0 | 12 |
| [P2 Launchers: UI, 2D rendering, accessibility and shell objects](p2-1-launcher-ui.md) | 608 | 8 | 388 | 73 | 2 |
| [P2 Launchers: embedded browser, XML and WinRT](p2-2-launcher-web.md) | 588 | 0 | 91 | 176 | 0 |
| [P2 Launchers: installers, updaters, services and crash reporting](p2-3-install-update.md) | 1136 | 8 | 0 | 4 | 0 |
| [P2 Launchers: sign-in, credentials and network security](p2-4-accounts-security.md) | 1664 | 13 | 0 | 6 | 0 |
| [P3 Core Windows: kernel32, kernelbase, ntdll and system information](p3-1-kernel.md) | 2805 | 16 | 0 | 1 | 0 |
| [P3 Core Windows: user32, gdi32 and common controls](p3-2-win32-ui.md) | 1510 | 2 | 0 | 0 | 0 |
| [P3 Core Windows: COM, OLE, automation and RPC](p3-3-com.md) | 1238 | 14 | 0 | 27 | 0 |
| [P3 Core Windows: shell and path functions](p3-4-shell.md) | 590 | 0 | 0 | 1 | 0 |
| [P3 Core Windows: security, registry and crypto (advapi32, crypt32, bcrypt)](p3-5-security.md) | 534 | 1 | 0 | 0 | 0 |
| [P3 Core Windows: C runtime of the OS (ucrtbase, msvcrt)](p3-6-crt.md) | 3148 | 28 | 0 | 0 | 0 |
| [P4 Everything else](p4-other.md) | 5211 | 2 | 0 | 68 | 0 |
| **Total** | 22484 | 246 | 561 | 494 | 26 |

## Reading an item

`- [ ] \`Name\` · dll · status · Wine · docs · prototype`

- **status**: *stub* links to the stub in Titania; *missing* links to the file that holds that DLL's export table, where the function goes.
- **Wine**: a link to Wine's implementation (behaviour reference), or "stub" / "not implemented" when Wine has none (usually a sign the function is rarely used).
- **docs**: Microsoft's reference page when one exists, else a search link.
- Items are grouped by tier inside each group: documented and in Wine first, internal and legacy last.

## Updating

`gen/missing/update.sh` fetches the references once (a sparse Wine checkout at the pinned commit and the file list of MicrosoftDocs/sdk-api) into ~/.cache/titania-missing, measures the tree and rewrites these files. Ticks are kept; items now found implemented move to DONE.md with ✅. `--prune` drops them.

## Limits

- Every function counts once; a list position says nothing about how many programs use it. The import census on real games (gen/import_gaps.py) is what tells you that, and should reorder work inside a tier.
- About 1,190 exports (mostly the C runtime) have bodies the scanner could not find; they count as implemented.
- A class or interface counts as present when its GUID or name appears in the source; their methods are not checked one by one (229 COM methods in Titania only return E_NOTIMPL; search the source for E_NOTIMPL to find them).
- Not listed: DLLs Microsoft's installers or DXVK/VKD3D-Proton provide (VC++ runtimes, D3DX, XAudio2 2.7 and older, d3d9/10core/11/12, dxgi).

