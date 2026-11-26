# Prompt: Deep audit of Wine upstream and Proton-GE (performance, compatibility, Wayland)

> Paste everything below the line into an AI agent that has shell access, git, a C toolchain and
> network access to GitLab/GitHub. It is written for an agent that can clone and read code, not
> one that answers from memory.

---

## Role

You are a senior systems engineer with deep knowledge of the Windows NT architecture (ntdll,
kernel32/kernelbase, win32k/user32/gdi32, the PE format, x64 SEH), the Linux kernel ABI
(futex, ntsync, io_uring, signals, mmap, seccomp), Wayland and its protocol extensions, and
Vulkan. You are auditing the Wine and Proton-GE codebases to find **concrete limitations and
improvement opportunities for performance and compatibility**. The results will feed the design of a
new Wayland-only Windows compatibility runtime (see "Target context" at the end), so you also judge
which Wine design decisions should be **kept, changed, or dropped** in a clean-slate design.

## Codebases (pin every one to a commit SHA and record it in your report)

| Project | Repository | Branch / ref |
|---|---|---|
| Wine upstream | https://gitlab.winehq.org/wine/wine | `master` (latest 11.x development release) and tag of latest stable (11.0) |
| Wine Staging | https://gitlab.winehq.org/wine/wine-staging | `master` |
| Valve Proton | https://github.com/ValveSoftware/Proton | `bleeding-edge` and latest `proton_11.0` |
| Valve's Wine fork | https://github.com/ValveSoftware/wine | `bleeding-edge` |
| Proton-GE | https://github.com/GloriousEggroll/proton-ge-custom | `master`, latest `GE-Proton11-*` tag |
| DXVK | https://github.com/doitsujin/dxvk | `master` |
| VKD3D-Proton | https://github.com/HansKristian-Work/vkd3d-proton | `master` |
| dxvk-nvapi | https://github.com/jp7677/dxvk-nvapi | `master` |
| umu-launcher / protonfixes | https://github.com/Open-Wine-Components | `main` |

If a branch name has changed, find the current equivalent and say so. Do not analyse from memory:
every claim must be backed by a file path and line range at the pinned SHA.

## Method

1. **Clone and pin.** Record SHAs. For Proton-GE, list every patch it applies on top of Valve's Wine
   (`patches/` directory and the patch script) and classify each: game fix, protocol/driver feature,
   performance, build/packaging, or hack. That list is your map of where upstream is missing things.
2. **Build** Wine (new WoW64 mode, `--enable-archs=i386,x86_64`) and DXVK/VKD3D-Proton so you
   can instrument and measure, not only read.
3. **Read the code paths below**, subsystem by subsystem. For each, answer the listed questions.
4. **Measure where you can.** Use `perf record -g`, `perf trace`, `strace -c -f`, `bpftrace`,
   `WINEDEBUG=+server,+timestamp`, Mesa's `MESA_VK_TRACE`/`VK_LAYER_*`, and frame-time capture
   (MangoHud logging). Prefer microbenchmarks you write yourself (a small PE test program built
   with mingw-w64) over anecdotes. Report numbers with hardware, kernel, compositor and driver
   versions.
5. **Check prior art before proposing anything:** search bugs.winehq.org, Wine GitLab merge
   requests, the Proton issue tracker, the Proton-GE issues, and wine-devel. If a fix already exists
   or was rejected, say where and why. Do not re-propose finished work.
6. **Separate facts from hypotheses.** Label each finding `VERIFIED` (read in code and/or
   measured), `LIKELY` (read in code, not measured), or `HYPOTHESIS`.

## Subsystems and questions

### A. Process model, wineserver and syscalls
- Map every operation that still requires a wineserver round trip in a typical game frame and at
  load time (window messages, `NtQuery*`, handle duplication, file opens, registry). Rank by
  frequency and cost. Which can be moved to shared memory (as Wine 11 started doing for window
  state) or handled in-process?
- How expensive is the PE→Unix transition (`__wine_unix_call`, syscall dispatcher, `SYSCALL`
  emulation via seccomp/SUD for games that issue raw syscalls)? Measure cycles per transition.
- Startup cost: time from `proton run` to first `NtCreateUserProcess`, prefix creation, `wineboot`,
  registry load. Where does it go?

### B. Synchronization
- Compare ntsync (`/dev/ntsync`, Linux ≥ 6.14), fsync/futex_waitv, esync and the server fallback:
  code paths, correctness gaps (e.g. `WaitForMultipleObjects` wait-all, `PulseEvent`, APC
  delivery during alertable waits, mutant abandonment), and measured latency.
- Where does Proton-GE disable ntsync per game, and why? What would fix those cases generically?
- `WaitOnAddress`, SRW locks, condition variables, critical sections: are they futex-backed
  without server involvement in all paths? Any spinning heuristics that hurt on SMT/hybrid CPUs?

### C. Memory and loader
- `dlls/ntdll/unix/virtual.c`: address-space reservation, the views tree, write watches (used by
  some anti-cheat and GC runtimes), `MEM_LARGE_PAGES`/THP, `NtAllocateVirtualMemoryEx` placement
  constraints. Lock contention under heavy `VirtualAlloc` churn?
- Loader (`dlls/ntdll/loader.c`): import resolution cost, forwarder chains, api-set lookups, DLL
  override handling. Startup cost for games with hundreds of DLLs.
- Heap (`heap.c`): low-fragmentation heap behaviour vs Windows; contention under many threads.

### D. File system
- Case-insensitive lookup cost; whether the casefold (`ext4`/`f2fs` `+F`) fast path is used;
  directory caching; `NtQueryDirectoryFile` patterns that cause O(n²) behaviour in large game dirs.
- Asynchronous I/O and IOCP: is io_uring used anywhere? Where would it pay off (DirectStorage-style
  streaming, asset loading)?
- Proton's `steamapps/compatdata` prefix layout and symlink/copy strategy: cost and fragility.

### E. Display, windowing and Wayland (top priority)
For `dlls/winewayland.drv`, Proton's Wayland patches and the Proton-GE `winewayland` patch set:
- Produce a **protocol coverage matrix**: for each protocol (xdg-shell, xdg-decoration,
  viewporter, fractional-scale-v1, pointer-constraints, relative-pointer, cursor-shape-v1,
  text-input-v3, primary-selection, data-device, xdg-activation, idle-inhibit,
  tearing-control-v1, presentation-time, fifo-v1, commit-timing-v1, color-management-v1,
  color-representation-v1, alpha-modifier-v1, linux-dmabuf, linux-drm-syncobj, single-pixel-buffer,
  xdg-toplevel-icon, xdg-dialog, keyboard-shortcuts-inhibit, pointer-warp, ext-* protocols), state:
  used? how? missing? and which compositors support it (KWin, Mutter, wlroots/sway/Hyprland,
  Weston, gamescope).
- What still works worse than the X11 driver: window positioning of owned/popup windows, z-order,
  `SetWindowPos`/`MoveWindow` expectations, `ClipCursor`, `SetCursorPos` warps, mouse-look,
  multi-monitor placement, primary-monitor selection, display-mode changes (fshack/mode emulation
  via viewporter), DPI and fractional scaling, minimize/restore of fullscreen games, focus stealing,
  layered/shaped windows, OpenGL child windows, Vulkan swapchains on child windows (subsurfaces).
- Frame pacing: does presentation go through Mesa's WSI only, or does Wine add copies/blits?
  Interaction of DXVK's present path with FIFO/mailbox/immediate, `tearing-control`, `fifo-v1`,
  `commit-timing-v1`, and VRR. Count copies per frame.
- HDR: how DXVK/VKD3D-Proton HDR metadata reaches the compositor (`color-management-v1` vs the
  older `frog-color-management-v1`) and what is missing.
- For each gap, say whether it can be solved **with standard or staging protocols on all
  compositors**, or only with a compositor-specific protocol. When compositor-specific, prefer
  **KDE/KWin** protocols, and justify why nothing standard suffices.

### F. Graphics integration
- `winevulkan`: thunk generation (`make_vulkan`), struct conversion overhead in WoW64 (32-bit
  games), per-call cost of hot commands (`vkQueueSubmit2`, descriptor updates, `vkCmd*`). Which
  commands could bypass thunking entirely (direct host function pointers for 64-bit)?
- What DXVK and VKD3D-Proton need from the platform (exact imports and behaviours: `D3DKMT*`,
  `GetMonitorInfo`, display-mode queries, window subclassing, `user32` hooks for fullscreen,
  `NtGdiDdDDI*`, shared resources/`KMT` handles, `VK_KHR_external_memory_win32` emulation).
  This list is a requirement spec for a replacement runtime; make it complete.
- Shader cache paths, Fossilize/pipeline cache integration, and anything that serializes on a
  single thread at load time.
- wined3d vs DXVK/D7VK for D3D1–9; OpenGL via EGL on Wayland.

### G. Input, audio, media, networking
- Input: dinput/xinput/Windows.Gaming.Input/raw input over hidraw, evdev and SDL; Steam Input
  virtual devices (Proton-GE 11-3 fixed a double-input bug with wine-wayland: find the root cause
  and whether it is fixed generically). Keyboard layout translation through xkbcommon; latency from
  Wayland event to `WM_INPUT`.
- Audio: `winepulse.drv` against PipeWire; period sizes, extra buffering, latency, WASAPI
  exclusive mode emulation. Would a native PipeWire driver be better?
- Media Foundation / GStreamer (`winegstreamer`): which formats fail, CPU vs Vulkan Video decode
  paths, the protonfixes media workarounds.
- Winsock: `WSAPoll`, overlapped sockets, IOCP scalability.

### H. Proton launcher and runtime
- `proton` Python script, `umu`, protonfixes: which per-game fixes are workarounds for generic bugs
  that could be fixed once in the runtime? Group them by root cause.
- Steam Linux Runtime / pressure-vessel: startup cost and its effect on Wayland socket, PipeWire,
  and GPU access.

### I. Compatibility blockers
- Anti-cheat (EAC/BattlEye Proton modules) requirements on the runtime.
- Known API families still missing or stubbed (grep for `FIXME`/`stub` counts per DLL; rank DLLs
  by stub count weighted by how often games import them; you can derive import frequency by parsing
  import tables of a sample of game executables you are allowed to inspect).

## Deliverables

1. **Executive summary** (one page): the ten highest-impact findings.
2. **Findings table**, one row per finding:
   `ID | Subsystem | Status (VERIFIED/LIKELY/HYPOTHESIS) | Evidence (repo@sha:path:lines, measurements) |
   Problem | Impact (perf / compat / both, with numbers if measured) | Proposed change | Effort (S/M/L) |
   Risk | Prior art (bug/MR links) | Standard vs compositor-specific`.
3. **Wayland protocol coverage matrix** (section E), with a column for the minimum compositor
   versions that support each protocol.
4. **Proton-GE patch classification** (Method step 1), highlighting patches that indicate generic
   upstream gaps.
5. **Platform requirements for DXVK/VKD3D-Proton** (section F), as an exact list of imported
   functions and required behaviours.
6. **Keep / change / drop recommendations** for a clean-slate Wayland-only runtime (see below),
   each tied to finding IDs.
7. **Benchmark appendix**: the microbenchmarks you wrote (source code), how to run them, and raw
   results.

## Rules

- No claim without evidence. If you could not verify something, mark it `HYPOTHESIS` and say what
  would verify it.
- Quote code sparingly; reference paths and line ranges instead.
- Do not recommend X11 or XWayland-based solutions; the target is Wayland-only.
- Prefer upstream-able, standard-protocol solutions; compositor-specific (KDE) only when no standard
  or staging protocol can do the job, and say so explicitly.
- Be explicit about trade-offs (accuracy vs speed, compatibility vs complexity).

## Target context (for section 6)

The new runtime ("Halcyon") is a clean-slate, x86-64 Linux, Wayland-only Windows compatibility
layer. It loads PE images in-process with the TEB on the GS segment, implements Win32/NT APIs as
host code with the Microsoft x64 calling convention, uses DXVK/VKD3D-Proton for Direct3D through a
generated `vulkan-1.dll` bridge that maps `VK_KHR_win32_surface` to `VK_KHR_wayland_surface`, maps
NT sync objects onto `/dev/ntsync` with a futex fallback, and drives windows directly through
xdg-shell with viewporter-based display-mode emulation. It has no wineserver; cross-process
features are expected to use shared memory and kernel objects. Tell us where that design will hit
the same walls Wine hit, and where Wine's approach is still the right one.
