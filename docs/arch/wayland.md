# Wayland protocols

| Protocol | Used for | Required | Behaviour when missing |
|---|---|---|---|
| `xdg-shell` | top-level windows, fullscreen, maximize, minimize | yes | — |
| `wl_subcompositor` | zero-copy Vulkan client area | yes | — |
| `wp_viewporter` | background buffer, mode emulation, DPI scaling | strongly recommended | full-size shm background; mode emulation degrades to no scaling |
| `xdg-decoration-unstable-v1` | server-side decorations for `WS_CAPTION` windows | no | borderless windows |
| `xdg-output-unstable-v1` | logical monitor geometry | no | `wl_output` mode size |
| `relative-pointer-unstable-v1` | raw input, mouse-look | no | no `WM_INPUT` motion |
| `pointer-constraints-unstable-v1` | pointer lock (mouse-look), `ClipCursor` | no | cursor can leave the window |
| `cursor-shape-v1` | standard cursors (`IDC_*`) | no | compositor keeps its cursor |
| `fractional-scale-v1` | per-surface preferred scale | no | integer `wl_output.scale` |
| `tearing-control-v1` | async presentation: Mesa's Vulkan WSI for `VK_PRESENT_MODE_IMMEDIATE_KHR` (vsync off); `TITANIA_ALLOW_TEARING=1` for Titania's own presenters (OpenGL, other processes' frames), never on a surface a Vulkan WSI owns (a second tearing object is a protocol error) | no | vsync only (IMMEDIATE is not offered; vsync off is MAILBOX) |
| `idle-inhibit-unstable-v1` | `SetThreadExecutionState` (no screen blanking in games; without `ES_CONTINUOUS`, which games repeat, for a minute from the last call: src/ntdll_syscalls_ext.cpp), power requests; beside it the portal's or screen saver's `Inhibit` (src/portal.cpp) | no | screen may blank |
| `pointer-warp-v1` | `SetCursorPos`/`SetPhysicalCursorPos` and `ClipCursor` pulling the cursor in move the real pointer while our surface has it; the compositor's answer and older motion are dropped until the warp's motion or a sync behind it comes (no echo in mouse-look loops). While the pointer is locked (hidden cursor) moves are the locked pointer's cursor position hint, and on unlock the pointer is warped to where the (virtual) cursor is | no | the Windows cursor moves, the real pointer stays (first motion snaps it back) |
| `content-type-v1` | `game` on windows that present through a swapchain (Vulkan: DXVK, VKD3D-Proton, native; OpenGL window surfaces): KWin's adaptive-sync policy and HDMI ALLM key off it; `TITANIA_CONTENT_TYPE=none\|photo\|video` replaces it; on the toplevel surface (Mesa's WSI owns the content subsurface) | no | the compositor treats the game like any window |
| `keyboard-shortcuts-inhibit-unstable-v1` | opt-in only (`TITANIA_INHIBIT_SHORTCUTS=1`): a fullscreen window with the keyboard gets every key; released when it loses the keyboard, leaves fullscreen or is hidden. When the compositor deactivates it (its escape shortcut), no new one is made until the window leaves fullscreen. Off by default: Alt+Tab and the compositor's shortcuts work in fullscreen games, as on Windows | no | compositor shortcuts always work (the default anyway) |
| `xdg-toplevel-icon-v1` | the window icon (`WM_SETICON`, else the class icons) in task bars and window switchers: square premultiplied images at their own sizes and the sizes the compositor prefers, carried by every mapping | no | the compositor's default icon |
| `xdg-dialog-v1` | owned top-level windows are children of the owner's toplevel (`xdg_toplevel.set_parent`, also without this global; re-applied whenever the owner is mapped, never a cycle); dialogs (`#32770`) and windows whose owner is disabled (DialogBox, modal loops) get an `xdg_dialog_v1`, modal while the owner is disabled | no | parent only: no dialog/modal treatment |
| `ext-idle-notify-v1` | `GetLastInputInfo` sees input to native windows: the seat's resume after a second without input counts as input (v2's input notification ignores inhibitors) | no | only input to Titania windows, `SendInput` and process starts count |
| `xdg-activation-v1` | focus requests (`SetForegroundWindow`) and `FlashWindowEx` | no | — |
| `linux-drm-syncobj-v1` | explicit sync for frames of other processes on the content subsurface (acquire and release points per commit); never while a Vulkan WSI or EGL of this process has that surface | no | implicit sync: the presenter waits for the GPU before handing a frame over |
| `linux-dmabuf-v1` v4 | feedback (format table, tranches) for the same frames: formats best first, the scan-out tranche for fullscreen windows | no | v3 modifier events; without the protocol other processes' frames are not shown |
| `presentation-time` | vblank timing per output (`src/vblank.cpp`): feedback on every commit Titania makes and chained on the content surface anchors a vblank grid that `DwmFlush`, `DwmGetCompositionTimingInfo`, `D3DKMTGetScanLine` and `D3DKMTWaitForVerticalBlankEvent(2)` use; frames without a constant refresh rate (refresh 0: VRR) do not move it, it goes on at the mode's rate, the monitor's highest; swapchain pacing itself is Mesa's | no | grid of the `wl_output` mode's refresh on CLOCK_MONOTONIC (reported in QPC time, [sync.md](sync.md) "Clocks") |
| `fifo-v1`, `commit-timing-v1` | swapchain pacing is **Mesa's Vulkan WSI** (FIFO present mode: barriers, and timestamps for `VK_EXT_present_timing`), see "Frame pacing" in [graphics.md](graphics.md); Titania's own use is opt-in (`TITANIA_COMMIT_PACING`) for GDI frames on the toplevel surface, never on the content surface a WSI may own (one object per surface) | no | GDI frames are committed as they come (the default anyway) |
| `color-management-v1`, `linux-drm-syncobj-v1` | HDR, explicit sync | no | **handled inside Mesa's Vulkan WSI**; Titania passes the swapchain straight through and doesn't hide HDR extensions |
| `text-input-unstable-v3` | IME composition (imm32, `WM_IME_*`) | no | committed text only through the keyboard; no composition |
| `kde_output_order_v1` | primary monitor (KDE only, see [window.md](window.md#kde-specific-code)) | no | first advertised output is primary |

The test suite runs on headless Weston. There is no recorded comparison of KWin, Mutter and wlroots yet.

The monitors: the outputs' events are collected under `tt_wl_lock` and `mon_publish` (`src/wayland.cpp`) makes them the
current list with one store. Readers (`tt_wl_monitor`, `tt_wl_monitor_count`) load it without a lock; an answer made of
several looks goes through `tt_one_monitor_list` (`src/monitor_list.h`), so it is never a mix of two lists.
