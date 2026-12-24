# Graphics (`src/vulkan.cpp`, `src/opengl.cpp`, `src/gdi*.cpp`)

## Vulkan and DXVK

- `vulkan-1.dll`/`winevulkan.dll` are builtins. `gen_vulkan.py` generates an `ms_abi` thunk
  for every command in the vendored Vulkan 1.4 headers (633 commands). Struct layouts are
  identical on x86-64, so a thunk only changes calling convention. `VkAllocationCallbacks`
  are dropped because they would be ms_abi functions called by the driver.
- Hand-written commands:
  - `VK_KHR_win32_surface` → `VK_KHR_wayland_surface` on the HWND's subsurface, or
    `VK_EXT_headless_surface` without a compositor (useful for CI and benchmarks).
  - Instance and device extension lists hide Linux-only extensions (`*_fd`, dma-buf, DRM,
    Xlib/XCB/Wayland) and advertise `VK_KHR_win32_surface`.
  - `currentExtent` reports the client size, like Windows drivers (Wayland reports
    "undefined").
  - Calibrated timestamps offer `VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR` instead of the
    host's CLOCK_MONOTONIC(_RAW), as Windows drivers do: QPC is CLOCK_BOOTTIME in 100 ns ticks, so
    the driver's CLOCK_MONOTONIC timestamps get the suspended time added ([sync.md](sync.md) "Clocks") and are
    divided by 100. DXVK's and VKD3D-Proton's
    `VK_EXT_present_timing` support and `GetClockCalibration` map their times through it.
  - Debug-utils/report callbacks are wrapped from ms_abi to host.
- `vkGetPhysicalDeviceSurfaceSupportKHR` on a Wayland-backed surface also requires the
  driver's `vkGetPhysicalDeviceWaylandPresentationSupportKHR`. Mesa answers "supported" for
  any graphics queue and only fails later with `VK_ERROR_SURFACE_LOST_KHR` when it cannot
  present to the compositor (a hardware driver on a compositor without `linux-dmabuf`); a
  Windows driver's answer is truthful, and apps pick their GPU with it.
- Function pointers come from the host loader's instance-level trampolines, which are valid
  for every device. With one driver installed, a device's functions (`vkCmd*` too) are the driver's own, without the
  loader's hop (`real_gdpa`, `special_direct_ok` in `src/vulkan.cpp`).
- **Without a Vulkan device** DXVK ends the program in `Direct3DCreate9` and faults in the second `CreateDXGIFactory1` (an instance with no
  devices does not help: "Failed to initialize DXVK."). When a `d3d8`, `d3d9` or `dxgi` that needs Vulkan is loaded and no process of this prefix and
  boot has seen a device (one empty file in the prefix's runtime directory, `tt_vk_seen_device` in `src/amd_gpu.cpp`), `tt_vk_has_device` asks a child process; only if there is surely no
  device do their entry points jump to functions that fail (`d3d_without_device`, `src/loader.cpp`). A normal game keeps DXVK's own code, a no is
  never remembered, and a yes is forgotten when Vulkan finds nothing. A driver that answers is not enough: Mesa's drivers beside an NVIDIA card
  answer and find nothing.
- **Keyed mutexes** (`VK_KHR_win32_keyed_mutex`): a submission that releases one returns at once; a thread of its queue releases when the card has
  finished (`km_releaser`). A Vulkan acquire in the same process waits for a release under way, a D3DKMT one keeps its time limit.
- **DXVK requirements** (from its import table: 237 imports across kernel32, msvcrt, user32,
  gdi32, advapi32, setupapi and version) are all provided. The D3DKMT entry points (shared resources, synchronisation objects) are in `src/d3dkmt.cpp`. `D3DKMTGetScanLine` and `D3DKMTWaitForVerticalBlankEvent(2)` follow
  the monitor's vblank grid from `wp_presentation` feedback (`src/vblank.cpp`; scan lines from the
  EDID timing, else a CVT reduced-blanking estimate). DXGI's `WaitForVBlank` is DXVK's own.

## Frame pacing: who uses `fifo-v1`, `commit-timing-v1` and `VK_EXT_present_timing`

Audit of 2026-11-30 (Mesa 26.3.1 source, `wayland-info` and `vulkaninfo` on private compositors;
no game was run for it and no protocol trace taken):

| | Weston 15.0.1 (headless) | KWin 6.8.3 `--virtual` |
|---|---|---|
| `wp_fifo_manager_v1` | v1 | v1 |
| `wp_commit_timing_manager_v1` | v1 | **not advertised** (a real DRM session was not checked) |
| `wp_presentation` | v2, CLOCK_MONOTONIC_RAW | v2, CLOCK_MONOTONIC |
| RADV `presentAtAbsoluteTimeSupported` | yes | **no** (Mesa: commit-timing and fifo) |

- **Mesa's Wayland WSI** binds both protocols by itself (`MESA_VK_WSI_DEBUG=nowlts` turns the
  timestamps off) and creates one `wp_fifo_v1` and, with `wp_presentation`, one `wp_commit_timer_v1`
  per swapchain surface. Only `VK_PRESENT_MODE_FIFO_KHR` uses them: `set_barrier` + `wait_barrier`
  per present, plus a timestamp with commit-timing; without fifo-v1 it throttles on frame callbacks.
  MAILBOX and IMMEDIATE use neither. Mesa's EGL uses neither at all.
- **`VK_EXT_present_timing`**: RADV exposes it (lavapipe does not). Stage queries
  (`IMAGE_FIRST_PIXEL_OUT`, `QUEUE_OPERATIONS_END`) need only `wp_presentation`; presenting at an
  absolute time needs commit-timing and fifo, so it works on Weston and not on KWin's virtual
  backend. Relative time is never offered on Wayland.
- **Titania hides none of it**: `hidden_ext` in `src/vulkan.cpp` does not list `VK_EXT_present_timing`,
  `VK_KHR_present_id(2)`, `VK_KHR_present_wait(2)`, swapchain-maintenance1 or calibrated timestamps,
  and the generated thunks forward the four present-timing commands (plain forwards on x86-64,
  converting thunks on i386, the latter not exercised at run time yet). Titania creates no fifo or
  commit-timer object on the content surface. One gap: a `vkQueuePresentKHR` that mixes a
  cross-process swapchain with local ones re-presents the local ones without their `pNext` chain
  (present timing, present id, present mode are lost for that call).
- **DXVK 3.2** uses the extension by default (`dxvk.enablePresentTiming`): timing feedback for frame
  statistics in FIFO modes, and target-time presents only under a frame-rate limit below the refresh
  rate when absolute time is supported; otherwise `present_wait` and its sleep-based limiter.
  **VKD3D-Proton 3.1** references the extension and has a frame-rate limiter with a CPU fallback
  (`VKD3D_FRAME_RATE`); its exact conditions were not verified (release binaries, no source here).
- Titania has no frame limiter of its own (the D3D layers bring theirs), so there is nothing to
  move onto timestamps there.

### GDI frames

**GDI frames (`src/pace.cpp`, opt-in).** `TITANIA_COMMIT_PACING=fifo|time|both` lets a GDI frame
that looks like a new animation frame (half a refresh period or more after the commit before, one
or two commits not presented yet) queue behind its predecessor instead of replacing it: a
`wait_barrier`, and/or a timestamp half a period before the vblank after the predecessor's on
`src/vblank.cpp`'s grid (only once feedback anchored it; converted to the compositor's clock).
Flushes in quick succession, a third frame behind a queue, a window on no output and four periods
of silence stay unconstrained. Each paced commit has its own `wp_presentation` feedback. Without
the knob neither manager is bound and no window carries pacing state beyond a few counters.

Hiding a window while a paced commit may still wait in the compositor gives the window a fresh
`wl_surface` (`replace_surface`): the unmapping commit would queue behind the waiting frame, and a
new `xdg_surface` on a surface that still has a buffer is a protocol error on Weston. Waiting for
the queue instead cost 100-125 ms per hide on KWin for a minimised window that kept animating (its
barrier is lifted only at KWin's own slow pace) and, since the wait had to let go of the Wayland
lock, let a concurrent `ShowWindow` slip in and leave the window shown but never configured. The
old surface goes with its fifo/timer objects once a `wl_display.sync` confirms that the unmap's
leave events are through; the content subsurface, a pointer lock or confinement and an idle
inhibitor move to the new one.

It is **off by default** because the measurements do not justify it: a 144 Hz GDI animation with
a timer that is up to 0.4 periods early or late, last 256 of 600 frames, four alternated runs on a
loaded machine (`pace.exe measure`, `TITANIA_COMMIT_PACING=track` as the baseline):

| headless Weston 144 Hz | frames dropped | refreshes that repeated a frame | commit-to-light |
|---|---|---|---|
| unpaced | 17-50 (mean 30) | 12-24 | 1.22 periods |
| `fifo` | 3-14 (mean 9) | 0-6 | 1.70 periods |
| `time` | 13-28 (mean 20) | 12-16 | 1.25 periods |
| `both` | 8-43 (mean 21) | 2-32 | 1.81 periods |

On KWin's virtual backend (fifo only) nothing was gained: 6-22 dropped unpaced, 14-18 with
`fifo`, at 0.99 against 1.32 periods of latency. In the quietest runs of an earlier series the same
animation lost no frame in any mode. Both test compositors are poor stand-ins for a display (headless Weston
re-phases its refresh to the client when idle, KWin's virtual output stalls for 20 periods and
more); the figures on a real output are still to be measured.

### Windows that nobody sees

A composition swapchain that no window shows (no target, minimized, empty) is paced by `SwapChain::pace_unseen`
(`src/dcomp.cpp`) on the vblank grid, with three frames queued, as on Windows 11.

A flip-model swapchain on a minimized window goes on as on Windows 11: `S_OK`, one refresh for each `Present(1, 0)`, none for
`Present(0, 0)`. For an extent of 0x0 DXVK and VKD3D-Proton would answer `DXGI_STATUS_OCCLUDED` at once, so `fix_extent`
(`src/vulkan.cpp`) keeps the swapchain's extent for their surfaces (known by the engine name of the instance). DXVK gives that answer
for the blt model, where it is right, by itself before it calls Vulkan.

The frames never reach the compositor, which owes a minimized window no frame callback: without `wp_fifo_v1` FIFO would stand still
for ever, and KWin's virtual backend lets 20 a second through. `wsi_unseen_present` waits for the present's semaphores and the
queue, signals its fences and gives the image back (`vkReleaseSwapchainImages`; a device without swapchain_maintenance1 keeps 0x0);
`wsi_unseen_pace` holds the next acquire until the refresh the present takes. A wait for a present id that ended this way is over at
once. A window that is seen pays nothing: minimizing and restoring move `wsi_chains_gen`, which every present compares anyway.

Still `DXGI_STATUS_OCCLUDED` at once: a window that is not minimized but empty (0x0), and a child of a minimized window.

## OpenGL (`src/opengl.cpp`, `gen/gen_opengl.py`)

Chosen for performance: GL calls go straight into the host driver. GL-on-Vulkan (Zink) or a
PE-side GL would only add work.

- `gen_opengl.py` reads the system `GL/gl.h` and `GL/glext.h` and generates one ms_abi thunk
  per function (2974). The 336 GL 1.0/1.1 functions are opengl32 exports, as on Windows; the
  rest come from `wglGetProcAddress`. GL types have the same layout on Win64 and Linux x86-64
  (no `long`, `GLhandleARB` is 32-bit on both), so a thunk only changes the calling convention.
- Host pointers are resolved once, at the first WGL call, from `libOpenGL.so.0` and
  `eglGetProcAddress`. These are glvnd dispatch stubs, valid for every context and thread, so
  a thunk is a load and an indirect call. Measured on radeonsi: 8.1 ns for `glColor4ub` and
  5.1 ns for `glIsEnabled`, against 4.3 and 2.9 ns native. The difference is the
  xmm6–15 save/restore that every ms_abi→SysV call needs ([process.md](process.md)); a real draw call costs
  hundreds of ns.
- Pixel formats are a fixed list (depth/stencil 24/8, 24/0, 16/0, 0/0; single and double
  buffered; 0/2/4/8 samples), each matched to an EGL config at startup. On Wayland the
  configs are XRGB (opaque, eligible for direct scanout) first; those with alpha, for programs that ask for
  it, are presented opaque all the same (`EGL_EXT_present_opaque`), as Windows does with a window's pixels. Surfaces are sRGB-capable when `EGL_KHR_gl_colorspace` exists, so
  `GL_FRAMEBUFFER_SRGB` works as on Windows.
- Contexts are created with `EGL_KHR_no_config_context`. `wglCreateContext` gives the newest
  compatibility profile. `wglCreateContextAttribsARB` maps version, profile (core, compat,
  ES), debug, forward-compatible, robustness and no-error. `wglShareLists` recreates the
  second context sharing, which works only before its first use (EGL shares at creation).
- `eglCreateContext` takes milliseconds and runs without `gl_lock` (`create_ctx`, `wglShareLists`). While a creation shares with
  a group, `gl_share_group::creating` keeps the driver contexts of that group; one deleted meanwhile is destroyed after it.
- Window surfaces live on the HWND's content subsurface (the one Vulkan uses, scaled by its
  viewport for mode emulation) through `wl_egl_window`; the size follows the client rect at
  `wglMakeCurrent` and `SwapBuffers`.
- EGL lets only one thread have a surface current, so a second thread's own context (`is_peer`) draws in a pbuffer: it begins with
  the picture saved at the first thread's last `wglMakeCurrent` and hands its own over when it leaves. While the program has one
  context a call within 100 ms of the last one saves nothing (`peer_skipped`); a thread that comes before that is made up for hands over only the pixels it drew (`peer_mark`).
- **Pacing:** EGL's swap interval stays 0. With `wglSwapIntervalEXT(1)` (the default),
  `SwapBuffers` requests a frame callback before the commit and the next swap waits for it,
  for at most 100 ms. Mesa's own interval-1 path waits without a timeout, so an invisible or
  minimised window would hang. Measured on Weston: 30 swaps take 482 ms at interval 1 and
  18 ms at interval 0.
- Without a compositor, rendering goes into pbuffers on Mesa's surfaceless platform and
  `SwapBuffers` flushes. On compositors without dmabuf (pixman Weston), Mesa falls back to
  llvmpipe by itself.
- `program_invocation_name` is set to the game's `.exe` (`TITANIA_GL_EXE_NAME=0` disables
  this), so Mesa's per-application drirc options apply, including glthread for listed games,
  as they do under Wine.
- Debug-output callbacks are ms_abi; a SysV trampoline calls them, on a TEB created on demand
  if the driver reports from its own thread.
- Every host GL pointer starts as `gl_noop` (returns 0): a GL call before any WGL call, after EGL failed or
  for a function the driver lacks is a no-op, as on Windows, and `wglGetProcAddress` reports the latter as missing.
- `wglUseFontBitmaps` builds `glBitmap` display lists from GDI glyphs.
- `glu32.dll` (`src/glu.cpp`, `third_party/glu`): SGI's reference GLU, unmodified (Wine's tessellator, quadrics,
  mipmaps and projection, which match Windows' GLU 1.2; Mesa's NURBS renderer), compiled with the Windows
  calling convention on its API and the program's callbacks. Its GL calls go straight to the driver through
  opengl32's host pointers (`tt_gl_host_slot`); the host libGLU is never loaded. `tests/glu.c`.
- Not implemented: `PFD_DRAW_TO_BITMAP`, `WGL_ARB_pbuffer`, layer planes,
  `wglUseFontOutlines`. Child windows have a positioned subsurface of their own.

## Direct3D 10 (`src/d3d10.cpp`)

DXVK 2+ ships only `d3d10core.dll`. `d3d10.dll`/`d3d10_1.dll` are builtins that find the DXGI
factory and adapter, create the device through `D3D10CoreCreateDevice` (DllMain of the native
DLLs runs first), query `ID3D10Device1` for the `*1` variants and create the swap chain through
the factory. The effects framework (fx_4_0, fx_4_1) and the shader compiler entry points are there too.

## AMD driver libraries (`src/amd_ags.cpp`, `src/amd_adl.cpp`, `src/amd_gpu.cpp`)

- **GPU data** from the host: Vulkan (names, IDs, heaps, PCI address; DXGI's order, discrete
  first), `AMDGPU_INFO_DEV_INFO` on the render node (ASIC family, CUs, ROPs, clocks, memory type
  and width) and sysfs (temperature, load, VRAM use). Monitors from user32, HDR from DXVK's
  `IDXGIOutput6::GetDesc1`. Driver version strings are Proton's ("99.19.02-...", "99.10.2").
- **AGS** 4.0, 5.0-5.4.2 and 6.0-6.3: per-version structures and return codes (static_asserts pin
  the sizes of AMD's headers, x64 and i386). D3D11/D3D12 devices come from DXVK/VKD3D-Proton;
  DX11 extensions map to `ID3D11VkExtContext` (depth bounds, UAV overlap = barrier
  control, multi-draw indirect [count]); before 5.3 the calls name no device context: an entry
  thunk per export picks the signature by the context's version and the calls act on the
  immediate context of the device AGS created or was given. DX12 extensions are what
  `ID3D12DeviceExt3` reports.
  `agsSetDisplayMode` sets DXVK's global HDR state (`IDXGIVkInteropFactory1`).
- **ADL**: one adapter per monitor on the GPU that drives them, one per other AMD GPU. Besides
  the basics also what Proton added for games (Primary, Modes, MemoryInfo2, AdapterInfoX4,
  VersionsX3, Overdrive6 read-only, FreeSync caps from the DRM connector's `vrr_capable` and
  the EDID range, SourceContentAttribute = DXVK's HDR state, empty SLS/profile lists). The
  remaining ~1100 exports of AMD's DLL return `ADL_ERR_NOT_SUPPORTED` (`amd_adl_stubs.inc`).
- **amdxc64**: VKD3D-Proton loads it on AMD GPUs. `IAmdExtAntiLagApi` is VKD3D-Proton's own
  (`VK_AMD_anti_lag`); `IAmdExtFfxApi` hands FidelityFX to AMD's `amdxcffx64.dll` (FSR 4) with
  `FSR4_UPGRADE=1`, from the prefix or an installed Proton's `contrib/`, only when the D3D12
  device reports VKD3D-Proton's `D3D12_AGS_EXTENSION_WMMA_FP8` (`VK_KHR_cooperative_matrix` +
  `VK_EXT_shader_float8`: RDNA4 on RADV); otherwise the game keeps its FSR. Not testable on the
  GCN1 test machine (the test uses a fake device). The driver's own shader intrinsics
  (`IAmdExtD3DShaderIntrinsics`) answer `E_NOTIMPL`.

## Direct2D (`src/d2d1.cpp`, `src/d2d1_target.cpp`, `src/d2d1_list.cpp`, `src/d2d1_internal.h`, `src/d2d1_geom.cpp`, `src/d2d1_clip.cpp`, `src/d2d1_mesh.cpp`, `src/d2d1_ink.cpp`, `src/d2d1_effect.cpp`, `src/d2d1_effect_render.cpp`, `src/d2d1_shaders.hlsl`, `src/d2d1_effects.hlsl`)

d2d1.dll is a builtin on Direct3D 11 (DXVK). Geometry is done on the CPU, pixels on the GPU:
- **Geometry** (`d2d1_geom.cpp`): paths (lines, Beziers, SVG-style arcs split into cubics of at
  most 90 degrees) are flattened in device space (Wang's formula, 0.2 px tolerance). Strokes become
  one outline per line or dash (closed lines: one per side), filled nonzero; they must not overlap themselves at
  bends, because the rasteriser adds up areas (a line that crosses itself still gets too dark edge pixels at the
  crossing). A signed-area
  rasteriser (exact coverage per pixel, one row at a time) turns polygons into an 8-bit mask;
  aliased mode samples pixel centres (top-left rule), like the shader's aliased shapes. Dashes are walked in double precision and only
  inside the visible area; past 2^20 dash transitions the stroke is drawn solid (FIXME).
- **Boolean operations** (`d2d1_clip.cpp`: `CombineWithGeometry`, `Outline`, `CompareWithGeometry`,
  `Tessellate`, `ComputeArea` of paths and groups): the flattened figures go onto an integer grid (51 bits) with exact orientation tests, edges
  are cut until they only meet in end points, a sweep labels them with both winding numbers, and the edges
  around the result are followed into simple loops (lines only, no Beziers). `Tessellate` cuts the result into
  x-monotone pieces and those into triangles, without new points. Limits: 2^20 edges after cutting (about
  140 MB; on i386 2^18) and about a second of work, then `E_OUTOFMEMORY`; a point that is not finite is
  `D2DERR_BAD_NUMBER`. Tested in `tests/d2d1_geom.c`.
- **Meshes** (`d2d1_mesh.cpp`): `FillMesh` needs the aliased mode (`D2DERR_WRONG_STATE` otherwise). The
  triangles are counted per pixel on the CPU; where n of them overlap the brush is blended n times, as
  Direct3D would. Not cached.
- **Ink, sprite batches, image sources** (`d2d1_ink.cpp`): `ID2D1Ink`/`ID2D1InkStyle` are drawn by sweeping the nib
  (round or square, under the style's transform) along the flattened Beziers, one convex hull per step, filled nonzero; ink or a
  style of another factory is `D2DERR_WRONG_FACTORY` at `EndDraw`. `ID2D1SpriteBatch` sprites are drawn one by one as bitmaps,
  times their colour (needs the aliased mode, `D2DERR_WRONG_STATE` otherwise). `ID2D1DeviceContext2::CreateImageSourceFromWic`
  decodes the whole source into one cached bitmap (no tiles), which everything of the same factory that draws images uses
  (`bitmap_of(img, factory)`, under that factory's lock, so `TrimCache` cannot free it mid-draw). An image source or
  command list of another factory is `D2DERR_WRONG_FACTORY`, checked before its lock is taken (no AB/BA between factories).
  Command lists record ink and sprites. Tested in `tests/d2d1_ink.c`. `CreateImageSourceFromDxgi` takes one RGB surface of
  the context's D3D device (sRGB colour space, scRGB for half floats) and draws the surface itself (its cache is a bitmap
  over the texture); planar YCbCr and colour conversions are `D2DERR_UNSUPPORTED_PIXEL_FORMAT` (shortcut). A transformed
  image source (`CreateTransformedImageSource`) is the hard-edged 2D affine transform effect of its source (orientation as
  documented, then scale, interpolation from the properties), so drawing, bounds, brushes, effect inputs and command lists
  take it as that effect (`effect_of`); `DISABLE_DPI_SCALE` is drawn like `NONE` (right at 96 DPI only, shortcut). Tested in
  `tests/wave_1034_d2d1_imgsrc.c`.
- **Fast paths**: axis-aligned rectangles, rounded rectangles and ellipses (under scale and
  translation) skip the mask: the pixel shader computes their coverage from a distance to the
  outline (aliased: pixel centres, top-left rule). Masks of `ID2D1Geometry` fills and strokes are
  cached per device (key: geometry, transform without its integer translation, stroke; LRU,
  32 MB). Glyphs are rasterised once per face, size, transform and quarter-pixel position into a
  2048x2048 atlas and drawn as one instanced quad list per run (big or sideways glyphs: outlines).
- **Drawing**: every draw is one quad from `SV_VertexID` (no vertex buffer, no input layout) and
  one pixel shader for all brushes: solid, linear and radial gradients (a 256x1 premultiplied ramp
  per stop collection, extend modes in the shader) and bitmaps (inverse brush matrix, sampler
  extend modes). Coverage comes from a mask (R8 1024x1024, tiled), the glyph atlas, an analytic
  shape or nothing, times an optional analytic clip. sRGB and FP16 targets store linear light:
  the shader converts D2D's sRGB colours (blending is then linear). `PushLayer` draws into a pooled target-sized
  texture that PopLayer composites with the layer's opacity, geometric mask, content bounds and opacity
  brush (copied at PushLayer, with its transform). Opacity brushes (FillGeometry, layers) and `FillOpacityMask`
  use a second pixel shader, `ps_op`: the brush times the alpha of a second brush; the batch switches to it
  only around such a draw, and a solid opacity brush is just a factor. The shaders are SM4 DXBC checked in as
  `d2d1_shaders.h` (`make d2d1-shaders`, vkd3d-compiler); nothing compiles at run time.
- **Batching**: draws are recorded per device (constants, texture uploads, target switches) and
  submitted at EndDraw/Flush, before a bitmap is read or written, or when the batch is full. On an
  application's device (DXGI surface targets, device contexts) a submit swaps D2D's own
  `ID3DDeviceContextState` in and out, so D3D11 calls of the application between D2D calls only
  ever see its own state, and nested (compatible) targets keep the order of their draws. HWND, DC and WIC targets share one
  D3D11 device the factory creates through DXVK's d3d11.dll (BGRA, feature level 11), and one
  Direct2D device on it (batch, pipeline, glyph atlas, mask cache); after a
  device loss the next target gets a new one. The resource
  domain is the `ID3D11Device`: bitmaps and targets of different devices refuse each other.
- **Targets**: HWND (draws into its own texture, copied to a flip swap chain at EndDraw, so the
  contents are retained; no present while minimised; device loss → `D2DERR_RECREATE_TARGET`), DXGI
  surface, DC (a DIB section: BitBlt in at BeginDraw, GPU readback and BitBlt out at EndDraw: slow
  by design, like Windows' GDI interop), WIC bitmap (32bpp PBGRA/BGR: copied
  in and out), compatible (bitmap) targets and `ID2D1DeviceContext` (every target answers it).
- **Text**: glyph outlines come from `IDWriteFontFace::GetGlyphRunOutline` (into the atlas, or
  filled like any geometry). DrawText/DrawTextLayout go through DirectWrite's text layouts and an
  `IDWriteTextRenderer1` (it turns vertical runs by their orientation angle), called only through COM interfaces.
- **Command lists** (`d2d1_list.cpp`): while a list is a context's target (`RT::list`), each drawing method adds one `ListOp` instead of
  drawing. Brushes are copied, everything else is referenced, and state is recorded when a draw finds it changed. `Stream` replays into the
  application's `ID2D1CommandSink` (blend modes a sink version lacks fall back to source over). `DrawImage` plays the list back on the
  context, straight onto the target, or through a layer when it clears, blends or is composited with another mode; composite modes are
  blend states of that layer. An error while recording stays in the list: `Close`, `Stream` and drawing it return it. Image bounds come from a third sink that measures. Metafiles are not recorded.
- **Image brushes**: the whole of a bitmap is a bitmap brush. Any other source rectangle, and command lists, are drawn into a tile texture
  first (`RT::image_tile`), by a context of the render target's own in the same batch, and the sampler extends that.
- **Colour contexts** hold a colour space or an ICC profile and are kept by bitmaps; only the colour management effect converts with them.
- **Effects** (`d2d1_effect.cpp`: one table with the 30 built-in effects, their properties, defaults and ranges; `d2d1_effect_render.cpp`):
  a graph is evaluated in pixels of the target without the context's transform. Bounds go from the inputs to the output, the needed part
  from the output back, then each effect is drawn once into a texture of that part, even when several others use it. All but the blurs are cases of one pixel
  shader (`ps_fx`); blurs and morphology are passes of `ps_kernel`. A large deviation is blurred on a smaller copy. Textures are BGRA8, or RGBA16F for
  linear targets, deep inputs and `Precision`; they come from a pool per context (128 MB, unused ones go after two frames), and
  a part too big for one is drawn coarser. Walks over a graph are iterative; a circle is `D2DERR_CYCLIC_GRAPH`
  when it is drawn. Command lists and the brushes in them keep a copy of the graph as it was. `Cached` and `Sharpness` are only stored. An input that is infinite where a perspective
  shows it up to the horizon, or the whole of an infinite input a border repeats, is drawn into a texture of at most 2^24 texels for
  +-2^31 pixels: very coarse (shortcut). GPU work is counted per pass in texel reads (`Device::fx_charge`): 2^28 per submission, then
  submit and flush (amdgpu resets the GPU for the whole desktop after 2 s), bands of 2^27, 2^34 and 8192 passes per top-level draw
  (more: `E_OUTOFMEMORY`); shader loops have fixed bounds. Bitmaps below a colour management effect keep their encoding (lists do not). Unknown and missing effects (turbulence, most of the lighting effects,
  convolve, histogram, the photo effects) are `D2DERR_EFFECT_IS_NOT_REGISTERED`; effects of the application work through
  `RegisterEffectFromString` (`RegisterEffectFromStream` is `E_NOTIMPL`) for source transforms and one pixel shader over the first input
  bitmap; its constants and resource textures, further inputs, vertex and compute shaders are stored and not used; ICC profiles count as sRGB (FIXME). Tested in `tests/d2d1_effect.c`.
- **Interface versions**: up to `ID2D1Factory7`, `ID2D1Device6`, `ID2D1DeviceContext6` and `ID2D1ColorContext1` (one object each answers
  every version; every `CreateDevice`/`CreateDeviceContext` makes the same object). Geometry realisations hold the geometry and stroke and are
  drawn through the mask cache. `ID2D1Device2::GetDxgiDevice` refuses (`D2DERR_INVALID_CALL`) on the device HWND, DC and WIC targets share,
  like Windows; `FlushDeviceContexts` submits the device's batch. `BlendImage` draws the image (placed as `DrawImage` places it) into a
  texture of its pixel box, copies the target's box into another and writes the Blend effect of the two back over the box
  (`BOUNDED_SOURCE_COPY`); into a command list it is `E_NOTIMPL`. Colour contexts from a DXGI colour space (RGB ones only) or a simple
  profile have no ICC profile. Not made yet (`E_NOTIMPL`, out pointer cleared; drawing a foreign one is `E_INVALIDARG` at `EndDraw`):
  3D lookup tables, colour bitmap and SVG glyph images (DirectWrite has no glyph images, so those runs draw nothing; an SVG glyph style can be made and is never used). Tested in `tests/d2d1_factory7.c`.
- **SVG documents** (`d2d1_svg.cpp`): `ID2D1DeviceContext5::CreateSvgDocument` reads the stream with libxml2 (no network, no
  external entities or DTDs, depth 256, 2^18 elements, 64 MiB; malformed XML or a root other than `<svg>`: `E_INVALIDARG`).
  `ID2D1SvgDocument`/`ID2D1SvgElement` and the attribute objects (`ID2D1SvgPaint`, `StrokeDashArray`, `PointCollection`,
  `PathData` with `CreatePathGeometry`) follow d2d1svg.h, overloads in MSVC's reversed vtable order. Elements Direct2D does not
  know and attributes it cannot read are left out when parsing; through the API they are `E_INVALIDARG`. Each attribute name has
  one type (string, POD or object); `fill`, `stroke`, `stroke-dasharray`, `points` and `d` are live objects set on one element at a
  time. The tree, attributes and objects hold a shared record with the factory, so an element outlives its document (its
  `GetDocument` is then NULL); all of it runs under the factory lock. `Serialize` writes UTF-8 with the SVG namespace on the top
  element. `DrawSvgDocument` walks the tree through the context's own methods (recorded into command lists too): viewBox and
  preserveAspectRatio, nested `<svg>` clips, transforms, `opacity` as a layer, inherited fill/stroke properties, rect/circle/
  ellipse/line/polyline/polygon/path, `<use>` (cycles and 32 levels refused), linear and radial gradients (stops of the gradient
  itself; `href` chains between gradients not followed), `display`/`visibility`. A document of another factory is
  `D2DERR_WRONG_FACTORY` at `EndDraw`. Not drawn: clip paths, images, CSS `style`. Tested in `tests/d2d1_svg.c`.
- Not yet: printing (`ID2D1PrintControl` takes the pages and prints nothing). Grayscale antialiasing only (no ClearType). Tested in `tests/d2d1.c`.

## GDI (`src/gdi.cpp`, `src/gdi_draw.cpp`, `src/gdi_text.cpp`)

- Objects live in a generation-checked handle table.
- Drawing goes into 32-bpp views (other formats through a shadow copy of only the area an
  operation touches; palette lookups go through a per-bitmap cache).
- A span painter implements ROP2; blits implement ROP3, on all 32 bits of a pixel as Windows' DIB
  engine does. Blits clip the destination (rectangle, surface, clip region) before fetching
  anything: 1:1 blits read source rows directly (32 bpp: memcpy; paletted to 8 bpp: an index map),
  stretches gather rows through a column table, and the common source rops have their own loops.
  Extreme coordinates only cost their visible part (long lines, tall polygons).
- 1 bpp bitmaps follow Windows' colour rules (DDB to DDB copies bits; colour to mono maps the
  source DC's background to 1; pens/brushes/text get the mono fix-up); PALETTEINDEX goes through
  the DC's palette, DIBINDEX through the colour table.
- Every BITMAPINFO goes through one parser (core and V4/V5 headers, DIB_PAL_COLORS, 32-bit size
  overflow); GetDIBits/SetDIBits map scan lines as Windows does (top-down DIBs count from the bottom).
- The scanline rasteriser uses the pixel-centre rule.
- pixman provides regions and HALFTONE filtering. Text uses FreeType and fontconfig.
- Measuring and drawing text with a realized font and cached glyphs (memory DCs with a 32 bpp bitmap) runs in parallel
  on the reader side of the GDI lock (`text_shared` in `gdi_text.cpp`); everything else fills the caches under the writer side.
  A thread that waited 100 us for the lock and finds it taken again counts as late (`g_gdi_late`): new writers let the late ones
  go first, then the lock is open to all for eight times as long as that took.
- The bits of a live DIB section keep read and write access: `CreateDIBSection` marks their region (`tt_memory_mark_secured`),
  and `VirtualProtect`, `VirtualFree`, `UnmapViewOfFile` & co. refuse to take that away, as Windows 11 does. So drawing never meets a page the program protected.
- `EnumFontFamiliesEx`'s list and what it tells of each font (`face_record` in `gdi_text.cpp`) are made without the GDI lock and
  appear finished. A font file is opened once: the records of the host's fonts stay in `<prefix>/.titania-cache/fonts`
  (`src/util/cache_file.h`) and count as long as size, times and inode of the file are the same. DirectWrite's collection opens
  no font file.
- GDI+'s installed font list is made once from fontconfig's names, without opening the font files, and never changes.
- A window DC draws into a per-window surface, presented through three `wl_shm` buffers on
  the toplevel (in batches, see [window.md](window.md) "Finished frames only"); the runner checks the pixels with a
  Weston screenshot, `tests/repaint.c` every committed frame through the TitaniaWlTestFrames hook.

### Printing (`src/winspool.cpp`, printer DCs in `src/gdi.cpp`, dialogs in `src/comdlg_print.cpp`)

- Printers: "Microsoft Print to PDF" always (port `PORTPROMPT:`: the save dialog unless DOCINFO names a file,
  600 dpi), plus the host's CUPS queues through `libcups.so.2` loaded with dlopen (optional;
  `TITANIA_PRINT_CUPS=0` turns it off, the tests do). Default printer: `SetDefaultPrinter`'s registry
  value, else CUPS' default, else the PDF printer. DEVMODE merging, forms and DeviceCapabilities from one
  form table (PWG media names for CUPS).
- A printer DC (kind 6) draws on a 32 bpp bitmap of the whole sheet at the printer's resolution, made by
  StartPage and encoded by EndPage outside the GDI lock (the DC is marked busy; a DeleteDC meanwhile
  leaves the cleanup to it). Pages become a PDF with one Flate image per page (zlib; DeviceGray for
  DMCOLOR_MONOCHROME), written to the file or spooled and handed to `cupsPrintFile` with copies, media,
  sides and collation (the spool file unlinked at once, passed as /proc/self/fd/N). Vector output
  (selectable text) would need recording the GDI calls: not done. A page is at most 80 Mpx (320 MB):
  larger sheets or resolutions render, and report LOGPIXELS, at a proportionally lower dpi; custom sizes
  are clamped to DC_MINEXTENT..DC_MAXEXTENT (10..431.8 mm). Between pages the DC draws on its own 1x1
  bitmap. ResetDC during a page fails, as on Windows; "NUL"/"NUL:" output discards.
- Raw jobs (StartDocPrinter/WritePrinter, AddJob/ScheduleJob) write the program's bytes as they are
  (CUPS: the `raw` option). PrintDlg/PrintDlgEx/PageSetupDlg are Titania's own Win32 dialogs with Windows'
  control IDs; hooks are called, custom templates are ignored (FIXME).

## DirectDraw (`src/ddraw.cpp`)

A fallback builtin `ddraw.dll` (also answers to `ddraw_.dll`) for 2D DirectDraw: IDirectDraw/2/4/7,
surfaces v1-v7 (tear-offs on one object), palettes, clippers. A native `ddraw.dll` wins (d7vk,
cnc-ddraw, a game's own).

- Presentation is GDI: surfaces are DIB sections (8/16/24/32 bpp, 565/555), the primary is shown
  by a BitBlt into the cooperative window's DC, so it reaches the compositor as a GDI frame (wl_shm,
  scaled to the fullscreen output by wp_viewport). No Vulkan, no clash with a D3D swap chain on the
  same window, and GDI drawing into the window keeps working.
- Display modes are emulated (user32's `ChangeDisplaySettings`, plus 320x200 to 640x400 modes, any
  refresh rate). The mode is the process's: its colour depth reaches GDI (`BITSPIXEL`, `RC_PALETTE`),
  `ENUM_CURRENT_SETTINGS` and `WM_DISPLAYCHANGE` of this process only; drawing stays 32-bit. A mode change
  loses the video-memory surfaces. 8-bit palettes go into the DIB's colour table at present.
- Window changes (exclusive mode's popup, its restore) are made outside DirectDraw's lock.
- Flip rotates the chain's storages, waits for the vblank (`src/vblank.cpp`) without the lock and
  presents; writes to a visible primary (Blt, Unlock, ReleaseDC) present within 4 ms (a flusher
  thread coalesces them).
- Blits are Titania's own (nearest-neighbour stretch, colour-key ranges, mirror, format conversion),
  not GDI's: DirectDraw semantics (keys, raw formats) differ from ROP3 blits.
- Direct3D (IDirect3D1-7 by QueryInterface) is not here: d7vk (D3D3/5/6/7 on DXVK's d3d9) is a proxy
  that loads the DirectDraw it sits on as `ddraw_.dll`, then `system32\ddraw.dll`; both resolve to this
  builtin, so d7vk's DirectDraw calls (textures, z-buffers included) come here. Titania ships d7vk
  (packaging/deps.sh, 32-bit only) and loads it for `ddraw.dll` by default (src/proton.cpp); this builtin
  is the fallback (`TITANIA_BUNDLED=0`, `PROTON_NO_D7VK=1`, 64-bit programs, and hosts without a Vulkan
  device: d7vk creates a d3d9 object with every DirectDraw object and fails DirectDrawCreate without one).
- d7vk asks the DirectDraw below it for IDirect3D3/7, a device (IDirect3D7::CreateDevice) and
  IDirect3DTexture/2, and forwards texture loads to them. The builtin has shells for exactly that: the loads
  (IDirect3DDevice7::Load with rectangle, point and mip levels; IDirect3DTexture(2)::Load; palette and colour
  key as on Windows) are real, everything else is DDERR_UNSUPPORTED. They answer only d7vk (the calling module
  is a native `ddraw.dll` with ProductName "DXVK" in its version resource); a program or another wrapper gets
  E_NOINTERFACE (`tests/ddwrap_dll.c`).
- Mipmaps: `DDSCAPS_TEXTURE|DDSCAPS_MIPMAP|DDSCAPS_COMPLEX` makes a linear chain of levels (each its own
  storage, `DDSCAPS2_MIPMAPSUBLEVEL` below the top; IDirectDraw7 halves down to 1x1, older interfaces until
  the smaller side is 1), counted on the top level like a flip chain. Z-buffers: 16/24/32-bit depth formats
  (`DDPF_ZBUFFER`, a stencil in the other bits; 24-bit depth is stored X8D24, 4 bytes per pixel, as on
  Windows), `DDBLT_DEPTHFILL` writes the depth bits only. A z-buffer
  attaches to a same-size render target (several, too), and only the interface version that attached it
  detaches it, as on Windows. Reference counts are per object, not per interface (Windows counts per
  interface).
- Overlays are refused (`DDERR_NOOVERLAYHW`), as are cube maps outside managed textures of version 7. A captioned window that DirectDraw
  makes fullscreen after it was mapped lands off-centre on Weston (a screen-sized popup, the usual
  game window, is fine): a window-system issue (`src/wayland.cpp`).

## 32-bit programs (`make all32`, `src/seh32.cpp`)

32-bit PE programs run in a 32-bit build of the runtime (multilib, as Wine did for 20 years): the
program calls the runtime directly, without per-call thunks or structure translation. The 64-bit
`titania` re-executes a PE32 program in it (`TITANIA32`, `./titania32` or `build32/titania`) and
the reverse, so `CreateProcess` works across architectures; .NET IL-only images stay 64-bit.

- `WINAPI` is `stdcall` on i386, `CDECL` marks the C runtime and varargs exports
  (`gen/cdecl_exports.py`); 64-bit members are 8-aligned typedefs (MSVC layout); `TT_PAD64` marks
  padding that only exists on x64; TEB/PEB offsets per architecture.
- The TEB is a per-thread GDT TLS entry (`set_thread_area`) in `%fs`; glibc keeps `%gs`.
- Frame-based SEH: signals become exceptions dispatched on the faulting stack through the
  `fs:[0]` chain; `RtlUnwind`, `RaiseException`, contexts and `setjmp` in `seh_asm.S`. The kernel
  restores `esp` from `REG_ESP` of the sigcontext.
- Built with `-mincoming-stack-boundary=2`: Windows only guarantees 4-byte stack alignment on x86, host code
  (glibc, drivers, unix libraries) expects 16 (movaps spills; CachyOS lib32-glibc's fork faulted). GCC then realigns
  in every function that calls on (and makes no sibling calls), so each crossing into host code is aligned; asm
  entries align themselves (WOW64 transition, like Wine's syscall dispatcher). Exports must point at compiled
  Titania code, never straight at a host symbol. Thread starts and the exe entry get Wine's 4 mod 16 (code a
  program runs itself, such as EAC's native module, inherits it). `tests/stackalign.c`, unixcall's probe.
  The realignment makes every non-leaf export pay ~2 ns: hot exports keep their fast path a leaf and reach
  the slow path through `TT_COLD_CALL` (include/titania.h; critical sections, SRW locks, InitOnce, WakeByAddress:
  Enter+Leave 12.3 -> 6.7 ns).
- Unimplemented stdcall imports pop their arguments (`ret N`): the sizes come from Wine's .spec
  files (`gen/gen_stub_args.py` -> `src/stub_args.inc`). What every stub returns (both arches):
  the function's failure by return type (`gen/gen_stub_returns.py` -> `src/stub_returns.inc`). The rows are
  the exports the built runtimes do not resolve (`titania --resolve`), so regenerating needs `build/` and
  `build32/`; `make audit-guardrails` runs the generator's `--check` and fails on a stale table.
- msvcrt's x86 exception helpers (`src/msvcrt_eh32.cpp`) for programs linked against the system
  msvcrt.dll: `_except_handler3/4`, `_local_unwind2/4`, `__CxxFrameHandler3`, `_CxxThrowException`,
  rethrow, `type_info`. After a catch block the function's saved ESP is put back, as MSVC's
  `CallCatchBlock` does (catch funclets overwrite it). `tests/msvceh32.cpp` is built by clang for
  `i686-pc-windows-msvc` without a CRT, so it exercises exactly these helpers.
- Vulkan (`gen/gen_vulkan32.py`, `src/vulkan32.h`): MSVC aligns 64-bit members to 8 bytes and the
  Linux i386 ABI to 4, so 172 structures differ. The generator lays out every structure of the
  vendored headers for both ABIs and emits member programs (copy, inline struct, struct array with
  its count member, array of struct pointers, pNext, gap); an interpreter converts parameters in and
  outputs back per call, using an arena. Neighbouring members with the same shift are one copy, and
  the generator proves that a program writes every host byte exactly once: nothing is cleared beforehand.
  Both compilers prove its layouts: generated asserts on every structure's size and offsets, for the
  driver's side in `vulkan.o` and for the program's side (mingw) in `test_vk32_layout_1440`.
  The structures of nearly every call of a frame (`VK32_HOT`: descriptor writes and heaps, push data,
  barriers, rendering, submits, copies) have the same steps written out by the compiler. Counts are
  read once: that of an array inside a structure from the copy, and for one that comes by pointer the
  driver gets a copy whose answer goes back to the program. Thunks are stdcall (VKAPI_CALL on x86).
  Array lengths come from the naming convention (`stageCount`/`pStages`, or the count directly before the
  pointer); an array whose count the generator does not find stops the build.
  Unions whose arms differ between the ABIs are converted through the arm their discriminator
  selects (`TAGGED_UNIONS`: acceleration-structure geometry, descriptor buffer/heap data and mappings,
  device-generated commands, cluster acceleration structures); the generator fails the build on an
  unregistered or unmapped converting union. A command deferred as a host operation
  (`VK_OPERATION_DEFERRED_KHR`) keeps its converted parameters in a heap arena owned by the
  `VkDeferredOperationKHR` until the next command deferred on it or its destruction. A conversion
  that runs out of memory fails the call (`VK_ERROR_OUT_OF_HOST_MEMORY`, void commands are skipped).
- Direct3D 8/9: DXVK on the converted Vulkan bridge (d3d8/9/10/11); 2D DirectDraw is Titania's own, D3D3-7 through d7vk on it.
  Titania never uses wined3d (nor Wine's d3dcompiler_47, which imports it): `d3dcompiler_*` are
  Titania's own fallback builtins on vkd3d-shader (`src/d3dcompiler.cpp`).

## Upstream finding: DXVK submission-timeout race

While bringing up DXVK 3.2, Titania's fast thread start exposed a data race in DXVK:
`DxvkSubmissionQueue` starts `m_finishThread` in its member-initializer list, but
`m_submissionTimeout` is declared *after* the thread members, so its default
(5 s) is assigned later. The finish thread caches the timeout at the top of its loop, can
read 0, treats the first submission as a GPU hang, and releases command buffers that are
still executing. The driver then crashes reading freed memory. Wine's slower thread
creation usually hides it. Fixed upstream in DXVK master 736e80b ("Defer queue thread
initialization": the threads start at the end of the constructor), which `make deps` and the
PKGBUILD pin; Titania no longer carries a patch.

## DirectComposition (`src/dcomp.cpp`)

Devices (`IDCompositionDevice`, `IDCompositionDesktopDevice`/`Device2`, `Device3` as tear-offs of one
object), targets on windows of ours, visual trees (`IDCompositionVisual` through `Visual3`), rectangle
clips, surfaces and virtual surfaces (a D3D11 texture of ours on the rendering device, handed out by
`BeginDraw`) and composition swapchains. A target's tree is composed into a DXVK swapchain of dcomp's
own on the target window, so the window's usual path shows it (also embedded and nested in another
process's window: Chromium's GPU process). Items carry their 2D affine transform, clip bounds and
inherited opacity: plain BGRA ones (whole pixels, no scale, opaque or at the bottom) are copied, the
rest (and other formats) drawn as quads with premultiplied blending in a device context state of
dcomp's own (`SwapDeviceContextState`; shaders precompiled to DXBC, `src/dcomp_quad.inc`).
- Composition swapchains are dcomp's: DXVK has none (E_NOTIMPL, or a "dummy" one nobody shows), so
  dcomp puts its `CreateSwapChainForComposition` into that one entry of the loaded `dxgi.dll` factory
  class's vtable (only when the entry is dxgi.dll's own) when a running program loads dcomp.dll (Godot
  makes its swapchain before its DComp device), else at the first `DCompositionCreateDevice*`. With
  a D3D11 device it makes an `IDXGISwapChain4` whose buffer 0 is a texture of ours; `Present`/`Present1`
  copy it (the dirty rectangles) to a front texture and compose the targets showing the swapchain on
  the presenting thread, with its sync interval. With a D3D12 command queue (VKD3D-Proton) the buffers
  are resources of ours on the queue's device; a present copies the current one on the program's queue
  into a window swapchain of that queue on the showing target's window (translations only; transparent if the swapchain is
  premultiplied, an IGNORE one is opaque in the whole window; remade when the format changes): Godot 4.4/4.5's D3D12 driver has no other path. One D3D12 swapchain
  per target and nothing else in that target: a second one, or D3D11 content beside it, makes a second
  swapchain on the same window (each presents into its own subsurface, the latest on top). A visual takes only these swapchains as content (a
  window's swapchain is refused).
- What a tree leaves transparent shows what is below its window, as on Windows (documented at `CreateTargetForHwnd`: the
  tree lies on the window's own pixels, those on the parent's): the target's swapchain then has alpha. DXGI cannot ask for
  that (Win32 surfaces offer opaque only, also here), so `tt_vk_blend_next` marks the surface DXVK or VKD3D-Proton makes
  inside `CreateSwapChainForHwnd`: a local swapchain becomes `PRE_MULTIPLIED`, one in another process's window gets dmabufs
  of the format with alpha. While something opaque covers the whole window the swapchain is an opaque one, as before (no
  blending, direct scan-out): changed to alpha at once, back after 30 such frames or at a resize. Meanwhile a child
  window keeps its `wl_surface` and so its picture: `tt_vk_keep_child` hands it from the old Vulkan surface to the new one
  (also when the animator makes its own swapchain). The alpha mode UNSPECIFIED means IGNORE. (Bug: the round
  corners of a launcher's web view were black. `tests/test_dcomp_alpha_1440.cpp`)
- One compose + present per target at a time: a second thread composing, presenting
  or resizing the same target waits for the first present (0.5 s at most, then the presenting thread
  composes for it); `DXGI_PRESENT_DO_NOT_WAIT` gets `DXGI_ERROR_WAS_STILL_DRAWING` instead. Composing
  uses the content device's immediate context: Commit on the rendering thread or with multithread
  protection on.
- `Commit` composes the targets whose tree changed since they were composed or whose window was
  resized (an emptied tree is cleared once); the target's present
  runs outside dcomp's lock; a surface between `BeginDraw` and `EndDraw` holds its target's compose
  back to the next `Commit`. Frame statistics follow the focus window's output.
- `Commit` takes a snapshot of the trees (`Scene`: flat, parents first, references to the contents): presents
  compose from it, so changes the program has not committed stay invisible. Surface pixels are not in it.
- Transform objects (`src/dcomp_xform.inc`): one `Xform` (kind, properties, 4x4 matrix) behind every interface;
  groups take their members at creation (no loops; shared members are computed once per Commit; nesting ends at
  256). NaN and infinite values are E_INVALIDARG everywhere.
- Clips: an upright rectangle is the quad's scissor (or the copy's box). Round corners and clips of rotated or skewed
  visuals (`Cut`: the inverse transform, the rectangle, the radii) are cut in a second pixel shader with smooth
  edges (`gen/gen_dcomp_shaders.py` -> `src/dcomp_general.inc`), up to 4 nested per visual, further ones as their
  bounds. Radii that do not fit shrink together.
- Effects: a group's opacity and 3D transform, a 3D transform set as an effect by itself, `IDCompositionVisual3`'s
  `SetOpacity`/`SetTransform`. Applied: the 2D transform, the effect's, Visual3's, then the offset. A visual is flat and
  its parent sees it flat (`DCOMPOSITION_DEPTH_MODE_TREE`), so every 4x4 matrix comes down to a 3x3 homography and
  a projected quad, also for the clips; other depth modes are taken and composed in the tree's order (traced).
- Opacity below 1 fades a visual's subtree as one picture (`Layer`: a texture of the target's size, up to 8 within
  each other, further ones fade their parts); a subtree with one content needs no layer. `MULTIPLY` mode: each part.
- Animations (`src/dcomp_anim.h`): a property that is given an `IDCompositionAnimation` keeps a copy of its curve
  (as documented). It begins with the frame of the Commit that first shows it (or at `SetAbsoluteBeginTime`); before
  its first segment the property stays what it was. A compose evaluates the scene for the next frame of
  `GetFrameStatistics`' clock and notes when a value changes next (constant segments need no compose).
- Locks (`Ctx` in `src/dcomp.cpp`): a device's immediate context (entered while its multithread protection is on)
  before dcomp's lock, on every path that needs both: Commit, Present, the animator, surfaces, Scroll. A thread never
  waits for another one's present with a context entered, except for 2 ms when it lets a waiting thread go first. What
  the program can still knot up (two devices' contexts in opposite orders, the protection switched while its threads
  are in here) is written there.
- The animator (`src/dcomp_animator.inc`, reasoning there): a thread that composes the moving targets once per vblank,
  skipping frames the program's own presents composed. It exists only while something moves, and sleeps while all of
  them wait (a time to come, a hidden or minimized window: `show_window` and `send_size_move` wake it). It needs
  `ID3D11Multithread` protection, which the first animated Commit or Present turns on and leaves on; it enters the
  context, then only tries dcomp's lock, and presents before it leaves the context (having waited for a finished frame
  before it entered: from its first animation on, a target's swapchain is a new one with a frame-latency waitable object
  and a third buffer; others stay as they were, with the device's maximum frame latency). Devices made
  `D3D11_CREATE_DEVICE_SINGLETHREADED`, programs that turn the protection off (until they turn it on again) and D3D12
  swapchains have no animator: the value of the moment at each Commit and Present. An occlusion or
  statistics query the program has open counts its quads.
- A target the program releases leaves its window, root and contents at once; threads that hold it free the memory.
- Test hook: `TitaniaDcompTest` (with `TITANIA_TEST_HOOKS=1`) keeps a copy of each composed frame and reads its pixels.
- `TITANIA_DCOMP=0`: `DCompositionCreateDevice*` return E_NOTIMPL (Chromium then presents to its window).
- Surface factories make surfaces of another D3D11 device for the same composition device. A target composes the
  contents of one D3D11 device (its first content's): those of a second one in the same tree are left out (traced).
- Not composed: filter effects, HDR metadata, YUV swapchains, `SetTransformParent`, surfaces from handles (taken, show nothing); filter effect objects can be made and set but are not drawn; `CreateSurfaceFromHwnd` is E_NOTIMPL; `IDCompositionDevice4`+ is not offered.
- WebView2 (runtime 158): with its GPU compositor and with the software one (`--disable-gpu`, Edge's
  `ForceSWDCompWhenDCompFallbackRequired` path: a WARP device, a composition swapchain, `Present1`)
  the page is on screen, every pixel of the host's client area (`tests/webview2.c show`).
