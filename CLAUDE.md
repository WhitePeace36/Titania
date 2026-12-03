# Titania: rules for AI coding sessions

Titania is a Wayland-native Windows compatibility runtime for x86-64 Linux (no X11, no XWayland,
no wineserver). Read `docs/LANGUAGE.md` and `docs/arch/README.md` first; before changing a subsystem,
its `docs/arch/` file (map below). Testing detail: `docs/arch/testing.md`. `README.md` is for users.

## Source map (src/; `*_internal.h` = shared declarations of a split file group)
- process.md: process, ntdll_thread, ntdll_vm, ntdll_sysinfo, ntdll_obj, kernel32*, seh*, codepage, nls, fiber, spawn
- loader.md: loader, ntdll_ldr, actctx, ordinals, optional_dlls, unixlib | sync.md: sync, shobj, kuser, iocp, uring, threadpool
- window.md: messages, nonclient, menu, msgbox, dialog, display, clipboard, oleclip, imm, oledrag, xwindow, xembed, comctl32 controls;
  user32 (queues, window table, classes, monitors, geometry helpers, hooks, exports), user32_xlate (A/W
  translation, window procedures, SendMessage to other threads), user32_window (WinEvents, CreateWindow, update
  regions, Destroy/ShowWindow, tree, Find/EnumWindows), user32_geom (text, geometry APIs), user32_xproc (other
  processes' windows, the watcher), user32_msg (Send/Post/Peek/GetMessage, timers, MsgWait, Dispatch),
  user32_events (DefWindowProc, move/size, backend events, hot keys), user32_input (key state, layouts, cursor,
  LoadImage), user32_rawinput (raw input, thread exit, TrackMouseEvent, SendInput), user32_display (monitors,
  display modes, QueryDisplayConfig, DPI, metrics), user32_misc (atoms, window stations, props, hit-testing,
  xembed children, char functions, DeferWindowPos), user32_ext (resources, smaller pieces),
  user32_more (import gaps)
- wayland.md: wlhints, vblank, portal (Makefile: protocol list);
  wayland (state, outputs, vblank, pacing, seat, registry, event thread), wayland_surface (background buffer,
  shortcuts inhibit, icons, owned windows, attention, xdg shell), wayland_popup (menus, tooltips, content type),
  wayland_foreign (other processes' dmabufs and child windows), wayland_input (pointer, warp, keyboard,
  text-input), wayland_clipboard (wl_data_device: clipboard, drag and drop)
- graphics.md: vulkan*, opengl, d3d10, ddraw, d2d1*, metafile, dwrite*, pace, seh32; gdi (handles, stock
  objects, pens/brushes/palettes, bitmaps, DIBs, GetObject/DeleteObject), gdi_dc (DCs, attributes,
  coordinates, caps, span painter, SelectObject), gdi_region (rasteriser, regions, clipping, window
  surfaces/DCs), gdi_blit (fills, blits, GradientFill), gdi_misc (palette odds, bounds, metafiles,
  printing, system colours, exports), gdi_draw (lines, shapes, paths), gdi_text (fonts, text);
  winspool, comdlg_print (printing)
- crt.md: msvcrt*, crt_*, cxx_*, vcruntime, redist*, mscoree
- registry.md: registry, shreg, msi*, cab*, lzx | setupapi.md: setupapi_inf, advpack, regsvr32
- net.md: ws2_32 (core: helpers, startup, reactor, overlapped ops, socket lookup), ws2_32_sock (BSD API,
  sockopts, select/poll, WSASend/Recv), ws2_32_ext (AcceptEx & co, WSAIoctl, WSAEventSelect, catalog),
  ws2_32_dns (name resolution, WSAAsyncGetXByY, GetAddrInfoExW, address strings), ws2_32_ws1 (Winsock 1.1,
  wsock32, catalogue admin); iphlpapi, dnsapi, http*, winhttp, wininet, schannel, qwave
- com-audio.md: include/com.h, com_runtime, marshal, orpc*, audio*, winmm_*, midi_synth;
  dsound (core: device, formats, buffers), dsound_ds (3D, IDirectSound8, enumeration), dsound_capture
  (capture, duplex, COM classes, private props, exports), dsound_fx (effects, DMOs); xaudio2 (formats,
  resampler, voices, engine), xaudio2_voice (voice interfaces, IXAudio2), xaudio2_fx (XAPOs, xapofx,
  X3DAudio, exports), xaudio2_codec; mf*, dshow*, wmvcore
- gamepads.md: xinput, xusb, wgi, gameinput, winmm_joy, dinput*, joystick, hid
- identity.md: fingerprint
- Security (no arch file; comment at top of security.cpp): security (SIDs, tokens, privileges),
  security_sd (SDDL, account lookup, descriptors/ACLs), security_objects (files, kernel objects, registry
  keys), security_aclapi (descriptor parts, SDDL out, trustees), security_access (access checks, impersonation,
  LSA, ntdll token calls, ETW, exports). Comment-only too: hbroker, crypt*, wic*, steam, proton;
  crypt_cmsg (CryptMsg core: DER, keys, ciphers, message parts, BER decoder), crypt_cmsg_encode
  (encoding, OpenToEncode/Update/OpenToDecode), crypt_cmsg_param (GetParam, Control, signers, CTLs, exports).
- Generated, never read (grep only): `src/stub_args.inc`, `src/stub_args_byname.inc` (gen/gen_stub_args.py), `src/icu_exports.inc`,
  `src/authroot_*.h`, `build*/codepage_tables.inc`, `build*/vk_thunks.inc`, `build*/gl_thunks.inc`;
  also `third_party/`, `deps/`.

## Git
- Never put a `Claude-Session` line or a session URL in commit messages.
- Do not commit or push without the maintainer's go-ahead, unless the task explicitly asks for it.

## Language: C++20 subset (`docs/LANGUAGE.md`)
- Every export is `WINAPI` (`ms_abi`). `TT_EXPORTS("dll", tag, TT_X(fn), ...)`; ordinal-only names are
  `"#N"`. A DLL may have several tables (one per file); `titania --check-exports` finds duplicates. Groups
  share tables (`builtin_group`/`builtin_only` in loader.cpp; `api-ms-win-crt-*` -> msvcrt).
- COM: abstract classes with `WINAPI` virtuals, single inheritance, no virtual destructor, tear-offs
  for extra interfaces (`include/com.h`, `tt::Com<>`, `TT_COM_CLASS`).
- Helpers in `include/titania.h`: `tt::ScopedLock`, `tt::Ref`, `tt::U8`/`tt::U16`.
- Function-local statics are thread-safe (`src/cxa_guard.cpp`): compute a cached value in its
  initialiser, never assign later. No dynamically initialised static in signal handlers or what they call,
  nor in an `ms_abi` hot path without other SysV calls (use `tt_cached_builtin`).
- An `ms_abi` function that may call SysV code spills xmm6-15: route rare slow paths through small
  `noinline` trampolines (process.md).

## Threads
- Native threads (no TEB) never call TEB-touching functions (`SetLastError` etc.).
- Kernel objects have per-object locks. Signal from anywhere: `tt_event_set(o)`/`tt_event_reset(o)`;
  other waiter-visible changes: `tt_obj_lock`, change, `tt_obj_wake_locked`, `tt_obj_unlock` (shared
  objects: `tt_shobj_lock`). Never write `tt_evs(o)->signaled` etc. without the lock.

## Verification
- `make check-affected` (and `check32-affected`) rebuilds and runs the tests a change reaches; full
  `make check` is the coordinator's. Never trust an old binary after a failed build. Parse compiler
  output with `LC_ALL=C`. Open a failing test's full log only when its tail is not enough.
- Every API function you add or change: tests for success and failure (return value and
  `GetLastError()`/NTSTATUS/HRESULT), its misuse cases, in `tests/<subsystem>.c`. Every bug gets a
  regression test that fails without the fix. Details: docs/arch/testing.md.
- Review your whole diff before delivering; report what the review covered and what is unverified.
- Real implementations, not fakes. Direct3D via DXVK, VKD3D(-Proton) or Titania's code, never wined3d.
- A commit that finishes a roadmap item updates `docs/arch/status.md`, `README.md` and, for imports,
  `docs/IMPORT_GAPS.md`. Say when something needs hardware you don't have.

## Runtime rules
- Unimplemented imports return 0; COM/HRESULT factories get an honest E_NOTIMPL stub in
  `src/hresult_stubs.cpp`. Memory the app frees with LocalFree comes from `tt_local_alloc`.
- Wayland and PipeWire only: no X11, XWayland, GLX, PulseAudio or ALSA paths. Standard Wayland
  protocols first; KDE ones only optional (today `kde_output_order_v1`).

## Known gotchas
- COM interfaces Titania *calls* on app/native objects must not be in an anonymous namespace (GCC
  devirtualises to `__cxa_pure_virtual`).
- Predefined `HKEY`s arrive sign-extended from 64-bit code (`0xFFFFFFFF80000002`).
- Wide ctype (`isw*`) is Unicode independent of the locale; `tow*` in the "C" locale is ASCII-only.
