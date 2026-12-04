# Titania: rules for AI coding sessions

Titania is a Wayland-native Windows compatibility runtime for x86-64 Linux (no X11, no XWayland,
no wineserver). Before changing a subsystem, read the sections you need of its `docs/arch/` file (map
below; `grep -n '^#' docs/arch/<file>.md` lists them). `docs/LANGUAGE.md`, `docs/arch/README.md`: background,
only for tasks on the language rules or overall architecture (day-to-day rules are below). Testing detail:
`docs/arch/testing.md`. `README.md` is for users.

## Source map (src/; `*_internal.h` = shared declarations of a split file group)
- process.md: ntdll_thread, ntdll_vm, ntdll_sysinfo, ntdll_obj, kernel32_ext, kernel32_more, seh*, codepage, nls, fiber, spawn;
  kernel32 (last error, time, NLS, strings, console), kernel32_vm (virtual memory, address space layout),
  kernel32_heap (heaps, Local/Global), kernel32_sysinfo (system information, versions, processor topology);
  process (TEB/PEB, thread list, CreateThread, entry point), process_env (path mapping, prefix, environment,
  command line), skeleton (a fresh Windows' folders/files/keys, gen/skeleton.txt, --check-prefix), process_suspend (SuspendThread, signal handler, no-suspend regions, thread contexts),
  process_thread (priorities, affinity, ExitProcess/TerminateThread)
- loader.md: ntdll_ldr, actctx, ordinals, optional_dlls, unixlib; loader (loading, imports, TLS, DllMain, steam
  redirect), loader_api (LoadLibrary, GetProcAddress, resources, Ldr*), loader_builtin (builtin registry, API
  sets, stubs), loader_image (PE headers, mapping, image cache)
- sync.md: sync, shobj, kuser, iocp, uring, threadpool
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
- crt.md: msvcrt (errno, startup/exit, memory, smaller functions, math, export tables), msvcrt_file (stdio,
  descriptors), msvcrt_str (narrow/wide strings, ctype), msvcrt_time (time, zones, strftime), msvcrt_*, crt_*,
  cxx_*, vcruntime, redist*, mscoree
- registry.md: registry, shreg, msi*, cab*, lzx | setupapi.md: setupapi_inf, advpack, regsvr32
- net.md: ws2_32 (core: helpers, startup, reactor, overlapped ops, socket lookup), ws2_32_sock (BSD API,
  sockopts, select/poll, WSASend/Recv), ws2_32_ext (AcceptEx & co, WSAIoctl, WSAEventSelect, catalog),
  ws2_32_dns (name resolution, WSAAsyncGetXByY, GetAddrInfoExW, address strings), ws2_32_ws1 (Winsock 1.1,
  wsock32, catalogue admin); iphlpapi, dnsapi, http*, winhttp, wininet, schannel, qwave, rasapi32
- com-audio.md: include/com.h, com_runtime, marshal, orpc*, audio*, winmm_*, midi_synth;
  dsound (core: device, formats, buffers), dsound_ds (3D, IDirectSound8, enumeration), dsound_capture
  (capture, duplex, COM classes, private props, exports), dsound_fx (effects, DMOs); xaudio2 (formats,
  resampler, voices, engine), xaudio2_voice (voice interfaces, IXAudio2), xaudio2_fx (XAPOs, xapofx,
  X3DAudio, exports), xaudio2_hrtf (hrtfapo), xaudio2_codec; mf*, dshow*, wmvcore
- gamepads.md: xinput, xusb, wgi, gameinput, winmm_joy, dinput*, joystick, hid
- identity.md: fingerprint
- Security (no arch file; comment at top of security.cpp): security (SIDs, tokens, privileges),
  security_sd (SDDL, account lookup, descriptors/ACLs), security_objects (files, kernel objects, registry
  keys), security_aclapi (descriptor parts, SDDL out, trustees), security_access (access checks, impersonation,
  LSA, ntdll token calls, ETW, exports). Comment-only too: hbroker, crypt*, wic*, steam, proton;
  crypt_cmsg (CryptMsg core: DER, keys, ciphers, message parts, BER decoder), crypt_cmsg_encode
  (encoding, OpenToEncode/Update/OpenToDecode), crypt_cmsg_param (GetParam, Control, signers, CTLs, exports).
- Files (no arch file; comments at the top of file.cpp, file_lock.cpp): file (standard handles, CreateFile,
  Read/WriteFile, NtRead/WriteFile, pointers and sizes, information by handle, pipes), file_lock (byte-range
  locks, the session hint page), file_path (path APIs, directories, drives, FindFirstFile, A forms), file_map
  (file mappings, SEC_IMAGE sections)
- Generated, never read (grep only): `src/stub_args.inc`, `src/stub_args_byname.inc` (gen/gen_stub_args.py), `src/icu_exports.inc`,
  `src/authroot_*.h`, `src/{d2d1_shaders,uia_ids,wic_guids}.h`, `src/{ordinals,messages,kernelbase_only}.inc`,
  `build*/codepage_tables.inc`, `build*/skeleton.inc`, `build*/vk_thunks.inc`, `build*/gl_thunks.inc`;
  also `third_party/`, `deps/`. `.ignore` excludes these from searches; use `rg --no-ignore` when you
  really need them.

## Reading and searching (token budget)
- Never read a whole file in `src/` or `tests/`: `grep -n` (or Grep), then ~150 lines around the hit with
  offset/limit; widen only if needed. Same for `tests/run_tests.sh`, `Makefile`, `README.md`,
  `docs/arch/status.md`, `docs/IMPORT_GAPS.md`: grep a neighbouring entry (a similar `run "` line, `^TESTS`)
  and edit there.
- Scope every search to a directory or glob; if it may match many lines, count first (`grep -c`/`-l`), then
  narrow. Pipe shell searches through `| head -50`.
- Builds: `make check-affected` is quiet by default; parse compiler output with `LC_ALL=C`, for direct builds
  `2>&1 | LC_ALL=C grep -E 'error|warning:' | head -50`.
- Subagents: name the exact files and sections they need; paste the relevant rules into the prompt.

## Git
- Never put a `Claude-Session` line or a session URL in commit messages.
- Do not commit or push without the maintainer's go-ahead, unless the task explicitly asks for it.

## Language: C++20 subset (`docs/LANGUAGE.md`)
- `-fno-exceptions -fno-rtti`: SEH is the only unwinding across PE frames. Every export is `WINAPI`
  (`ms_abi`); lambdas are never exported. `TT_EXPORTS("dll", tag, TT_X(fn), ...)`; ordinal-only names are
  `"#N"`. A DLL may have several tables (one per file); `titania --check-exports` finds duplicates. Groups
  share tables (`builtin_group`/`builtin_only` in loader_builtin.cpp; `api-ms-win-crt-*` -> msvcrt).
- Startup: constructor functions only link nodes into lists; no TU reads another TU's globals.
- COM: abstract classes with `WINAPI` virtuals, single inheritance, no virtual destructor, tear-offs
  for extra interfaces (`include/com.h`, `tt::Com<>`, `TT_COM_CLASS`).
- Helpers in `include/titania.h`: `tt::ScopedLock`, `tt::Ref`, `tt::U8`/`tt::U16`.
- Function-local statics are thread-safe (`src/cxa_guard.cpp`): compute a cached value in its
  initialiser, never assign later. None dynamically initialised in an `ms_abi` hot path without other SysV
  calls (use `tt_cached_builtin`). Signal handlers and what they call: plain code (no allocation, locks, STL
  or dynamically initialised statics).
- Hot paths: futex primitives stay hand-written; no STL inside `EnterCriticalSection` or a Vulkan thunk.
  An `ms_abi` function that may call SysV code spills xmm6-15: route rare slow paths through small
  `noinline` trampolines (process.md).
- C library headers and symbols referenced from assembly are `extern "C"`.

## Threads
- Native threads (no TEB) never call TEB-touching functions (`SetLastError` etc.).
- Kernel objects have per-object locks. Signal from anywhere: `tt_event_set(o)`/`tt_event_reset(o)`;
  other waiter-visible changes: `tt_obj_lock`, change, `tt_obj_wake_locked`, `tt_obj_unlock` (shared
  objects: `tt_shobj_lock`). Never write `tt_evs(o)->signaled` etc. without the lock.

## Verification
- Iterating: `make check-affected` (64-bit) only. Before delivering: the test rules below,
  `make check32-affected`, the whole-diff review. Full `make check` is the coordinator's. Never trust an
  old binary after a failed build. Open a failing test's full log only when its tail is not enough.
- Every API function you add or change: tests for success and failure (return value and
  `GetLastError()`/NTSTATUS/HRESULT), its misuse cases, in `tests/<subsystem>.c`. Every bug gets a
  regression test that fails without the fix. Details: docs/arch/testing.md.
- New test program: its name in the Makefile's `TESTS` (`grep -n '^TESTS' Makefile`) and a `run "..."` line
  next to a related test in `tests/run_tests.sh` (`grep -n 'run "<neighbour>'`); check the selection with
  `AFFECTED_EXPLAIN=1 python3 -I tests/affected.py --files tests/<new>.c`.
- Review your whole diff before delivering; report what the review covered and what is unverified.
- Real implementations, not fakes. Direct3D via DXVK, VKD3D(-Proton) or Titania's code, never wined3d.
- A commit that finishes a roadmap item updates `docs/arch/status.md`, `README.md` and, for imports,
  `docs/IMPORT_GAPS.md`. Say when something needs hardware you don't have.

## Runtime rules
- Unimplemented imports fail by return type (`src/stub_returns.inc`, `gen/gen_stub_returns.py`;
  rerun after adding a builtin DLL); factories whose out pointer callers read anyway get an honest
  stub that clears it in `src/hresult_stubs.cpp`. Memory the app frees with LocalFree comes from `tt_local_alloc`.
- Wayland and PipeWire only: no X11, XWayland, GLX, PulseAudio or ALSA paths. Standard Wayland
  protocols first; KDE ones only optional (today `kde_output_order_v1`).

## Known gotchas
- COM interfaces Titania *calls* on app/native objects must not be in an anonymous namespace (GCC
  devirtualises to `__cxa_pure_virtual`).
- Predefined `HKEY`s arrive sign-extended from 64-bit code (`0xFFFFFFFF80000002`).
- Wide ctype (`isw*`) is Unicode independent of the locale; `tow*` in the "C" locale is ASCII-only.
