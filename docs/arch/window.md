# Window manager on Wayland (`src/user32.cpp`, `src/wayland.cpp`)

## Wayland windows: threading, mapping, decorations, fullscreen, display modes, DPI

- **Threading.** One Wayland connection with a dedicated event thread. Listeners translate
  events into Win32 messages posted to the owning thread's queue, so WndProcs only run on
  their own thread. Requests are sent from any thread (libwayland is thread-safe for that).
- **Mapping.** Every top-level `HWND` becomes an `xdg_toplevel` when first shown (hidden
  helper windows never create surfaces). Its own `wl_surface` carries a 1×1 black buffer
  stretched by `wp_viewport`: a transparent one while an unredirected `WS_EX_LAYERED` window has no content, and
  for `WS_EX_NOREDIRECTIONBITMAP` windows (`background_fill` follows style and constant alpha changes at once, letterbox
  bars stay black). GDI output of a window without a bitmap (that style, or created layered and not set up) is not
  shown, only the area of its layered children that have one (`tt_window_hidden_layer`, as recorded on Windows). The client area used by Vulkan is a **desynchronized
  `wl_subsurface`**, so DXVK/VKD3D-Proton swapchains present straight through Mesa's WSI:
  no blit, no copy, no extra compositor pass. A further `VkSurfaceKHR` on the window while one
  holds that subsurface (a second D3D swapchain or device) gets a sibling subsurface of its own
  (Mesa keeps per-surface protocol objects); the one that presents last is raised on top (bug 282).
- **Decorations.** `WS_CAPTION` windows request server-side decorations (xdg-decoration);
  borderless and popup windows request none. A new mode is asked for only when the last one is answered
  (`deco_send`; the last wish wins), and never because a window is minimized: KWin 6.8.4 ends when a mode is
  taken back and asked for again before it answered. Non-client metrics stay consistent with
  `AdjustWindowRect`, so apps that size windows from their client area get exactly that
  client size.
- **Fullscreen** follows Windows' own heuristic. A borderless window that covers a monitor
  becomes `xdg_toplevel.set_fullscreen(output)`. DXGI/DXVK exclusive fullscreen ends up
  here too. Configures in the other state that predate such a request are ignored until one
  confirms it or the compositor has answered it (a `wl_display.sync` after the request, or
  500 ms): a compositor that refuses it does not freeze later resizes.
- **Display-mode emulation.** `ChangeDisplaySettings` never touches the real output (Wayland
  clients can't, and it is what makes Alt-Tab and multi-monitor painful on X11). The app
  sees its requested mode everywhere (`EnumDisplaySettings`, `GetMonitorInfo`,
  `SM_CXSCREEN`, swapchain extent). The compositor scales the Vulkan subsurface to the
  output with `wp_viewport` on the GPU, aspect-preserving with letterboxing by default
  (`TITANIA_SCALING=stretch|integer`). Pointer coordinates map back through the letterbox.
  This is Proton's "fshack" built from a standard protocol.
- **DPI.** DPI-unaware apps get logical sizes and the compositor scales them. DPI-aware apps
  (`SetProcessDpiAware*`) get physical sizes; the same viewport mechanism downsamples a
  physical-resolution swapchain to the logical surface, so they render sharp. Only the API
  decides this: an awareness declared only in the manifest is reported (awareness contexts) but
  the process keeps logical units and 96 DPI, until per-context DPI coordinate virtualisation
  exists.

## Input and monitors

- **Input.** xkbcommon keymaps (`src/kbdlayout.cpp`): each group of the compositor's keymap
  is a Windows layout (HKL/KLID from the xkb layout code, `de` -> `04070407`/`"00000407"`),
  virtual keys follow the Windows layout (letters from the keysym, the OEM keys of KBDGR/KBDSG/
  KBDFR), and characters come from the keymap like a Windows layout table: AltGr is Ctrl+Alt
  (a left Ctrl press before the right Alt, `WM_KEYDOWN`, not `WM_SYSKEYDOWN`), dead keys send
  `WM_DEADCHAR` and compose with the next character. `ToUnicode(Ex)`, `ToAscii(Ex)`,
  `MapVirtualKey(Ex)`, `VkKeyScan(Ex)` and `LoadKeyboardLayout` use the same tables; without a
  compositor the keymap comes from `XKB_DEFAULT_*`. Scancodes are exact. Generic and left/right
  modifier states, `WM_SYSKEY*` for Alt, Caps/Num Lock from the compositor's locked modifiers,
  and key repeat from `wl_keyboard.repeat_info` via a timerfd are all handled. The pointer uses `axis_value120` (1:1 with `WHEEL_DELTA`);
  the wheel goes to the window under the pointer (`wheel_target`), and `DefWindowProc` hands it to the parent.
  **Raw input** (`WM_INPUT`) comes from `zwp_relative_pointer` unaccelerated deltas. Registrations
  are kept per usage (`GetRegisteredRawInputDevices`), each with its own target; `RIDEV_NOLEGACY`
  drops the legacy mouse/keyboard messages, `RIDEV_DEVNOTIFY` posts `WM_INPUT_DEVICE_CHANGE`
  arrivals and (controllers) later arrivals/removals, `RIDEV_PAGEONLY`/`RIDEV_EXCLUDE` select usages, and without the foreground only
  `RIDEV_(EX)INPUTSINK` registrations get input (`RIM_INPUTSINK`); the foreground is the compositor's
  keyboard focus. A `WM_INPUT` gets its ring entry only once it is queued; what comes when the
  input's 10000 places are taken is lost, moves too, and a key whose `WM_KEYUP` was lost stays down for the thread (recorded). `GetRawInputBuffer` takes the
  thread's `WM_INPUT` messages out of its queue as 64-bit blocks (also for 32-bit processes, which
  are WOW64 ones); `HRAWINPUT`s carry a sequence number, so a taken or overwritten one is invalid.
  **Mouse-look:** Wayland clients can't warp the pointer, so when an app hides the cursor
  and clips or warps it, Titania takes a `zwp_locked_pointer` and runs a virtual cursor
  driven by relative motion. `GetCursorPos`/`SetCursorPos` stay consistent.
  `ClipCursor` with a visible cursor uses `zwp_confined_pointer`. Mouse-move coalescing
  matches Windows.
- **Message queue** (`struct tt_msgq`, `user32_internal.h`). A program can have 10000 posted messages waiting per thread
  (`QPOST_MAX`, recorded on Windows 11: then 0 with `ERROR_NOT_ENOUGH_QUOTA`); input has 10000 places of its own (`QINPUT_MAX`,
  recorded: `SendInput` counts an event past them all the same, with last error 1816), so neither pushes the other out. While 10000 posted
  messages wait, `WM_HOTKEY` and `TranslateMessage`'s `WM_CHAR` are lost and no `WM_TIMER` comes, however it is asked for (recorded). A
  message number above 1FFFF is refused with error 87 (`MSG_LAST`, recorded; `CallWindowProc` passes it on). `n_of` counts the entries per `QS_*` bit: no call walks the ring to learn that nothing of a
  class is there. The ring starts with 64 entries (`QMIN`) and doubles under the queue's lock, up to `QMAX`: a thread that keeps up
  with its messages has 4 to 5 KB of it. Titania's own messages are known by their entry's `QS_INTERNAL_`, never by the number: 7F01 and 7F02
  belong to programs. A `SetTimer`'s next tick is a period after the last one was due (recorded: the due times stay on a grid).
- **Monitors.** `wl_output` + `xdg_output` (logical position/size). The primary monitor is
  normalized to virtual-desktop origin (0,0), as Windows guarantees.

## Non-client area, mouse messages, painting, finished frames

- **Glass** (`tt_window_glass_info`, `src/user32_ext.cpp`; recorded on Windows 11 26100, run 30 sweep467, `tests/test_dwm_glass_1440.c`):
  the alpha of a window's GDI pixels means nothing, except after `DwmEnableBlurBehindWindow(TRUE)` (any region, any frame,
  even together with `DwmExtendFrameIntoClientArea`: always shows what is behind, premultiplied without the blur) and after
  `DwmExtendFrameIntoClientArea` with non-zero margins (any negative margin covers the whole client area; positive/one-sided
  margins apply only inside those edges while the interior stays opaque). Without a frame (`WS_POPUP`, `WS_BORDER`,
  `WS_DLGFRAME`, `WS_EX_CLIENTEDGE`, or `DWMNCRP_DISABLED`), glass shows what is behind; with `WS_THICKFRAME`, `WS_CAPTION`,
  or `DWMNCRP_ENABLED` (including frames stripped/cut by `WM_NCCALCSIZE`, normal or maximized), pixels blend premultiplied
  over the frame colour (white by default, black in dark mode, `DWMWA_CAPTION_COLOR`, or backdrop 2/3/4 `F3F3F3`/`D3D3D3`/`E8E8E8`,
  which also apply to frameless popups) and the surface stays opaque. Non-client areas (`WS_VSCROLL`) and layered children stay
  opaque. Layered top-level windows with `LWA_ALPHA` apply glass and scale by constant alpha; `LWA_COLORKEY` ignores pixel alpha
  and reveals the frame colour (with framed `ExtendFrame`) or what is behind at key pixels. Swapchains are opaque in every window
  (only DirectComposition trees have alpha).
- **Non-client area** (`src/nonclient.cpp`, `src/scrollbar.cpp`, `src/menu.cpp`). The compositor
  draws a toplevel's caption and borders; its Wayland surface shows the rest of the window, so the
  menu bar, the client edge and the scroll bars are drawn by Titania into the surface around the
  client area (GDI surfaces, pointer coordinates and the Vulkan subsurface's offset follow; a window
  without them is unchanged). Child windows get their whole frame from user32. WM_NCCALCSIZE is
  honoured; mouse input goes to the deepest child under the pointer and is hit-tested
  (WM_NCHITTEST) by the receiving thread, which turns non-client hits into WM_NC* messages.
  Scroll bars and menus track in modal loops as on Windows. Popup menus (class `#32768`) and
  tooltips (`tooltips_class32`) owned by a shown window are `xdg_popup`s of the owner's surface:
  placed at the position user32 computed (anchor = the window's corner, relative to the parent
  surface), slid or flipped by the compositor to stay on screen (the window rectangle follows its
  `configure`, stale configures after a reposition are ignored), menus grab the pointer and keyboard
  (nested menus are children of the topmost grabbing popup; `popup_done` becomes WM_CANCELMODE),
  tooltips get an empty input region. The keyboard focus that moves to our own grabbing popup does
  not deactivate the owner. Without a Wayland surface (headless) or with `TITANIA_XDG_POPUP=0` they
  are drawn into the owner's surface instead, clipped to it, and user32 repaints what such an overlay
  uncovers.
- **Mouse messages** follow Windows' order after WM_NCHITTEST: double clicks (CS_DBLCLKS, every
  non-client area), WM_PARENTNOTIFY, WM_MOUSEACTIVATE (MA_* activate the toplevel and may eat the
  click), WM_SETCURSOR before every message (DefWindowProc asks the parent, then sets the class or
  sizing cursor; only cursor changes reach `wp_cursor_shape`/the cursor surface).
- **Painting** follows Windows' update regions: InvalidateRect/Rgn and RedrawWindow add to a window's
  region (children without WS_CLIPCHILDREN, or with RDW_ALLCHILDREN, get the part over them),
  ValidateRect/Rgn and BeginPaint take from it, and BeginPaint clips its DC to it: WM_ERASEBKGND (sent
  only when an erase was asked for) and the paint touch nothing else, a second BeginPaint in the same
  WM_PAINT gets an empty region. Window DCs are clipped like Windows' (ancestors' client areas,
  DCX_CLIPCHILDREN/DCX_CLIPSIBLINGS from the style). WM_PAINT goes to the parent before its children;
  RDW_UPDATENOW/ERASENOW and UpdateWindow paint synchronously.
- **Finished frames only.** DWM composes what windows have finished drawing; Titania gets the same by
  batching presentation: while a thread retrieves WM_PAINTs one after the other (until none of its
  windows needs painting or the queue is empty) and during RDW_UPDATENOW/UpdateWindow, window DCs
  released are not presented one by one; their damage collects per toplevel and is committed once at
  the end. A parent erased and drawn over its children is never on screen before they paint again
  (4Classic's launcher flickered all over at each progress step). The batch ends in EndPaint (or
  when DispatchMessage(WM_PAINT) returns) once no other window of the thread waits for its paint, so a
  program that loads after it painted shows its picture; a batch running longer than a frame presents anyway. Damage stays as small as
  the paint (BeginPaint's clip) and adds up over frames held back while the compositor holds every buffer.

## Moving and sizing

- **Moving and sizing** toplevels is the compositor's job (`xdg_toplevel.move/resize`, with the serial
  of the button press still held). WM_NCLBUTTONDOWN on HTCAPTION or a sizing border (a real hit test,
  or an application sending it from WM_LBUTTONDOWN to drag a borderless window) becomes WM_SYSCOMMAND
  SC_MOVE / SC_SIZE + WMSZ_*; DefWindowProc runs a modal loop around the compositor's drag:
  WM_ENTERSIZEMOVE, the capture (WM_CAPTURECHANGED), painting and other messages go on, mouse input is
  dropped, until the pointer comes back (`wl_pointer.enter` after the leave, a button event if the
  compositor refused, or for a resize the first configure without the resizing state: the pointer may
  end outside the window); then WM_CAPTURECHANGED, WM_EXITSIZEMOVE, VK_LBUTTON up and no WM_LBUTTONUP, as on
  Windows. Applications that drag by hand (SetCapture, SetWindowPos with a new position on every mouse
  move while the left button is down) cannot move anything on Wayland: their first such SetWindowPos
  starts the compositor's move instead, and when it ends the capture window gets the WM_LBUTTONUP it
  would have seen. The window position the application sees does not change (Wayland reports none), so
  GetWindowRect, ScreenToClient and mouse coordinates stay consistent with each other.

## Clipboard and OLE drag and drop

- **Clipboard** (`src/clipboard.cpp`, `wl_data_device` in `src/wayland.cpp`): the Windows clipboard is the
  Wayland selection. Our formats are offered as MIME types (UTF-8 text with LF, `image/png` and
  `image/bmp` for DIBs and bitmaps, `text/uri-list` and `x-special/gnome-copied-files` for CF_HDROP,
  `application/x-kde-cutselection` for "Preferred DropEffect" (cut or copy), `text/html` for "HTML Format"
  (without its offset header), `text/rtf` for "Rich Text Format", `application/x-titania-cf;...` for
  registered and other formats); a writer thread serves them from a snapshot taken at CloseClipboard,
  delayed formats are rendered with WM_RENDERFORMAT on the owner's thread, and with WM_RENDERALLFORMATS when
  the owner window is destroyed. Others' selections read on demand and convert back (CRLF, DIBs from
  PNG/BMP, DROPFILES with Windows paths, the HTML header). A marker type tells our own selection apart; the
  owner gets WM_DESTROYCLIPBOARD when the cancel of our source arrives (the only loss signal: a foreign
  selection while our source lives is the stale one the compositor sends with the focus), or someone else's
  selection while we own none. Setting the selection needs the compositor's keyboard focus (its serial): set
  without it, it is queued until a window of the process gets the focus. Meanwhile the process sees its own
  data at once; if our earlier source is still the selection, every other client (another Titania process
  too) gets the new data through it, in the MIME types it offered (a source is never destroyed while it may
  be the selection: clipboard managers such as Weston's or Klipper's would put up a copy as someone else's);
  otherwise others see the selection as it was. Last writer wins, as on Windows: a cancel of that earlier
  source while the set is queued means someone copied later, so the queued set is dropped; without one, the
  selection the compositor sends with the focus decides: a foreign one that differs from what we saw when
  queuing (MIME types, or text hash when the MIME types match) is newer and becomes ours, otherwise ours is set
  (non-text or identical-text copies meanwhile with the same types are not told apart). Each source's marker carries its generation: Weston and Mutter ignore a set whose serial
  is not newer than the selection's (two sets with no input between) without cancelling the old source, so the
  selection event naming a generation says which source is the selection; older ones then go, a refused one
  goes when superseded (until then the confirmed one serves its data), and the cancel of the confirmed one
  while the newer set was refused is the loss. An EmptyClipboard is never queued: a NULL selection at the focus would wipe another
  program's; it drops our sources, and another program's selection comes back at the focus.
  Reads have a total deadline (5 s) and a size cap (512 MiB, 128 MiB in 32-bit processes): GetClipboardData fails
  rather than hang. Titania processes also share the clipboard through a session file in /dev/shm (a snapshot at
  CloseClipboard), the only clipboard of processes without a Wayland window (CEF/CoherentUI hosts, headless workers):
  the text of someone else's selection is mirrored there by a worker thread of the process that got it (1 s read
  timeout, never over a newer copy; a selection without text withdraws the mirror), tagged so that a process that got
  the same or a newer selection itself keeps its own; an import never takes the Wayland selection. A selection event with the
  MIME types and text of the foreign selection a process has (compositors send it again at every keyboard focus) is no
  change: a copy made since in a window-less process stays, here and in /dev/shm (the bridge compares the text). Without a seat the
  clipboard stays inside the process (and /dev/shm). Tests with a native client: `tests/wlpeer.c`, `tests/clipnative.sh` (Weston's
  `--fake-seat`).
- **OLE drag and drop** (`src/oledrag.cpp`): Wayland drags over a window with a registered
  IDropTarget reach it on its thread (DragEnter/Over/Leave/Drop) with an IDataObject that reads the
  offer through the clipboard's MIME mapping; its effect becomes the offer's accepted type and
  action. Windows without one but with WS_EX_ACCEPTFILES get WM_DROPFILES. DoDragDrop with a button
  held over our surface is a `wl_data_device.start_drag` served from the IDataObject (a button release
  that still reaches us means the compositor did not take the drag: cancelled); otherwise it tracks the
  mouse itself as Windows does (in-process targets only). The image of CLSID_DragDropHelper
  (IDragSourceHelper::InitializeFromBitmap/FromWindow) is the drag's icon surface (scaled to fit 1024x1024,
  committed after start_drag); IDropTargetHelper has nothing to draw (the compositor shows the icon over
  every window). DROPEFFECT_LINK has no Wayland action.

## IME, combo boxes, file dialogs, message boxes, atoms

- **IME** (`src/imm.cpp`, `text-input-unstable-v3`): imm32 input contexts per window; text input is
  enabled for the focus window's toplevel with the composition/candidate position (or caret) as the
  cursor rectangle. Preedit/commit/delete_surrounding become WM_IME_STARTCOMPOSITION/COMPOSITION/
  ENDCOMPOSITION (GCS_* data in the context) and Backspace/Delete; DefWindowProc turns results into
  WM_IME_CHAR and WM_CHAR. Windows without a context (or with the IME closed) get WM_CHAR directly.
- **Combo box lists** are xdg_popups with a grab while open (WM_CANCELMODE closes them), children
  of the combo without a Wayland surface or with `TITANIA_XDG_POPUP=0`.
- **File dialogs** (`src/portal.cpp`, `src/comdlg.cpp`) are the desktop's own, through
  xdg-desktop-portal's FileChooser over D-Bus (libdbus opened at run time). The calling thread keeps
  dispatching its messages while the dialog is up and the owner window is disabled, as a modal
  dialog would. Without a portal the dialogs fail (CDERR_DIALOGFAILURE, E_FAIL).
- **Message boxes** (`src/msgbox.cpp`): `MessageBox(Ex/Timeout/Indirect)` is a modal dialog (#32770)
  built from a template like Windows' own (text static 0xFFFF, icon static 20, the MB_TYPEMASK buttons
  with their IDs, MB_DEFBUTTONn, MB_HELP, Ctrl+C copies the box as text, IDTIMEOUT), so it gets the
  dialog's xdg_dialog_v1 modality. Policy for runs nobody can answer, shared with SHMessageBoxCheck
  (`tt_msgbox_auto`): without a compositor or with `TITANIA_MSGBOX=auto` the box is logged and
  answered at once (IDOK/IDYES/IDIGNORE/IDCANCEL for retry-cancel/IDCONTINUE); `TITANIA_MSGBOX=dialog`
  shows it anyway. The test runner sets `auto`.
- **Atoms** (`src/atom.cpp`): local atom tables (`AddAtom`, `RtlCreateAtomTable`) belong to the
  process; the global atom table (`GlobalAddAtom`, `NtAddAtom`) and the user atom table
  (`RegisterWindowMessage`, `RegisterClipboardFormat`) belong to the session, as on Windows: both
  live in `/dev/shm/titania-<uid>-atoms`, so every process (32- and 64-bit) gets the same value
  for a name and DDE can pass atoms between processes (per pid namespace, as the HWND table, with
  its instance in the header: a dead namespace's lock word is cleared). The lock word holds its owner's
  pid with bit 30 set; whether that process lives is a byte lock it holds on the file for its lifetime
  (F_OFD_SETLK at 2^30 + pid), the only truth for such words; a word of an older build (no bit) counts
  by its pid (never a kernel thread's) for 2 s at most. A process-local mutex serialises the own
  threads, so a word naming our pid is a dead namesake's. A dead owner's word is taken over; entries are published by their first reference, so a killed
  process leaves no half-written atom.

## Windows of other processes

- **Windows of other processes** (`src/xwindow.cpp`, `include/xwindow.h`): HWND values come from
  a table per prefix in `/dev/shm/titania-<uid>-p<prefix hash>-hwnd` (`-pidns<inode>-p<prefix hash>-hwnd` outside the first
  pid namespace; none without a /proc of the namespace) (index in the low word, generation in the high word, owner pid, a tag of
  its start time and thread per slot; slot 0 holds the namespace instance, boot id and pid 1's start time, and a
  table inherited from a dead namespace with the same inode has its dead owners' slots freed when opened; the
  first namespace removes the tables of namespaces that are gone and of prefixes no process runs in), so an HWND names one window in every process and a
  stale handle never reaches the window that reused its slot. `IsWindow` and
  `GetWindowThreadProcessId` on another process's window read the table; `GetClientRect`,
  `GetWindowRect`, `ClientToScreen`, styles, visibility, `GetParent` and `MonitorFromWindow` ask
  the owner through its handle broker socket. A Vulkan surface on another process's HWND is a
  headless one with Titania's own swapchain (64-bit): images in dmabuf memory with a DRM modifier
  both the GPU and the owner's compositor take, passed to the owner over a broker channel; the owner
  wraps them with `zwp_linux_dmabuf_v1` and attaches them to the window's content subsurface,
  paced by frame callbacks (FIFO queues, MAILBOX keeps the newest), and gives each back on
  `wl_buffer.release`. Acquire/present fences and semaphores are signalled by importing
  already-signalled sync files. Without explicit sync, present waits for the frame's GPU work on
  the CPU before the owner gets the image. With `linux-drm-syncobj-v1` in the owner's compositor
  (and sync-file export plus DRM syncobj timelines on the presenter's side) nothing waits: the
  presenter owns one acquire timeline per swapchain and one release timeline per image, passes
  their fds over the channel, turns each present's fence into the frame's acquire point, and takes
  an image back when the compositor signals its release point (or the owner returns the frame
  uncommitted); the owner sets both points with each commit, and a `VK_KHR_swapchain_maintenance1`
  present fence carries the frame's own sync file. While the owner presents into the window
  itself (Vulkan WSI, EGL), that presenter owns the content surface and its one syncobj object:
  with `linux-drm-syncobj-v1` in the compositor nothing of another process is committed meanwhile
  (a commit without points would be the protocol error `no_acquire_point`); its frames go back
  after a frame's time (the newest is kept and shown when the presenter leaves), new swapchains
  are not offered explicit sync, and a running one reports `VK_SUBOPTIMAL_KHR` once such a
  presenter has appeared or the last one has gone for 200 ms. Known limitation: a Vulkan surface
  gives the window back when it is destroyed, but OpenGL never does (`surface_for` in
  `src/opengl.cpp` counts a presenter for any GL surface on the top-level or a child, even when
  creating the EGL surface fails): after one GL probe on a window, a compositor with
  `linux-drm-syncobj-v1` shows no frames of other processes on it for the rest of the session
  (their presenter runs at 10 fps). Giving the count back with the GL surface, or a subsurface per
  channel so that nobody shares a surface, would lift it. The owner's messages to a presenter
  never block and are not dropped (the presenter only reads its socket when it acquires): releases
  wait in the channel while the socket is full, a list of formats is sent at a later check.
  `TITANIA_EXPLICIT_SYNC=0` turns explicit sync off. The formats offered come from the
  `linux-dmabuf` v4 feedback of the content surface; while the window is fullscreen the presenter
  allocates with the scan-out tranche's modifiers first (all common ones if the driver refuses
  those, then linear). When the list changes the owner sends it again and the presenter applies
  Mesa's rule: the swapchain reports `VK_SUBOPTIMAL_KHR` only if its modifier is no longer taken,
  or if the compositor now offers scan-out modifiers of the device's that it is not among; a list
  that merely changed does not. `TITANIA_XP_STATS=1` logs the time in `vkQueuePresentKHR`, the
  presents that waited for the GPU on the CPU and the frames handed over while still rendering
  (presenter), and the time to the commit and the screen (owner, `wp_presentation`). This is how Chromium's GPU process (ANGLE on D3D11 over DXVK)
  renders into the browser's window. One table per PID namespace: owners are found alive by pid,
  and a sandboxed process (bwrap `--unshare-pid`) took live processes' slots for free ones.

### Messages and hierarchy across processes

  **Messages and hierarchy across processes**: a thread that talks to another
  process's windows keeps one connection per process (broker op `HB_WINMSG`, cached per thread; a
  second one while a request waits on the first, for procedures that send back); the owner serves
  each connection on a native thread (`tt-xmsg`). `SendMessage(Timeout)` queues the message to
  the window's thread as a sent message, and that thread writes the answer to the socket itself
  (one thread switch less than through the connection thread). The parameters Windows marshals
  are copied (text messages incl. the LB_/CB_/EM_ string ones as UTF-16 — the receiver's own A/W
  translation runs there —, `WM_COPYDATA` (above 32 KiB through a memfd), `WINDOWPOS`,
  `MINMAXINFO`, `NCCALCSIZE`, `STYLESTRUCT`, `EM_GETSEL`/`GETRECT`/`SETRECT`); creation and
  owner-draw structures are refused (`ERROR_MESSAGE_SYNC_ONLY`), everything else goes as it is
  (`WM_USER`+, `WM_NOTIFY`). A waiting sender handles the messages sent to it meanwhile (per-queue
  eventfd written by `queue_sent` while it waits), also between threads of one process (the wait
  used to only sleep: two threads sending to each other deadlocked). `SendMessageTimeout` honours
  the timeout, `SMTO_BLOCK`, `SMTO_NOTIMEOUTIFNOTHUNG` and `SMTO_ABORTIFHUNG` (hung: a sent message
  has waited 5 s in the receiver's queue); a sender that gives up abandons the message (state 2),
  which still runs unless it is a pointer message of the same process. The receiver claims such a
  pointer message before it runs it (state 5); a sender that times out on a claimed one waits until
  the handler returns (its buffers are on its stack), then fails with `ERROR_TIMEOUT`. `PostMessage`,
  `SendNotifyMessage`, `SendMessageCallback` (asynchronous: the reply is read by a watcher thread,
  `tt-xwatch`, and the callback queued to the sender as a reply)
  and `HWND_BROADCAST` reach other processes' windows; Titania's internal message numbers are
  never accepted from another process. `GetClassName`/`GetWindowText(Length)` read the owner's
  stored strings without asking the window; `FindWindow(Ex)`, `EnumWindows`, `EnumThreadWindows`,
  `EnumChildWindows` add other processes' windows after the own (one `XM_LIST` per process; top-level
  lists only from processes of the same prefix — a second instance in another prefix must not hand
  its command line to the first). `SetParent`, `SetWindowPos`/`MoveWindow` (`SWP_ASYNCWINDOWPOS`
  queued), `ShowWindow(Async)`, `EnableWindow` and `SetWindowLong` (not the procedure or instance:
  `ERROR_ACCESS_DENIED`) on another process's window run on that window's thread (`XM_CALL`);
  `DestroyWindow` of another process's window fails with `ERROR_ACCESS_DENIED`, as on Windows. The
  receiver checks every request itself (a client may write packets of its own): the restrictions above,
  pointer messages posted or notified, a marshaled message without a well-formed payload (refused, the
  address never read), `WM_TIMER` with a procedure (dropped; `DispatchMessage` calls only procedures of
  this thread's timers), memfds above 64 MiB; `LB_GETTEXT`/`CB_GETLBTEXT` are sized by the receiver on
  the window's thread (item data for boxes without strings). Replies of a window's thread never block
  (a full socket: the connection thread sends it); at most 64 connections per peer process and 512 in
  all (a send that meets the limit waits for a connection). Enumeration (`FindWindow`, `EnumWindows`,
  broadcasts) waits 200 ms for a process's connection and 1 s for its list and then skips it for 3 s;
  a request about one window waits as Windows does (within `SendMessageTimeout`'s timeout) and fails
  only when the owner has no broker. The handle brokers listen in `$XDG_RUNTIME_DIR/titania` (else
  `/tmp/titania-<uid>`, 0700) as `hb-<pid namespace>-<pid>-<start time>` and serve peers of the same
  user and pid namespace only. The session tables are held with a shared `flock` for a process's
  lifetime; a gone namespace's table is removed only when nobody holds it. A process whose window is a child of another process's
  window watches that process (pidfd) and destroys the child when it ends. The
  owner of a new parent in another process records its foreign child (`XC_CHILD_ADD`) for
  `EnumChildWindows`/`FindWindowEx` and destroys it with the parent. Measured (loaded 14-core host,
  best of runs): cross-process `SendMessage` round trip ~18 us.

### Embedded children

  **Embedded children** (`src/xembed.cpp` child side, `src/xwindow.cpp` parent side):
  a child window E whose parent P is in another process (cross-process `SetParent` or
  `CreateWindow`) has no surface; its process opens an embed channel to P's process per E (broker
  op `HB_WINEMBED`; refused unless the peer owns E and P is the receiver's window), same framing as
  the presenter channel. E's place relative to P's client area and its visibility go over it
  (`XE_GEOM`), and E's GDI frames: gdi.cpp's window surface for E is copied (only what changed since
  that buffer was last used) into one of three shm buffers and presented (P's process makes and seals the memfds,
  `SHRINK|GROW|SEAL`, and hands them over with `XE_SHMBUF`: the control channel takes no fd from E's
  process, so no file the compositor cannot map writable reaches `wl_shm`); a frame that
  finds no free buffer is not waited for, its damage rides on the next buffer that comes back. P's
  process puts the frames on a desynchronised `wl_subsurface` of P's toplevel surface at E's place,
  clipped to P's and every ancestor's client area by `wp_viewport` (source crop), with an empty
  input region; frames are paced by its frame callbacks (newest wins), damage passed through. A
  swapchain on E (vulkan.cpp, 64-bit) uses the presenter channel to P's process with E's HWND, and
  its dmabufs (explicit sync included) go to a second subsurface right above that of the GDI frames, made for the first
  swapchain; it goes with the first GDI frame after the last one is destroyed.
  When E is visible again all of its GDI surface is sent anew (`XE_EXPOSE`), but only if something was ever drawn
  on it. `XE_ORIGIN` also says whether what is drawn into P is lost (P is in an `UpdateLayeredWindow` window or in a
  layered one that is not set up): then a plain E's GDI output does not show, and what it drew meanwhile does not come
  back after `SetLayeredWindowAttributes` either, only what it draws from then on (as recorded, sweep234 `q1440.kids`);
  E and what is under it get a WM_PAINT for that, as the children in P's own process do.
  Placement follows `SetWindowPos`/`ShowWindow` of any window in P's process (nothing is committed
  when nothing moved); a hidden or clipped-away child is unmapped and asked for a whole frame again
  (`XE_EXPOSE`) when it shows, while a swapchain's frame stays attached (only the subsurface role
  goes) and is shown again, and swapchain frames presented meanwhile are parked and paced like those
  of a hidden toplevel; the subsurface follows the toplevel's surface serial (a replaced surface
  detaches it); the subsurface goes when E is destroyed, re-parented away, or its
  process ends. Input: P's process hit-tests the pointer against the visible rectangles of its
  embeds (topmost over P's own children, as the subsurface is on top) and forwards mouse messages
  (Wayland's implicit grab while a button is held, or the child's `SetCapture`) as `XE_MOUSE`
  relative to E; E's process hit-tests within E's tree and queues them as hardware input
  (`WM_NCHITTEST`/`WM_SETCURSOR` run there, and `DefWindowProc` asks P first, with no time limit, as on Windows; the
  cursor shape comes back as `XE_CURSOR`, or P's process has set its own). Keys go to
  E's process while a window under E has the focus and P's focus window is that window (`SetFocus`
  there reports `XE_FOCUS`, taken only for a placed, visible E in P's active toplevel with enabled
  ancestors; the child's cursor shape only while the pointer is over E, its capture only while the
  pointer or a button grab is on E, given up on deactivation or a hide; at most 64 embedded children
  per process, 256 in all). Deactivation of P's toplevel sends `XE_KILLFOCUS` and activation
  `XE_FOCUSIN` (the window that had it gets it back). P's
  `GetFocus` then returns that window, as with the input queues Windows attaches for parent and
  child threads); P's own `SetFocus` takes it back (`XE_KILLFOCUS`). P's client origin on the
  screen comes back as `XE_ORIGIN`, so E's `GetWindowRect`/`ClientToScreen` are screen coordinates
  (they were parent-relative). Whether P is on screen (`WS_VISIBLE` up to its toplevel) comes as `XE_PARENT`: E's
  `IsWindowVisible` follows it, nothing under E paints while P is hidden, and all of it paints when P is shown
  again. Code of E's process that asks about a parent uses `parent_shown`/`parent_client_size` (user32_window.cpp),
  which also answer for another process's window: `tt_window_get(w->parent)` is null for it, not hidden or gone.
  Every place that changes `WS_VISIBLE` outside of `ShowWindow`/`SetWindowPos` calls `tt_xembed_relayout`. P gets
  `WM_PARENTNOTIFY`; the focus does not go to P when E is hidden or destroyed with it (not yet). Measured (headless Weston GL, RADV, FIFO): a child's Vulkan frame
  takes as long to the screen as one presented into another process's toplevel (present-to-display
  72.8 ms avg with 5 queued images, both; same 61 fps). A top-level window re-parented into another
  process's window (`SetParent`, `SetWindowLong` `WS_CHILD`: Chromium's browser window) drops its
  own xdg_toplevel (its EGL surface first; one with a Wayland Vulkan surface keeps it, unmapped) and is
  embedded like E; back on the desktop it gets one again. **Nested children**: a window W
  of a third process C under a window H of E's process (E or a descendant of E) is composed by P's
  process too. C's `HB_WINEMBED` reaches E's process, which asks P's broker for a channel on C's
  behalf on a worker thread (`HB_WINEMBED` flags 2, vouched by E). P's process checks, on a broker
  worker (one per voucher, never on its listener), that E is embedded there by that process and that C
  itself is asking for exactly this channel (`HB_WINASK`, asked of C, 1 s in all: a voucher cannot name
  another process's window; what W shows is clipped to E); a nested channel replaces a direct one only
  when C itself moved W, counts against the voucher too, and ends with C (the start time C confirmed
  with); depth <= 8. C gets that connection as the broker reply's fd and
  learns the composing process from the socket (`SO_PEERCRED`), so W's frames, swapchains and input
  go straight between C and P's process. E's process reports H's client area and clip inside E
  (`XE_SUBCLIENT`); W's subsurface is stacked above E's, clipped to E's visible part, removed with E.
  Measured: a third process's swapchain on W 62.5 fps paced. Not yet: swapchains on a descendant of E (only E itself), custom cursor images (sent as
  the arrow), IME, GDI on another process's window.

## WinEvent hooks and monitor identity

- **WinEvent hooks** (`SetWinEventHook`, user32.cpp; session table in xwindow.cpp): Titania's windows
  generate `EVENT_OBJECT_CREATE/DESTROY/SHOW/HIDE/NAMECHANGE/LOCATIONCHANGE`, `EVENT_SYSTEM_FOREGROUND`
  and `EVENT_SYSTEM_MINIMIZESTART/END`; `NotifyWinEvent` anything. An out-of-context hook of the generating
  thread is called at once, one of another thread is queued to it like a sent message (called when it
  retrieves or waits for messages), an in-context hook runs on the generating thread for events of its
  process and out of context for other processes' (no DLL is loaded into them, as Windows does across
  32/64 bits). Hooks that can hear other processes have a slot in `/dev/shm/titania-<uid>-winevent2` (per
  pid namespace, 127 slots, slot 0 counting those in use: without hooks an event costs one or two loads);
  a process that generates an event a slot wants hands it to its `tt-wevent` thread, which sends
  `XM_WINEVENT` on the message connection: the generating thread never waits. A hooking thread that does
  not pump holds at most 1024 events (the oldest go), and a window's LOCATIONCHANGEs in a row for one hook
  are one; the sender's queue coalesces them per process too. Hooks go with their thread and are freed when
  no queued event holds them; slots of a process that ended are freed by the next process that finds them
  (liveness asked at most once a second; `IsWinEventHookInstalled` asks at once).
- **Monitor identity** (`src/display.cpp`): compositors name outputs after DRM connectors, so
  `/sys/class/drm/card*-<output>/edid` gives the real EDID (no root needed) and the card's PCI
  device the adapter's IDs (names from `pci.ids`). `EnumDisplayDevices`, `QueryDisplayConfig`,
  `DisplayConfigGetDeviceInfo` (EDID name, manufacturer/product IDs, connector type, preferred mode)
  and the setupapi Monitor/Display devices (EDID in the device's hardware key, GPU LUID and output ID
  properties) all use it, with the D3DKMT adapter LUID. Outputs without a DRM connector (nested or
  remote sessions, headless) are Windows' "Default_Monitor" without EDID. `TITANIA_DRM_ROOT`
  points at a fake tree (tests/fake_drm.py).

## KDE-specific code

The rule is standard protocols first. KDE (KWin) protocols are used only where nothing
standard can do the job, and only when the compositor advertises them:

| Gap | KDE protocol | Status |
|---|---|---|
| Wayland has no "primary output"; Windows apps need one (SM_CXSCREEN, fullscreen target, monitor at 0,0) | `kde_output_order_v1` (KWin publishes the user's output order, primary first) | **implemented**, optional; elsewhere the first output is primary |
| Absolute window positioning for multi-window launchers | none available to normal clients (`org_kde_plasma_window_management` is privileged) | not used; positions are virtual |
| Real display-mode switching / EDID mode lists | `kde_output_device_v2` / `kde_output_management_v2` | deliberately not used; modes are emulated ("Display-mode emulation" above), which is better for Alt-Tab and multi-monitor |
| HDR on older KWin before `wp_color_management_v1` | `frog_color_management_v1` | handled by Mesa's WSI, not Titania |
| Server-side decorations on old KWin | `org_kde_kwin_server_decoration` | not needed; KWin supports `xdg-decoration` |
