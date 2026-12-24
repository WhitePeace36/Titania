# Gamepads (`src/xinput.cpp`, `src/wgi.cpp`, `src/winmm_joy.cpp`)

XInput reads evdev nodes directly. logind's `uaccess` rules give the seat user access to
joystick devices, so this needs no root and no compositor support. Steam Input's virtual
pads, xpad, xone/xpadneo, hid-playstation and hid-nintendo all appear the same way.
- **Discovery:** an initial scan plus inotify on `/dev/input`, including `IN_ATTRIB`,
  because udev sets permissions after the node appears. A node counts as a controller if it
  has `BTN_SOUTH` or `BTN_JOYSTICK` plus `ABS_X`, which filters out the motion and touchpad
  sub-devices. This is read from `capabilities/` in sysfs before the node is opened: closing an
  evdev node waits for the kernel (RCU, 8 ms and more).
- **XInput or not:** only a controller with `BTN_SOUTH` (`BTN_GAMEPAD`) becomes an XInput user. Flight sticks, wheels,
  pedals and joysticks (`BTN_JOYSTICK`) stay with DirectInput, joy*, raw input and Windows.Gaming.Input, as on Windows.
- **Mapping is positional,** which is what XInput games assume. xpad reports the left face
  button as 0x133, while Sony and Nintendo drivers follow the kernel gamepad spec, where
  0x133 is `BTN_NORTH` (top), so the vendor id selects the layout.
- **Axes:** sticks are rescaled from their ABS ranges with Y inverted. The right stick is
  `ABS_RX`/`RY` and the triggers are `ABS_Z`/`ABS_RZ` (or `ABS_HAT2*`). Without `ABS_RX`/`RY` the right stick is
  `ABS_Z`/`RZ` if the triggers are elsewhere: `ABS_BRAKE`/`GAS` (Android's layout, most Bluetooth pads) or
  only buttons. Without an analog trigger `BTN_TL2`/`TR2` give digital 0/255 (`find_axes`). The
  d-pad comes from `HAT0` or `BTN_DPAD_*`. After `SYN_DROPPED` the queue is thrown away and the state read with
  `EVIOCGKEY`/`EVIOCGABS`.
- **Rumble** uses `FF_RUMBLE` (left motor = strong). It is re-armed while active, because
  XInput vibration lasts until changed. Writes are coalesced per pad (XInput, XUSB, WGI): a value the motors have is
  not sent again, and within 8 ms of the last write only the latest value goes out; a change
  after a quiet spell is written at once. The writes run on a thread of their own (`tt-motors`, started with the first
  vibration), so a slow device holds up no input. The kernel keeps `FF_GAIN` after a program's end: a process sets it to
  full before its first effect, unless it chose a gain itself.
- **DirectInput and the foreground:** a `DISCL_FOREGROUND` controller, keyboard or mouse is unacquired when its window stops
  being the active one (`tt_dinput_foreground_lost`, before the activation messages), not at the program's next call:
  `DIERR_INPUTLOST` once, then `DIERR_NOTACQUIRED`. If another thread took the foreground, that waits until the window's
  thread looks at its messages; controller events are applied meanwhile.
- **User indices** are assigned on connect and kept until that pad disconnects; then the first pad without one gets it.
- **API coverage:** `XInputGetKeystroke` events, `XInputEnable`, and the ordinal-only
  `XInputGetStateEx` (#100, includes the Guide button) and `XInputGetCapabilitiesEx`
  (#108, vendor/product ids). Builtin modules resolve ordinal imports through `"#N"`
  export names.
- Nodes are never grabbed, so Steam and the desktop keep working.
- **XUSB** (`src/xusb.cpp`, nodes in `src/devenum.cpp`): each pad XInput maps is also a device with the interface
  `GUID_DEVINTERFACE_XUSB` (setup class XnaComposite, service `xusb22`), as XInput 1.4 and GameInput expect: an evdev-only
  pad is `USB\VID_v&PID_p\6&..` of its own; a pad that is a hidraw device too is `<HID prefix>&IG_00\9&..` (Bluetooth:
  `HID\{00001124-...}_VID&0002v_PID&p&IG_00`) under
  that HID device's node and in its container (xinputhid's layout). Sony and Nintendo pads get none (Windows has no
  XInput driver for them). The handles answer `IOCTL_XUSB_*` from XInput's state: information, capabilities, state
  1.0/1.1, rumble and LED, battery, and pending waits (input, guide button, unplug) completed by the pad's listener.
  Waits cancel as on Windows: synchronous ones by `CancelSynchronousIo` or `CancelIoEx(h, NULL)`; overlapped ones (also
  through `NtDeviceIoControlFile`, which pends) by `CancelIo(Ex)`, the last close and the issuing thread's exit.
  Layouts: OpenXinput's reverse-engineered structures and the requests GameInput sends (`tests/xusb.c`).
- **Windows.Gaming.Input** (`src/wgi.cpp`, activated through `RoGetActivationFactory` from
  `src/winrt.cpp`'s runtime class registry): `Gamepad` (the devices XInput maps; readings in WGI
  units, `Vibration` on the rumble motors, vendor button labels), `RawGameController` (every
  controller, numbered like DirectInput: axes 0..1, buttons, hats as eight-way switches, hardware ids),
  `RacingWheel` (`ABS_WHEEL`, gear buttons or "wheel" in the name) and `FlightStick` (a trigger button
  and X/Y); `ArcadeStick` lists nothing. Added/Removed events run on a dispatcher thread that the
  input thread's listener only signals. Lists are snapshots; a controller's objects stay the same
  while it is connected. Evdev has no trigger rumble motors (their values are kept, nothing moves).
  Wheels and joysticks whose driver plays evdev effects (not gamepads) have one `ForceFeedbackMotor`
  (`src/wgi_ff.cpp`): the constant, ramp, periodic and condition effect classes become one `ff_effect`
  each when loaded; changes upload into the same slot; master gain scales the levels; pause and
  disable set `FF_GAIN` 0 (without `FF_GAIN`, pause stops the playing effects and resume restarts
  them); a new motor writes full gain (a process that exited paused leaves it at 0), and releasing
  the motor or unplugging the pad restores a lowered gain. Its async operations complete before they are
  returned. Locks are per motor and per effect; `tt_joy_ff_*` run the ioctl or write without `xi.lock`
  (the pad is pinned), so a wheel's per-tick updates never stall input.
  `TryGetBatteryReport` reads the power supply whose device is the controller's (or an ancestor of
  its input device) in `/sys/class/power_supply`: energy values when the driver has them, else the
  percentage as remaining/full of 100; null for wired controllers.
- **winmm joysticks** (`src/winmm_joy.cpp`): 16 ids, a controller keeps the lowest free one while
  connected; `joyGetPosEx` with every flag (raw data, dead zone, four-way and continuous POV),
  `joyGetDevCaps` A/W, thresholds, and `joySetCapture` posting `MM_JOY1/2*` messages from a window timer.
- **Polling cost:** `XInputGetState(Ex)` reads a per-slot snapshot published under a sequence
  count, without a lock. `XInputGetBatteryInformation` uses the controller's power supply (as WGI's
  battery report; NiMH with a level from the charge, wired without one or while charging on USB): the
  input thread finds the supply once, a low-priority battery thread reads it when a caller finds the
  reading a second old; the caller never touches sysfs.
- Not yet: DirectInput custom forces (`FF_CUSTOM`) and action mapping.

**Raw HID** (`src/hid.cpp`, `src/devenum.cpp`): hidapi (SDL's HIDAPI drivers, launchers, controller
tools) talks to `/dev/hidraw*`.
- **Enumeration** reads sysfs: `report_descriptor`, `uevent` and the USB interface/device
  directories above it (strings, serial, `bcdDevice`, interface number). Opening with access 0 needs
  no permission on the node, as hidapi's enumeration expects. A device with several top-level
  collections becomes one HID device per collection (`&Col0n`), each handle filtering its reports.
- **Preparsed data** is built in Windows' layout because hidapi reads it directly; `HidP_*` work on it.
  Reserved global items (tags 0xC-0xF) are kept as the caps' unknown tokens (`HidP_GetExtendedAttributes`).
  `HidP_Translate*ToI8042ScanCodes` produce kbdhid's set-1 sequences (fake shifts around navigation keys,
  Print Screen/Pause forms, lock toggles in the modifier state; the callback may be cdecl or stdcall on i386).
- **Device tree** for setupapi/cfgmgr32: HID nodes under the USB interface/composite device or a
  `BTHENUM` node, with the hardware/compatible IDs hidapi uses to tell USB from Bluetooth. DEVINSTs
  are stable; unplugged devices stay as phantoms.
- **Reads**: each handle with read access has a ring of `HidD_SetNumInputBuffers` reports filled
  by a native reader thread; overlapped reads complete from it or wait.
- **Hotplug** (the watcher of `src/devenum.cpp`): inotify on `/dev` (hidraw) and `/dev/input` (event nodes), or the kernel's uevents
  while no inotify instance is free, drives `CM_Register_Notification` callbacks and `WM_DEVICECHANGE`: arrival and removal for
  `RegisterDeviceNotification` windows, one `DBT_DEVNODES_CHANGED` per burst (until 50 ms are quiet, 500 ms at most) for every top-level
  window, sent without waiting. A device that went and came back within the burst (another inode, another joystick id) gives removal, then arrival.
- **A pad without a hidraw node** (xpad, a virtual pad) is a HID device too, below its XUSB device, with the path raw input and DirectInput
  give it and raw input's report descriptor (`tt_hid_pads`). Its handles answer queries; opening it to read or write is `ERROR_ACCESS_DENIED`.
- `TITANIA_HID_ROOT` points enumeration at a fake sysfs/dev tree (tests/fake_hid.py).
- **winusb.dll** (`src/winusb.cpp`): USB devices of the host are listed with a WinUSB interface (`src/devenum.cpp`) and used through
  usbfs, opened only when a program opens one. An interface that a Linux driver holds is taken only with `TITANIA_WINUSB_DETACH=1`.
  Pipe policies are stored, not used: every bulk transfer ends after 5 s.
- The HID node of a pad that XInput serves carries `&IG_00`, as xinputhid's does, so programs that use both skip the HID view of it.

**Raw input** (`src/user32_rawpads.cpp`, `src/user32_rawinput.cpp`): `WM_INPUT` with `RAWHID` blocks for the usages 4, 5 and 8 of the
generic desktop page.
- A pad whose hidraw node may be read is described (`RIDI_PREPARSEDDATA`, `RIDI_DEVICEINFO`) and read as hid.dll does it: the same
  preparsed data, one report per block, the report ID first (0 without IDs), `InputReportByteLength` bytes.
- Every other pad (xpad, Steam's virtual pads, a node without permission) has a descriptor made of its evdev controls in the numbering of
  `tt_joy_layout_of` and sends a block when its state changes. Sony and Nintendo pads without permission on the node have it too, so
  programs that know their own reports get nothing they understand: the udev rules of Steam give the permission.
- A new pad whose node cannot be read yet is left out until half a second after the last change of the node's permissions (udev may still
  be at it); the reader looks every 10 ms meanwhile. Only `RIDI_PREPARSEDDATA` waits for it, without a lock.
- The thread `tt-rawpads` and the open nodes exist only while such a usage is registered. evdev pads are followed by a listener on the
  input thread. The list is the joystick layer's, so what Steam hides is hidden here too; pads that XInput serves have `&IG_00` in the name.
- Pads take half of a queue's places for input at most (5000 `WM_INPUT`): then the newest state of a pad replaces the one before it, so a
  program that does not read still gets the mouse and the keyboard.
- Not yet: `RIDEV_EXINPUTSINK` does not ask whether the program in front has registered the usage; it gets the input in any case.

## GameInput (`src/gameinput.cpp`, `src/wnf.cpp`; redist entry `gameinput`)

Microsoft's own GameInput runs: the redistributable (`titania --install-redist gameinput`, or a program's missing
`gameinput.dll`) installs `GameInputRedist.dll` and the service `GameInputRedistService`. It has no `gameinput.dll`
(Windows' inbox v0 DLL), so Titania's is a thin forwarder of `GameInputCreate`/`GameInputInitialize` to the installed
`GameInputRedist.dll`, present only while that is installed. The OS side it uses:
- the service through Titania's SCM, activated as a COM `LocalService` (AppID) class by `src/orpc.cpp`; it checks
  callers with `CoGetCallContext` (`ICallingProcessInfo`, `IServerSecurity`: `src/misc.cpp`) and enumerates sessions
  (`WTSEnumerateSessionsW`, `WTSQueryUserToken`);
- **focus**: the service delivers input only to the foreground process (`GameInputDefaultFocusPolicy`), which it reads
  from the WNF state `WNF_SHEL` 15 (a DWORD pid). `src/wnf.cpp` keeps it session-wide (`/dev/shm` table, futex for
  subscribers): a process publishes itself when one of its windows gets the compositor's keyboard focus (without a
  compositor: `ShowWindow`/`SetForegroundWindow` activation) and clears it on losing it. A program without a window
  gets no input, as on Windows;
- **devices**: GameInput's HID provider on Titania's hid.dll/setupapi/cfgmgr32 (hidraw): buttons, axes, hotplug.
  Pads it knows (its mappings: Xbox, DualSense, many others) are `Gamepad` devices; others are controllers.
  Its XInput provider talks to the XUSB devices (below): every pad XInput maps is a `Gamepad` with XInput's layout,
  including generic HID pads its mappings do not know; it skips the HID interface of a pad that has an XUSB side.
- GameInput looks for `ntdll!wine_get_version`, which Titania exports ("10.0"); its HID support "on Wine 11 and later" is not used.

