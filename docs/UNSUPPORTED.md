# Not Supported: NEVER Implement

Everything here is a decision of the project owner and permanent. **NEVER implement, prototype, stub with a fake success, or propose any of it, also not "later" or as an option.** Everything that is not on this list (or in [DECISIONS.md](DECISIONS.md)) is meant to work as on Windows 11 (`10.0.26100`) — EXCEPT NEVER copying Windows bugs, security holes, or plain-wrong behaviors.

- What a program gets instead is in the right column. Never promise protection or a feature that is not there.
- A bug report, scan or failing conformance test that comes down to one of these points is closed with a link to this file.
- Only the project owner adds or removes an entry.

| Never implement | What Titania does instead |
|---|---|
| **Ring-0 `.sys` drivers, an `ntoskrnl` emulator, a Linux kernel module (LKM)** | Loading a driver fails with the Windows error code and one log line: [KERNEL_BOUNDARY.md](KERNEL_BOUNDARY.md) |
| **Patching, bypassing or faking anti-cheat** | Titania answers as Windows does; if a check still fails, the game is unsupported: [ANTICHEAT.md](ANTICHEAT.md) |
| **Firewall blocking**, for the whole computer or only for programs inside Titania: block filters of the Windows Filtering Platform (`FwpmFilterAdd0`) and block rules of the Windows Firewall (`INetFwRules::Add`, `INetFwPolicy2`, `netsh advfirewall`) | The call fails with `ERROR_NOT_SUPPORTED`. Allow rules, permit filters, listing and deleting keep working |
| **Encrypted IPsec tunnels** (`FwpmIPsecTunnelAdd*`, `IPsecSaContext*` and the like) | Setting one up fails with `ERROR_NOT_SUPPORTED`. A VPN belongs on the Linux host |
| **Steam Overlay and anything X11-related** (X11, XWayland) | Wayland and PipeWire only |
| **Wayland Virtual Desktop mode** | Every window is a window of the Linux desktop |
| **Thread priority / MMCSS passed on to Linux** (`rtkit`, `nice`, `gamemoded`) | The Windows state is recorded and reported; Linux scheduling stays untouched |
| **A declarative per-game config system** | One behaviour for all programs; features are detected at runtime |
| **A crash-report tool** | None |
| **Builtins for proprietary Microsoft redistributables** (`vcredist`, `msvcp*`/`msvcr*`, `d3dx*`, `msxml4`, `xaudio2_7`, `.NET`, `WebView2`) | The real installers run |
