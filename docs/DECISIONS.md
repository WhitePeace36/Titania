# Permanent Project Decisions: DO NOT Revert or "Fix"

Everything here is a permanent decision by the project owner. **NEVER implement, revert, or "fix" these back to Windows behavior** (also not in conformance passes, sibling scans, or future waves). Only the project owner changes this file.

See also [`docs/UNSUPPORTED.md`](UNSUPPORTED.md) for features Titania will NEVER implement.

## Core Rule: NEVER Implement Bad or Plain-Wrong Windows Behaviors
- Windows 11 (`10.0.26100`) is the compatibility target — **EXCEPT Titania MUST NEVER copy Windows security holes, bugs, or behaviors that are plain wrong or actively worse for users/games.**
- When a Windows behavior is harmful, insecure, or breaks Linux/gaming UX (and no real application requires the broken behavior), keep Titania's safer/better behavior and record it here.

## Locked Intentional Behaviors

| Area / ID | Permanent Titania Behavior (DO NOT CHANGE) | Why (Owner Decision) |
|---|---|---|
| **Tick count (`W13-9`)** | **KEEP 1 ms ticks** in `GetTickCount`/`GetTickCount64`/`KUSER_SHARED_DATA` | Windows' coarse 15.625 ms stepping made 200+ fps games look like 60 fps. |
| **Window timers (`MSGQ-1`)** | **KEEP exact `SetTimer` period** (do NOT quantize sub-16 ms timers to a 15.625 ms grid) | Same smoothness reason as `W13-9`. |
| **Long paths (`RH-2`)** | **KEEP `IsLongPathAwareProcess` enabled by default** | Linux `Z:` paths routinely exceed 259 characters; disabling breaks apps/games on `Z:`. |
| **SafeArray resize (`SA-2`)** | **KEEP faster in-place `SafeArrayRedim`** | Resizing in place is faster; do NOT force reallocation just to mimic Windows changing the pointer address. |
| **LDAPS downgrade (`W19-24c`)** | **KEEP refusing cleartext LDAP fallback** after `ldap_stop_tls_s` and close | Windows silently reconnects in cleartext (leaking credentials); NEVER copy a Windows security hole. |
| **xattr-less filesystems (`FOL-35`)** | **KEEP FAT-like stream drop** when moving alternate data streams to filesystems without user xattrs (older NFS/sshfs) | Keep current simple behavior. |
| **Mixed runtime versions (`MXV-1`)** | **KEEP notice-only warning** if a pre-`5c139047b` process runs alongside a newer runtime | Do NOT add legacy lock-scheme compatibility complexity. |
| **IOCP handle-before-probe (`IC-1`)** | **KEEP handle-before-probe precedence** in `NtRemoveIoCompletion(Ex)` / `NtQueryIoCompletion` | Required by Embark's ARC Raiders / The Finals (`NtRemoveIoCompletion(-1, NULL, &stack, 0x9, NULL)` expects `STATUS_OBJECT_TYPE_MISMATCH` `0xC0000024`; pinned by `tests/arc_ntremoveio_536.c`). |
| **Process mitigations (`SNU-11`)** | **KEEP validating/storing `SetProcessMitigationPolicy` flags without enforcing** unimplemented blocks (strict handles stay enforced) | Chromium-based game launchers abort child processes if mitigation setup fails. |
| **WFP / Firewall callouts (`CLR-25`, `CLR-42`)** | **REFUSE** built-in IPsec/SILENT_DROP WFP callouts and mutating active saved firewall block rules with `ERROR_NOT_SUPPORTED` | Consistent with [`UNSUPPORTED.md`](UNSUPPORTED.md) (no firewall blocking or IPsec tunnels). |
| **Per-game gamma (`GR-1`)** | **NEVER touch the host Linux monitor gamma** — apply `SetDeviceGammaRamp` only to the game's own swapchain/picture | Owner rule: never alter host desktop display settings. |
| **Wine/Proton exports** | **KEEP `wine_*` / `__wine_*` exports globally visible** in `ntdll.dll` | Required by DXVK, VKD3D-Proton, `lsteamclient`, and Proton-aware tools. |
| **Fast syscall dispatch** | **NEVER make `TITANIA_NATIVE_STUBS` the default** | SUD `SIGSYS` traps on every ntdll syscall are too slow. |
| **Host Linux scheduling** | **NEVER add scheduler-specific fixes, hints, or implementations anywhere** (no `sched_setattr`, EEVDF slice tuning, `nice`, `setpriority`, `sched_setscheduler`, `SYS_ioprio_set`, `rtkit`, or `gamemoded` — neither from Windows priority/MMCSS APIs nor on internal Titania threads) | Record and report Windows state only (`UNSUPPORTED.md`); leave Linux scheduling completely to the host OS / external scheduler. |
