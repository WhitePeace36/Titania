# Existing test lines that real Windows proves wrong (runs 1 to 5)
Windows: Server 2025 Datacenter, 10.0.26100.34034, elevated account, 2026-12-23. Quote edition, file and row when you change a line, and make the new check at least as strict. Line numbers: worktree procscope-581, 2026-12-23; check the text before editing.
Data: `runN/<suite>_win26100_<arch>.tsv`, row names without the leading `q1440.`. One value in the Windows column means x64 = x86.
"Titania" = baseline 9bdeee4b9: **right** = gives the Windows value, so the test FAILS there today (seen on the baseline, unless noted); **wrong** = gives the value of the test, the code must be fixed together with the line; other values are given.

| test line | expects today | Windows | file, row | Titania |
|---|---|---|---|---|
| process.c:903 (i386) | C00000BB | x86 C0000008 | run2 sweep114 apcex.NtQueueApcThreadEx.reserve_1 | right (from the row; the test gave no output within 60 s) |
| audit_vm_seh.c:271 | 112 | 87 | run1 sweep111 section.small.CreateFileMapping.commit.1P | other: 8, so the line fails too |
| audit_vm_seh.c:243 | C000007F | C000000D | run4 sweep116 extend.NtExtendSection.1P | wrong |
| files.c:2173 | 206 | 3 | run4 sweep116 extend.long_relative_name.299.CreateDirectoryA | wrong |
| ntdll.c:1429, 1430 (DeleteFile of folder\nul and nul) | 5 | 87 | run4 sweep116 devnames.folder.nul.DeleteFile, devnames.bare.nul.DeleteFile | wrong |
| ntdll.c:1435 (CreateDirectory of folder\nul) | FALSE/5 | TRUE, nothing made | run4 sweep116 devnames.folder.nul.CreateDirectory | wrong |
| wave_1274_ioctl_steam_sibs.c:546 | 234, 24 bytes | 122, count untouched | run1 sweep111 reparse.junction.get.DeviceIoControl.24 | right |
| wave_1274_ioctl_steam_sibs.c:548 | Internal 80000005, High 24, event set | Internal 0x103, High 0, event not set | run1 sweep111 reparse.junction.get.DeviceIoControl_iocp.24 | other: Internal 0, so the line fails too |
| wave_1274_ioctl_steam_sibs.c:555, 579 | a packet with 234 and 24 bytes | no packet (258) | run1 sweep111 reparse.junction.get.DeviceIoControl_iocp.24, NtFsControlFile_iocp.24 | right |
| wave_1274_ioctl_steam_sibs.c:573 | 80000005, IOSB filled | C0000023, IOSB untouched, event not set | run1 sweep111 reparse.junction.get.NtFsControlFile_iocp.24 | right |
| wave_1066_sweep85_86_core.c:97 (GetVolumeInformationW, room for 2) | TRUE | 0/24, nothing filled | run1 sweep111 volinfo.fsname.by_path.2 | right |
| wave_1063_wine_conf_http_wic.c:184, 185, 186, 190 | ~0 | 90000 | run1 sweep111 winhttp.2set_on_session.query.{request,connect,session}.response, 3response_on_request.query.connect.response; run5 sweep118 timeouts.a0.fresh.* | wrong |
| wave_1063_wine_conf_http_wic.c:192 | 48880 | 57005 | run1 sweep111 winhttp.4response_on_session.query.session.response | right |
| wave_965.c:56 (i386) | 16-byte aligned | x86 8-byte aligned, x64 16 | run1 sweep111 heap.HeapAlloc.process.* | right |
| wave_949.c:266 | size 4000 | 11000 | run1 sweep111 nls.type11.id1252 | right |
| wave_949.c:268 | size 10000 | E000 | run1 sweep111 nls.type12.id1 | wrong |
| wave_949.c:270 | success, 4000 | C00000EF | run1 sweep111 nls.type9.id0 | wrong |
| wave_949.c:276, 280 | the same pointer every time | a new view every time | run1 sweep111 nls.type11.id1252, nls.type12.id1 (same_pointer=0) | right |
| wave_905.c:410 (x64) | handle zeroed | x64 unchanged, x86 zeroed | run1 sweep111 openid.NtOpenThread.id_7FFFFFFE | right |
| wave_841.c:386 | 1168 | 87 | run5 sweep118 owner.GetOwnerModuleFromTcpEntry.pid_99999999.* | right (from the row; the test gave no output within 60 s) |
| procscope_581.c:271 | 1168 | 87 | run5 sweep118, same rows (id does not exist) | right |
| procscope_581.c:664 (x64; NtOpenProcess, own process id, wrong thread id) | C000000B and the handle zeroed | C000000B, x64 handle unchanged, x86 zeroed | run1 sweep111 openid.NtOpenProcess.own_pid_wrong_tid | right |
| wave_1028_audit29_31.c:199 | no context | the old context stays | run3 sweep112 wgl.dc_without_format | right |
| wave_1335_track4_pass4_opengl32.c:360 | 6 | 2004 | run3 sweep112 wgl.dc_destroyed_window, wgl.current_window_destroyed | wrong |
| test_user32_win_msg_1434.c:361 | 1, 0, 1 | 0x8000, 0, 0 | run3 sweep112 flash.FlashWindow.active.invert110 (three_times) | wrong |
| wlhints.c:1741, 1752 | 1400 | 87 | run3 sweep112 flash.bad.hwnd_null, flash.bad.FlashWindow_null | wrong |
| wlhints.c:1756 | 0 | 0x8000 | run3 sweep112 flash.wlhints_1759 (return value) | wrong |
| wlhints.c:1757 | 1 | 0x8000 | run3 sweep112 flash.wlhints_1759 (FlashWindow_b) | wrong |
| wave_1167_wayland_u32_gdi_clip_repeat.c:380 | FALSE | raises C0000005 | run3 sweep112 gdiptr.ExtTextOutW.string.noaccess | wrong |
| console.c:131 | 0/12 | raises C0000005 | run5 sweep118 console.WriteConsoleOutputW.null (1x1 cells; the test uses 3x2) | wrong |
| console.c:285 | 87 | 998 | run5 sweep118 console.ReadConsoleInputW.null | wrong |
| console.c:330 | 12 | 998 | run5 sweep118 console.WriteConsoleInputW.null | wrong |
| wave_1039_libuv_v1.c:265 | 87 | 998 | run5 sweep118 console.WriteConsoleInputW.null | other: 12 (from the row; the test gave no output within 60 s) |
| vcredist.sh "physx installed but not in this process's PATH" | PATH = C:\windows\system32;the PhysX directory (a system Path of one entry) | the system Path in a process: C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0 (the message is cut there) | run5 own-tests/classified.tsv wave_1252_path_reg_winrt.c:289 | right; the line now asks for the whole registry Path |

## addrspace.c
All rows run1 sweep111 `vm.<nolaa or laa>.`; `lim` = highest application address + 1. The i386 build exists without (addrspace) and with LAA (addrspace_laa). x64 counts as LAA.
| line | expects | Windows | row | Titania |
|---|---|---|---|---|
| 130 (i386) | 87 | 487 | VirtualAlloc.lim.10000.r | wrong |
| 135 (i386, only without LAA) | 87 | 487 | nolaa.VirtualAlloc.80000000.10000.rc | wrong |
| 141 (i386) | 87 | 487 | VirtualAlloc.lim-10000.20000.r | wrong |
| 150, 152 (i386) | C00000F0 | C0000018 | NtAllocateVirtualMemory.lim.10000.r, nolaa.NtAllocateVirtualMemory.lim+10000.1000.r | right |
| 154 (i386) | C00000F2 | C0000018 | NtAllocateVirtualMemory.lim-10000.20000.r | right |
| 158 | 8 | 487 (x64 without LAA 87) | VirtualAlloc.null.max_app | wrong |
| 187 | 87 | 487 (x64 without LAA 87) | MapViewOfFileEx.lim-10000.0 | wrong |
| 192 (i386) | C00000F1 | C000000D | nolaa.NtMapViewOfSection.lim+10000.0, laa.NtMapViewOfSection.lim.0 | right |
| 200 | a reserved region of 10000 | 0/87 | VirtualQuery.lim | wrong |
| 202 | the same region | x64 and i386 LAA 0/87; i386 without LAA base 7FFF8000, allocation 7FFF0000, size 7FFF8000 | VirtualQuery.lim+8000 | wrong |
| 206 (i386 without LAA) | 0/87 | region base 80000000, size 7FFF0000 | nolaa.VirtualQuery.lim+10000 | wrong |

## Probably wrong, not measured in exactly this form
- ntdll.c:1432 (MoveFileEx onto folder\nul with MOVEFILE_REPLACE_EXISTING, expects 5): without the flag Windows gives 183 (run4 sweep116 devnames.folder.nul.MoveFileEx). ntdll.c:1458, 1460, 1462 (_wunlink, _wrename, _wmkdir expect EACCES) rest on these calls: 87, 183 and TRUE would give other results. Lines 1431, 1433, 1436, 1437, 1457, 1459, 1463 use calls that were not measured. In the test a real file named nul lies in the folder; in the probe it did not.
- procscope_581.c:667, 669 (x64, ids with upper bits; the handle must be zero): the same rule as line 664, but such ids were not measured. Both fail today.
- console.c:103, 114 (null count pointer): not measured.

## Proven right (do not touch)
gdi.c:1874; wave_1040:334; wave_1167:373, and 379, 381 when the array starts in the bad page; wave_1223:180, 186; wave_1404:676; test_user32_win_msg_1434.c:445; nonclient.c:274, 364; wave_841:214, 384; wave_1091:122-128; timeout_sweep_640.c:437; ntdll.c:1438 (nul and lpt1 have attribute 32), 1456; wininet.c:2329; files.c:2099-2107, 2215, 2218; wave_1008:84, 88; wave_1047:73; unload.c:263; wave_1066:139-143; wave_1232:189, 191; process.c:890-902, 904-912; audit_vm_seh.c:247, 251, 278; wave_1063:188, 189, 191; wave_1335_track4_pass4_opengl32.c:361; wlhints.c:1743, 1746, 1749, 1759 (1759 fails on Titania: its code is wrong there); addrspace.c:160, 162, 164.
