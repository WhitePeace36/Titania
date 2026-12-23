# Run 1: real Windows Server 2025 Datacenter, 10.0.26100.34034, x64 and x86, elevated account (2026-12-23)
Raw data in run1/ (sweep111_win26100_<arch>.tsv; Titania 9bdeee4b9 with the same binaries: sweep111_titania-9bdeee4b9_<arch>.tsv). Ran twice per arch. x64 and x86 agree unless noted. Quote edition and file when using a value as proof.

## Exports (Q1, 17, 30, 31)
- xinput1_4 #100-104, 108, 109: no name. xinput9_1_0 ends at #5. xinput1_1/1_2/1_3 are not part of Windows, so tests/xinput.c:193 cannot be decided here.
- uxtheme #132, 133, 135-138: no name.
- GetProcAddress for a function that the DLL does not export: always NULL / 127. (advapi32 does export RegOpenKeyExW.) Titania finds CreateFileW, NtClose etc. through advapi32, cryptbase, cryptsp: bug.
- Full dump: q1440_exports_<arch>.tsv; 89 (x64) / 79 (x86) requested files do not exist on the runner and are marked.

## WoW64 numbers (Q26, 32), x86; Titania's are wrong (src/syscall.cpp:91-96)
1E9 CsrClientConnectToServer, 1EA CsrIdentifyAlertableThread, 1EB CsrClientCallServer, 1EC CsrAllocateCaptureBuffer, 1ED CsrFreeCaptureBuffer, 1EE CsrAllocateMessagePointer, 1EF CsrCaptureMessageBuffer, 1F0 CsrCaptureMessageString, 1F1 CsrGetProcessId, 1F2 CsrVerifyRegion, 1F3 DebuggerCall, 1F4 GetCurrentProcessorNumberEx, 1F5 GetNativeSystemInformation, 1F6 QueryInformationProcess64, 1F7 AllocateVirtualMemory64, 1F8 ReadVirtualMemory64, 1F9 WriteVirtualMemory64, 1FA CallFunction64, 1FB IsProcessorFeaturePresent, 1FC GetCurrentProcessorNumber (all with the prefix NtWow64). 1FC is the highest. Calling 1FD-204 returns C0000005, not C000001C. x64: highest stub 1E8; past the end comes in run 2.

## Tests proven wrong
- wave_1274:546, 548, 555, 573, 579 (24-byte GET_REPARSE_POINT): 122 / C0000023 below 28 bytes. wave_1066:139-143 is right.
- wave_1066:97 (by path, 2 characters): fails with 24 and fills nothing (Titania is right).
- wave_1063:184-186, 190: an unset RECEIVE_RESPONSE_TIMEOUT reads 90000, not ~0. :192: with RECEIVE_TIMEOUT 0xDEAD, setting 48880 reads back 57005. Fits "the larger of the two" (0 -> 57005, 90000 -> 90000, 100000 -> 100000, -1 -> -1); the rule itself is an interpretation.
- wave_965:56, i386 only: HeapAlloc is 8-byte aligned, also with 0x10000 (HEAP_CREATE_ALIGN_16). x64 always 16.
- wave_949:266, 268, 270, 276, 280: sizes 0x11000 (11/1252) and 0xE000 (12/1), 9/0 fails with C00000EF, every call returns a NEW view.
- wave_905:410, x64 only: NtOpenThread leaves the handle unchanged; on x86 it is zeroed. wave_1232:189/191 is right on both.
- addrspace.c, i386: 130, 135, 141 -> 487; 150, 152, 154 -> C0000018; 187 -> 487; 192 -> C000000D. Both arches: 158 -> 487 (x64 with LAA), 200 -> VirtualQuery of max+1 fails with 87. 187 is 487 with LAA on x64 too (87 without). 160, 162 right, 164 fits. 202 wrong on x64 and on i386 with LAA (fails with 87); on i386 without LAA the region runs from 7FFF0000 to FFFEFFFF, so 206 is wrong there too.
Proven right: wave_1047:73 (sendto 255.255.255.255 without SO_BROADCAST: 10013); unload.c:263 (Sequence + 1).

## Titania differs
- user32 is never unloaded (Q11): after FreeLibrary user32, gdi32, gdi32full, win32u stay and are not in the unload ring. The ring pointer is NULL until the first unload. Loading user32 also loads gdi32 and gdi32full; Titania does not.
- ReadDirectoryChangesW (Q5): a replacing rename is REMOVED:target; OLD; NEW. A move to another folder in the tree is REMOVED + ADDED, never OLD/NEW. With the last-write filter the parent folder is MODIFIED before and after. Titania's result for the same rename changes from run to run. More events than the buffer holds: 1st call one event, 2nd call 0 bytes. Misaligned buffer: TRUE on x64, Titania 998.
- Files and sections (Q4, 15), 4 KiB clusters: SetEndOfFile checks space: 112 up to 16T-64K, 87 from 16T. A sparse file grows up to 16T-64K. File sections: 112 / C000007F, from 16T 87 / C000000D, above 16P 8 / C0000040. Titania grows a normal file to 2P. A 4 TiB section on a sparse file with less free space works on x64; on x86 sometimes 1450 (kernel memory).
- Volume names: buffers of 0 and 1 characters give 234, a too small label buffer fails; Titania succeeds.
- Datagrams: 127.255.255.255 needs no SO_BROADCAST; sendto 0.0.0.0 is 10049.
- NtOpenThread with null OBJECT_ATTRIBUTES: C0000005 (Titania succeeds). NtOpenProcess accepts an odd pid.
- x64 program without LAA: a block without a wished address (MEM_TOP_DOWN) lies below 2 GiB; Titania gives one above 4 GiB. An explicit address still works far above (VirtualAlloc at 7FFFFFFE0000 succeeds, max application address stays 7FFFFFFEFFFF), but 7FFF0000-FFFFFFFF is one reserved region and gives 487. Sizes that do not fit below 2 GiB fail with 87 (7FFF0000 bytes: 487). Details in run 2.
Not comparable: open of a process with an empty DACL succeeded (probably the debug privilege); pid 4 with full access C0000022 (handle unchanged on x64, zeroed on x86).
