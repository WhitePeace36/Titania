# Run 2: real Windows Server 2025 Datacenter, 10.0.26100.34034, x64 and x86, elevated account (2026-12-23)
Raw data in run2/ (sweep113 = files and volumes, sweep114 = timers, sockets, objects; `<suite>_win26100_<arch>.tsv`; Titania 9bdeee4b9 with the same binaries: `<suite>_titania-9bdeee4b9_<arch>.tsv`). Results commit c158fd8ce2e31053b804e5c5df7e40a24deb0713. Ran twice per arch. x64 and x86 agree unless noted. C: is NTFS with 4 KiB clusters. Session 2, no wave device. The GUI program (sweep112) did not link in this run; its questions (2, 6, 8, 9, 16, 25, 27, 36, 39-44) are in run 3.

## Tests proven wrong
- tests/process.c:903, i386 only: NtQueueApcThreadEx(GetCurrentThread(), (HANDLE)1, ...) is C0000008, not C00000BB. Lines 890-902 and 904-912 are right on both (i386: QueueUserAPC2 flags 1 is 0/50; NtQueueApcThreadEx2 flags 1 and 3 C00000BB, flags 2 C000000D).
- tests/audit_vm_seh.c:271 (from run 1): CreateFileMapping of 1 PiB on a file is 87, not 112. Up to 16T-64K it is 112, from 16T on 87 (4 KiB clusters). Line 243 (NtExtendSection, 1 PiB, C000007F) was not measured itself; NtCreateSection gives C000000D there. 247 and 278 (free + 1 GiB) are right.
- Searched for other contradictions: timers, AF_UNIX, multicast, hard links, ReplaceFile, renames, loading, time zone. None found. files.c:2099-2107 (FileRenameInfoEx) and wave_1008:84, 88 (ReplaceFile 32) are right. files.c:2173 (CreateDirectoryA, 299 characters, 206) was not measured in this form; it goes into run 4.

## Full volume (Q18), 64 MB NTFS
- SetEndOfFile, FileEndOfFileInfo and FileAllocationInfo reserve the space at once (free space sinks by the asked size); a write inside the reserved range works later on a full volume. More than the free space: 112, NtSetInformationFile C000007F, size unchanged.
- WriteFile larger than the room: 112, 0 bytes written, nothing appended (no partial write). NtWriteFile C000007F, IO_STATUS_BLOCK untouched. Overwriting existing data works.
- CreateFileMapping that extends 112, NtCreateSection C000007F. CopyFile 112, no target left; over an EXISTING target the old target is gone too. MoveFileEx from another volume 112, source kept. CreateDirectory 112 (when the MFT is full too). RegSaveKeyEx 112, an empty file stays. RegSetValueEx with 600 kB in an app hive 112. RegFlushKey 0. A new empty file still works.
- Not valid: WritePrivateProfileString (space had become free before it), CreateHardLink (its source was gone). Both again in run 3.

## Views that cannot be paged (Q19)
Always C0000006 with 3 parameters: [0 read or 1 write, address, NTSTATUS].
- Hole of a sparse file on a full volume: C000007F, for reading as well as for writing. FlushViewOfFile and FlushFileBuffers succeed.
- Volume dismounted while mapped: C000026E. ReadProcessMemory 299 with 0 bytes; WriteFile from such a page 999; ReadFile and WriteFile on the old handle 21; FlushViewOfFile succeeds.
- Disk detached while mapped, and a write-protected disk: diskpart refused the detach; again in run 3. The rows `gone.detach.*` and `readonly.*` of run 2 are meaningless.

## Rename, link, replace (Q20, 21)
| case | Windows | Titania |
|---|---|---|
| other volume, no COPY_ALLOWED; FileRenameInfo(Ex); hard link; directory | 17 | not run |
| other volume, COPY_ALLOWED: target exists / parent missing / source not shareable / directory | 80 / 3 / 32 and no target left / 5 | not run |
| the same with a read-only source | works, source gone | not run |
| target inside itself / in its own child folder | 87 / 5 | 3 / 3 |
| parent of the target is a file | 87 | 3 |
| MoveFileEx without REPLACE, source open without sharing, target exists | 32 | 183 |
| replacing: target open (any sharing), read-only, or a directory | 5 | 5 |
| replacing: a directory over a file | works | works |
| FileRenameInfoEx REPLACE+POSIX: target open without delete sharing | 32 | 5 |
| ... directory over a file / empty directory / full directory | 267 / works / 145 | works / 5 / 5 |
| FileRenameInfo with an empty name | 123 | 24 |
| new name in a folder without any access | 5 | works |
| CreateHardLink: missing parent | 3 | 2 |
| CreateHardLink: number of names of one file | 1024, then 1142 | no limit |
| CreateHardLink on FAT32 | 1 | not run |
| ReplaceFile: backup parent missing, backup is a directory | 1175 | 1176 |
| ReplaceFile: backup open without sharing | 1175, nothing changed | works |
| ReplaceFile: backup is the replaced file | 1176, nothing changed | works |
| ReplaceFile: parent of the replaced file missing | 3 | 2 |
| ReplaceFile: replacement on another volume / only the backup on another volume | 1176 / 1175 | not run |
Same on both: ReplaceFile 32 when either file is open without delete sharing, 5 when either is read-only or a directory. 1177 never occurred.
- Name of 256 characters (with \\?\): as the last part 123 / C0000033 (FindFirstFile 87; Titania 2); as a folder on the way 3 / C000003A (Titania 123 / C0000033), but FindFirstFile and MoveFile 123. 255 characters work. LoadLibrary 126.
- Without \\?\ a path over MAX_PATH: CreateFile, MoveFileEx, CreateHardLink 3; SetFileInformationByHandle(rename) 206. Titania: 2, 206 or success.

## Sockets (Q22, 23)
| AF_UNIX | Windows | Titania |
|---|---|---|
| connect: missing path | 10061 | 10022 |
| connect, bind: missing folder | 10050 | 10022 |
| connect: a normal file, a dead socket file, bound but not listening | 10061 | 10061 |
| connect: directory, empty path | 10022 | 10061 |
| bind: directory / existing file or in use | 10022 / 10048 | 10048 / 10048 |
A non-blocking connect gives the error at once, SO_ERROR stays 0 (Titania sets it), select reports an exception. ConnectEx fails at once with the same code and Internal stays 0x103 (Titania: 997, then the error). A non-blocking connect to a listener: 10035, then writable. Full backlog: run 3.
- IP_ADD_MEMBERSHIP: foreign interface, unknown index or no multicast group 10049 (Titania 10022); joining twice 10022 (Titania 10048); interface 255.255.255.255 works (Titania 10022). Leaving a group that was not joined 10049.
- bind: foreign address, 224.0.0.1, 255.255.255.255 and 127.255.255.255 all 10049 (Titania accepts 224.0.0.1 and 127.255.255.255). 127.0.0.2 works. Overlapped sockets the same.

## Limits and loading (Q24, 26)
- Write at or past 16T-64K: 87 (Titania writes); one byte below: 112 for a normal file, works for a sparse one. FAT32: all 112 on a small volume; the 4 GiB limit is in run 3.
- More than the commit limit: VirtualAlloc, CreateFileMapping 1455; NtAllocateVirtualMemory, NtCreateSection C000012D; HeapAlloc 8. Titania grants all.
- i386 without free addresses: LoadLibrary (also as data file), VirtualAlloc, CreateThread, MapViewOfFile, HeapAlloc, HeapCreate: 8; NtAllocateVirtualMemory C0000017.
- Unreadable file or a directory: LoadLibrary(Ex) 5 (Titania 193); CreateProcess 5 (Titania starts the unreadable file). File open without sharing: 32 for all (Titania: LoadLibraryEx as data file or image resource and CreateProcess succeed).
- Text, empty or cut-off image: 193; an empty file as data file 1006; a cut-off image and one for another machine load as data file. CreateProcess: 193, other machine 193 on x64 and 216 on i386 (Titania starts both).
- System call numbers, x64: 1E9-FFF and 2FFF C000001C; 2000 and 4000 behave like 0; 1FFF and 3FFF end the process with C000041D. i386 through the gate: 1FD-FFF, 2000, 4000 C0000005; 1FFF C000000D; 2FFF and 3FFF raise C0000005.

## Named objects (Q28, 37)
- Any create or open with a name of another type: error 6 / C0000024, also completion ports, also with OBJ_OPENIF, also NtCreateWaitCompletionPacket. Same type: 183; Nt call C0000035, with OBJ_OPENIF 40000000. Titania keeps completion ports (and wait packets) apart: the creates succeed, the opens say "not found".
- Two threads, one name, 300 rounds: exactly one "created", always the same object; CreateService 30 rounds: exactly one succeeds, the other 1073. Titania: CreateFile OPEN_ALWAYS and CREATE_ALWAYS report "created" twice in 286 and 293 of 300 rounds; events, mutexes and sections are often two different objects by CompareObjectHandles (the same one in 9, 158 and 284 of 300); job objects: 22 rounds in which nobody "created".

## Waiting (Q29, 33, 35)
- One timer holds ONE pending completion routine: periodic 5 ms, 100 ms without an alertable wait, then SleepEx(0, TRUE): 1 callback with the time of the first expiry (Titania 18-20 callbacks). The next expiry queues again.
- CancelWaitableTimer/NtCancelTimer and SetWaitableTimer/NtSetTimer remove a routine that is due but has not run (Titania still runs it). CloseHandle does not remove it.
- NtSetTimer previous state: 1 when it had expired. NtCancelTimer state: 1 after one expiry, 0 for the cancelled periodic timer (Titania 1).
- Overlapped read with a completion routine, 1500 rounds: once Internal is no longer 0x103, SleepEx(0, TRUE) always runs the routine for WSARecv and for ReadFileEx on a file. On a PIPE it was not yet queued in 1495 (x64) and 1497 (i386) rounds and came later each time. So a program cannot count on it for pipes. Titania (varies with the build and the load): 163 to 1317 misses for WSARecv, 22 to 78 for the pipe, 0 for the file.

## Time zone (Q38)
GetLocalTime, FileTimeToLocalFileTime and SystemTimeToTzSpecificLocalTime(NULL) follow SetTimeZoneInformation and SetDynamicTimeZoneInformation at once, in the caller and in a process that already runs. Titania: only SystemTimeToTzSpecificLocalTime, only in the caller.

## x64 program without LARGE_ADDRESS_AWARE
Everything lies below 2 GiB: stack, TEB, PEB, process parameters, heaps, exe, kernel32, kernelbase, user32, winhttp, VirtualAlloc, MapViewOfFile, thread stacks. ONLY ntdll stays high (00007FFB...). MEM_TOP_DOWN starts just under 2 GiB (7F0F0000). About 1.4 GiB can be reserved in 16 MiB pieces, then error 8 (Titania: no limit, all above 4 GiB). GetSystemInfo, GetNativeSystemInfo and GlobalMemoryStatusEx still report 00007FFFFFFEFFFF and 7FFFFFFE0000. i386 without it: maximum 7FFEFFFF, native maximum FFFEFFFF.

## Could not be answered
- Q34 (reset while a callback runs): the runner has no wave device (waveOutOpen 2, waveInOpen 2, midiOutOpen 1 with one MIDI device reported).
- "not run" for Titania means: it has no second volume or virtual disk in the sandbox. The multicast rows with interface 0 cannot be compared there either (no network).
