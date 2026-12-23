# Run 4: real Windows Server 2025 Datacenter, 10.0.26100.34034, x64 and x86, elevated account (2026-12-23)
Raw data in run4/ (sweep116 = files, pipes, names; sweep117 = sockets, messages, limits; `<suite>_win26100_<arch>.tsv`; Titania 9bdeee4b9 with the same binaries: `<suite>_titania-9bdeee4b9_<arch>.tsv`). Results commit fd56259c40afc611707a091ac4d3b92c02fe2a77. Ran twice per arch. x64 and x86 agree unless noted. Wrong test lines of all runs: TESTS-PROVEN-WRONG.md.

## Sockets that cannot receive (Q45), complete with run 5
ReadFile and ReadFileEx do not give Winsock codes but the NTSTATUS turned into a Win32 code. Titania gives 100xx everywhere.
| TCP or UDP socket | ReadFile(Ex) | recv, WSARecv | Titania ReadFile |
|---|---|---|---|
| not connected, bound, listening | 59 | 10057 | 10057 |
| after shutdown(SD_RECEIVE), also bound UDP | 233 | 10058 | 10058; without OVERLAPPED it hangs |
| the same, unread data was there | 64 (connection is dead: WriteFile 64 too) | 10053 | 10058, or the data |
| peer closed | TRUE, 0 bytes | 0 | same |
| unbound UDP, before or after shutdown | 87 | 10022 | 10022 / 10058 |
| after shutdown(SD_SEND) | waits, as recv does | waits | same |
- A socket made with WSA_FLAG_OVERLAPPED: ReadFile and WriteFile WITHOUT an OVERLAPPED always give 0/87, whatever the state. Titania does the I/O.
- A refused overlapped call leaves Internal at 0x103 (ReadFile, WSARecv); ReadFileEx leaves it at 0. Titania always 0.
- WriteFile on an unconnected socket without WSA_FLAG_OVERLAPPED: 59.

## Files that are mapped (Q46)
The same for a view or section in this process or another one, for read-write and read-only sections, for section only, view only or both:
- Smaller, zero or a size within the same page (SetEndOfFile, FileEndOfFileInfo, FileAllocationInfo, CREATE_ALWAYS, TRUNCATE_EXISTING): 0/1224; NtCreateFile OVERWRITE and SUPERSEDE C0000243. Size unchanged.
- Larger: works. DeleteFile, MoveFileEx over it, opening for writing and WriteFile: work.
- SEC_IMAGE (also with only the view left): opening for writing, CREATE_ALWAYS, TRUNCATE_EXISTING 32 (C0000043); DeleteFile and MoveFileEx over it 5.
Titania: FileEndOfFileInfo and FileAllocationInfo shrink a mapped file; a mapping in ANOTHER process protects nothing; an image with only the view left can be written, truncated and deleted; MoveFileEx replaces a mapped image.

## NtCreateFile, file against directory (Q47)
| existing | options | result |
|---|---|---|
| file | DIRECTORY, CREATE | C0000035 (Titania C0000103) |
| file | DIRECTORY, OPEN or OPEN_IF | C0000103 |
| directory | NON_DIRECTORY, every disposition, also CREATE | C00000BA |
| directory | no option: SUPERSEDE, CREATE, OVERWRITE(_IF) | C0000035 |
| any | DIRECTORY with SUPERSEDE or OVERWRITE(_IF); both options | C000000D |
IO_STATUS_BLOCK is untouched on failure. Titania agrees in all other cases.

## Message numbers (Q48)
Up to 0x1FFFF everything works. From 0x20000 on PostMessage, PostThreadMessage, SendMessage, SendNotifyMessage, SendMessageCallback and DispatchMessage are 0/87 and nothing arrives; SendMessageTimeout is 0 with the last error untouched. PeekMessage accepts such filter numbers. Titania passes all 32 bits.

## Device names as a target (Q49)
"folder\" = in a folder, "bare" = the plain name. con.txt, nul.txt, com1.txt, com0 are normal names everywhere, and so are con, aux, com1, lpt1, conin$ IN A FOLDER; only nul is a device there.
| name | CreateHardLink, FileRenameInfo | MoveFileEx | CreateDirectory | CopyFile | DeleteFile |
|---|---|---|---|---|---|
| nul (folder or bare) | 17 | 183 | TRUE, nothing made | TRUE | 87 |
| con | 87 | 183 | 267 | TRUE | 5 |
| aux, com1, lpt1 (no such port) | 2 | 183 | 267 | 2 | 2 |
| conin$ | 17 | 183 | TRUE, nothing made | 6 | 5 |
Titania: MoveFileEx, CreateDirectory and DeleteFile 5 for all of these; CreateHardLink and FileRenameInfo really make files with these names; CopyFile to con 5.

## Handles without SYNCHRONIZE (Q50)
Hung here; answered in run 5.

## Closing a handle with a running request (Q51)
Directory watch, unbuffered write, oplock, waiting lock: 60 rounds each, never late: share mode, delete on close, RemoveDirectory, own locks and the awaited range are all free as soon as CloseHandle returns. Titania: same, except the share mode after closing a handle with a waiting lock (32 in one round of 60), and the oplock request ends at once instead of waiting.

## Pipes and locks (Q52)
| running call | other end closed | own handle closed | CancelIoEx, CancelSynchronousIo | DisconnectNamedPipe |
|---|---|---|---|---|
| blocking ReadFile, WriteFile (CreatePipe, named) | 0/109 | CloseHandle WAITS until the call ends; neither returns | 0/995 | waits too |
| overlapped read | C000014B, 109 | C000014B | C0000120, 995 | C00000B0, 233 |
| overlapped write | C000014B, 109 | stays pending while the other end is open | C0000120, 995 | C00000B0, 233 |
| waiting LockFileEx, ConnectNamedPipe, ReadDirectoryChangesW on a synchronous handle | - | CloseHandle waits | 0/995; the range is free afterwards | - |
LockFile never waits. Titania: the close returns at once and the call ends with 109, 233 or 995 (CreatePipe: the call keeps hanging); a blocking write whose reader goes away gives 232 for a named byte pipe and TRUE with 65536 bytes for CreatePipe.

## Full volume for programs (Q53), 64 MB NTFS
CopyFile2 80070070, no target. CopyFileEx of a file with a stream 0/112, no target. Writing a stream 0/112. SetFileSecurity: small works, 60000 bytes 0/112 and the old descriptor stays. Certificate file store: adding works, the commit fails with 112, the file keeps its old 2 bytes. WritePrivateProfileString: a small new file works (stored inside the MFT record), 16000 characters 0/112 with 0 bytes.
CopyFile2 with a callback (empty volume): CANCEL at chunk started, chunk finished, stream started, stream finished: 800704D3, no target left, an existing target is gone too. 4 callbacks for a small file: stream started, chunk started, chunk finished, stream finished. Titania never calls the callback.

## StdFont (Q54)
Save writes 11 bytes + the name, for "Tahoma" 01 0000 02 BC02 44420100 06 "Tahoma" (version, character set, flags, weight 700, size 82500, length, name); GetSizeMax 43 always; IsDirty S_OK always (also after Save with clear and after Load). A name of 34 characters: OleCreateFontIndirect fails with 800A017C. Titania: writes 0 bytes, GetSizeMax 32, S_FALSE, accepts the long name.

## Packages, INF, security (Q55)
- TryCreatePackageDependency: framework not installed, bad or empty family 80670016; with DoNotVerifyDependencyResolution S_OK; null family or null artifact for a file 80070057; missing file or key as lifetime 8007078B. Titania: S_OK for missing packages and lifetimes.
- SetupVerifyInfFile: missing file 0/2; directory E0000003; text file E0000100; unsigned INF 0/87; null name 0/87; system INF TRUE with catalog and signer. Titania: TRUE for all but null.
- CoInitializeSecurity: before CoInitialize 800401F0; second call and after the first marshalling 80010119. Titania: S_OK.

## Last error (Q56)
- GetWindowText, GetWindowTextLength, InternalGetWindowText of a window without title: 0, last error UNTOUCHED (also of another thread's window and the desktop). Bad window 0/1400, and the buffer gets an empty string (Titania leaves it).
- Window without scroll bars: GetScrollInfo, GetScrollPos, SetScrollPos(SB_VERT) 0/1447; GetScrollRange(SB_VERT) TRUE with 0, 0 and last error 1447. SB_CTL on such a window: untouched (GetScrollRange does not write its output then). Titania: GetScrollPos and SetScrollPos leave the last error untouched; the desktop window is refused with 1400 by many calls.
- GetProp of a missing property 0/2; GetDlgItem 0/1421.

## Job memory limits (Q57)
100 MB, as process and as job limit: VirtualAlloc 0/1455, NtAllocateVirtualMemory C000012D, HeapAlloc and malloc NULL/8, HeapCreate 0/8, CreateThread with a committed stack 0/1455; reserving works. When everything is used up: CreateThread, MapViewOfFile 1455, CreateProcess 1450 (x86: stack overflow C00000FD in the caller), LoadLibrary 1455 or 8 (x86 1455 with the process limit, x64 8). CreateFileMapping of the page file (300 MB) and CreateEvent still WORK: sections do not count. Titania ignores both limits.

## No handle left (Q58)
A process gets 16.7 million handles (5-7 s). Then CreateEvent, CreateFile, FindFirstFile, CreatePipe, CreateProcess, CreateThread, OpenProcess, CreateFileMapping, DuplicateHandle 1450 (DuplicateHandle sets the output to null); RegOpenKeyEx returns 1450; NtCreateEvent C000009A; socket 10055. Not run on Titania.

## Sections beyond the file system (Q26 rest)
NtExtendSection: up to 16T-64K C000007F; from 16T (also 1 PiB) C000000D; 1 EiB and -1 C0000040. The size argument is not changed on failure. A relative name of 240 to 299 characters: 3 in CreateDirectoryW/A, CreateFile, DeleteFile, GetFileAttributes, RemoveDirectory (the full path is longer than MAX_PATH). Titania: works up to 255, then 206.
