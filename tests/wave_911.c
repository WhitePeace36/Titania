/*
 * Wave 911 regression tests:
 *  1. THE FINALS packer bug #1 + Scan A siblings: start == NULL threads (NtCreateThreadEx /
 *     CreateThread), Win32StartAddress == NULL in cls 9 & cls 57, clean NtTerminateThread wake
 *     (no leak), plus NtSetInformationThread(ThreadAffinityMask, ~0u) / SetThreadAffinityMask.
 *  2. THE FINALS bug #2 + Scan B siblings: \Device\NamedPipe\ / \??\pipe / \\.\pipe\ directory
 *     enumeration via NtQueryDirectoryFile (cls 1 & 12), GetFileInformationByHandleEx,
 *     FindFirstFileW, NtQueryVolumeInformationFile (FILE_DEVICE_NAMED_PIPE / "NPFS"),
 *     NtQueryInformationFile on pipe dir, and clean rejection of pipe-end ops on pipe dir.
 *  3. PoE2 cursor GetDIBits regression: 32-bpp DDB & DIB section queried into a 44-byte
 *     BITMAPINFO at a PAGE_NOACCESS boundary and a reused 1-bpp-polluted BITMAPINFO
 *     ({0, 0x00FFFFFF, 0}), custom BI_BITFIELDS masks, BI_ALPHABITFIELDS in GetDIBits/SetDIBits,
 *     and CreateIconIndirect -> GetIconInfo -> GetDIBits alpha round-trip.
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OBJ_ATTR;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IO_SB;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID;

typedef struct {
    LARGE_INTEGER KernelTime, UserTime, CreateTime;
    ULONG WaitTime;
    void *StartAddress;
    CID ClientId;
    LONG Priority, BasePriority;
    ULONG ContextSwitches, ThreadState, WaitReason;
} SYS_THREAD_INFO;

typedef struct {
    SYS_THREAD_INFO ThreadInfo;
    void *StackBase, *StackLimit, *Win32StartAddress, *TebBase;
    ULONG_PTR Reserved2, Reserved3, Reserved4;
} SYS_EXT_THREAD_INFO;

typedef struct {
    ULONG NextEntryOffset, NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount, NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime, UserTime, KernelTime;
    USTR ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId, InheritedFromUniqueProcessId;
    ULONG HandleCount, SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize, VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage, PrivatePageCount;
    LARGE_INTEGER ReadOperationCount, WriteOperationCount, OtherOperationCount;
    LARGE_INTEGER ReadTransferCount, WriteTransferCount, OtherTransferCount;
} SYS_PROC_INFO;

typedef NTSTATUS (WINAPI *pfn_NtCreateThreadEx)(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
typedef NTSTATUS (WINAPI *pfn_NtQueryInformationThread)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pfn_NtSetInformationThread)(HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtTerminateThread)(HANDLE, NTSTATUS);
typedef NTSTATUS (WINAPI *pfn_NtClose)(HANDLE);
typedef NTSTATUS (WINAPI *pfn_NtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pfn_NtCreateFile)(HANDLE *, ACCESS_MASK, OBJ_ATTR *, IO_SB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtOpenFile)(HANDLE *, ACCESS_MASK, OBJ_ATTR *, IO_SB *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtQueryDirectoryFile)(HANDLE, HANDLE, void *, void *, IO_SB *, void *, ULONG, ULONG, BOOLEAN, USTR *, BOOLEAN);
typedef NTSTATUS (WINAPI *pfn_NtQueryInformationFile)(HANDLE, IO_SB *, void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtQueryVolumeInformationFile)(HANDLE, IO_SB *, void *, ULONG, ULONG);

static void init_ustr(USTR *u, const WCHAR *s)
{
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = n;
    u->MaximumLength = n + sizeof(WCHAR);
    u->Buffer = (PWSTR)s;
}

static void init_oa(OBJ_ATTR *oa, USTR *name)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
}

/* ---- Part 1: start == NULL threads + affinity mask ---- */
static void test_null_start_threads(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateThreadEx pCreateEx = (pfn_NtCreateThreadEx)GetProcAddress(nt, "NtCreateThreadEx");
    pfn_NtQueryInformationThread pQIT = (pfn_NtQueryInformationThread)GetProcAddress(nt, "NtQueryInformationThread");
    pfn_NtSetInformationThread pSIT = (pfn_NtSetInformationThread)GetProcAddress(nt, "NtSetInformationThread");
    pfn_NtTerminateThread pTerm = (pfn_NtTerminateThread)GetProcAddress(nt, "NtTerminateThread");
    pfn_NtClose pClose = (pfn_NtClose)GetProcAddress(nt, "NtClose");
    pfn_NtQuerySystemInformation pQSI = (pfn_NtQuerySystemInformation)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pCreateEx && pQIT && pSIT && pTerm && pClose && pQSI, "ntdll thread exports missing");
    if (!pCreateEx || !pQIT || !pSIT || !pTerm || !pClose || !pQSI) return;

    /* 1a. NtCreateThreadEx(NULL, NULL, CREATE_SUSPENDED | HIDE_FROM_DEBUGGER) */
    HANDLE h = NULL;
    NTSTATUS st = pCreateEx(&h, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), NULL, NULL, 0x5, 0, 0, 0, NULL);
    CHECK(st == 0 && h != NULL, "NtCreateThreadEx(NULL, NULL, 0x5) st=%#lx h=%p", (unsigned long)st, h);
    if (h) {
        BOOLEAN hidden = 0;
        ULONG ret = 0;
        st = pQIT(h, 17 /* ThreadHideFromDebugger */, &hidden, sizeof hidden, &ret);
        CHECK(st == 0 && hidden == 1, "ThreadHideFromDebugger st=%#lx val=%u", (unsigned long)st, (unsigned)hidden);

        void *w32 = (void *)(uintptr_t)0xdeadbeef;
        st = pQIT(h, 9 /* ThreadQuerySetWin32StartAddress */, &w32, sizeof w32, &ret);
        CHECK(st == 0 && w32 == NULL, "cls 9 Win32StartAddress st=%#lx val=%p (want NULL)", (unsigned long)st, w32);

        /* Verify SystemExtendedProcessInformation (cls 57) also reports Win32StartAddress == NULL for this thread */
        DWORD tid = GetThreadId(h);
        ULONG blen = 256 * 1024;
        BYTE *buf = (BYTE *)malloc(blen);
        if (buf) {
            st = pQSI(57 /* SystemExtendedProcessInformation */, buf, blen, &ret);
            if (st == (NTSTATUS)0xC0000004 && ret > blen) {
                blen = ret + 65536;
                buf = (BYTE *)realloc(buf, blen);
                st = buf ? pQSI(57, buf, blen, &ret) : st;
            }
            CHECK(st == 0, "NtQuerySystemInformation(57) st=%#lx", (unsigned long)st);
            if (st == 0 && buf) {
                DWORD pid = GetCurrentProcessId();
                int found_null = 0, found_main = 0;
                DWORD main_tid = GetCurrentThreadId();
                for (BYTE *p = buf;;) {
                    SYS_PROC_INFO *pi = (SYS_PROC_INFO *)p;
                    if ((DWORD)(ULONG_PTR)pi->UniqueProcessId == pid) {
                        SYS_EXT_THREAD_INFO *ti = (SYS_EXT_THREAD_INFO *)(pi + 1);
                        for (ULONG i = 0; i < pi->NumberOfThreads; i++) {
                            DWORD t = (DWORD)(ULONG_PTR)ti[i].ThreadInfo.ClientId.UniqueThread;
                            if (t == tid) {
                                found_null = 1;
                                CHECK(ti[i].Win32StartAddress == NULL,
                                      "cls 57 null-start thread Win32StartAddress=%p (want NULL)", ti[i].Win32StartAddress);
                            }
                            if (t == main_tid) {
                                found_main = 1;
                                CHECK(ti[i].Win32StartAddress != NULL, "cls 57 main thread Win32StartAddress is NULL");
                            }
                        }
                        break;
                    }
                    if (!pi->NextEntryOffset) break;
                    p += pi->NextEntryOffset;
                }
                CHECK(found_null && found_main, "cls 57 found_null=%d found_main=%d", found_null, found_main);
            }
            free(buf);
        }

        /* Clean terminate + wait + close (no leak/hang) */
        st = pTerm(h, 0x1234);
        CHECK(st == 0, "NtTerminateThread st=%#lx", (unsigned long)st);
        DWORD wr = WaitForSingleObject(h, 5000);
        CHECK(wr == WAIT_OBJECT_0, "WaitForSingleObject after terminate=%lu", wr);
        DWORD ec = 0;
        CHECK(GetExitCodeThread(h, &ec) && ec == 0x1234, "GetExitCodeThread ec=%#lx", (unsigned long)ec);
        CHECK(pClose(h) == 0, "NtClose failed");
    }

    /* 1b. Repeat NtCreateThreadEx(NULL, ...) + terminate to ensure no pthread/stack leak */
    for (int i = 0; i < 8; i++) {
        HANDLE th = NULL;
        st = pCreateEx(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), NULL, NULL, 0x5, 0, 0, 0, NULL);
        CHECK(st == 0 && th != NULL, "loop[%d] NtCreateThreadEx st=%#lx", i, (unsigned long)st);
        if (th) {
            CHECK(pTerm(th, (NTSTATUS)(0x100 + i)) == 0, "loop[%d] terminate", i);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "loop[%d] wait", i);
            pClose(th);
        }
    }

    /* 1c. CreateThread(..., NULL, ..., CREATE_SUSPENDED, ...) */
    DWORD ctid = 0;
    HANDLE ct = CreateThread(NULL, 0, NULL, NULL, CREATE_SUSPENDED, &ctid);
    CHECK(ct != NULL && ctid != 0, "CreateThread(NULL, CREATE_SUSPENDED) failed gle=%lu", GetLastError());
    if (ct) {
        void *w32 = (void *)(uintptr_t)0xdeadbeef;
        ULONG ret = 0;
        st = pQIT(ct, 9, &w32, sizeof w32, &ret);
        CHECK(st == 0 && w32 == NULL, "CreateThread(NULL) Win32StartAddress=%p", w32);
        CHECK(TerminateThread(ct, 77), "TerminateThread(ct) failed gle=%lu", GetLastError());
        CHECK(WaitForSingleObject(ct, 5000) == WAIT_OBJECT_0, "Wait ct failed");
        CloseHandle(ct);
    }

    /* 1d. NtSetInformationThread(ThreadAffinityMask, ~0u) & SetThreadAffinityMask */
    DWORD_PTR pm = 0, sm = 0;
    CHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm != 0, "GetProcessAffinityMask failed");
    if (pm) {
        ULONG_PTR mask = (ULONG_PTR)(DWORD)~0u;
        st = pSIT(GetCurrentThread(), 4 /* ThreadAffinityMask */, &mask, sizeof mask);
        CHECK(st == 0, "NtSetInformationThread(ThreadAffinityMask, ~0u) st=%#lx", (unsigned long)st);
        if (sizeof(ULONG_PTR) > sizeof(ULONG)) {
            DWORD_PTR prev = SetThreadAffinityMask(GetCurrentThread(), ~(ULONG_PTR)0 >> 3);
            CHECK(prev == pm, "SetThreadAffinityMask(~0>>3) prev=%#Ix want=%#Ix", (size_t)prev, (size_t)pm);
        }
        CHECK(SetThreadAffinityMask(GetCurrentThread(), pm + 1) == 0, "SetThreadAffinityMask(pm+1) should fail");
        SetThreadAffinityMask(GetCurrentThread(), pm);
    }
}

/* ---- Part 2: \Device\NamedPipe\ directory enumeration & pipe->dir consumers ---- */
static void test_named_pipe_dir_enum(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateFile pCreateFile = (pfn_NtCreateFile)GetProcAddress(nt, "NtCreateFile");
    pfn_NtOpenFile pOpenFile = (pfn_NtOpenFile)GetProcAddress(nt, "NtOpenFile");
    pfn_NtQueryDirectoryFile pQDF = (pfn_NtQueryDirectoryFile)GetProcAddress(nt, "NtQueryDirectoryFile");
    pfn_NtQueryInformationFile pQIF = (pfn_NtQueryInformationFile)GetProcAddress(nt, "NtQueryInformationFile");
    pfn_NtQueryVolumeInformationFile pQVIF = (pfn_NtQueryVolumeInformationFile)GetProcAddress(nt, "NtQueryVolumeInformationFile");
    pfn_NtClose pClose = (pfn_NtClose)GetProcAddress(nt, "NtClose");
    CHECK(pCreateFile && pOpenFile && pQDF && pQIF && pQVIF && pClose, "ntdll file exports missing");
    if (!pCreateFile || !pOpenFile || !pQDF || !pQIF || !pQVIF || !pClose) return;

    WCHAR pipe_short[64], pipe_full[96];
    swprintf(pipe_short, 64, L"w911_pipe_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(pipe_full, 96, L"\\\\.\\pipe\\%ls", pipe_short);

    HANDLE srv = CreateNamedPipeW(pipe_full, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  3, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed gle=%lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    /* 2a. NtCreateFile(\Device\NamedPipe\) */
    USTR un; OBJ_ATTR oa; IO_SB io = {};
    init_ustr(&un, L"\\Device\\NamedPipe\\");
    init_oa(&oa, &un);
    HANDLE pdir = NULL;
    NTSTATUS st = pCreateFile(&pdir, FILE_LIST_DIRECTORY | SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0x21 /* DIR | SYNC_NONALERT */, NULL, 0);
    CHECK(st == 0 && pdir != NULL, "NtCreateFile(\\Device\\NamedPipe\\) st=%#lx h=%p", (unsigned long)st, pdir);
    if (pdir) {
        /* Volume queries: FILE_DEVICE_NAMED_PIPE (0x11) and "NPFS" */
        ULONG dev[2] = {};
        st = pQVIF(pdir, &io, dev, sizeof dev, 4 /* FileFsDeviceInformation */);
        CHECK(st == 0 && dev[0] == 0x11, "FileFsDeviceInformation st=%#lx type=%#lx", (unsigned long)st, (unsigned long)dev[0]);

        BYTE fsbuf[64] = {};
        st = pQVIF(pdir, &io, fsbuf, sizeof fsbuf, 5 /* FileFsAttributeInformation */);
        ULONG fslen = *(ULONG *)(fsbuf + 8);
        CHECK(st == 0 && fslen == 8 && memcmp(fsbuf + 12, L"NPFS", 8) == 0,
              "FileFsAttributeInformation st=%#lx fslen=%lu", (unsigned long)st, (unsigned long)fslen);

        /* File info queries on pipe->dir */
        BYTE fbasic[40] = {};
        st = pQIF(pdir, &io, fbasic, sizeof fbasic, 4 /* FileBasicInformation */);
        CHECK(st == 0 && *(ULONG *)(fbasic + 32) == FILE_ATTRIBUTE_DIRECTORY,
              "FileBasicInformation st=%#lx attr=%#lx", (unsigned long)st, (unsigned long)*(ULONG *)(fbasic + 32));

        BYTE fstd[24] = {};
        st = pQIF(pdir, &io, fstd, sizeof fstd, 5 /* FileStandardInformation */);
        CHECK(st == 0 && fstd[21] == 1, "FileStandardInformation st=%#lx dir=%u", (unsigned long)st, (unsigned)fstd[21]);

        BYTE fname[64] = {};
        st = pQIF(pdir, &io, fname, sizeof fname, 9 /* FileNameInformation */);
        CHECK(st == 0 && *(ULONG *)fname == 2 && memcmp(fname + 4, L"\\", 2) == 0,
              "FileNameInformation st=%#lx len=%lu", (unsigned long)st, (unsigned long)*(ULONG *)fname);

        /* Pipe-end info queries on pipe->dir must be rejected cleanly */
        BYTE pinfo[40] = {};
        st = pQIF(pdir, &io, pinfo, 8, 23 /* FilePipeInformation */);
        CHECK(st == (NTSTATUS)0xC000000D, "FilePipeInformation on dir st=%#lx", (unsigned long)st);
        st = pQIF(pdir, &io, pinfo, 40, 24 /* FilePipeLocalInformation */);
        CHECK(st == (NTSTATUS)0xC000000D, "FilePipeLocalInformation on dir st=%#lx", (unsigned long)st);

        DWORD pf = 0, po = 0, pi_ = 0, pm_ = 0, pmode = PIPE_READMODE_BYTE;
        SetLastError(0);
        CHECK(!GetNamedPipeInfo(pdir, &pf, &po, &pi_, &pm_) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetNamedPipeInfo(pdir) gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!SetNamedPipeHandleState(pdir, &pmode, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetNamedPipeHandleState(pdir) gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!GetNamedPipeHandleStateW(pdir, &pf, NULL, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetNamedPipeHandleStateW(pdir) gle=%lu", GetLastError());
        BY_HANDLE_FILE_INFORMATION bhfi;
        SetLastError(0);
        memset(&bhfi, 0xCC, sizeof bhfi);   /* sweep130 pipedir.wave_911.NtCreateFile.good */
        CHECK(GetFileInformationByHandle(pdir, &bhfi) && GetLastError() == 0 && bhfi.dwFileAttributes == FILE_ATTRIBUTE_DIRECTORY &&
              bhfi.nNumberOfLinks == 1 && !bhfi.nFileSizeLow && !bhfi.dwVolumeSerialNumber,
              "GetFileInformationByHandle(pdir) gle=%lu", GetLastError());

        /* Enumerate with FileDirectoryInformation (cls 1) */
        BYTE dbuf[4096];
        int found_cls1 = 0, saw_dots = 0;
        for (;;) {
            memset(dbuf, 0, sizeof dbuf);
            st = pQDF(pdir, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, 1 /* FileDirectoryInformation */, FALSE, NULL, FALSE);
            if (st == (NTSTATUS)0x80000006 /* STATUS_NO_MORE_FILES */) break;
            CHECK(st == 0, "NtQueryDirectoryFile(cls 1) st=%#lx", (unsigned long)st);
            if (st != 0) break;
            for (BYTE *e = dbuf;;) {
                ULONG next = *(ULONG *)e;
                LONGLONG eof = *(LONGLONG *)(e + 40);
                LONGLONG alloc = *(LONGLONG *)(e + 48);
                ULONG attr = *(ULONG *)(e + 56);
                ULONG nlen = *(ULONG *)(e + 60);
                const WCHAR *nm = (const WCHAR *)(e + 64);
                if ((nlen == 2 && nm[0] == L'.') || (nlen == 4 && nm[0] == L'.' && nm[1] == L'.')) saw_dots = 1;
                if (nlen == wcslen(pipe_short) * 2 && memcmp(nm, pipe_short, nlen) == 0) {
                    found_cls1 = 1;
                    CHECK(attr == FILE_ATTRIBUTE_NORMAL, "pipe dir attr=%#lx", (unsigned long)attr);
                    CHECK(eof == 1 && alloc == 3, "pipe dir eof=%lld alloc=%lld (want 1, 3)", (long long)eof, (long long)alloc);
                }
                if (!next) break;
                e += next;
            }
        }
        CHECK(found_cls1 == 1 && saw_dots == 0, "cls 1 found=%d saw_dots=%d", found_cls1, saw_dots);

        /* Re-enumerate with FileNamesInformation (cls 12) + wildcard mask */
        USTR mask;
        init_ustr(&mask, L"w911_pipe_*");
        int found_cls12 = 0;
        BOOLEAN restart = TRUE;
        for (;;) {
            memset(dbuf, 0, sizeof dbuf);
            st = pQDF(pdir, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, 12 /* FileNamesInformation */, FALSE, restart ? &mask : NULL, restart);
            restart = FALSE;
            if (st == (NTSTATUS)0x80000006) break;
            CHECK(st == 0, "NtQueryDirectoryFile(cls 12) st=%#lx", (unsigned long)st);
            if (st != 0) break;
            for (BYTE *e = dbuf;;) {
                ULONG next = *(ULONG *)e;
                ULONG nlen = *(ULONG *)(e + 8);
                const WCHAR *nm = (const WCHAR *)(e + 12);
                if (nlen == wcslen(pipe_short) * 2 && memcmp(nm, pipe_short, nlen) == 0) found_cls12 = 1;
                if (!next) break;
                e += next;
            }
        }
        CHECK(found_cls12 == 1, "cls 12 wildcard found=%d", found_cls12);
        pClose(pdir);
    }

    /* 2b. Alternate NT prefixes without trailing backslash */
    const WCHAR *alt_paths[] = { L"\\??\\pipe", L"\\GLOBAL??\\pipe", L"\\DosDevices\\pipe" };
    for (int i = 0; i < 3; i++) {
        HANDLE ah = NULL;
        init_ustr(&un, alt_paths[i]);
        init_oa(&oa, &un);
        st = pOpenFile(&ah, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0x21);
        CHECK(st == 0 && ah != NULL, "NtOpenFile(%ls) st=%#lx", alt_paths[i], (unsigned long)st);
        if (ah) {
            ULONG dev[2] = {};
            st = pQVIF(ah, &io, dev, sizeof dev, 4);
            CHECK(st == 0 && dev[0] == 0x11, "alt[%d] dev=%#lx", i, (unsigned long)dev[0]);
            pClose(ah);
        }
    }

    /* 2c. CreateFileW("\\\\.\\pipe\\") + GetFileInformationByHandleEx */
    HANDLE wdir = CreateFileW(L"\\\\.\\pipe\\", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(wdir != INVALID_HANDLE_VALUE, "CreateFileW(\\\\.\\pipe\\) failed gle=%lu", GetLastError());
    if (wdir != INVALID_HANDLE_VALUE) {
        FILE_BASIC_INFO fbi = {};
        CHECK(GetFileInformationByHandleEx(wdir, FileBasicInfo, &fbi, sizeof fbi) &&
              fbi.FileAttributes == FILE_ATTRIBUTE_DIRECTORY,
              "GetFileInformationByHandleEx(FileBasicInfo) attr=%#lx", (unsigned long)fbi.FileAttributes);
        FILE_STANDARD_INFO fsi = {};
        CHECK(GetFileInformationByHandleEx(wdir, FileStandardInfo, &fsi, sizeof fsi) && fsi.Directory == 1,
              "GetFileInformationByHandleEx(FileStandardInfo) dir=%u", (unsigned)fsi.Directory);

        BYTE dbuf[4096];
        int found_ex = 0;
        for (;;) {
            memset(dbuf, 0, sizeof dbuf);
            if (!GetFileInformationByHandleEx(wdir, FileFullDirectoryInfo, dbuf, sizeof dbuf)) {
                CHECK(GetLastError() == ERROR_NO_MORE_FILES, "GetFileInformationByHandleEx(FullDir) gle=%lu", GetLastError());
                break;
            }
            for (BYTE *e = dbuf;;) {
                ULONG next = *(ULONG *)e;
                ULONG nlen = *(ULONG *)(e + 60);
                const WCHAR *nm = (const WCHAR *)(e + 68);
                if (nlen == wcslen(pipe_short) * 2 && memcmp(nm, pipe_short, nlen) == 0) found_ex = 1;
                if (!next) break;
                e += next;
            }
        }
        CHECK(found_ex == 1, "GetFileInformationByHandleEx(FileFullDirectoryInfo) found=%d", found_ex);
        CloseHandle(wdir);
    }

    /* 2d. FindFirstFileW(L"\\\\.\\pipe\\*") & wildcard */
    WIN32_FIND_DATAW fd = {};
    HANDLE fh = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    CHECK(fh != INVALID_HANDLE_VALUE, "FindFirstFileW(\\\\.\\pipe\\*) failed gle=%lu", GetLastError());
    if (fh != INVALID_HANDLE_VALUE) {
        int found_ff = 0;
        do {
            if (_wcsicmp(fd.cFileName, pipe_short) == 0) {
                found_ff = 1;
                CHECK(fd.dwFileAttributes == FILE_ATTRIBUTE_NORMAL && fd.nFileSizeLow == 1,
                      "FindFirstFileW pipe attr=%#lx sz=%lu", (unsigned long)fd.dwFileAttributes, (unsigned long)fd.nFileSizeLow);
            }
        } while (FindNextFileW(fh, &fd));
        CHECK(GetLastError() == ERROR_NO_MORE_FILES, "FindNextFileW end gle=%lu", GetLastError());
        CHECK(found_ff == 1, "FindFirstFileW(\\\\.\\pipe\\*) found=%d", found_ff);
        FindClose(fh);
    }

    CloseHandle(srv);

    /* After closing server, pipe should no longer appear */
    WCHAR pat[96];
    swprintf(pat, 96, L"\\\\.\\pipe\\%ls", pipe_short);
    HANDLE fh2 = FindFirstFileW(pat, &fd);
    CHECK(fh2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "FindFirstFileW after close fh2=%p gle=%lu", fh2, GetLastError());
    if (fh2 != INVALID_HANDLE_VALUE) FindClose(fh2);
}

/* ---- Part 3: PoE2 cursor GetDIBits regression & BI_ALPHABITFIELDS ---- */
static void test_poe2_cursor_getdibits(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC failed");
    if (!dc) return;

    /* 4x4 ARGB test image with distinct alpha & channels */
    DWORD src_px[16];
    for (int i = 0; i < 16; i++)
        src_px[i] = ((DWORD)(0x40 + i * 11) << 24) | ((DWORD)(0x10 + i * 7) << 16) | ((DWORD)(0x20 + i * 5) << 8) | (DWORD)(0x30 + i * 3);

    HBITMAP ddb = CreateBitmap(4, 4, 1, 32, src_px);
    CHECK(ddb != NULL, "CreateBitmap 32bpp failed");

    BITMAPINFO dib_bi = {};
    dib_bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    dib_bi.bmiHeader.biWidth = 4;
    dib_bi.bmiHeader.biHeight = -4;
    dib_bi.bmiHeader.biPlanes = 1;
    dib_bi.bmiHeader.biBitCount = 32;
    dib_bi.bmiHeader.biCompression = BI_RGB;
    void *dib_bits = NULL;
    HBITMAP dib = CreateDIBSection(dc, &dib_bi, DIB_RGB_COLORS, &dib_bits, NULL, 0);
    CHECK(dib != NULL && dib_bits != NULL, "CreateDIBSection 32bpp failed");
    if (dib_bits) memcpy(dib_bits, src_px, sizeof src_px);

    /* 3a. 44-byte BITMAPINFO right before a PAGE_NOACCESS guard page (no fault, exact ARGB preserved) */
    SYSTEM_INFO si; GetSystemInfo(&si);
    DWORD ps = si.dwPageSize;
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages failed");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + ps, ps, PAGE_NOACCESS, &oldp), "VirtualProtect guard page failed");
        BITMAPINFO *bi44 = (BITMAPINFO *)(pages + ps - sizeof(BITMAPINFO)); /* exactly 44 bytes before guard */
        HBITMAP targets[2] = { ddb, dib };
        for (int t = 0; t < 2; t++) {
            memset(bi44, 0, sizeof(BITMAPINFO));
            bi44->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            int r1 = GetDIBits(dc, targets[t], 0, 4, NULL, bi44, DIB_RGB_COLORS);
            CHECK(r1 == 1 && bi44->bmiHeader.biBitCount == 32 && bi44->bmiHeader.biCompression == BI_BITFIELDS,
                  "44B guard[%d] call1 r1=%d bpp=%u comp=%lu", t, r1, bi44->bmiHeader.biBitCount, bi44->bmiHeader.biCompression);
            bi44->bmiHeader.biHeight = -4; /* top-down to match src_px directly */
            DWORD out_px[16] = {};
            int r2 = GetDIBits(dc, targets[t], 0, 4, out_px, bi44, DIB_RGB_COLORS);
            CHECK(r2 == 4 && memcmp(out_px, src_px, sizeof src_px) == 0,
                  "44B guard[%d] call2 r2=%d px0=%#lx want=%#lx", t, r2, (unsigned long)out_px[0], (unsigned long)src_px[0]);
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* 3b. Reused 1-bpp-polluted BITMAPINFO ({0, 0x00FFFFFF, 0}) */
    {
        struct { BITMAPINFOHEADER h; DWORD c[4]; } bmi;
        HBITMAP mono = CreateBitmap(4, 4, 1, 1, NULL);
        memset(&bmi, 0, sizeof bmi);
        bmi.h.biSize = sizeof(BITMAPINFOHEADER);
        bmi.h.biWidth = 4; bmi.h.biHeight = 4; bmi.h.biPlanes = 1; bmi.h.biBitCount = 1;
        BYTE mbits[16] = {};
        CHECK(GetDIBits(dc, mono, 0, 4, mbits, (BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 4, "1bpp polluter GetDIBits");
        CHECK(bmi.c[0] == 0x00000000 && bmi.c[1] == 0x00FFFFFF && bmi.c[2] == 0x00000000,
              "polluted masks=%#lx/%#lx/%#lx", (unsigned long)bmi.c[0], (unsigned long)bmi.c[1], (unsigned long)bmi.c[2]);
        DeleteObject(mono);

        /* Caller zeros only bmiHeader (leaving c[0..2] = {0, 0x00FFFFFF, 0}) */
        memset(&bmi.h, 0, sizeof bmi.h);
        bmi.h.biSize = sizeof(BITMAPINFOHEADER);
        CHECK(GetDIBits(dc, ddb, 0, 4, NULL, (BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 1, "polluted call1");
        bmi.h.biHeight = -4;
        DWORD out_px[16] = {};
        CHECK(GetDIBits(dc, ddb, 0, 4, out_px, (BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 4 &&
              memcmp(out_px, src_px, sizeof src_px) == 0,
              "polluted call2 px0=%#lx want=%#lx", (unsigned long)out_px[0], (unsigned long)src_px[0]);
        CHECK(bmi.c[0] == 0x00FF0000 && bmi.c[1] == 0x0000FF00 && bmi.c[2] == 0x000000FF,
              "repaired masks=%#lx/%#lx/%#lx", (unsigned long)bmi.c[0], (unsigned long)bmi.c[1], (unsigned long)bmi.c[2]);
    }

    /* 3c. Custom valid caller masks (RGBA: R=0xFF, G=0xFF00, B=0xFF0000) preserved */
    {
        struct { BITMAPINFOHEADER h; DWORD c[4]; } bmi = {};
        bmi.h.biSize = sizeof(BITMAPINFOHEADER);
        bmi.h.biWidth = 4; bmi.h.biHeight = -4; bmi.h.biPlanes = 1; bmi.h.biBitCount = 32;
        bmi.h.biCompression = BI_BITFIELDS;
        bmi.c[0] = 0x000000FF; bmi.c[1] = 0x0000FF00; bmi.c[2] = 0x00FF0000;
        DWORD out_px[16] = {};
        CHECK(GetDIBits(dc, ddb, 0, 4, out_px, (BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 4, "custom RGBA GetDIBits");
        /* src_px[0] = 0x40102030 -> R=0x10, G=0x20, B=0x30 -> packed with RGBA masks (A mask 0): 0x00302010 */
        CHECK(out_px[0] == 0x00302010, "custom RGBA out_px[0]=%#lx want=0x00302010", (unsigned long)out_px[0]);
        CHECK(bmi.c[0] == 0x000000FF && bmi.c[2] == 0x00FF0000, "custom masks mutated");
    }

    /* 3d. BI_ALPHABITFIELDS (6) in GetDIBits & SetDIBits */
    {
        struct { BITMAPINFOHEADER h; DWORD c[4]; } bmi = {};
        bmi.h.biSize = sizeof(BITMAPINFOHEADER);
        bmi.h.biWidth = 4; bmi.h.biHeight = -4; bmi.h.biPlanes = 1; bmi.h.biBitCount = 32;
        bmi.h.biCompression = 6; /* BI_ALPHABITFIELDS */
        bmi.c[0] = 0x00FF0000; bmi.c[1] = 0x0000FF00; bmi.c[2] = 0x000000FF; bmi.c[3] = 0xFF000000;
        DWORD out_px[16] = {};
        CHECK(GetDIBits(dc, ddb, 0, 4, out_px, (BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 4 &&
              bmi.h.biSizeImage == 64 && memcmp(out_px, src_px, sizeof src_px) == 0,
              "GetDIBits BI_ALPHABITFIELDS sz=%lu px0=%#lx", (unsigned long)bmi.h.biSizeImage, (unsigned long)out_px[0]);

        HBITMAP dst = CreateBitmap(4, 4, 1, 32, NULL);
        CHECK(SetDIBits(dc, dst, 0, 4, src_px, (BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 4, "SetDIBits BI_ALPHABITFIELDS");
        memset(out_px, 0, sizeof out_px);
        CHECK(GetDIBits(dc, dst, 0, 4, out_px, (BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 4 &&
              memcmp(out_px, src_px, sizeof src_px) == 0,
              "SetDIBits BI_ALPHABITFIELDS round-trip px0=%#lx", (unsigned long)out_px[0]);
        DeleteObject(dst);

        /* Overlapping BI_ALPHABITFIELDS masks (Wine bitmap.c 0xaa) must still fail */
        bmi.c[0] = bmi.c[1] = bmi.c[2] = bmi.c[3] = 0xaaaaaaaa;
        CHECK(GetDIBits(dc, ddb, 0, 4, out_px, (BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 0,
              "GetDIBits overlapping BI_ALPHABITFIELDS must fail");
        CHECK(SetDIBits(dc, ddb, 0, 4, src_px, (BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 0,
              "SetDIBits overlapping BI_ALPHABITFIELDS must fail");
    }

    /* 3e. CreateIconIndirect -> GetIconInfo -> 44-byte GetDIBits alpha round-trip */
    {
        HBITMAP mask = CreateBitmap(4, 4, 1, 1, NULL);
        ICONINFO ii = { FALSE, 1, 2, mask, dib };
        HCURSOR cur = (HCURSOR)CreateIconIndirect(&ii);
        CHECK(cur != NULL, "CreateIconIndirect failed");
        if (cur) {
            ICONINFO out_ii = {};
            CHECK(GetIconInfo(cur, &out_ii) && out_ii.hbmColor != NULL, "GetIconInfo failed");
            if (out_ii.hbmColor) {
                BITMAPINFO bi = {};
                bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                CHECK(GetDIBits(dc, out_ii.hbmColor, 0, 4, NULL, &bi, DIB_RGB_COLORS) == 1, "cursor GetDIBits call1");
                bi.bmiHeader.biHeight = -4;
                DWORD out_px[16] = {};
                CHECK(GetDIBits(dc, out_ii.hbmColor, 0, 4, out_px, &bi, DIB_RGB_COLORS) == 4 &&
                      memcmp(out_px, src_px, sizeof src_px) == 0,
                      "cursor round-trip px0=%#lx want=%#lx", (unsigned long)out_px[0], (unsigned long)src_px[0]);
                DeleteObject(out_ii.hbmColor);
            }
            if (out_ii.hbmMask) DeleteObject(out_ii.hbmMask);
            DestroyCursor(cur);
        }
        DeleteObject(mask);
    }

    if (ddb) DeleteObject(ddb);
    if (dib) DeleteObject(dib);
    DeleteDC(dc);
}

int main(void)
{
    test_null_start_threads();
    test_named_pipe_dir_enum();
    test_poe2_cursor_getdibits();
    if (fails) {
        printf("WAVE_911 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_911 OK\n");
    return 0;
}
