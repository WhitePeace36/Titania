/*
 * Wave 1434: Win11 10.0.26100 Wine conformance burn-down for kernel32, ntdll, psapi + spawn exit race.
 * Pins every fixed root cause on both x86_64 and i386:
 *   1. Spawn exit pipe-EOF race (tt_GetExitCodeProcess after child stdout EOF never returns STILL_ACTIVE;
 *      live child still returns STILL_ACTIVE without blocking).
 *   2. ntdll:info SystemProcessIdInformation updates Length/MaximumLength/*ret even on faulting Buffer (x64).
 *   3. ntdll:wow64 ProcessImageInformation works immediately on CREATE_SUSPENDED child.
 *   4. ntdll:file FILE_FLAG_OPEN_REPARSE_POINT symlink Read/Write/Size/Delete/SetEndOfFile + NtReadFile short EOF pending.
 *   5. psapi QueryWorkingSetEx after VirtualProtect(PAGE_NOACCESS)->restore reports Valid=0 until touched.
 *   6. kernel32:loader NtCreateSection SEC_IMAGE status parity (WIN_16 vs PROTECT), minimal <512B PE load,
 *      LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE deny-write/allow-delete, WRITECOPY image sections -> READWRITE on write.
 *   7. kernel32:module LDR_DDAG_NODE Dependencies/IncomingDependencies & non-pinned LoadCount.
 *   8. kernel32:locale RtlLcidToLocaleName/RtlLocaleNameToLcid, NtGetNlsSectionPtr SBCS+DBCS/distinct unmappable views,
 *      NtInitializeNlsFiles NSDS footer & RtlGetLocaleFileMappingAddress, IDN_ALLOW_UNASSIGNED Punycode round-trip,
 *      Nameprep NUL/U+2066, NormalizeString vs RtlNormalizeString KC/KD overflow estimate.
 *   9. kernel32:time GetTimeZoneInformationForYear Egypt 2014 & Altai 2016.
 *  10. kernel32:process DuplicateHandle(DUPLICATE_CLOSE_SOURCE) on HANDLE_FLAG_PROTECT_FROM_CLOSE,
 *      pseudoconsole CUI default FILE_TYPE_CHAR std handles, NtResumeThread while target is NtSuspendProcess-stopped.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct _UNICODE_STRING_ { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct _IO_STATUS_BLOCK_ { union { NTSTATUS_ Status; PVOID Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;
typedef struct _OBJECT_ATTRIBUTES_ {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct _SYSTEM_PROCESS_ID_INFORMATION_ {
    HANDLE ProcessId;
    UNICODE_STRING_ ImageName;
} SYSTEM_PROCESS_ID_INFORMATION_;
typedef struct _SECTION_IMAGE_INFORMATION_ {
    PVOID TransferAddress;
    ULONG ZeroBits;
    SIZE_T MaximumStackSize;
    SIZE_T CommittedStackSize;
    ULONG SubSystemType;
    USHORT SubSystemMinorVersion, SubSystemMajorVersion;
    USHORT MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    USHORT ImageCharacteristics, DllCharacteristics, Machine;
    BYTE ImageContainsCode;
    BYTE ImageFlags;
    ULONG LoaderFlags, ImageFileSize, CheckSum;
} SECTION_IMAGE_INFORMATION_;
typedef struct _CPTABLEINFO_ {
    USHORT CodePage, MaximumCharacterSize, DefaultChar, UniDefaultChar;
    USHORT TransDefaultChar, TransUniDefaultChar, DBCSCodePage;
    UCHAR LeadByte[12];
    USHORT *MultiByteTable;
    PVOID WideCharTable;
    USHORT *DBCSRanges;
    USHORT *DBCSOffsets;
} CPTABLEINFO_;
typedef struct _LDR_SLE_ { struct _LDR_SLE_ *Next; } LDR_SLE_;
typedef struct _LDR_DDAG_NODE_ {
    LIST_ENTRY Modules;
    PVOID ServiceTagList;
    ULONG LoadCount;
    ULONG LoadWhileUnloadingCount;
    ULONG LowestLink;
    LDR_SLE_ *DependenciesTail;
    LDR_SLE_ *IncomingDependenciesTail;
    ULONG State;
} LDR_DDAG_NODE_;
typedef struct _LDR_DEP_ {
    LDR_SLE_ to_entry;
    LDR_DDAG_NODE_ *to;
    LDR_SLE_ from_entry;
    LDR_DDAG_NODE_ *from;
} LDR_DEP_;

typedef NTSTATUS_ (WINAPI *pNtQuerySystemInformation_t)(ULONG, PVOID, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtCreateSection_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS_ (WINAPI *pNtUnmapViewOfSection_t)(HANDLE, PVOID);
typedef NTSTATUS_ (WINAPI *pNtReadFile_t)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS_ (WINAPI *pRtlLcidToLocaleName_t)(LCID, UNICODE_STRING_ *, ULONG, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pRtlLocaleNameToLcid_t)(LPCWSTR, LCID *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtGetNlsSectionPtr_t)(ULONG, ULONG, PVOID, PVOID *, SIZE_T *);
typedef NTSTATUS_ (WINAPI *pNtInitializeNlsFiles_t)(PVOID *, LCID *, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pRtlGetLocaleFileMappingAddress_t)(PVOID *, LCID *, LARGE_INTEGER *);
typedef void (WINAPI *pRtlInitCodePageTable_t)(USHORT *, CPTABLEINFO_ *);
typedef NTSTATUS_ (WINAPI *pRtlCustomCPToUnicodeN_t)(CPTABLEINFO_ *, PWCH, ULONG, ULONG *, const char *, ULONG);
typedef NTSTATUS_ (WINAPI *pRtlNormalizeString_t)(ULONG, LPCWSTR, INT, LPWSTR, INT *);
typedef NTSTATUS_ (WINAPI *pNtSuspendProcess_t)(HANDLE);
typedef NTSTATUS_ (WINAPI *pNtResumeProcess_t)(HANDLE);
typedef NTSTATUS_ (WINAPI *pNtResumeThread_t)(HANDLE, ULONG *);
typedef HRESULT (WINAPI *pCreatePseudoConsole_t)(COORD, HANDLE, HANDLE, DWORD, HPCON *);
typedef void (WINAPI *pClosePseudoConsole_t)(HPCON);

static pNtQuerySystemInformation_t pNtQuerySystemInformation;
static pNtQueryInformationProcess_t pNtQueryInformationProcess;
static pNtCreateSection_t pNtCreateSection;
static pNtUnmapViewOfSection_t pNtUnmapViewOfSection;
static pNtReadFile_t pNtReadFile;
static pRtlLcidToLocaleName_t pRtlLcidToLocaleName;
static pRtlLocaleNameToLcid_t pRtlLocaleNameToLcid;
static pNtGetNlsSectionPtr_t pNtGetNlsSectionPtr;
static pNtInitializeNlsFiles_t pNtInitializeNlsFiles;
static pRtlGetLocaleFileMappingAddress_t pRtlGetLocaleFileMappingAddress;
static pRtlInitCodePageTable_t pRtlInitCodePageTable;
static pRtlCustomCPToUnicodeN_t pRtlCustomCPToUnicodeN;
static pRtlNormalizeString_t pRtlNormalizeString;
static pNtSuspendProcess_t pNtSuspendProcess;
static pNtResumeProcess_t pNtResumeProcess;
static pNtResumeThread_t pNtResumeThread;

static void resolve_apis(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQuerySystemInformation = (pNtQuerySystemInformation_t)GetProcAddress(nt, "NtQuerySystemInformation");
    pNtQueryInformationProcess = (pNtQueryInformationProcess_t)GetProcAddress(nt, "NtQueryInformationProcess");
    pNtCreateSection = (pNtCreateSection_t)GetProcAddress(nt, "NtCreateSection");
    pNtUnmapViewOfSection = (pNtUnmapViewOfSection_t)GetProcAddress(nt, "NtUnmapViewOfSection");
    pNtReadFile = (pNtReadFile_t)GetProcAddress(nt, "NtReadFile");
    pRtlLcidToLocaleName = (pRtlLcidToLocaleName_t)GetProcAddress(nt, "RtlLcidToLocaleName");
    pRtlLocaleNameToLcid = (pRtlLocaleNameToLcid_t)GetProcAddress(nt, "RtlLocaleNameToLcid");
    pNtGetNlsSectionPtr = (pNtGetNlsSectionPtr_t)GetProcAddress(nt, "NtGetNlsSectionPtr");
    pNtInitializeNlsFiles = (pNtInitializeNlsFiles_t)GetProcAddress(nt, "NtInitializeNlsFiles");
    pRtlGetLocaleFileMappingAddress = (pRtlGetLocaleFileMappingAddress_t)GetProcAddress(nt, "RtlGetLocaleFileMappingAddress");
    pRtlInitCodePageTable = (pRtlInitCodePageTable_t)GetProcAddress(nt, "RtlInitCodePageTable");
    pRtlCustomCPToUnicodeN = (pRtlCustomCPToUnicodeN_t)GetProcAddress(nt, "RtlCustomCPToUnicodeN");
    pRtlNormalizeString = (pRtlNormalizeString_t)GetProcAddress(nt, "RtlNormalizeString");
    pNtSuspendProcess = (pNtSuspendProcess_t)GetProcAddress(nt, "NtSuspendProcess");
    pNtResumeProcess = (pNtResumeProcess_t)GetProcAddress(nt, "NtResumeProcess");
    pNtResumeThread = (pNtResumeThread_t)GetProcAddress(nt, "NtResumeThread");
}

/* 1. Spawn exit pipe-EOF race & live STILL_ACTIVE */
static void test_spawn_exit_race(const char *self)
{
    char cmd[MAX_PATH + 64];
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    for (int iter = 0; iter < 15; iter++) {
        HANDLE r = NULL, w = NULL;
        CHECK(CreatePipe(&r, &w, &sa, 0), "CreatePipe failed");
        SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOA si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = w;
        si.hStdError = w;
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-exit", self);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess --child-exit failed");
        CloseHandle(w);
        char buf[64];
        DWORD got = 0, total = 0;
        while (ReadFile(r, buf, sizeof(buf), &got, NULL) && got > 0) total += got;
        CloseHandle(r);
        /* Immediately after stdout pipe EOF without WaitForSingleObject: must NOT be STILL_ACTIVE (259) */
        DWORD ec = 0xdeadbeef;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec), "GetExitCodeProcess failed");
        CHECK(ec == 42, "iter %d: pipe-EOF GetExitCodeProcess got %lu expected 42 (total=%lu)", iter, (unsigned long)ec, (unsigned long)total);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Live child must immediately return STILL_ACTIVE without blocking */
    HANDLE r = NULL, w = NULL;
    CHECK(CreatePipe(&r, &w, &sa, 0), "CreatePipe live failed");
    SetHandleInformation(w, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = r;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-live", self);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess --child-live failed");
    CloseHandle(r);
    DWORD t0 = GetTickCount();
    DWORD ec = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &ec), "GetExitCodeProcess live failed");
    CHECK(ec == STILL_ACTIVE, "live child exit code %lu expected STILL_ACTIVE", (unsigned long)ec);
    CHECK(GetTickCount() - t0 < 500, "live GetExitCodeProcess blocked");
    CloseHandle(w);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "live child wait failed");
    CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 77, "live child final code %lu expected 77", (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* 2. SystemProcessIdInformation */
static void test_system_pid_info(void)
{
    SYSTEM_PROCESS_ID_INFORMATION_ pii;
    memset(&pii, 0, sizeof(pii));
    pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    ULONG ret = 0xdeadbeef;
    NTSTATUS_ st = pNtQuerySystemInformation(88 /* SystemProcessIdInformation */, &pii, sizeof(pii), &ret);
    CHECK(st == (NTSTATUS_)0xC0000004, "SystemProcessIdInformation(0) st=0x%lx", (unsigned long)st);
#ifdef _WIN64
    CHECK(pii.ImageName.Length == 0 && pii.ImageName.MaximumLength > 2,
          "SystemProcessIdInformation(0) len=%u max=%u", pii.ImageName.Length, pii.ImageName.MaximumLength);
#else
    CHECK(pii.ImageName.Length == 0 && pii.ImageName.MaximumLength == 0,
          "SystemProcessIdInformation(0) len=%u max=%u", pii.ImageName.Length, pii.ImageName.MaximumLength);
#endif
    CHECK(ret == sizeof(pii), "SystemProcessIdInformation(0) ret=%lu exp %lu", (unsigned long)ret, (unsigned long)sizeof(pii));

    /* Faulting Buffer: Win11 26100 x64 writes needed Length/MaximumLength/*ret; WoW64 preserves caller's ImageName and sets *ret */
    pii.ImageName.Length = 0;
    pii.ImageName.MaximumLength = 512;
    pii.ImageName.Buffer = (PWSTR)(ULONG_PTR)0x1000;
    ret = 0xdeadbeef;
    st = pNtQuerySystemInformation(88, &pii, sizeof(pii), &ret);
    CHECK(st == (NTSTATUS_)0xC0000005, "SystemProcessIdInformation(fault) st=0x%lx", (unsigned long)st);
#ifdef _WIN64
    CHECK(pii.ImageName.Length > 0 && pii.ImageName.MaximumLength == pii.ImageName.Length + 2,
          "SystemProcessIdInformation(fault) len=%u max=%u", pii.ImageName.Length, pii.ImageName.MaximumLength);
#else
    CHECK(pii.ImageName.Length == 0 && pii.ImageName.MaximumLength == 512,
          "SystemProcessIdInformation(fault) len=%u max=%u", pii.ImageName.Length, pii.ImageName.MaximumLength);
#endif
    CHECK(ret == sizeof(pii), "SystemProcessIdInformation(fault) ret=%lu", (unsigned long)ret);

    WCHAR namebuf[512];
    pii.ImageName.Length = 0;
    pii.ImageName.MaximumLength = sizeof(namebuf);
    pii.ImageName.Buffer = namebuf;
    ret = 0;
    st = pNtQuerySystemInformation(88, &pii, sizeof(pii), &ret);
    CHECK(st == 0 && pii.ImageName.Length > 0 && pii.ImageName.MaximumLength == pii.ImageName.Length + 2 && ret == sizeof(pii),
          "SystemProcessIdInformation(ok) st=0x%lx len=%u max=%u ret=%lu",
          (unsigned long)st, pii.ImageName.Length, pii.ImageName.MaximumLength, (unsigned long)ret);
}

/* 3. ProcessImageInformation on CREATE_SUSPENDED child + NtSuspendProcess + NtResumeThread */
static void test_suspended_child_info_and_resume(const char *self)
{
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-exit", self);
    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi), "CreateProcess SUSPENDED failed");

    SECTION_IMAGE_INFORMATION_ sii;
    memset(&sii, 0, sizeof(sii));
    ULONG rlen = 0;
    NTSTATUS_ st = pNtQueryInformationProcess(pi.hProcess, 37 /* ProcessImageInformation */, &sii, sizeof(sii), &rlen);
    CHECK(st == 0, "ProcessImageInformation on suspended child failed 0x%lx", (unsigned long)st);
#ifdef _WIN64
    CHECK(sii.Machine == IMAGE_FILE_MACHINE_AMD64, "ProcessImageInformation machine=0x%x exp 0x8664", sii.Machine);
#else
    CHECK(sii.Machine == IMAGE_FILE_MACHINE_I386, "ProcessImageInformation machine=0x%x exp 0x14c", sii.Machine);
#endif
    CHECK(sii.TransferAddress != NULL, "ProcessImageInformation TransferAddress is NULL");

    /* NtSuspendProcess + NtResumeThread while stopped + NtResumeProcess */
    st = pNtSuspendProcess(pi.hProcess);
    CHECK(st == 0, "NtSuspendProcess failed 0x%lx", (unsigned long)st);
    ULONG prev = 0xdeadbeef;
    st = pNtResumeThread(pi.hThread, &prev);
    CHECK(st == 0, "NtResumeThread while NtSuspendProcess-stopped failed 0x%lx", (unsigned long)st);
    st = pNtResumeProcess(pi.hProcess);
    CHECK(st == 0, "NtResumeProcess failed 0x%lx", (unsigned long)st);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "resumed child did not exit");
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    /* Review #4: NtSuspendProcess + SuspendThread + TerminateProcess cleans up pending remote ops cleanly */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE r = NULL, w = NULL;
    CHECK(CreatePipe(&r, &w, &sa, 0), "CreatePipe term failed");
    SetHandleInformation(w, HANDLE_FLAG_INHERIT, 0);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = r;
    memset(&pi, 0, sizeof(pi));
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-live", self);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess term child failed");
    CloseHandle(r);
    CHECK(pNtSuspendProcess(pi.hProcess) == 0, "NtSuspendProcess term child failed");
    CHECK(SuspendThread(pi.hThread) != (DWORD)-1, "SuspendThread while stopped failed");
    CHECK(TerminateProcess(pi.hProcess, 9), "TerminateProcess stopped child failed");
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "terminated stopped child wait failed");
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(w);
}

/* 4. Reparse symlink FILE_FLAG_OPEN_REPARSE_POINT I/O + NtReadFile short EOF pending */
static volatile int g_apc_cnt = 0;
static void WINAPI test_io_apc(PVOID ctx, IO_STATUS_BLOCK_ *iosb, ULONG reserved)
{
    (void)ctx; (void)iosb; (void)reserved;
    g_apc_cnt++;
}

static void test_file_reparse_and_short_eof(void)
{
    WCHAR tmpdir[MAX_PATH], tgt[MAX_PATH], lnk[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tgt, L"%sconf1434_tgt_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(lnk, L"%sconf1434_lnk_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(lnk); DeleteFileW(tgt);

    HANDLE ht = CreateFileW(tgt, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(ht != INVALID_HANDLE_VALUE, "create target failed");
    DWORD wr = 0;
    WriteFile(ht, "target", 6, &wr, NULL);
    CloseHandle(ht);

    if (CreateSymbolicLinkW(lnk, tgt, 0)) {
        HANDLE hl = CreateFileW(lnk, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        CHECK(hl != INVALID_HANDLE_VALUE, "open symlink with OPEN_REPARSE_POINT failed err=%lu", (unsigned long)GetLastError());
        if (hl != INVALID_HANDLE_VALUE) {
            const char msg[] = "reparse-data";
            wr = 0;
            CHECK(WriteFile(hl, msg, (DWORD)sizeof(msg) - 1, &wr, NULL) && wr == sizeof(msg) - 1,
                  "WriteFile on symlink failed err=%lu wr=%lu", (unsigned long)GetLastError(), (unsigned long)wr);
            DWORD fsz = GetFileSize(hl, NULL);
            CHECK(fsz == sizeof(msg) - 1, "GetFileSize on symlink got %lu exp %u", (unsigned long)fsz, (unsigned)(sizeof(msg) - 1));
            CHECK(SetFilePointer(hl, 0, NULL, FILE_BEGIN) == 0, "SetFilePointer on symlink failed");
            char rbuf[32] = {};
            DWORD rd = 0;
            CHECK(ReadFile(hl, rbuf, sizeof(rbuf), &rd, NULL) && rd == sizeof(msg) - 1 && memcmp(rbuf, msg, rd) == 0,
                  "ReadFile on symlink failed rd=%lu data='%s'", (unsigned long)rd, rbuf);

            /* SIB-ALIM-15: SetEndOfFile > 64 MiB succeeds sparsely (memfd-backed, no 64 MiB cap) */
            LARGE_INTEGER huge, origlen, outpos = {};
            huge.QuadPart = 65LL * 1024LL * 1024LL;
            origlen.QuadPart = (LONGLONG)(sizeof(msg) - 1);
            CHECK(SetFilePointerEx(hl, huge, &outpos, FILE_BEGIN) && outpos.QuadPart == huge.QuadPart, "seek >64MiB failed");
            CHECK(SetEndOfFile(hl), "SetEndOfFile >64MiB should succeed");
            CHECK(SetFilePointerEx(hl, origlen, &outpos, FILE_BEGIN) && SetEndOfFile(hl), "restore original size failed");

            /* Delete reparse point preserves written file data */
            struct { DWORD tag; WORD len; WORD res; } del_rp = { IO_REPARSE_TAG_SYMLINK, 0, 0 };
            DWORD br = 0;
            CHECK(DeviceIoControl(hl, FSCTL_DELETE_REPARSE_POINT, &del_rp, sizeof(del_rp), NULL, 0, &br, NULL),
                  "FSCTL_DELETE_REPARSE_POINT failed err=%lu", (unsigned long)GetLastError());
            CHECK(SetFilePointer(hl, 0, NULL, FILE_BEGIN) == 0, "seek after delete_reparse failed");
            memset(rbuf, 0, sizeof(rbuf));
            CHECK(ReadFile(hl, rbuf, sizeof(rbuf), &rd, NULL) && rd == sizeof(msg) - 1 && memcmp(rbuf, msg, rd) == 0,
                  "data lost after FSCTL_DELETE_REPARSE_POINT rd=%lu", (unsigned long)rd);

            /* Truncate to 0 via SetEndOfFile */
            CHECK(SetFilePointer(hl, 0, NULL, FILE_BEGIN) == 0 && SetEndOfFile(hl), "SetEndOfFile failed");
            CHECK(GetFileSize(hl, NULL) == 0, "size after truncate not 0");
            CloseHandle(hl);
        }
        /* Review #3: closed symlink handle position must not leak/ABA-reuse onto a freshly opened handle */
        DeleteFileW(lnk);
        if (CreateSymbolicLinkW(lnk, tgt, 0)) {
            for (int iter = 0; iter < 16; iter++) {
                HANDLE h1 = CreateFileW(lnk, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
                CHECK(h1 != INVALID_HANDLE_VALUE, "reopen symlink iter %d failed", iter);
                if (h1 != INVALID_HANDLE_VALUE) {
                    DWORD cur = SetFilePointer(h1, 0, NULL, FILE_CURRENT);
                    CHECK(cur == 0, "iter %d: fresh symlink handle pos=%lu exp 0 (ABA leak)", iter, (unsigned long)cur);
                    CHECK(SetFilePointer(h1, 1234, NULL, FILE_BEGIN) == 1234, "seek 1234 failed");
                    CloseHandle(h1);
                }
            }
        }
    }
    DeleteFileW(lnk); DeleteFileW(tgt);

    /* Overlapped NtReadFile short read at EOF returns STATUS_PENDING */
    WCHAR ovf[MAX_PATH];
    wsprintfW(ovf, L"%sconf1434_ov_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE ho = CreateFileW(ovf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ho != INVALID_HANDLE_VALUE, "create overlapped file failed");
    if (ho != INVALID_HANDLE_VALUE) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        IO_STATUS_BLOCK_ iosb = { { (NTSTATUS_)0xdeadbabe }, 0xdeadbeef };
        LARGE_INTEGER off; off.QuadPart = 0;
        char wdata[] = "abcdef";
        NTSTATUS_ st = pNtReadFile ? 0 : -1;
        OVERLAPPED ov = {}; ov.hEvent = ev;
        DWORD nw = 0;
        if (!WriteFile(ho, wdata, 6, &nw, &ov) && GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(ho, &ov, &nw, TRUE);
        ResetEvent(ev);
        g_apc_cnt = 0;
        char rbuf[32] = {};
        st = pNtReadFile(ho, ev, (PVOID)test_io_apc, NULL, &iosb, rbuf, 16, &off, NULL);
        CHECK(st == 0x103 /* STATUS_PENDING */, "NtReadFile short EOF st=0x%lx exp STATUS_PENDING", (unsigned long)st);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "event not signaled");
        CHECK(iosb.Status == 0 && iosb.Information == 6, "iosb st=0x%lx info=%lu", (unsigned long)iosb.Status, (unsigned long)iosb.Information);
        SleepEx(1, TRUE);
        CHECK(g_apc_cnt == 1, "APC count %d exp 1", g_apc_cnt);
        CloseHandle(ev);
        CloseHandle(ho);
    }
    DeleteFileW(ovf);
}

/* 5. QueryWorkingSetEx after VirtualProtect(PAGE_NOACCESS) -> restore */
static void test_working_set_evict(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc failed");
    if (!p) return;
    p[0] = 0x5A;
    PSAPI_WORKING_SET_EX_INFORMATION ws = {};
    ws.VirtualAddress = p;
    CHECK(QueryWorkingSetEx(GetCurrentProcess(), &ws, sizeof(ws)), "QueryWorkingSetEx(1) failed");
    CHECK(ws.VirtualAttributes.Valid == 1, "touched page should be Valid=1");

    DWORD old = 0;
    CHECK(VirtualProtect(p, 4096, PAGE_NOACCESS, &old), "VP NOACCESS failed");
    CHECK(VirtualProtect(p, 4096, PAGE_READWRITE, &old), "VP restore RW failed");
    memset(&ws, 0, sizeof(ws));
    ws.VirtualAddress = p;
    CHECK(QueryWorkingSetEx(GetCurrentProcess(), &ws, sizeof(ws)), "QueryWorkingSetEx(2) failed");
    CHECK(ws.VirtualAttributes.Valid == 0 && ws.VirtualAttributes.Win32Protection == 0,
          "evicted page Valid=%u prot=%u exp 0,0", (unsigned)ws.VirtualAttributes.Valid, (unsigned)ws.VirtualAttributes.Win32Protection);

    CHECK(p[0] == 0x5A, "evicted page lost contents");
    memset(&ws, 0, sizeof(ws));
    ws.VirtualAddress = p;
    CHECK(QueryWorkingSetEx(GetCurrentProcess(), &ws, sizeof(ws)), "QueryWorkingSetEx(3) failed");
    CHECK(ws.VirtualAttributes.Valid == 1 && ws.VirtualAttributes.Win32Protection != 0,
          "re-touched page Valid=%u prot=%u", (unsigned)ws.VirtualAttributes.Valid, (unsigned)ws.VirtualAttributes.Win32Protection);

    /* Review #2: ReadProcessMemory & WriteProcessMemory materialize ws_evict pages cleanly */
    CHECK(VirtualProtect(p, 4096, PAGE_NOACCESS, &old) && VirtualProtect(p, 4096, PAGE_READWRITE, &old), "VP evict RPM failed");
    BYTE rb = 0; SIZE_T got = 0;
    CHECK(ReadProcessMemory(GetCurrentProcess(), p, &rb, 1, &got) && got == 1 && rb == 0x5A,
          "ReadProcessMemory on ws_evict page failed rb=0x%x got=%lu", rb, (unsigned long)got);
    CHECK(VirtualProtect(p, 4096, PAGE_NOACCESS, &old) && VirtualProtect(p, 4096, PAGE_READWRITE, &old), "VP evict WPM failed");
    BYTE wb = 0xA5; SIZE_T put = 0;
    CHECK(WriteProcessMemory(GetCurrentProcess(), p, &wb, 1, &put) && put == 1 && p[0] == 0xA5,
          "WriteProcessMemory on ws_evict page failed p0=0x%x put=%lu", p[0], (unsigned long)put);
    VirtualFree(p, 0, MEM_RELEASE);

    /* Review #2: middle split when all 256 ws_evict slots are full restores tail [e, g.hi) cleanly */
    BYTE *big = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc big failed");
    BYTE *fillers[260] = {};
    if (big) {
        big[0] = 0x11; big[4096] = 0x22; big[8192] = 0x33;
        CHECK(VirtualProtect(big, 3 * 4096, PAGE_NOACCESS, &old) && VirtualProtect(big, 3 * 4096, PAGE_READWRITE, &old), "evict big failed");
        for (int i = 0; i < 260; i++) {
            fillers[i] = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (fillers[i]) {
                fillers[i][0] = (BYTE)i;
                VirtualProtect(fillers[i], 4096, PAGE_NOACCESS, &old);
                VirtualProtect(fillers[i], 4096, PAGE_READWRITE, &old);
            }
        }
        /* Touch middle page -> forces middle split while ws_evict is full; tail big[8192] must stay accessible */
        CHECK(big[4096] == 0x22, "big middle page value mismatch");
        CHECK(big[8192] == 0x33, "big tail page after full-table split inaccessible/wrong");
        CHECK(big[0] == 0x11, "big head page wrong");
        for (int i = 0; i < 260; i++) if (fillers[i]) VirtualFree(fillers[i], 0, MEM_RELEASE);
        VirtualFree(big, 0, MEM_RELEASE);
    }
}

/* 6. Loader: SEC_IMAGE status parity, minimal <512B PE load, DATAFILE_EXCLUSIVE sharing, WRITECOPY->READWRITE */
static void test_loader_parity(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(path, sizeof(path), "%sconf1434_img_%lu.dll", tmpdir, (unsigned long)GetCurrentProcessId());

    /* 6a. NE exetyp=2 -> STATUS_INVALID_IMAGE_WIN_16 (0xC0000131), exetyp=5 -> STATUS_INVALID_IMAGE_PROTECT (0xC0000130) */
    for (int exetyp_case = 0; exetyp_case < 2; exetyp_case++) {
        BYTE ne[0x100];
        memset(ne, 0, sizeof(ne));
        ne[0] = 'M'; ne[1] = 'Z';
        *(DWORD *)(ne + 0x3C) = 0x40;
        ne[0x40] = 'N'; ne[0x41] = 'E';
        ne[0x40 + 0x36] = (exetyp_case == 0) ? 2 : 5;
        HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create NE file failed");
        DWORD wr = 0; WriteFile(hf, ne, sizeof(ne), &wr, NULL);
        HANDLE sec = NULL;
        NTSTATUS_ st = pNtCreateSection(&sec, SECTION_MAP_READ | SECTION_MAP_EXECUTE, NULL, NULL, PAGE_EXECUTE_READ, SEC_IMAGE, hf);
        NTSTATUS_ exp = (exetyp_case == 0) ? (NTSTATUS_)0xC0000131 : (NTSTATUS_)0xC0000130;
        CHECK(st == exp, "NE exetyp=%d st=0x%lx exp 0x%lx", exetyp_case == 0 ? 2 : 5, (unsigned long)st, (unsigned long)exp);
        if (sec) CloseHandle(sec);
        CloseHandle(hf);
    }

    /* 6b. Minimal <512B 0-section native PE DLL loads cleanly + LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE sharing */
    struct {
        IMAGE_DOS_HEADER dos;
        IMAGE_NT_HEADERS nt;
    } minpe;
    memset(&minpe, 0, sizeof(minpe));
    minpe.dos.e_magic = IMAGE_DOS_SIGNATURE;
    minpe.dos.e_lfanew = sizeof(IMAGE_DOS_HEADER);
    minpe.nt.Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    minpe.nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    minpe.nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    minpe.nt.OptionalHeader.ImageBase = 0x180000000ULL;
#else
    minpe.nt.FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    minpe.nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    minpe.nt.OptionalHeader.ImageBase = 0x10000000UL;
#endif
    minpe.nt.FileHeader.NumberOfSections = 0;
    minpe.nt.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    minpe.nt.FileHeader.Characteristics = IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE;
    minpe.nt.OptionalHeader.SectionAlignment = 0x1000;
    minpe.nt.OptionalHeader.FileAlignment = 0x200;
    minpe.nt.OptionalHeader.SizeOfImage = 0x1000;
    minpe.nt.OptionalHeader.SizeOfHeaders = sizeof(minpe);
    minpe.nt.OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    minpe.nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    CHECK(sizeof(minpe) < 0x200, "minpe unexpectedly >= 512 bytes");
    {
        HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create minpe failed");
        DWORD wr = 0; WriteFile(hf, &minpe, sizeof(minpe), &wr, NULL);
        CloseHandle(hf);
    }
    HMODULE hm = LoadLibraryA(path);
    CHECK(hm != NULL, "LoadLibraryA minimal <512B PE failed err=%lu", (unsigned long)GetLastError());
    if (hm) {
        char got[MAX_PATH] = {};
        CHECK(GetModuleFileNameA(hm, got, MAX_PATH) > 0 && lstrcmpiA(got, path) == 0, "minpe path '%s' != '%s'", got, path);
        FreeLibrary(hm);
    }

    /* LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE denies GENERIC_WRITE, allows GENERIC_READ|DELETE */
    HMODULE hdf = LoadLibraryExA(path, NULL, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE);
    CHECK(hdf != NULL, "LoadLibraryEx DATAFILE_EXCLUSIVE failed err=%lu", (unsigned long)GetLastError());
    if (hdf) {
        HANDLE hw = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
              "DATAFILE_EXCLUSIVE allowed GENERIC_WRITE err=%lu", (unsigned long)GetLastError());
        if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);
        HANDLE hd = CreateFileA(path, GENERIC_READ | DELETE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hd != INVALID_HANDLE_VALUE, "DATAFILE_EXCLUSIVE denied GENERIC_READ|DELETE err=%lu", (unsigned long)GetLastError());
        if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
        FreeLibrary(hdf);
    }

    /* 6c. Writable image section starts as PAGE_WRITECOPY (0x08) and promotes to PAGE_READWRITE (0x04) on write */
    struct {
        IMAGE_DOS_HEADER dos;
        IMAGE_NT_HEADERS nt;
        IMAGE_SECTION_HEADER sec;
        BYTE pad[0x200];
        BYTE data[0x200];
    } cowpe;
    memset(&cowpe, 0, sizeof(cowpe));
    cowpe.dos.e_magic = IMAGE_DOS_SIGNATURE;
    cowpe.dos.e_lfanew = sizeof(IMAGE_DOS_HEADER);
    cowpe.nt = minpe.nt;
    cowpe.nt.FileHeader.NumberOfSections = 1;
    cowpe.nt.OptionalHeader.SizeOfImage = 0x2000;
    cowpe.nt.OptionalHeader.SizeOfHeaders = 0x200;
    memcpy(cowpe.sec.Name, ".data", 5);
    cowpe.sec.Misc.VirtualSize = 0x1000;
    cowpe.sec.VirtualAddress = 0x1000;
    cowpe.sec.SizeOfRawData = 0x200;
    cowpe.sec.PointerToRawData = 0x200;
    cowpe.sec.Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    cowpe.data[0] = 0x42;
    {
        HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create cowpe failed");
        DWORD wr = 0; WriteFile(hf, &cowpe, sizeof(cowpe), &wr, NULL);
        CloseHandle(hf);
    }
    hm = LoadLibraryA(path);
    CHECK(hm != NULL, "LoadLibraryA cowpe failed err=%lu", (unsigned long)GetLastError());
    if (hm) {
        BYTE *dp = (BYTE *)hm + 0x1000;
        MEMORY_BASIC_INFORMATION mbi = {};
        CHECK(VirtualQuery(dp, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery cowpe failed");
        CHECK(mbi.Protect == PAGE_WRITECOPY, "fresh writable image section Protect=0x%lx exp PAGE_WRITECOPY", (unsigned long)mbi.Protect);
        dp[0] = 0x99;
        CHECK(VirtualQuery(dp, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery cowpe after write failed");
        CHECK(mbi.Protect == PAGE_READWRITE, "written image section Protect=0x%lx exp PAGE_READWRITE", (unsigned long)mbi.Protect);
        FreeLibrary(hm);
    }
    DeleteFileA(path);
}

/* 7. LDR_DDAG_NODE Dependencies / IncomingDependencies / LoadCount */
static int ddag_has_incoming(LDR_DDAG_NODE_ *target, LDR_DDAG_NODE_ *from)
{
    if (!target->IncomingDependenciesTail) return 0;
    int found = 0, guard = 0;
    LDR_SLE_ *t = target->IncomingDependenciesTail, *c = t;
    do {
        c = c->Next;
        LDR_DEP_ *e = (LDR_DEP_ *)((BYTE *)c - offsetof(LDR_DEP_, from_entry));
        if (e->from == from) found = 1;
    } while (c != t && ++guard < 128);
    return found;
}
static void test_ldr_ddag_deps(void)
{
    BYTE *peb = NULL;
#ifdef _WIN64
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    BYTE *ldr = *(BYTE **)(peb + 0x18);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x10);
    const size_t ddag_off = 0x98;
    const size_t base_name_off = 0x58;
#else
    __asm__ volatile("mov %%fs:0x30, %0" : "=r"(peb));
    BYTE *ldr = *(BYTE **)(peb + 0x0C);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x0C);
    const size_t ddag_off = 0x50;
    const size_t base_name_off = 0x2C;
#endif
    BYTE *exe_entry = (BYTE *)head->Flink;
    LDR_DDAG_NODE_ *dag = *(LDR_DDAG_NODE_ **)(exe_entry + ddag_off);
    CHECK(dag != NULL, "main EXE DdagNode is NULL");
    if (!dag) return;
    CHECK(dag->DependenciesTail != NULL, "main EXE DdagNode->DependenciesTail is NULL");
    if (!dag->DependenciesTail) return;
    int count = 0;
    LDR_SLE_ *tail = dag->DependenciesTail, *cur = tail;
    do {
        cur = cur->Next;
        LDR_DEP_ *dep = (LDR_DEP_ *)cur;
        CHECK(dep->from == dag && dep->to != NULL, "bad LDR_DEP edge");
        if (dep->to) {
            CHECK(dep->to->LoadCount != (ULONG)-1 && dep->to->LoadCount >= 1,
                  "non-pinned static dep LoadCount=%ld", (long)dep->to->LoadCount);
            CHECK(dep->to->IncomingDependenciesTail != NULL, "dep IncomingDependenciesTail is NULL");
            BYTE *mod_entry = (BYTE *)dep->to->Modules.Flink - (sizeof(void *) == 8 ? 0xA0 : 0x54);
            UNICODE_STRING_ *bn = (UNICODE_STRING_ *)(mod_entry + base_name_off);
            if (bn->Buffer) {
                CHECK(lstrcmpiW(bn->Buffer, L"kernel32.dll") != 0 && lstrcmpiW(bn->Buffer, L"ntdll.dll") != 0,
                      "pinned system DLL should not appear in Dependencies");
            }
        }
        count++;
    } while (cur != tail && count < 64);
    CHECK(count >= 1, "expected at least 1 non-pinned static dependency");

    /* Review #1: FreeLibrary unlinks DdagNode edges from live dependency's IncomingDependenciesTail */
    char tmpdir[MAX_PATH], dpath[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(dpath, sizeof(dpath), "%sconf1434_ddag_%lu.dll", tmpdir, (unsigned long)GetCurrentProcessId());
    BYTE impbuf[0x400];
    memset(impbuf, 0, sizeof(impbuf));
    IMAGE_DOS_HEADER *idos = (IMAGE_DOS_HEADER *)impbuf;
    IMAGE_NT_HEADERS *intp = (IMAGE_NT_HEADERS *)(impbuf + sizeof(IMAGE_DOS_HEADER));
    IMAGE_SECTION_HEADER *isec = (IMAGE_SECTION_HEADER *)((BYTE *)intp + sizeof(IMAGE_NT_HEADERS));
    BYTE *irdata = impbuf + 0x200;
    idos->e_magic = IMAGE_DOS_SIGNATURE;
    idos->e_lfanew = sizeof(IMAGE_DOS_HEADER);
    intp->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    intp->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    intp->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    intp->OptionalHeader.ImageBase = 0x181000000ULL;
#else
    intp->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    intp->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    intp->OptionalHeader.ImageBase = 0x11000000UL;
#endif
    intp->FileHeader.NumberOfSections = 1;
    intp->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    intp->FileHeader.Characteristics = IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE;
    intp->OptionalHeader.SectionAlignment = 0x1000;
    intp->OptionalHeader.FileAlignment = 0x200;
    intp->OptionalHeader.SizeOfImage = 0x2000;
    intp->OptionalHeader.SizeOfHeaders = 0x200;
    intp->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    intp->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    intp->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x1000;
    intp->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2;
    memcpy(isec->Name, ".rdata", 6);
    isec->Misc.VirtualSize = 0x200;
    isec->VirtualAddress = 0x1000;
    isec->SizeOfRawData = 0x200;
    isec->PointerToRawData = 0x200;
    isec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    /* Layout in .rdata (RVA 0x1000): [0x00] IMAGE_IMPORT_DESCRIPTOR[2], [0x40] ILT/IAT, [0x80] "msvcrt.dll", [0xA0] Hint/Name "strlen" */
    IMAGE_IMPORT_DESCRIPTOR *iid = (IMAGE_IMPORT_DESCRIPTOR *)(irdata + 0x00);
    iid->OriginalFirstThunk = 0x1040;
    iid->Name = 0x1080;
    iid->FirstThunk = 0x1060;
    *(ULONG_PTR *)(irdata + 0x40) = 0x10A0;
    *(ULONG_PTR *)(irdata + 0x60) = 0x10A0;
    strcpy((char *)(irdata + 0x80), "msvcrt.dll");
    *(WORD *)(irdata + 0xA0) = 0;
    strcpy((char *)(irdata + 0xA2), "strlen");
    {
        HANDLE hf = CreateFileA(dpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create imppe failed");
        DWORD wr = 0; WriteFile(hf, impbuf, sizeof(impbuf), &wr, NULL);
        CloseHandle(hf);
    }
    HMODULE hms = GetModuleHandleA("msvcrt.dll");
    HMODULE himp = LoadLibraryA(dpath);
    CHECK(hms != NULL && himp != NULL, "LoadLibrary imppe failed err=%lu", (unsigned long)GetLastError());
    if (hms && himp) {
        LDR_DDAG_NODE_ *ms_dag = NULL, *imp_dag = NULL;
        for (LIST_ENTRY *le = head->Flink; le != head; le = le->Flink) {
            BYTE *ent = (BYTE *)le;
            void *db = *(void **)(ent + (sizeof(void *) == 8 ? 0x30 : 0x18));
            if (db == (void *)hms) ms_dag = *(LDR_DDAG_NODE_ **)(ent + ddag_off);
            if (db == (void *)himp) imp_dag = *(LDR_DDAG_NODE_ **)(ent + ddag_off);
        }
        CHECK(ms_dag != NULL && imp_dag != NULL, "could not locate msvcrt/imppe DdagNode");
        if (ms_dag && imp_dag) {
            CHECK(ddag_has_incoming(ms_dag, imp_dag) == 1, "imppe not linked into msvcrt IncomingDependencies");
            CHECK(FreeLibrary(himp), "FreeLibrary imppe failed");
            CHECK(ddag_has_incoming(ms_dag, imp_dag) == 0, "unloaded imppe DdagNode still dangling in msvcrt IncomingDependencies");
        } else {
            FreeLibrary(himp);
        }
    }
    DeleteFileA(dpath);
}

/* 8. Locale / NLS / IDN / Normalization */
static void test_locale_nls_idn(void)
{
    /* RtlLcidToLocaleName rejects LOCALE_NEUTRAL and preserves Length on BUFFER_TOO_SMALL */
    WCHAR lbuf[64] = {};
    UNICODE_STRING_ us = { 0, sizeof(lbuf), lbuf };
    NTSTATUS_ st = pRtlLcidToLocaleName(0, &us, 0, FALSE);
    CHECK(st == (NTSTATUS_)0xC00000EF, "RtlLcidToLocaleName(0) st=0x%lx", (unsigned long)st);
    us.Length = 4;
    us.MaximumLength = 4;
    st = pRtlLcidToLocaleName(0x0409, &us, 0, FALSE);
    CHECK(st == (NTSTATUS_)0xC0000023 && us.Length == 4, "RtlLcidToLocaleName(small) st=0x%lx len=%u", (unsigned long)st, us.Length);

    /* RtlLocaleNameToLcid rejects NULL / !x-sys-default-locale, accepts DE_de-PHONEB */
    LCID lcid = 0;
    CHECK(pRtlLocaleNameToLcid(NULL, &lcid, 0) == (NTSTATUS_)0xC00000EF, "RtlLocaleNameToLcid(NULL) should fail");
    CHECK(pRtlLocaleNameToLcid(L"!x-sys-default-locale", &lcid, 0) == (NTSTATUS_)0xC00000EF, "RtlLocaleNameToLcid(sysdef) should fail");
    st = pRtlLocaleNameToLcid(L"DE_de-PHONEB", &lcid, 0);
    CHECK(st == 0 && lcid == 0x10407, "RtlLocaleNameToLcid(DE_de-PHONEB) st=0x%lx lcid=0x%lx", (unsigned long)st, (unsigned long)lcid);

    /* NtGetNlsSectionPtr returns distinct unmappable views and real SBCS + DBCS tables */
    void *p1 = NULL, *p2 = NULL, *pdb = NULL;
    SIZE_T s1 = 0, s2 = 0, sdb = 0;
    CHECK(pNtGetNlsSectionPtr(11, 1252, NULL, &p1, &s1) == 0 && p1 && s1 > 0x1000, "NtGetNlsSectionPtr(11,1252) #1 failed");
    CHECK(pNtGetNlsSectionPtr(11, 1252, NULL, &p2, &s2) == 0 && p2 && p2 != p1, "NtGetNlsSectionPtr(11,1252) #2 not distinct");
    CHECK(pNtGetNlsSectionPtr(11, 932, NULL, &pdb, &sdb) == 0 && pdb && sdb > 0x10000, "NtGetNlsSectionPtr(11,932) DBCS failed");
    if (pdb) {
        CPTABLEINFO_ cp = {};
        pRtlInitCodePageTable((USHORT *)pdb, &cp);
        CHECK(cp.CodePage == 932 && cp.MaximumCharacterSize == 2 && cp.DBCSCodePage != 0,
              "CP932 table invalid cp=%u max=%u dbcs=%u", cp.CodePage, cp.MaximumCharacterSize, cp.DBCSCodePage);
        WCHAR outw[8] = {};
        ULONG outlen = 0;
        const char sjis[] = { (char)0x82, (char)0xA0 }; /* U+3042 Hiragana A */
        CHECK(pRtlCustomCPToUnicodeN(&cp, outw, sizeof(outw), &outlen, sjis, 2) == 0 && outlen == 2 && outw[0] == 0x3042,
              "CP932 decode got 0x%x len=%lu", outw[0], (unsigned long)outlen);
    }
    if (p1) CHECK(pNtUnmapViewOfSection(GetCurrentProcess(), p1) == 0, "unmap p1 failed");
    if (p2) CHECK(pNtUnmapViewOfSection(GetCurrentProcess(), p2) == 0, "unmap p2 failed");
    if (pdb) CHECK(pNtUnmapViewOfSection(GetCurrentProcess(), pdb) == 0, "unmap pdb failed");

    /* NtInitializeNlsFiles NSDS footer + RtlGetLocaleFileMappingAddress */
    void *lptr = NULL, *lptr2 = NULL;
    LCID dlcid = 0, dlcid2 = 0;
    LARGE_INTEGER lsz = {}, lsz2 = {};
    CHECK(pNtInitializeNlsFiles(&lptr, &dlcid, &lsz) == 0 && lptr && lsz.QuadPart == 0x1000, "NtInitializeNlsFiles failed");
    if (lptr) {
        DWORD *dw = (DWORD *)lptr;
        CHECK(dw[4] == 0x1000 && *(DWORD *)((BYTE *)lptr + 0x1000 + 12) == 0x5344534Eu, "locale.nls NSDS footer missing");
        CHECK(pNtUnmapViewOfSection(GetCurrentProcess(), lptr) == 0, "unmap locale.nls failed");
    }
    CHECK(pRtlGetLocaleFileMappingAddress(&lptr2, &dlcid2, &lsz2) == 0 && lptr2 != NULL, "RtlGetLocaleFileMappingAddress failed");

    /* IDN_ALLOW_UNASSIGNED Punycode round-trip + Nameprep NUL/U+2066 + KC/KD overflow */
    WCHAR unass[2] = { 0x0378, 0 };
    WCHAR abuf[64] = {}, ubuf[64] = {};
    int alen = IdnToAscii(IDN_ALLOW_UNASSIGNED, unass, -1, abuf, 64);
    CHECK(alen > 4 && abuf[0] == 'x' && abuf[1] == 'n' && abuf[2] == '-' && abuf[3] == '-', "IdnToAscii(ALLOW_UNASSIGNED) failed len=%d", alen);
    int ulen = IdnToUnicode(IDN_ALLOW_UNASSIGNED, abuf, -1, ubuf, 64);
    CHECK(ulen == 2 && ubuf[0] == 0x0378 && ubuf[1] == 0, "IdnToUnicode(ALLOW_UNASSIGNED) round-trip failed len=%d ch=0x%x", ulen, ubuf[0]);

    /* Review #5: STD3 rules + oversized non-ASCII label + malformed Punycode delim rejection */
    WCHAR std3_bad1[5] = { 'a', '_', 'b', 0x0378, 0 };
    WCHAR std3_bad2[4] = { '-', 'a', 0x0378, 0 };
    SetLastError(0);
    CHECK(IdnToAscii(IDN_ALLOW_UNASSIGNED | IDN_USE_STD3_ASCII_RULES, std3_bad1, -1, abuf, 64) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IDN STD3 failed to reject '_' with unassigned");
    SetLastError(0);
    CHECK(IdnToAscii(IDN_ALLOW_UNASSIGNED | IDN_USE_STD3_ASCII_RULES, std3_bad2, -1, abuf, 64) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IDN STD3 failed to reject leading '-' with unassigned");
    WCHAR too_long[64];
    for (int i = 0; i < 62; i++) too_long[i] = 0x0378;
    too_long[62] = 0;
    SetLastError(0);
    CHECK(IdnToAscii(IDN_ALLOW_UNASSIGNED, too_long, -1, abuf, 64) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IDN failed to reject oversized (>59) unassigned label");
    SetLastError(0);
    CHECK(IdnToUnicode(IDN_ALLOW_UNASSIGNED, L"xn---2da", -1, ubuf, 64) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IDN Punycode failed to reject leading delim");
    SetLastError(0);
    CHECK(IdnToUnicode(IDN_ALLOW_UNASSIGNED, L"xn--abc-", -1, ubuf, 64) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IDN Punycode failed to reject trailing delim");

    WCHAR bidi_bad[4] = { 'a', 0x2066, 'b', 0 };
    SetLastError(0);
    CHECK(IdnToNameprepUnicode(0, bidi_bad, -1, ubuf, 64) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToNameprepUnicode(U+2066) err=%lu", (unsigned long)GetLastError());
    INT rlen = 64;
    CHECK(pRtlNormalizeString(13, bidi_bad, -1, ubuf, &rlen) == (NTSTATUS_)0xC0000717, "RtlNormalizeString(13, U+2066) should fail 0xC0000717");

    WCHAR kstr[] = { 'a', 'b', 'c', 0xD800, 'd', 'e', 0 }; /* 6 chars + NUL = 7 */
    int nret = NormalizeString(NormalizationKC, kstr, -1, ubuf, 2);
    CHECK(nret == -74 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "NormalizeString KC overflow got %d exp -74", nret);
    WCHAR kstr2[] = { 'a', 'b', 0xD800, 'c', 0 }; /* 4 chars + NUL = 5 */
    INT rlen2 = 1;
    st = pRtlNormalizeString(NormalizationKC, kstr2, -1, ubuf, &rlen2);
    CHECK(st == (NTSTATUS_)0xC0000023 && rlen2 == 73, "RtlNormalizeString KC overflow st=0x%lx len=%d exp 73", (unsigned long)st, rlen2);
}

/* 9. Timezone historical years: Egypt 2014 & Altai 2016 */
static void test_timezones(void)
{
    DYNAMIC_TIME_ZONE_INFORMATION dtzi;
    TIME_ZONE_INFORMATION tzi;
    memset(&dtzi, 0, sizeof(dtzi));
    lstrcpyW(dtzi.TimeZoneKeyName, L"Egypt Standard Time");
    CHECK(GetTimeZoneInformationForYear(2014, &dtzi, &tzi), "Egypt 2014 failed");
    CHECK(tzi.StandardDate.wMonth == 9 && tzi.StandardDate.wDay == 5 && tzi.StandardDate.wHour == 23,
          "Egypt 2014 std: m=%u d=%u h=%u", tzi.StandardDate.wMonth, tzi.StandardDate.wDay, tzi.StandardDate.wHour);
    CHECK(tzi.DaylightDate.wMonth == 5 && tzi.DaylightDate.wDay == 3 && tzi.DaylightDate.wHour == 23,
          "Egypt 2014 dlt: m=%u d=%u h=%u", tzi.DaylightDate.wMonth, tzi.DaylightDate.wDay, tzi.DaylightDate.wHour);

    memset(&dtzi, 0, sizeof(dtzi));
    lstrcpyW(dtzi.TimeZoneKeyName, L"Altai Standard Time");
    CHECK(GetTimeZoneInformationForYear(2016, &dtzi, &tzi), "Altai 2016 failed");
    CHECK(tzi.Bias == -420 && tzi.StandardDate.wMonth == 3 && tzi.DaylightDate.wMonth == 1 && tzi.DaylightBias == 60,
          "Altai 2016: bias=%ld sm=%u dm=%u db=%ld", (long)tzi.Bias, tzi.StandardDate.wMonth, tzi.DaylightDate.wMonth, (long)tzi.DaylightBias);
}

/* 10. DuplicateHandle(DUPLICATE_CLOSE_SOURCE) on protected handle + pseudoconsole CUI default handles */
static void test_process_handles_and_pcon(const char *self)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent failed");
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "SetHandleInfo failed");
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE),
          "DuplicateHandle(CLOSE_SOURCE) with target on protected handle should succeed");
    CHECK(dup != NULL && dup != ev, "dup handle invalid");
    /* Source must still be alive because it was protected from close */
    DWORD hflags = 0;
    CHECK(GetHandleInformation(ev, &hflags) && (hflags & HANDLE_FLAG_PROTECT_FROM_CLOSE), "protected source was wrongly closed");
    /* Win11 26100 (S123-NFP-39 / S145-RP-04): close-only (NULL target) returns TRUE/GLE=0, keeps ev open & protected, 0 leaks */
    {
        DWORD hc0 = 0, hc1 = 0;
        GetProcessHandleCount(GetCurrentProcess(), &hc0);
        SetLastError(0);
        BOOL ok = DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
        DWORD gle = GetLastError();
        GetProcessHandleCount(GetCurrentProcess(), &hc1);
        CHECK(ok && gle == 0 && hc1 == hc0,
              "DuplicateHandle close-only on protected handle -> TRUE/0/no leak (ok=%d gle=%lu hc=%lu->%lu)",
              (int)ok, (unsigned long)gle, (unsigned long)hc0, (unsigned long)hc1);
        hflags = 0;
        CHECK(GetHandleInformation(ev, &hflags) && (hflags & HANDLE_FLAG_PROTECT_FROM_CLOSE),
              "protected source stays open & protected after close-only DuplicateHandle");
    }
    SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    CloseHandle(ev);
    if (dup) CloseHandle(dup);

    /* Pseudoconsole CUI child with STARTF_USESTDHANDLES + bInheritHandles=FALSE gets FILE_TYPE_CHAR std handles */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pCreatePseudoConsole_t pCPC = (pCreatePseudoConsole_t)GetProcAddress(k32, "CreatePseudoConsole");
    pClosePseudoConsole_t pClPC = (pClosePseudoConsole_t)GetProcAddress(k32, "ClosePseudoConsole");
    if (pCPC && pClPC) {
        HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
        CHECK(CreatePipe(&in_r, &in_w, NULL, 0) && CreatePipe(&out_r, &out_w, NULL, 0), "pcon pipes failed");
        HPCON hpcon = NULL;
        COORD sz = { 80, 25 };
        if (SUCCEEDED(pCPC(sz, in_r, out_w, 0, &hpcon)) && hpcon) {
            SIZE_T asz = 0;
            InitializeProcThreadAttributeList(NULL, 1, 0, &asz);
            LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, asz);
            CHECK(InitializeProcThreadAttributeList(al, 1, 0, &asz), "InitAttrList failed");
            CHECK(UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpcon, sizeof(hpcon), NULL, NULL), "UpdateAttr pcon failed");
            STARTUPINFOEXA six;
            memset(&six, 0, sizeof(six));
            six.StartupInfo.cb = sizeof(six);
            six.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            six.StartupInfo.hStdInput = in_r;
            six.StartupInfo.hStdOutput = out_w;
            six.StartupInfo.hStdError = out_w;
            six.lpAttributeList = al;
            PROCESS_INFORMATION pi = {};
            char cmd[MAX_PATH + 64];
            snprintf(cmd, sizeof(cmd), "\"%s\" --child-pcon", self);
            CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &six.StartupInfo, &pi),
                  "CreateProcess pcon failed err=%lu", (unsigned long)GetLastError());
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "pcon child wait failed");
            DWORD ec = 0;
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0, "pcon child reported bad std handle type (ec=%lu)", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            DeleteProcThreadAttributeList(al);
            HeapFree(GetProcessHeap(), 0, al);
            pClPC(hpcon);
        }
        CloseHandle(in_r); CloseHandle(in_w); CloseHandle(out_r); CloseHandle(out_w);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-exit") == 0) {
        DWORD wr = 0;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "done\n", 5, &wr, NULL);
        ExitProcess(42);
    }
    if (argc >= 2 && strcmp(argv[1], "--child-live") == 0) {
        char b; DWORD rd = 0;
        ReadFile(GetStdHandle(STD_INPUT_HANDLE), &b, 1, &rd, NULL);
        ExitProcess(77);
    }
    if (argc >= 2 && strcmp(argv[1], "--child-pcon") == 0) {
        DWORD ti = GetFileType(GetStdHandle(STD_INPUT_HANDLE));
        DWORD to = GetFileType(GetStdHandle(STD_OUTPUT_HANDLE));
        ExitProcess((ti == FILE_TYPE_CHAR && to == FILE_TYPE_CHAR) ? 0 : 1);
    }

    resolve_apis();
    test_spawn_exit_race(argv[0]);
    test_system_pid_info();
    test_suspended_child_info_and_resume(argv[0]);
    test_file_reparse_and_short_eof();
    test_working_set_evict();
    test_loader_parity();
    test_ldr_ddag_deps();
    test_locale_nls_idn();
    test_timezones();
    test_process_handles_and_pcon(argv[0]);

    if (g_fails) {
        fprintf(stderr, "TEST_CONF_K32_NTDLL_PSAPI_1434 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_CONF_K32_NTDLL_PSAPI_1434 OK\n");
    return 0;
}
