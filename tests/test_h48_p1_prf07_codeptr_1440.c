/*
 * Regression tests for Bug Hunt 48 P1 H48-PRF-07 + P2 H48-PRF-09 (registry.cpp):
 *   - ole32!StringFromGUID2: pure-integer 0-spill formatting (normal, 39-char boundary,
 *     short buffers, NULL, PAGE_GUARD short-buffer no-touch, PAGE_NOACCESS SEH fault)
 *   - kernel32!SetHandleInformation / GetHandleInformation: 0-spill hot path + pseudo/invalid edges
 *   - kernel32!GetFileType: 0-spill cached ftype + disk/dir/NUL/pipe/named-pipe/invalid/event edges
 *   - kernel32!FindClose: 0-spill _ms close + double-close/INVALID_HANDLE_VALUE/non-find/protected/bogus
 *   - ntdll!NtQueryInformationFile: 0-spill fast-path classes (8/16/41/43/51) + slow class (5) +
 *     short-len/misaligned/NULL/NOACCESS/PAGE_GUARD/invalid-handle/type-mismatch edges
 *   - ntdll!NtProtectVirtualMemory: valid + size=0/invalid-prot/NULL/NOACCESS/PAGE_GUARD/invalid-handle
 *   - advapi32!RegGetValueW/A (REG_EXPAND_SZ): cached TT_BUILTIN_FN ExpandEnvironmentStringsW/A,
 *     short SBO expansion, >4 KiB dynamic expansion without cap, RRF_NOEXPAND
 *   - WINAPI tt_code_callable & tt_str_ascii caller smoke (threadpool work + ANSI events)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_seh_jmp;
static volatile LONG g_seh_active = 0;
static volatile DWORD g_seh_code = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_seh_active && ep && ep->ExceptionRecord) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXCEPTION_ACCESS_VIOLATION || c == STATUS_GUARD_PAGE_VIOLATION) {
            g_seh_code = c;
            g_seh_active = 0;
            longjmp(g_seh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- 1. StringFromGUID2 ---- */
static void test_string_from_guid2(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "LoadLibrary(ole32)");
    if (!ole32) return;
    typedef int (WINAPI *sfg2_t)(const GUID *, LPWSTR, int);
    sfg2_t fn = (sfg2_t)(void *)GetProcAddress(ole32, "StringFromGUID2");
    CHECK(fn != NULL, "GetProcAddress(StringFromGUID2)");
    if (!fn) { FreeLibrary(ole32); return; }

    static const GUID g1 = { 0x01234567u, 0x89ABu, 0xCDEFu, { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF } };
    static const GUID g0 = { 0 };
    static const GUID gf = { 0xFFFFFFFFu, 0xFFFFu, 0xFFFFu, { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF } };

    WCHAR buf[48];
    for (int i = 0; i < 48; i++) buf[i] = 0x5A5Au;

    /* Normal */
    CHECK(fn(&g1, buf, 48) == 39, "StringFromGUID2 normal len");
    CHECK(wcscmp(buf, L"{01234567-89AB-CDEF-0123-456789ABCDEF}") == 0, "StringFromGUID2 normal str");
    CHECK(buf[39] == 0x5A5Au, "StringFromGUID2 overwrote past index 38");

    /* Exact 39-char boundary */
    for (int i = 0; i < 48; i++) buf[i] = 0x4B4Bu;
    CHECK(fn(&gf, buf, 39) == 39, "StringFromGUID2 exact 39");
    CHECK(wcscmp(buf, L"{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}") == 0, "StringFromGUID2 all-FF");
    CHECK(buf[39] == 0x4B4Bu, "StringFromGUID2 exact-39 overwrote sentinel");

    CHECK(fn(&g0, buf, 39) == 39, "StringFromGUID2 zero");
    CHECK(wcscmp(buf, L"{00000000-0000-0000-0000-000000000000}") == 0, "StringFromGUID2 zero str");

    /* Short buffers & NULL */
    buf[0] = 0x1234u;
    CHECK(fn(&g1, buf, 38) == 0 && buf[0] == 0x1234u, "StringFromGUID2 cap=38");
    CHECK(fn(&g1, buf, 1) == 0 && buf[0] == 0x1234u, "StringFromGUID2 cap=1");
    CHECK(fn(&g1, buf, 0) == 0 && buf[0] == 0x1234u, "StringFromGUID2 cap=0");
    CHECK(fn(&g1, buf, -5) == 0 && buf[0] == 0x1234u, "StringFromGUID2 cap=-5");
    CHECK(fn(NULL, buf, 48) == 0 && buf[0] == 0x1234u, "StringFromGUID2 NULL guid");
    CHECK(fn(&g1, NULL, 48) == 0, "StringFromGUID2 NULL buf");

    /* Guard-page and PAGE_NOACCESS buffers */
    WCHAR *pg = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc guard page");
    if (pg) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect GUARD");
        /* Short buffer (< 39) must NOT touch guard page */
        CHECK(fn(&g1, pg, 38) == 0, "StringFromGUID2 guard cap=38");
        /* Guard bit must still be armed */
        g_seh_code = 0;
        g_seh_active = 1;
        if (setjmp(g_seh_jmp) == 0) {
            volatile WCHAR v = pg[0];
            (void)v;
            g_seh_active = 0;
        }
        CHECK(g_seh_code == STATUS_GUARD_PAGE_VIOLATION,
              "StringFromGUID2 cap=38 consumed guard bit (code=0x%lx)", (unsigned long)g_seh_code);

        /* PAGE_NOACCESS with cap=39 faults cleanly */
        CHECK(VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
        g_seh_code = 0;
        g_seh_active = 1;
        if (setjmp(g_seh_jmp) == 0) {
            (void)fn(&g1, pg, 39);
            g_seh_active = 0;
        }
        CHECK(g_seh_code == EXCEPTION_ACCESS_VIOLATION,
              "StringFromGUID2 NOACCESS cap=39 code=0x%lx", (unsigned long)g_seh_code);

        /* Guard page with cap=39 triggers STATUS_GUARD_PAGE_VIOLATION */
        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect GUARD2");
        g_seh_code = 0;
        g_seh_active = 1;
        if (setjmp(g_seh_jmp) == 0) {
            (void)fn(&g1, pg, 39);
            g_seh_active = 0;
        }
        CHECK(g_seh_code == STATUS_GUARD_PAGE_VIOLATION,
              "StringFromGUID2 GUARD cap=39 code=0x%lx", (unsigned long)g_seh_code);

        VirtualFree(pg, 0, MEM_RELEASE);
    }
    FreeLibrary(ole32);
}

/* ---- 2. SetHandleInformation / GetHandleInformation ---- */
static void test_handle_information(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (!ev) return;

    DWORD fl = 0xDEADBEEFu;
    CHECK(GetHandleInformation(ev, &fl) && fl == 0, "initial handle flags=0x%lx", (unsigned long)fl);
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "set INHERIT");
    CHECK(GetHandleInformation(ev, &fl) && fl == HANDLE_FLAG_INHERIT, "got INHERIT=0x%lx", (unsigned long)fl);

    /* mask=0 is a no-op returning TRUE */
    CHECK(SetHandleInformation(ev, 0, HANDLE_FLAG_PROTECT_FROM_CLOSE), "mask=0 no-op");
    CHECK(GetHandleInformation(ev, &fl) && fl == HANDLE_FLAG_INHERIT, "after mask=0 flags=0x%lx", (unsigned long)fl);

    /* Protect from close */
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "set PROTECT");
    CHECK(GetHandleInformation(ev, &fl) && fl == (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE),
          "got both flags=0x%lx", (unsigned long)fl);
    CHECK(!CloseHandle(ev), "CloseHandle on protected handle must fail");
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "clear both flags");
    CHECK(GetHandleInformation(ev, &fl) && fl == 0, "cleared flags=0x%lx", (unsigned long)fl);
    CHECK(CloseHandle(ev), "CloseHandle after unprotect");

    /* Closed / NULL handles */
    SetLastError(0);
    CHECK(!SetHandleInformation(ev, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) &&
          GetLastError() == ERROR_INVALID_HANDLE, "closed handle err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SetHandleInformation(NULL, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) &&
          GetLastError() == ERROR_INVALID_HANDLE, "NULL handle err=%lu", (unsigned long)GetLastError());

    /* Pseudo-handles: ERROR_ACCESS_DENIED */
    SetLastError(0);
    CHECK(!SetHandleInformation(GetCurrentProcess(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) &&
          GetLastError() == ERROR_ACCESS_DENIED, "pseudo proc err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SetHandleInformation(GetCurrentThread(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) &&
          GetLastError() == ERROR_ACCESS_DENIED, "pseudo thread err=%lu", (unsigned long)GetLastError());
}

/* ---- 3. GetFileType & FindClose ---- */
static void test_file_type_and_find_close(const WCHAR *tmp_dir, const WCHAR *tmp_file)
{
    /* Regular file */
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW tmp_file");
    if (hf != INVALID_HANDLE_VALUE) {
        SetLastError(0x1234u);
        CHECK(GetFileType(hf) == FILE_TYPE_DISK, "GetFileType regular 1");
        CHECK(GetLastError() == 0x1234u, "GetFileType preserved LastError");
        /* Second call exercises cached ftype fast path */
        CHECK(GetFileType(hf) == FILE_TYPE_DISK, "GetFileType regular 2");
        CloseHandle(hf);
        SetLastError(0);
        CHECK(GetFileType(hf) == FILE_TYPE_UNKNOWN && GetLastError() == ERROR_INVALID_HANDLE,
              "GetFileType closed handle err=%lu", (unsigned long)GetLastError());
    }

    /* Directory */
    HANDLE hd = CreateFileW(tmp_dir, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "CreateFileW dir");
    if (hd != INVALID_HANDLE_VALUE) {
        CHECK(GetFileType(hd) == FILE_TYPE_DISK, "GetFileType dir");
        CloseHandle(hd);
    }

    /* NUL device */
    HANDLE hn = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hn != INVALID_HANDLE_VALUE, "CreateFileA NUL");
    if (hn != INVALID_HANDLE_VALUE) {
        CHECK(GetFileType(hn) == FILE_TYPE_CHAR, "GetFileType NUL");
        CloseHandle(hn);
    }

    /* Anonymous pipe (both ends, repeated for cached ftype) */
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 0), "CreatePipe");
    if (pr && pw) {
        CHECK(GetFileType(pr) == FILE_TYPE_PIPE, "GetFileType pipe read 1");
        CHECK(GetFileType(pr) == FILE_TYPE_PIPE, "GetFileType pipe read 2");
        CHECK(GetFileType(pw) == FILE_TYPE_PIPE, "GetFileType pipe write 1");
        CHECK(GetFileType(pw) == FILE_TYPE_PIPE, "GetFileType pipe write 2");
        CloseHandle(pr);
        CloseHandle(pw);
    }

    /* Named pipe */
    WCHAR np_name[128];
    swprintf(np_name, 128, L"\\\\.\\pipe\\tt_h48_prf07_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE np = CreateNamedPipeW(np_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_NOWAIT,
                                 1, 4096, 4096, 0, NULL);
    CHECK(np != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (np != INVALID_HANDLE_VALUE) {
        CHECK(GetFileType(np) == FILE_TYPE_PIPE, "GetFileType named pipe");
        CloseHandle(np);
    }

    /* Non-file kernel handle (event) */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW for GetFileType/FindClose");
    if (ev) {
        SetLastError(0);
        CHECK(GetFileType(ev) == FILE_TYPE_UNKNOWN && GetLastError() == ERROR_INVALID_HANDLE,
              "GetFileType event err=%lu", (unsigned long)GetLastError());

        /* FindClose on non-find valid handle -> ERROR_INVALID_HANDLE and event stays open */
        SetLastError(0);
        CHECK(!FindClose(ev) && GetLastError() == ERROR_INVALID_HANDLE,
              "FindClose event err=%lu", (unsigned long)GetLastError());
        DWORD fl = 0;
        CHECK(GetHandleInformation(ev, &fl), "event still valid after FindClose");
        CloseHandle(ev);
    }

    /* FindClose normal + double-close + protected + invalid */
    WIN32_FIND_DATAW fd;
    HANDLE ff = FindFirstFileW(tmp_file, &fd);
    CHECK(ff != INVALID_HANDLE_VALUE, "FindFirstFileW");
    if (ff != INVALID_HANDLE_VALUE) {
        CHECK(SetHandleInformation(ff, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE),
              "protect find handle");
        SetLastError(0);
        CHECK(!FindClose(ff) && GetLastError() == ERROR_INVALID_HANDLE,
              "FindClose protected err=%lu", (unsigned long)GetLastError());
        CHECK(SetHandleInformation(ff, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "unprotect find handle");
        CHECK(FindClose(ff), "FindClose valid");
        SetLastError(0);
        CHECK(!FindClose(ff) && GetLastError() == ERROR_NOACCESS,
              "FindClose double-close err=%lu", (unsigned long)GetLastError());
    }
    SetLastError(0);
    CHECK(!FindClose(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE,
          "FindClose INVALID_HANDLE_VALUE err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!FindClose(NULL) && GetLastError() == ERROR_NOACCESS,
          "FindClose NULL err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!FindClose((HANDLE)(ULONG_PTR)0x12345670u) && GetLastError() == ERROR_NOACCESS,
          "FindClose bogus err=%lu", (unsigned long)GetLastError());
}

/* ---- 4. NtQueryInformationFile & NtProtectVirtualMemory ---- */
typedef struct {
    union { LONG Status; void *Pointer; };
    ULONG_PTR Information;
} MY_IOSB;

typedef LONG (WINAPI *pNtQueryInformationFile)(HANDLE, MY_IOSB *, void *, ULONG, int);
typedef LONG (WINAPI *pNtProtectVirtualMemory)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);

static void test_nt_file_and_vm(const WCHAR *tmp_file)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandle(ntdll)");
    if (!ntdll) return;
    pNtQueryInformationFile fQif = (pNtQueryInformationFile)(void *)GetProcAddress(ntdll, "NtQueryInformationFile");
    pNtProtectVirtualMemory fPvm = (pNtProtectVirtualMemory)(void *)GetProcAddress(ntdll, "NtProtectVirtualMemory");
    CHECK(fQif != NULL && fPvm != NULL, "ntdll exports");
    if (!fQif || !fPvm) return;

    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW sync");
    if (hf != INVALID_HANDLE_VALUE) {
        MY_IOSB io;
        ULONG u = 0xDEADBEEFu;
        BYTE b1 = 0xAAu;

        /* cls=8 FileAccessInformation */
        memset(&io, 0xCC, sizeof io);
        LONG st = fQif(hf, &io, &u, sizeof u, 8);
        CHECK(st == 0 && io.Status == 0 && io.Information == 4 && (u & 0x03u) == 0x03u,
              "QIF cls=8 st=0x%lx info=%lu acc=0x%lx", (unsigned long)(ULONG)st, (unsigned long)io.Information, (unsigned long)u);

        /* cls=16 FileModeInformation (sync -> FILE_SYNCHRONOUS_IO_NONALERT 0x20) */
        memset(&io, 0xCC, sizeof io);
        u = 0;
        st = fQif(hf, &io, &u, sizeof u, 16);
        CHECK(st == 0 && io.Status == 0 && io.Information == 4 && (u & 0x20u) == 0x20u,
              "QIF cls=16 sync st=0x%lx mode=0x%lx", (unsigned long)(ULONG)st, (unsigned long)u);

        /* cls=41 FileIoCompletionNotificationInformation (default 0 on sync handle) */
        memset(&io, 0xCC, sizeof io);
        u = 0xDEADBEEFu;
        st = fQif(hf, &io, &u, sizeof u, 41);
        CHECK(st == 0 && io.Status == 0 && io.Information == 4 && u == 0u,
              "QIF cls=41 default st=0x%lx v=0x%lx", (unsigned long)(ULONG)st, (unsigned long)u);

        /* cls=43 FileIoPriorityHintInformation */
        memset(&io, 0xCC, sizeof io);
        u = 0;
        st = fQif(hf, &io, &u, sizeof u, 43);
        CHECK(st == 0 && io.Status == 0 && io.Information == 4 && u == 2u,
              "QIF cls=43 st=0x%lx v=0x%lx", (unsigned long)(ULONG)st, (unsigned long)u);

        /* cls=51 FileIsRemoteDeviceInformation */
        memset(&io, 0xCC, sizeof io);
        b1 = 0xAAu;
        st = fQif(hf, &io, &b1, 1, 51);
        CHECK(st == 0 && io.Status == 0 && io.Information == 1 && b1 == 0u,
              "QIF cls=51 st=0x%lx b1=%u", (unsigned long)(ULONG)st, (unsigned)b1);

        /* cls=5 FileStandardInformation (slow path) */
        BYTE std_buf[24];
        memset(std_buf, 0xCC, sizeof std_buf);
        st = fQif(hf, &io, std_buf, sizeof std_buf, 5);
        CHECK(st == 0 && io.Status == 0 && io.Information == 24,
              "QIF cls=5 slow st=0x%lx info=%lu", (unsigned long)(ULONG)st, (unsigned long)io.Information);

        /* Edge cases on fast-path classes */
        CHECK((ULONG)fQif(hf, &io, &u, 2, 16) == 0xC0000004u, "QIF short len -> INFO_LENGTH_MISMATCH");
        BYTE misbuf[16];
        CHECK((ULONG)fQif(hf, &io, misbuf + 1, 4, 16) == 0x80000002u, "QIF misaligned -> DATATYPE_MISALIGNMENT");
        CHECK((ULONG)fQif(hf, NULL, &u, 4, 16) == 0xC0000005u, "QIF NULL iosb -> ACCESS_VIOLATION");
        CHECK((ULONG)fQif(hf, &io, NULL, 4, 16) == 0xC0000005u, "QIF NULL buf -> ACCESS_VIOLATION");

        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc QIF guard");
        if (pg) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VP guard buf");
            CHECK((ULONG)fQif(hf, &io, pg, 4, 16) == 0x80000001u, "QIF guard buf -> GUARD_PAGE_VIOLATION");
            CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VP guard iosb");
            CHECK((ULONG)fQif(hf, (MY_IOSB *)pg, &u, 4, 16) == 0x80000001u, "QIF guard iosb -> GUARD_PAGE_VIOLATION");
            CHECK(VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp), "VP noacc buf");
            CHECK((ULONG)fQif(hf, &io, pg, 4, 16) == 0xC0000005u, "QIF noacc buf -> ACCESS_VIOLATION");
            VirtualFree(pg, 0, MEM_RELEASE);
        }

        /* Invalid handle & non-file handle */
        CHECK((ULONG)fQif((HANDLE)(ULONG_PTR)0x77770u, &io, &u, 4, 16) == 0xC0000008u,
              "QIF invalid handle -> INVALID_HANDLE");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) {
            CHECK((ULONG)fQif(ev, &io, &u, 4, 16) == 0xC0000024u,
                  "QIF event handle -> OBJECT_TYPE_MISMATCH");
            CloseHandle(ev);
        }
        CloseHandle(hf);
    }

    /* Overlapped + FILE_FLAG_WRITE_THROUGH exercises mode_extra_count > 0 path + cls=41 updated flags */
    HANDLE hwt = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_WRITE_THROUGH, NULL);
    CHECK(hwt != INVALID_HANDLE_VALUE, "CreateFileW overlapped+wt");
    if (hwt != INVALID_HANDLE_VALUE) {
        MY_IOSB io = {};
        ULONG mode = 0;
        LONG st = fQif(hwt, &io, &mode, sizeof mode, 16);
        CHECK(st == 0 && (mode & 0x20u) == 0u && (mode & 0x02u) == 0x02u,
              "QIF cls=16 overlapped+wt st=0x%lx mode=0x%lx", (unsigned long)(ULONG)st, (unsigned long)mode);
        CHECK(SetFileCompletionNotificationModes(hwt, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE),
              "SetFileCompletionNotificationModes on overlapped handle");
        ULONG notif = 0;
        st = fQif(hwt, &io, &notif, sizeof notif, 41);
        CHECK(st == 0 && io.Information == 4 && (notif & 3u) == 3u,
              "QIF cls=41 updated st=0x%lx v=0x%lx", (unsigned long)(ULONG)st, (unsigned long)notif);
        CloseHandle(hwt);
    }

    /* NtProtectVirtualMemory valid + edge cases */
    void *vm = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(vm != NULL, "VirtualAlloc PVM");
    if (vm) {
        void *base = (BYTE *)vm + 17;
        SIZE_T sz = 100;
        ULONG oldp = 0;
        LONG st = fPvm(GetCurrentProcess(), &base, &sz, PAGE_READONLY, &oldp);
        CHECK(st == 0 && base == vm && sz == 4096 && oldp == PAGE_READWRITE,
              "PVM RO st=0x%lx base=%p sz=%lu old=0x%lx", (unsigned long)(ULONG)st, base, (unsigned long)sz, (unsigned long)oldp);
        st = fPvm(GetCurrentProcess(), &base, &sz, PAGE_READWRITE, &oldp);
        CHECK(st == 0 && oldp == PAGE_READONLY, "PVM RW restore st=0x%lx old=0x%lx", (unsigned long)(ULONG)st, (unsigned long)oldp);

        /* Edge cases */
        SIZE_T zsz = 0;
        base = vm;
        CHECK((ULONG)fPvm(GetCurrentProcess(), &base, &zsz, PAGE_READONLY, &oldp) == 0xC000000Du,
              "PVM size=0 -> INVALID_PARAMETER");
        sz = 4096;
        CHECK((ULONG)fPvm(GetCurrentProcess(), &base, &sz, 0x12345678u, &oldp) == 0xC0000045u,
              "PVM bad prot -> INVALID_PAGE_PROTECTION");
        CHECK((ULONG)fPvm(GetCurrentProcess(), NULL, &sz, PAGE_READONLY, &oldp) == 0xC0000005u,
              "PVM NULL base -> ACCESS_VIOLATION");
        CHECK((ULONG)fPvm(GetCurrentProcess(), &base, NULL, PAGE_READONLY, &oldp) == 0xC0000005u,
              "PVM NULL size -> ACCESS_VIOLATION");
        CHECK((ULONG)fPvm(GetCurrentProcess(), &base, &sz, PAGE_READONLY, NULL) == 0xC0000005u,
              "PVM NULL old -> ACCESS_VIOLATION");
        CHECK((ULONG)fPvm((HANDLE)(ULONG_PTR)0x77770u, &base, &sz, PAGE_READONLY, &oldp) == 0xC0000008u,
              "PVM invalid handle -> INVALID_HANDLE");

        DWORD d = 0;
        CHECK(VirtualProtect((BYTE *)vm + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &d), "VP guard oldp");
        CHECK((ULONG)fPvm(GetCurrentProcess(), &base, &sz, PAGE_READONLY, (ULONG *)((BYTE *)vm + 4096)) == 0x80000001u,
              "PVM guard oldp -> GUARD_PAGE_VIOLATION");
        VirtualFree(vm, 0, MEM_RELEASE);
    }
}

/* ---- 5. RegGetValueW / RegGetValueA REG_EXPAND_SZ (H48-PRF-09) ---- */
static void test_reg_expand_sz(void)
{
    CHECK(SetEnvironmentVariableW(L"TT_H48_SHORT", L"hello_sbo"), "SetEnv short");
    const size_t kLongLen = 6000; /* > 4 KiB */
    WCHAR *long_val_w = (WCHAR *)malloc((kLongLen + 1) * sizeof(WCHAR));
    char *long_val_a = (char *)malloc(kLongLen + 1);
    CHECK(long_val_w && long_val_a, "malloc long env");
    if (!long_val_w || !long_val_a) { free(long_val_w); free(long_val_a); return; }
    for (size_t i = 0; i < kLongLen; i++) {
        char c = (char)('A' + (i % 26));
        long_val_w[i] = (WCHAR)c;
        long_val_a[i] = c;
    }
    long_val_w[kLongLen] = 0;
    long_val_a[kLongLen] = 0;
    CHECK(SetEnvironmentVariableW(L"TT_H48_LONG", long_val_w), "SetEnv long");

    HKEY hk = NULL;
    const WCHAR *sub = L"Software\\TitaniaTest_H48_PRF09";
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
          "RegCreateKeyExW");
    if (hk) {
        const WCHAR *raw_short = L"%TT_H48_SHORT%/tail";
        const WCHAR *raw_long = L"pre_%TT_H48_LONG%_end";
        CHECK(RegSetValueExW(hk, L"ShortExp", 0, REG_EXPAND_SZ,
                             (const BYTE *)raw_short, (DWORD)((wcslen(raw_short) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS,
              "RegSetValueExW ShortExp");
        CHECK(RegSetValueExW(hk, L"LongExp", 0, REG_EXPAND_SZ,
                             (const BYTE *)raw_long, (DWORD)((wcslen(raw_long) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS,
              "RegSetValueExW LongExp");

        /* Short SBO W (Win11 reports max(raw_need, expanded_need) when data != NULL) */
        DWORD ty = 0, cb = 0;
        WCHAR wout[128];
        cb = sizeof wout;
        LONG r = RegGetValueW(hk, NULL, L"ShortExp", RRF_RT_REG_SZ, &ty, wout, &cb);
        CHECK(r == ERROR_SUCCESS && ty == REG_SZ && wcscmp(wout, L"hello_sbo/tail") == 0 &&
              cb == (wcslen(raw_short) + 1) * sizeof(WCHAR),
              "RegGetValueW short r=%ld ty=%lu cb=%lu", (long)r, (unsigned long)ty, (unsigned long)cb);

        /* Short SBO A */
        char aout[128];
        cb = sizeof aout;
        ty = 0;
        r = RegGetValueA(hk, NULL, "ShortExp", RRF_RT_REG_SZ, &ty, aout, &cb);
        CHECK(r == ERROR_SUCCESS && ty == REG_SZ && strcmp(aout, "hello_sbo/tail") == 0 &&
              cb == strlen("%TT_H48_SHORT%/tail") + 1,
              "RegGetValueA short r=%ld ty=%lu cb=%lu", (long)r, (unsigned long)ty, (unsigned long)cb);

        /* Short SBO growing expansion (expanded > raw) */
        CHECK(SetEnvironmentVariableW(L"TT_H48_S", L"expanded_sbo_value_12345"), "SetEnv growing short");
        const WCHAR *raw_grow = L"%TT_H48_S%/x";
        CHECK(RegSetValueExW(hk, L"GrowExp", 0, REG_EXPAND_SZ,
                             (const BYTE *)raw_grow, (DWORD)((wcslen(raw_grow) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS,
              "RegSetValueExW GrowExp");
        cb = sizeof wout; ty = 0;
        r = RegGetValueW(hk, NULL, L"GrowExp", RRF_RT_REG_SZ, &ty, wout, &cb);
        CHECK(r == ERROR_SUCCESS && ty == REG_SZ && wcscmp(wout, L"expanded_sbo_value_12345/x") == 0 &&
              cb == (wcslen(L"expanded_sbo_value_12345/x") + 1) * sizeof(WCHAR),
              "RegGetValueW grow SBO r=%ld ty=%lu cb=%lu", (long)r, (unsigned long)ty, (unsigned long)cb);
        cb = sizeof aout; ty = 0;
        r = RegGetValueA(hk, NULL, "GrowExp", RRF_RT_REG_SZ, &ty, aout, &cb);
        CHECK(r == ERROR_SUCCESS && ty == REG_SZ && strcmp(aout, "expanded_sbo_value_12345/x") == 0 &&
              cb == strlen("expanded_sbo_value_12345/x") + 1,
              "RegGetValueA grow SBO r=%ld ty=%lu cb=%lu", (long)r, (unsigned long)ty, (unsigned long)cb);
        SetEnvironmentVariableW(L"TT_H48_S", NULL);

        /* RRF_NOEXPAND W & A */
        cb = sizeof wout;
        ty = 0;
        r = RegGetValueW(hk, NULL, L"ShortExp", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &ty, wout, &cb);
        CHECK(r == ERROR_SUCCESS && ty == REG_EXPAND_SZ && wcscmp(wout, raw_short) == 0,
              "RegGetValueW NOEXPAND r=%ld ty=%lu", (long)r, (unsigned long)ty);

        cb = sizeof aout;
        ty = 0;
        r = RegGetValueA(hk, NULL, "ShortExp", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &ty, aout, &cb);
        CHECK(r == ERROR_SUCCESS && ty == REG_EXPAND_SZ && strcmp(aout, "%TT_H48_SHORT%/tail") == 0,
              "RegGetValueA NOEXPAND r=%ld ty=%lu", (long)r, (unsigned long)ty);

        /* Long (>4 KiB) W: size query + full read */
        DWORD need_w = 0;
        ty = 0;
        r = RegGetValueW(hk, NULL, L"LongExp", RRF_RT_REG_SZ, &ty, NULL, &need_w);
        const size_t exp_chars = 4 + kLongLen + 4;
        CHECK(r == ERROR_SUCCESS && ty == REG_SZ && need_w == (exp_chars + 1) * sizeof(WCHAR),
              "RegGetValueW long query r=%ld ty=%lu need=%lu want=%lu",
              (long)r, (unsigned long)ty, (unsigned long)need_w, (unsigned long)((exp_chars + 1) * sizeof(WCHAR)));
        WCHAR *wbig = (WCHAR *)calloc(exp_chars + 16, sizeof(WCHAR));
        CHECK(wbig != NULL, "calloc wbig");
        if (wbig) {
            DWORD small_cb = 16;
            r = RegGetValueW(hk, NULL, L"LongExp", RRF_RT_REG_SZ, &ty, wbig, &small_cb);
            CHECK(r == ERROR_MORE_DATA && small_cb == (exp_chars + 1) * sizeof(WCHAR),
                  "RegGetValueW long MORE_DATA r=%ld cb=%lu", (long)r, (unsigned long)small_cb);
            cb = (DWORD)((exp_chars + 16) * sizeof(WCHAR));
            r = RegGetValueW(hk, NULL, L"LongExp", RRF_RT_REG_SZ, &ty, wbig, &cb);
            CHECK(r == ERROR_SUCCESS && ty == REG_SZ && cb == (exp_chars + 1) * sizeof(WCHAR) &&
                  wcsncmp(wbig, L"pre_", 4) == 0 &&
                  memcmp(wbig + 4, long_val_w, kLongLen * sizeof(WCHAR)) == 0 &&
                  wcscmp(wbig + 4 + kLongLen, L"_end") == 0,
                  "RegGetValueW long content r=%ld cb=%lu", (long)r, (unsigned long)cb);
            free(wbig);
        }

        /* Long (>4 KiB) A: full read */
        char *abig = (char *)calloc(exp_chars + 16, 1);
        CHECK(abig != NULL, "calloc abig");
        if (abig) {
            DWORD small_cb = 16;
            r = RegGetValueA(hk, NULL, "LongExp", RRF_RT_REG_SZ, &ty, abig, &small_cb);
            CHECK(r == ERROR_MORE_DATA && small_cb == exp_chars + 1,
                  "RegGetValueA long MORE_DATA r=%ld cb=%lu", (long)r, (unsigned long)small_cb);
            cb = (DWORD)(exp_chars + 16);
            r = RegGetValueA(hk, NULL, "LongExp", RRF_RT_REG_SZ, &ty, abig, &cb);
            CHECK(r == ERROR_SUCCESS && ty == REG_SZ && cb == exp_chars + 1 &&
                  strncmp(abig, "pre_", 4) == 0 &&
                  memcmp(abig + 4, long_val_a, kLongLen) == 0 &&
                  strcmp(abig + 4 + kLongLen, "_end") == 0,
                  "RegGetValueA long content r=%ld cb=%lu", (long)r, (unsigned long)cb);
            free(abig);
        }

        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, sub);
    }

    SetEnvironmentVariableW(L"TT_H48_SHORT", NULL);
    SetEnvironmentVariableW(L"TT_H48_LONG", NULL);
    free(long_val_w);
    free(long_val_a);
}

/* ---- 6. WINAPI tt_code_callable & tt_str_ascii caller smoke ---- */
static volatile LONG g_tp_ran = 0;
static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedIncrement((volatile LONG *)ctx);
}

static void test_code_callable_and_str_ascii(void)
{
    /* tt_code_callable via CreateThreadpoolWork */
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, (PVOID)&g_tp_ran, NULL);
    CHECK(w != NULL, "CreateThreadpoolWork valid cb");
    if (w) {
        SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
        CHECK(g_tp_ran == 1, "tp_work_cb ran=%ld", (long)g_tp_ran);
    }
    /* Non-executable stack/data address must be rejected */
    int non_exec = 0;
    PTP_WORK wbad = CreateThreadpoolWork((PTP_WORK_CALLBACK)(void *)&non_exec, NULL, NULL);
    CHECK(wbad == NULL, "CreateThreadpoolWork non-exec cb must fail");

    /* tt_str_ascii via CreateEventA (ASCII + non-ASCII) */
    char ename[64];
    snprintf(ename, sizeof ename, "Local\\tt_h48_ascii_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE e1 = CreateEventA(NULL, TRUE, FALSE, ename);
    CHECK(e1 != NULL, "CreateEventA ASCII");
    if (e1) CloseHandle(e1);

    char ename_hi[64];
    snprintf(ename_hi, sizeof ename_hi, "Local\\tt_h48_\xC3\xA9_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE e2 = CreateEventA(NULL, TRUE, FALSE, ename_hi);
    CHECK(e2 != NULL, "CreateEventA non-ASCII");
    if (e2) CloseHandle(e2);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW");
    swprintf(tmp_file, MAX_PATH, L"%stt_h48_prf07_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());

    test_string_from_guid2();
    test_handle_information();
    test_file_type_and_find_close(tmp_dir, tmp_file);
    test_nt_file_and_vm(tmp_file);
    test_reg_expand_sz();
    test_code_callable_and_str_ascii();

    DeleteFileW(tmp_file);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H48_P1_PRF07_CODEPTR_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H48_P1_PRF07_CODEPTR_1440 OK\n");
    return 0;
}
