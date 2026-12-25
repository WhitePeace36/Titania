/*
 * Wave 906 regression test: kernel32 + kernelbase Wine conformance & Win11 10.0.26100 parity.
 * Covers:
 *  1. Matrix OK->EXC zero-kill: flag validation before string conversion (CreateEventExW/A,
 *     CreateMutexExW/A, CreateSemaphoreExW/A, CreateWaitableTimerExA)
 *  2. Win11 chunked FLS (TEB::FlsSlots, RtlFlsAlloc/Set/Get/Free, RtlProcessFlsData, HeapSize)
 *     + TLS slot 0 reserved
 *  3. FormatMessageA 32767 cap, FormatMessageW NULL buffer / truncation / lazy va_list cursor
 *  4. CreateFileMapping(NULL), MapViewOfFile(FILE_MAP_EXECUTE) rights, file-backed section
 *     sharing & ERROR_USER_MAPPED_FILE precedence
 *  5. CopyFileA(NULL), GetTempFileNameA %X format, GetDiskSpaceInformationW(NULL),
 *     GetVolumePathNameA, GetVolumeInformationA, DefineDosDeviceA, GetVolumePathNamesForVolumeName
 *  6. VerifyVersionInfoA struct conversion, GetCalendarInfoW(CAL_SRELATIVELONGDATE)
 *  7. PROC_THREAD_ATTRIBUTE_LIST Win11 ABI & validation + CreateRemoteThreadEx GROUP_AFFINITY
 *  8. QueryActCtxW class 4 (FileInformationInAssembly), class 3 root dir, class 2 empty default
 *  9. BeginUpdateResource/EndUpdateResource mid-section .rsrc shifting + GetFileMUIInfo MUI res
 * 10. Thread FPU init (FCW=0x027F, MXCSR=0x1F80), thread access checks, per-thread boost, ~0 affinity
 * 11. Win11 CreateProcess std-handle inheritance (STARTF_USESTDHANDLES + !inherit -> NULL,
 *     CUI !STARTF_USESTDHANDLES + !inherit implicit dup preserving PROTECT_FROM_CLOSE, DETACHED -> NULL)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s", __FILE__, __LINE__, #cond); \
        fprintf(stderr, " (" __VA_ARGS__); \
        fprintf(stderr, ")\n"); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    LIST_ENTRY fls_list_entry;
    void *fls_data_chunks[8];
} TEB_FLS_DATA_906;

typedef LONG NTSTATUS_906;
typedef NTSTATUS_906 (WINAPI *pRtlFlsAlloc_t)(PFLS_CALLBACK_FUNCTION, ULONG *);
typedef NTSTATUS_906 (WINAPI *pRtlFlsFree_t)(ULONG);
typedef NTSTATUS_906 (WINAPI *pRtlFlsSetValue_t)(ULONG, void *);
typedef NTSTATUS_906 (WINAPI *pRtlFlsGetValue_t)(ULONG, void **);
typedef void (WINAPI *pRtlProcessFlsData_t)(void *, ULONG);

static LONG g_fls_cb_count = 0;
static void *g_fls_cb_last = NULL;
static void WINAPI fls_cb_906(void *val)
{
    InterlockedIncrement(&g_fls_cb_count);
    g_fls_cb_last = val;
}

/* 1. Matrix OK->EXC flag-before-name validation */
static void test_sync_flags_before_name(void)
{
    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!bad) return;
    HANDLE h;

    SetLastError(0);
    h = CreateEventExW(NULL, (LPCWSTR)bad, 0xFFFF0000u, EVENT_ALL_ACCESS);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateEventExW gle=%lu", GetLastError());

    SetLastError(0);
    h = CreateEventExA(NULL, (LPCSTR)bad, 0xFFFF0000u, EVENT_ALL_ACCESS);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateEventExA gle=%lu", GetLastError());

    SetLastError(0);
    h = CreateMutexExW(NULL, (LPCWSTR)bad, 0xFFFF0000u, MUTEX_ALL_ACCESS);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateMutexExW gle=%lu", GetLastError());

    SetLastError(0);
    h = CreateMutexExA(NULL, (LPCSTR)bad, 0xFFFF0000u, MUTEX_ALL_ACCESS);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateMutexExA gle=%lu", GetLastError());

    SetLastError(0);
    h = CreateSemaphoreExW(NULL, 0, 1, (LPCWSTR)bad, 1u, SEMAPHORE_ALL_ACCESS);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateSemaphoreExW gle=%lu", GetLastError());

    SetLastError(0);
    h = CreateSemaphoreExA(NULL, 0, 1, (LPCSTR)bad, 1u, SEMAPHORE_ALL_ACCESS);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateSemaphoreExA gle=%lu", GetLastError());

    SetLastError(0);
    h = CreateWaitableTimerExA(NULL, (LPCSTR)bad, 0xFFFF0000u, TIMER_ALL_ACCESS);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateWaitableTimerExA gle=%lu", GetLastError());
    VirtualFree(bad, 0, MEM_RELEASE);
}

/* 2. Win11 chunked FLS + TLS slot 0 reserved */
static void test_fls_and_tls0(void)
{
    DWORD tls = TlsAlloc();
    CHECK(tls != TLS_OUT_OF_INDEXES && tls > 0, "TlsAlloc returned %lu", tls);
    CHECK(TlsGetValue(0) == NULL, "TlsGetValue(0) should be NULL");
    if (tls != TLS_OUT_OF_INDEXES) TlsFree(tls);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pRtlFlsAlloc_t pAlloc = (pRtlFlsAlloc_t)(void *)GetProcAddress(ntdll, "RtlFlsAlloc");
    pRtlFlsFree_t pFree = (pRtlFlsFree_t)(void *)GetProcAddress(ntdll, "RtlFlsFree");
    pRtlFlsSetValue_t pSet = (pRtlFlsSetValue_t)(void *)GetProcAddress(ntdll, "RtlFlsSetValue");
    pRtlFlsGetValue_t pGet = (pRtlFlsGetValue_t)(void *)GetProcAddress(ntdll, "RtlFlsGetValue");
    CHECK(pAlloc && pFree && pSet && pGet, "RtlFls* exports missing");
    if (!pAlloc || !pFree || !pSet || !pGet) return;

    ULONG idx = 0;
    NTSTATUS_906 st = pAlloc(fls_cb_906, &idx);
    CHECK(st == 0 && idx > 0, "RtlFlsAlloc st=%#lx idx=%lu", (unsigned long)st, idx);

    void *sentinel = (void *)(uintptr_t)0xCAFEBABEu;
    st = pSet(idx, sentinel);
    CHECK(st == 0, "RtlFlsSetValue st=%#lx", (unsigned long)st);

    void *got = NULL;
    st = pGet(idx, &got);
    CHECK(st == 0 && got == sentinel, "RtlFlsGetValue st=%#lx got=%p", (unsigned long)st, got);

    /* Inspect TEB::FlsSlots (x64 offset 0x17C8, x86 offset 0xFB4) */
    BYTE *teb = (BYTE *)NtCurrentTeb();
    TEB_FLS_DATA_906 *fls_data = *(TEB_FLS_DATA_906 **)(teb + (sizeof(void *) == 8 ? 0x17C8 : 0xFB4));
    CHECK(fls_data != NULL, "TEB::FlsSlots is NULL");
    if (fls_data) {
        SIZE_T hsz = HeapSize(GetProcessHeap(), 0, fls_data);
        CHECK(hsz >= sizeof(TEB_FLS_DATA_906) && hsz != (SIZE_T)-1, "TEB_FLS_DATA HeapSize=%lu", (unsigned long)hsz);
        CHECK(fls_data->fls_data_chunks[0] != NULL, "chunk 0 NULL");
    }

    g_fls_cb_count = 0;
    g_fls_cb_last = NULL;
    st = pFree(idx);
    CHECK(st == 0 && g_fls_cb_count == 1 && g_fls_cb_last == sentinel,
          "RtlFlsFree st=%#lx cnt=%ld last=%p", (unsigned long)st, g_fls_cb_count, g_fls_cb_last);

    /* rev-906 #1: RtlProcessFlsData(d, 2) must unlink d from global list before freeing (no UAF in FlsFree) */
    pRtlProcessFlsData_t pProcFls = (pRtlProcessFlsData_t)(void *)GetProcAddress(ntdll, "RtlProcessFlsData");
    CHECK(pProcFls != NULL, "RtlProcessFlsData export missing");
    if (pProcFls) {
        ULONG idx2 = 0;
        CHECK(pAlloc(fls_cb_906, &idx2) == 0 && idx2 > 0, "RtlFlsAlloc #2");
        CHECK(pSet(idx2, (void *)(uintptr_t)0x12345678u) == 0, "RtlFlsSetValue #2");
        void **slot_ptr = (void **)(teb + (sizeof(void *) == 8 ? 0x17C8 : 0xFB4));
        void *saved_fls = *slot_ptr;
        CHECK(saved_fls != NULL, "saved_fls");
        *slot_ptr = NULL;
        pProcFls(saved_fls, 2); /* flags=2 only: must unlink before free */
        g_fls_cb_count = 0;
        CHECK(pFree(idx2) == 0 && g_fls_cb_count == 0, "RtlFlsFree after RtlProcessFlsData(2) cnt=%ld", g_fls_cb_count);
    }
}

/* 3. FormatMessage A/W edge cases */
static DWORD fmt_w_helper(DWORD flags, LPCWSTR fmt, LPWSTR buf, DWORD n, ...)
{
    va_list ap;
    va_start(ap, n);
    DWORD r = FormatMessageW(flags, fmt, 0, 0, buf, n, &ap);
    va_end(ap);
    return r;
}

static void test_format_message(void)
{
    /* FormatMessageW NULL buffer -> ERROR_INVALID_PARAMETER even with ALLOCATE_BUFFER */
    SetLastError(0);
    DWORD r = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"hi", 0, 0, NULL, 10, NULL);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "FormatMessageW NULL buf gle=%lu", GetLastError());
    SetLastError(0);
    r = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS, L"hi", 0, 0, NULL, 0, NULL);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "FormatMessageW ALLOC+NULL gle=%lu", GetLastError());

    /* FormatMessageA 32767 cap */
    char *big = (char *)malloc(32770);
    CHECK(big != NULL, "malloc");
    if (big) {
        memset(big, 'a', 32767);
        big[32767] = 0;
        char out[64];
        SetLastError(0);
        r = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, big, 0, 0, out, sizeof(out), NULL);
        CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "FormatMessageA 32767 cap gle=%lu", GetLastError());
        free(big);
    }

    /* FormatMessageW truncation writes partial string */
    WCHAR wbuf[8];
    memset(wbuf, 0xCC, sizeof(wbuf));
    SetLastError(0);
    r = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"abcdef", 0, 0, wbuf, 4, NULL);
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wcsncmp(wbuf, L"abc", 3) == 0 && wbuf[3] == 0,
          "FormatMessageW trunc r=%lu gle=%lu", r, GetLastError());

    /* %1!*.*u!,%3!*.*u! arg cursor & insert cache */
    WCHAR outw[64] = {0};
    r = fmt_w_helper(FORMAT_MESSAGE_FROM_STRING, L"%1!*.*u!,%3!*.*u!", outw, 64, 4, 2, 7, 3, 1, 9);
    CHECK(r > 0 && wcscmp(outw, L"  07,  9") == 0, "fmt_w_helper got '%ls' r=%lu", outw, r);
}

/* 4. File mapping & section sharing */
static void test_file_mapping(void)
{
    /* CreateFileMappingW(NULL, ...) == pagefile-backed */
    HANDLE m = CreateFileMappingW(NULL, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(m != NULL, "CreateFileMappingW(NULL) gle=%lu", GetLastError());
    if (m) {
        void *p = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 4096);
        CHECK(p != NULL, "MapViewOfFile(NULL-backed) gle=%lu", GetLastError());
        if (p) UnmapViewOfFile(p);

        /* FILE_MAP_EXECUTE alone maps PAGE_NOACCESS and does not need SECTION_MAP_EXECUTE */
        HANDLE m_ro = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), m, GetCurrentProcess(), &m_ro, SECTION_MAP_READ, FALSE, 0),
              "DuplicateHandle SECTION_MAP_READ");
        if (m_ro) {
            void *p2 = MapViewOfFile(m_ro, FILE_MAP_EXECUTE, 0, 0, 4096);
            CHECK(p2 != NULL, "MapViewOfFile(FILE_MAP_EXECUTE alone) gle=%lu", GetLastError());
            if (p2) {
                MEMORY_BASIC_INFORMATION mbi = {0};
                CHECK(VirtualQuery(p2, &mbi, sizeof(mbi)) && mbi.Protect == PAGE_NOACCESS,
                      "FILE_MAP_EXECUTE protect=%#lx", mbi.Protect);
                UnmapViewOfFile(p2);
            }
            CloseHandle(m_ro);
        }
        CloseHandle(m);
    }

    /* Active file-backed section sharing & truncate precedence */
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(path, sizeof(path), "%swave906_map_%lu.tmp", tmpdir, GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create map file");
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(f, "hello world 906", 15, &wr, NULL);
        HANDLE fm = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 4096, NULL);
        CHECK(fm != NULL, "CreateFileMappingA file gle=%lu", GetLastError());
        if (fm) {
            /* Opening without FILE_SHARE_WRITE while RW section exists -> ERROR_SHARING_VIOLATION */
            SetLastError(0);
            HANDLE f2 = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(f2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
                  "RW section share check f2=%p gle=%lu", f2, GetLastError());
            if (f2 != INVALID_HANDLE_VALUE) CloseHandle(f2);

            /* Win11 NTFS (file.c:2560): active PAGE_READWRITE section rejects CreateFile lacking
             * FILE_SHARE_WRITE even for FILE_READ_ATTRIBUTES/0, while GetFileAttributesA still succeeds */
            SetLastError(0);
            HANDLE fa1 = CreateFileA(path, FILE_READ_ATTRIBUTES, 0, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(fa1 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
                  "FILE_READ_ATTRIBUTES share=0 on RW-mapped file gle=%lu", GetLastError());
            if (fa1 != INVALID_HANDLE_VALUE) CloseHandle(fa1);
            CHECK(GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES, "GetFileAttributesA on RW-mapped file");

            /* Opening CREATE_ALWAYS with full sharing while view is mapped -> ERROR_USER_MAPPED_FILE */
            void *vp = MapViewOfFile(fm, FILE_MAP_READ, 0, 0, 0);
            CHECK(vp != NULL, "MapViewOfFile");
            SetLastError(0);
            HANDLE f3 = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
            CHECK(f3 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_USER_MAPPED_FILE,
                  "CREATE_ALWAYS mapped file f3=%p gle=%lu", f3, GetLastError());
            if (f3 != INVALID_HANDLE_VALUE) CloseHandle(f3);
            if (vp) UnmapViewOfFile(vp);
            CloseHandle(fm);
        }
        CloseHandle(f);
        DeleteFileA(path);
    }
}

/* 5. File/path/volume parity */
typedef struct {
    ULONGLONG ActualTotalAllocationUnits;
    ULONGLONG ActualAvailableAllocationUnits;
    ULONGLONG ActualPoolUnavailableAllocationUnits;
    ULONGLONG CallerTotalAllocationUnits;
    ULONGLONG CallerAvailableAllocationUnits;
    ULONGLONG CallerUnavailableAllocationUnits;
    ULONGLONG UsedAllocationUnits;
    ULONGLONG TotalReservedAllocationUnits;
    ULONGLONG VolumeStorageReserveAllocationUnits;
    ULONGLONG AvailableCommittedAllocationUnits;
    ULONGLONG PoolAvailableAllocationUnits;
    DWORD SectorsPerAllocationUnit;
    DWORD BytesPerSector;
} DISK_SPACE_INFORMATION_906;
typedef HRESULT (WINAPI *pGetDiskSpaceInformationW_t)(LPCWSTR, DISK_SPACE_INFORMATION_906 *);

static void test_file_and_volume(void)
{
    SetLastError(0);
    CHECK(!CopyFileA(NULL, "C:\\nope_906", FALSE) && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CopyFileA(NULL) gle=%lu", GetLastError());

    char tmpdir[MAX_PATH], tfn[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    UINT u = GetTempFileNameA(tmpdir, "w96", 1, tfn);
    CHECK(u == 1 && strstr(tfn, "\\w961.tmp") != NULL, "GetTempFileNameA got '%s' u=%u", tfn, u);

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pGetDiskSpaceInformationW_t pGDSI = (pGetDiskSpaceInformationW_t)(void *)GetProcAddress(k32, "GetDiskSpaceInformationW");
    if (pGDSI) {
        DISK_SPACE_INFORMATION_906 dsi = {0};
        CHECK(pGDSI(NULL, &dsi) == S_OK && dsi.BytesPerSector > 0, "GetDiskSpaceInformationW(NULL)");
        CHECK(pGDSI(L"C:\\", NULL) == (HRESULT)0xD000000Du, "GetDiskSpaceInformationW(NULL info) hr=%#lx",
              (unsigned long)pGDSI(L"C:\\", NULL));
    }

    char vp[MAX_PATH];
    CHECK(GetVolumePathNameA("\\\\?\\c:\\windows", vp, MAX_PATH) && strcmp(vp, "\\\\?\\c:\\") == 0,
          "GetVolumePathNameA(\\\\?\\c:\\) got '%s'", vp);
    CHECK(GetVolumePathNameA("c:\\windows", vp, 3) && strcmp(vp, "c:") == 0,
          "GetVolumePathNameA(n=3) got '%s'", vp);
    SetLastError(0);
    CHECK(!GetVolumePathNameA("\\\\?\\", vp, MAX_PATH) && GetLastError() == ERROR_INVALID_NAME,
          "GetVolumePathNameA(\\\\?\\) gle=%lu", GetLastError());

    /* GetVolumeInformationA drive-relative & trailing slash error parity */
    char olddir[MAX_PATH];
    GetCurrentDirectoryA(MAX_PATH, olddir);
    SetCurrentDirectoryA("C:\\");
    CHECK(GetVolumeInformationA("C:", NULL, 0, NULL, NULL, NULL, NULL, 0), "GetVolumeInformationA(\"C:\") at root gle=%lu", GetLastError());
    SetCurrentDirectoryA("C:\\windows");
    SetLastError(0);
    CHECK(!GetVolumeInformationA("C:", NULL, 0, NULL, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_NAME,
          "GetVolumeInformationA(\"C:\") at subdir gle=%lu", GetLastError());
    SetCurrentDirectoryA(olddir);

    SetLastError(0);
    CHECK(!GetVolumeInformationA("C:\\windows", NULL, 0, NULL, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_NAME,
          "GetVolumeInformationA(C:\\windows) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetVolumeInformationA("C:\\windows\\", NULL, 0, NULL, NULL, NULL, NULL, 0) && GetLastError() == ERROR_DIR_NOT_ROOT,
          "GetVolumeInformationA(C:\\windows\\) gle=%lu", GetLastError());

    /* DefineDosDeviceA slash normalization */
    CHECK(DefineDosDeviceA(0, "W906DEV:", "C:/windows/"), "DefineDosDeviceA gle=%lu", GetLastError());
    char qbuf[MAX_PATH] = {0};
    CHECK(QueryDosDeviceA("W906DEV:", qbuf, MAX_PATH) && strcmp(qbuf, "\\??\\C:\\windows\\") == 0,
          "QueryDosDeviceA got '%s'", qbuf);
    DefineDosDeviceA(DDD_REMOVE_DEFINITION, "W906DEV:", NULL);

    /* GetVolumePathNamesForVolumeNameA/W error codes */
    SetLastError(0);
    CHECK(!GetVolumePathNamesForVolumeNameA(NULL, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_NAME,
          "GVPNFVN(NULL) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetVolumePathNamesForVolumeNameW(L"\\", NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GVPNFVN(L\"\\\") gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetVolumePathNamesForVolumeNameW(L"\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\", NULL, 0, NULL) &&
          GetLastError() == ERROR_FILE_NOT_FOUND, "GVPNFVN(zero GUID) gle=%lu", GetLastError());
}

/* 6. VerifyVersionInfoA + CAL_SRELATIVELONGDATE */
static BOOL win10_manifest;   /* wave_906_win10.exe */
static void test_version_and_calendar(void)
{
    OSVERSIONINFOEXA vi;
    memset(&vi, 0, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);
    vi.dwMajorVersion = 10;
    vi.dwMinorVersion = 0;
    vi.wServicePackMajor = 0;
    ULONGLONG cond = 0;
    cond = VerSetConditionMask(cond, VER_MAJORVERSION, VER_GREATER_EQUAL);
    cond = VerSetConditionMask(cond, VER_MINORVERSION, VER_GREATER_EQUAL);
    cond = VerSetConditionMask(cond, VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL);
    SetLastError(0);
    if (!win10_manifest)   /* 1150: recorded on Windows 11 26100 for the line below, x86, in this program without a manifest */
        CHECK(!VerifyVersionInfoA(&vi, VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, cond) &&
              GetLastError() == ERROR_OLD_WIN_VERSION, "VerifyVersionInfoA >= 10.0 without a manifest gle=%lu", GetLastError());
    else
    CHECK(VerifyVersionInfoA(&vi, VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, cond),
          "VerifyVersionInfoA >= 10.0 SP0 failed gle=%lu", GetLastError());

    vi.wServicePackMajor = 99;
    SetLastError(0);
    CHECK(!VerifyVersionInfoA(&vi, VER_SERVICEPACKMAJOR, VerSetConditionMask(0, VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL)) &&
          GetLastError() == ERROR_OLD_WIN_VERSION, "VerifyVersionInfoA SP99 gle=%lu", GetLastError());

    WCHAR cal[128] = {0};
    int cn = GetCalendarInfoW(MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT),
                              CAL_GREGORIAN, 0x3A /* CAL_SRELATIVELONGDATE */, cal, 128, NULL);
    CHECK(cn > 0, "GetCalendarInfoW(CAL_SRELATIVELONGDATE) ret=%d gle=%lu", cn, GetLastError());
}

/* 7. PROC_THREAD_ATTRIBUTE_LIST Win11 ABI & CreateRemoteThreadEx GROUP_AFFINITY */
static DWORD WINAPI dummy_thread_906(LPVOID p)
{
    (void)p;
    return 906;
}

static void test_proc_thread_attr(void)
{
    SIZE_T sz = 0;
    /* rev-906 #4: Huge count must never wrap SIZE_T (x86: ERROR_INVALID_PARAMETER; x64: ERROR_INSUFFICIENT_BUFFER with >4 GiB need) */
    SetLastError(0);
    if (sizeof(void *) == 4) {
        CHECK(!InitializeProcThreadAttributeList(NULL, 0xFFFFFFFFu, 0, &sz) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InitPTAL x86 overflow count gle=%lu", GetLastError());
    } else {
        CHECK(!InitializeProcThreadAttributeList(NULL, 0xFFFFFFFFu, 0, &sz) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && (uint64_t)sz > 0xFFFFFFFFull,
              "InitPTAL x64 huge count gle=%lu sz=%llu", GetLastError(), (unsigned long long)sz);
    }

    sz = 0;
    CHECK(!InitializeProcThreadAttributeList(NULL, 2, 0, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "InitPTAL size query gle=%lu", GetLastError());
    SIZE_T expected_sz = (sizeof(void *) == 8 ? 24 : 20) + 2 * (3 * sizeof(void *));
    CHECK(sz == expected_sz, "PTAL size=%lu expected=%lu", (unsigned long)sz, (unsigned long)expected_sz);

    LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
    CHECK(al != NULL && InitializeProcThreadAttributeList(al, 2, 0, &sz), "InitPTAL");
    if (al) {
        GROUP_AFFINITY ga;
        memset(&ga, 0, sizeof(ga));
        ga.Mask = 1;
        ga.Group = 0;
        /* Wrong size -> ERROR_BAD_LENGTH */
        SetLastError(0);
        CHECK(!UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY, &ga, 4, NULL, NULL) &&
              GetLastError() == ERROR_BAD_LENGTH, "UpdatePTA bad len gle=%lu", GetLastError());

        /* Valid GROUP_AFFINITY */
        CHECK(UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY, &ga, sizeof(ga), NULL, NULL),
              "UpdatePTA GROUP_AFFINITY gle=%lu", GetLastError());

        /* Duplicate attribute -> ERROR_OBJECT_NAME_EXISTS */
        SetLastError(0);
        CHECK(!UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY, &ga, sizeof(ga), NULL, NULL) &&
              GetLastError() == ERROR_OBJECT_NAME_EXISTS, "UpdatePTA dup gle=%lu", GetLastError());

        /* rev-906 #4: SECURITY_CAPABILITIES exact ABI size (2*void* + 2*DWORD: 24B x64 / 16B x86) */
        struct { void *sid; void *caps; DWORD count; DWORD reserved; } sc = {0};
        CHECK(sizeof(sc) == 2 * sizeof(void *) + 2 * sizeof(DWORD), "SECURITY_CAPABILITIES size");
        CHECK(UpdateProcThreadAttribute(al, 0, 0x00020009u /* PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES */,
                                        &sc, sizeof(sc), NULL, NULL),
              "UpdatePTA SECURITY_CAPABILITIES gle=%lu", GetLastError());

        HANDLE th = CreateRemoteThreadEx(GetCurrentProcess(), NULL, 0, dummy_thread_906, NULL, 0, al, NULL);
        CHECK(th != NULL, "CreateRemoteThreadEx(GROUP_AFFINITY) gle=%lu", GetLastError());
        if (th) {
            DWORD ec = 0;
            WaitForSingleObject(th, 5000);
            GetExitCodeThread(th, &ec);
            CHECK(ec == 906, "CreateRemoteThreadEx exit=%lu", ec);
            CloseHandle(th);
        }
        DeleteProcThreadAttributeList(al);
        HeapFree(GetProcessHeap(), 0, al);
    }
}

/* 8. QueryActCtxW class 4, class 3 root dir, class 2 empty default */
static void test_actctx(void)
{
    /* Class 2 default empty context */
    BYTE dbuf[128];
    memset(dbuf, 0xFE, sizeof(dbuf));
    SIZE_T wr = 0;
    BOOL ok = QueryActCtxW(0, NULL, NULL, ActivationContextDetailedInformation, dbuf, sizeof(dbuf), &wr);
    CHECK(ok && wr == sizeof(ACTIVATION_CONTEXT_DETAILED_INFORMATION),
          "QueryActCtxW(NULL, class 2) ok=%d wr=%lu gle=%lu", ok, (unsigned long)wr, GetLastError());

    /* Manifest with a <file> element -> test class 3 (no root dir) & class 4 (file info) */
    char tmpdir[MAX_PATH], mpath[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(mpath, sizeof(mpath), "%swave906_actctx_%lu.manifest", tmpdir, GetCurrentProcessId());
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"Wave906.Test\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\r\n"
        "  <file name=\"w906_sample.dll\"/>\r\n"
        "</assembly>\r\n";
    HANDLE f = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD n = 0;
        WriteFile(f, xml, (DWORD)strlen(xml), &n, NULL);
        CloseHandle(f);
    }
    ACTCTXA ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = mpath;
    HANDLE hctx = CreateActCtxA(&ac);
    DeleteFileA(mpath);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxA gle=%lu", GetLastError());
    if (hctx != INVALID_HANDLE_VALUE) {
        BYTE qbuf[1024];
        DWORD idx = 1;
        wr = 0;
        ok = QueryActCtxW(0, hctx, &idx, AssemblyDetailedInformationInActivationContext, qbuf, sizeof(qbuf), &wr);
        ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *ai = (ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *)qbuf;
        CHECK(ok && ai->ulFileCount == 0 && ai->ulAssemblyDirectoryNameLength == 0 && ai->lpAssemblyDirectoryName == NULL,
              "class 3 ok=%d files=%lu dirlen=%lu", ok, ai->ulFileCount, ai->ulAssemblyDirectoryNameLength);

        struct { ULONG asm_idx, file_idx; } qi = { 0, 0 };
        typedef struct { DWORD ulFlags, ulFilenameLength, ulPathLength; LPCWSTR lpFileName, lpFilePath; } FINFO_906;
        wr = 0x1234;
        ok = QueryActCtxW(0, hctx, &qi, 4 /* FileInformationInAssemblyOfAssemblyInActivationContext */, qbuf, sizeof(qbuf), &wr);
        FINFO_906 *fi = (FINFO_906 *)qbuf;
        CHECK(ok && wr == 0 && fi->ulFlags == 2 && fi->lpFileName && wcscmp(fi->lpFileName, L"w906_sample.dll") == 0,
              "class 4 ok=%d wr=%lu flags=%lu fn=%ls", ok, (unsigned long)wr, fi->ulFlags, fi->lpFileName ? fi->lpFileName : L"(null)");
        ReleaseActCtx(hctx);
    }
}

/* 9. EndUpdateResource mid-.rsrc shifting + GetFileMUIInfo */
static void test_resource_and_mui(void)
{
    /* Build minimal 32-bit PE with 3 sections: .text, .rsrc, .extra so updating .rsrc shifts .extra */
    BYTE pe[4096];
    memset(pe, 0, sizeof(pe));
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(pe + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.NumberOfSections = 3;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x4000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    /* Point BASERELOC DataDirectory into trailing section .extra (RVA 0x3000) to verify shifting */
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = 0x3000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 0x10;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".text\0\0\0", 8);
    sec[0].Misc.VirtualSize = 0x100; sec[0].VirtualAddress = 0x1000; sec[0].SizeOfRawData = 0x200; sec[0].PointerToRawData = 0x200;
    memcpy(sec[1].Name, ".rsrc\0\0\0", 8);
    sec[1].Misc.VirtualSize = 0x100; sec[1].VirtualAddress = 0x2000; sec[1].SizeOfRawData = 0x200; sec[1].PointerToRawData = 0x400;
    memcpy(sec[2].Name, ".extra\0\0", 8);
    sec[2].Misc.VirtualSize = 0x100; sec[2].VirtualAddress = 0x3000; sec[2].SizeOfRawData = 0x200; sec[2].PointerToRawData = 0x600;
    memcpy(pe + 0x600, "EXTRA906", 8);

    char tmpdir[MAX_PATH], pepath[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(pepath, sizeof(pepath), "%swave906_res_%lu.dll", tmpdir, GetCurrentProcessId());
    HANDLE f = CreateFileA(pepath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(f, pe, 0x800, &wr, NULL);
        CloseHandle(f);
    }

    /* Craft a minimal valid MUI resource (132-byte header + L"en-US\0") */
    BYTE mui_res[256];
    memset(mui_res, 0, sizeof(mui_res));
    DWORD *md = (DWORD *)mui_res;
    md[0] = 0xFECDFECDu; /* signature */
    md[1] = 148;         /* size */
    md[2] = 0x10000;     /* version */
    md[4] = 1;           /* raw MUI header: 1 -> MUI_FILETYPE_LANGUAGE_NEUTRAL_MAIN (0x2) */
    md[31] = 132;        /* fallback_lang_offset */
    md[32] = 12;         /* fallback_lang_size (L"en-US\0") */
    memcpy(mui_res + 132, L"en-US", 12);

    HANDLE upd = BeginUpdateResourceA(pepath, TRUE);
    CHECK(upd != NULL, "BeginUpdateResourceA gle=%lu", GetLastError());
    if (upd) {
        /* Also add a 5 KiB payload so .rsrc grows past 0x1000 and forces trailing .extra + BASERELOC RVA shift */
        BYTE big_res[5120];
        memset(big_res, 0x5A, sizeof(big_res));
        CHECK(UpdateResourceW(upd, L"MUI", MAKEINTRESOURCEW(1), 0x0409, mui_res, 148), "UpdateResourceW MUI");
        CHECK(UpdateResourceW(upd, MAKEINTRESOURCEW(10) /* RT_RCDATA */, MAKEINTRESOURCEW(2), 0x0409, big_res, sizeof(big_res)), "UpdateResourceW RCDATA");
        CHECK(EndUpdateResourceA(upd, FALSE), "EndUpdateResourceA gle=%lu", GetLastError());
    }

    /* Verify .extra section preserved intact and BASERELOC DataDirectory shifted with .extra */
    f = CreateFileA(pepath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "reopen updated PE");
    if (f != INVALID_HANDLE_VALUE) {
        BYTE buf[16384];
        DWORD rd = 0;
        ReadFile(f, buf, sizeof(buf), &rd, NULL);
        CloseHandle(f);
        IMAGE_NT_HEADERS32 *nt2 = (IMAGE_NT_HEADERS32 *)(buf + 0x80);
        IMAGE_SECTION_HEADER *s2 = IMAGE_FIRST_SECTION(nt2);
        CHECK(nt2->FileHeader.NumberOfSections == 3 &&
              s2[2].VirtualAddress > 0x3000 &&
              nt2->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress == s2[2].VirtualAddress &&
              s2[2].PointerToRawData + 8 <= rd &&
              memcmp(buf + s2[2].PointerToRawData, "EXTRA906", 8) == 0,
              "mid-.rsrc update .extra/reloc (nsec=%u va=%#lx reloc=%#lx raw=%#lx rd=%lu)",
              nt2->FileHeader.NumberOfSections, s2[2].VirtualAddress,
              nt2->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress,
              s2[2].PointerToRawData, rd);
    }

    /* Verify GetFileMUIInfo parses the embedded MUI resource */
    WCHAR wpe[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, pepath, -1, wpe, MAX_PATH);
    BYTE fmi_buf[512];
    memset(fmi_buf, 0, sizeof(fmi_buf));
    FILEMUIINFO *fmi = (FILEMUIINFO *)fmi_buf;
    fmi->dwSize = sizeof(fmi_buf);
    fmi->dwVersion = MUI_FILEINFO_VERSION;
    DWORD fmi_sz = sizeof(fmi_buf);
    BOOL mok = GetFileMUIInfo(MUI_QUERY_TYPE | MUI_QUERY_LANGUAGE_NAME, wpe, fmi, &fmi_sz);
    CHECK(mok && fmi->dwFileType == 2 && fmi->dwLanguageNameOffset > 0 &&
          wcscmp((WCHAR *)(fmi_buf + fmi->dwLanguageNameOffset), L"en-US") == 0,
          "GetFileMUIInfo ok=%d type=%#lx lang=%ls gle=%lu", mok, fmi->dwFileType,
          fmi->dwLanguageNameOffset ? (WCHAR *)(fmi_buf + fmi->dwLanguageNameOffset) : L"(none)", GetLastError());
    DeleteFileA(pepath);
}

/* 10. Thread FPU init, access checks, per-thread priority boost, ~0 affinity */
struct fpu_res { uint16_t fcw; uint32_t mxcsr; };
static DWORD WINAPI fpu_thread_906(LPVOID arg)
{
    struct fpu_res *r = (struct fpu_res *)arg;
    uint16_t fcw = 0;
    uint32_t mxcsr = 0;
    __asm__ __volatile__("fnstcw %0" : "=m"(fcw));
    __asm__ __volatile__("stmxcsr %0" : "=m"(mxcsr));
    r->fcw = fcw;
    r->mxcsr = mxcsr;
    return 0;
}

static void test_thread_fpu_and_access(void)
{
    /* Poison creator's FCW (set 64-bit precision 0x037F) and verify new thread gets 0x027F */
    uint16_t old_fcw = 0, bad_fcw = 0x037F;
    __asm__ __volatile__("fnstcw %0" : "=m"(old_fcw));
    __asm__ __volatile__("fldcw %0" : : "m"(bad_fcw));
    struct fpu_res res = {0, 0};
    HANDLE th = CreateThread(NULL, 0, fpu_thread_906, &res, 0, NULL);
    __asm__ __volatile__("fldcw %0" : : "m"(old_fcw));
    CHECK(th != NULL, "CreateThread fpu");
    if (th) {
        WaitForSingleObject(th, 5000);
        CHECK(res.fcw == 0x027F && res.mxcsr == 0x1F80, "thread FPU fcw=%#x mxcsr=%#x", res.fcw, res.mxcsr);

        /* SetThreadAffinityMask(~0) */
        DWORD_PTR prev = SetThreadAffinityMask(GetCurrentThread(), ~(DWORD_PTR)0);
        CHECK(prev != 0, "SetThreadAffinityMask(~0) gle=%lu", GetLastError());
        if (prev) SetThreadAffinityMask(GetCurrentThread(), prev);

        /* Access check on SYNCHRONIZE-only thread handle */
        HANDLE hsyn = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
        CHECK(hsyn != NULL, "OpenThread(SYNCHRONIZE)");
        if (hsyn) {
            FILETIME ft1, ft2, ft3, ft4;
            SetLastError(0);
            CHECK(!GetThreadTimes(hsyn, &ft1, &ft2, &ft3, &ft4) && GetLastError() == ERROR_ACCESS_DENIED,
                  "GetThreadTimes(SYNCHRONIZE) gle=%lu", GetLastError());
            SetLastError(0);
            CHECK(GetThreadPriority(hsyn) == THREAD_PRIORITY_ERROR_RETURN && GetLastError() == ERROR_ACCESS_DENIED,
                  "GetThreadPriority(SYNCHRONIZE) gle=%lu", GetLastError());
            BOOL b = FALSE;
            SetLastError(0);
            CHECK(!GetThreadPriorityBoost(hsyn, &b) && GetLastError() == ERROR_ACCESS_DENIED,
                  "GetThreadPriorityBoost(SYNCHRONIZE) gle=%lu", GetLastError());
            CloseHandle(hsyn);
        }

        /* Per-thread priority boost + SetProcessPriorityBoost reset */
        BOOL b = FALSE;
        CHECK(SetThreadPriorityBoost(GetCurrentThread(), TRUE) && GetThreadPriorityBoost(GetCurrentThread(), &b) && b == TRUE,
              "Set/GetThreadPriorityBoost TRUE");
        CHECK(SetProcessPriorityBoost(GetCurrentProcess(), FALSE) && GetThreadPriorityBoost(GetCurrentThread(), &b) && b == FALSE,
              "SetProcessPriorityBoost clears thread boost");
        CloseHandle(th);
    }
}

/* 11. Win11 CreateProcess std-handle inheritance */
static int run_child_std(const char *self, const char *mode, BOOL inherit, DWORD cflags, STARTUPINFOA *si)
{
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --std-child %s", self, mode);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, inherit, cflags, NULL, NULL, si, &pi)) return -1;
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static void test_std_handle_inheritance(const char *self)
{
    char tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(fpath, sizeof(fpath), "%swave906_std_%lu.tmp", tmpdir, GetCurrentProcessId());
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE f = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create std test file");
    if (f == INVALID_HANDLE_VALUE) return;

    /* 11a: STARTF_USESTDHANDLES + bInheritHandles=FALSE -> child gets NULL std handles */
    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = f;
    si.hStdOutput = f;
    si.hStdError = f;
    int ec = run_child_std(self, "expect-null", FALSE, 0, &si);
    CHECK(ec == 0, "STARTF_USESTDHANDLES + !inherit child ec=%d", ec);

    /* 11b: DETACHED_PROCESS without STARTF_USESTDHANDLES -> child gets NULL std handles */
    HANDLE saved_in = GetStdHandle(STD_INPUT_HANDLE);
    SetStdHandle(STD_INPUT_HANDLE, f);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    ec = run_child_std(self, "expect-null-in", TRUE, DETACHED_PROCESS, &si);
    CHECK(ec == 0, "DETACHED_PROCESS child ec=%d", ec);

    /* 11c: CUI without STARTF_USESTDHANDLES + bInheritHandles=FALSE -> implicit dup preserving PROTECT_FROM_CLOSE */
    SetHandleInformation(f, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    ec = run_child_std(self, "expect-disk-protect", FALSE, 0, &si);
    CHECK(ec == 0, "CUI implicit dup + PROTECT child ec=%d", ec);

    /* 11d (rev-906 #2): CUI without STARTF_USESTDHANDLES + bInheritHandles=TRUE with non-inheritable std handle
     * must still deliver a live handle (not dangling / /dev/null) preserving PROTECT_FROM_CLOSE */
    ec = run_child_std(self, "expect-disk-protect", TRUE, 0, &si);
    CHECK(ec == 0, "CUI bInheritHandles=TRUE non-inh std handle child ec=%d", ec);

    SetHandleInformation(f, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    SetStdHandle(STD_INPUT_HANDLE, saved_in);
    CloseHandle(f);
    DeleteFileA(fpath);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--std-child") == 0) {
        HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
        HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
        if (strcmp(argv[2], "expect-null") == 0) {
            return (hin == NULL && hout == NULL) ? 0 : 1;
        }
        if (strcmp(argv[2], "expect-null-in") == 0) {
            return (hin == NULL) ? 0 : 2;
        }
        if (strcmp(argv[2], "expect-disk-protect") == 0) {
            DWORD flags = 0;
            if (!hin || GetFileType(hin) != FILE_TYPE_DISK) return 3;
            if (!GetHandleInformation(hin, &flags)) return 4;
            if ((flags & (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE)) != HANDLE_FLAG_PROTECT_FROM_CLOSE) return 5;
            return 0;
        }
        return 9;
    }

    if (argc > 1 && !strcmp(argv[1], "version")) {
        win10_manifest = TRUE;
        test_version_and_calendar();
        printf(g_fail ? "WAVE_906 VERSION FAILED\n" : "WAVE_906 VERSION OK\n");
        return g_fail != 0;
    }
    test_sync_flags_before_name();
    test_fls_and_tls0();
    test_format_message();
    test_file_mapping();
    test_file_and_volume();
    test_version_and_calendar();
    test_proc_thread_attr();
    test_actctx();
    test_resource_and_mui();
    test_thread_fpu_and_access();
    test_std_handle_inheritance(argv[0]);

    if (g_fail) {
        fprintf(stderr, "WAVE_906 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_906 OK\n");
    return 0;
}
