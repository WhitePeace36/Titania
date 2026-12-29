/*
 * Regression test for Bug Hunt 34 P1 H34-PERF-06 (ntdll.cpp portion) & P2 H34-PERF-13
 * (ntdll.cpp, user32_geom.cpp, user32_input.cpp):
 *   1. ntdll.cpp: NtCreateKey/NtOpenKey/NtOpenKeyEx/NtSetValueKey/NtQueryValueKey/
 *      NtEnumerateValueKey/NtEnumerateKey/NtQueryKey/NtDeleteValueKey,
 *      NtReadVirtualMemory/NtWriteVirtualMemory,
 *      NtSetInformationFile, NtQueryDirectoryFile/NtQueryDirectoryFileEx
 *      functional parity, pointer probes, and x64 XMM6-15 callee-saved preservation.
 *   2. user32_geom.cpp: SetWindowTextW/A, GetWindowTextW/A, GetWindowTextLengthW/A
 *      (including read-only and cross-page boundary probes), SetWindowPos, MoveWindow,
 *      SetCapture, ReleaseCapture, GetCapture parity + XMM6-15 preservation.
 *   3. user32_input.cpp: GetKeyboardLayout, GetKeyboardLayoutList, VkKeyScanW/A/ExW/ExA,
 *      ToUnicode/ToUnicodeEx parity, probes, and XMM6-15 preservation.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008)
#define ST_INVALID_PARAMETER    ((NTSTATUS_)0xC000000D)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS_)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004)
#define ST_NO_MORE_FILES        ((NTSTATUS_)0x80000006)
#define ST_NO_MORE_ENTRIES      ((NTSTATUS_)0x8000001A)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef struct {
    union { NTSTATUS_ Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

static void init_us(UNICODE_STRING_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;

static void xmm_fill(xmm128_t want[10], uint64_t seed)
{
    for (int i = 0; i < 10; i++) {
        want[i].lo = seed ^ (0x1111222233334444ULL * (uint64_t)(i + 1));
        want[i].hi = (seed << 7) ^ (0x5555666677778888ULL * (uint64_t)(i + 3));
    }
}

typedef void (*xmm_thunk_fn)(void *ctx);

static int __attribute__((noinline)) call_check_xmm(xmm_thunk_fn fn, void *ctx, uint64_t seed)
{
    xmm128_t want[10], got[10];
    xmm_fill(want, seed);
    memset(got, 0, sizeof got);
    __asm__ __volatile__(
        "movups 0x00(%1), %%xmm6\n"
        "movups 0x10(%1), %%xmm7\n"
        "movups 0x20(%1), %%xmm8\n"
        "movups 0x30(%1), %%xmm9\n"
        "movups 0x40(%1), %%xmm10\n"
        "movups 0x50(%1), %%xmm11\n"
        "movups 0x60(%1), %%xmm12\n"
        "movups 0x70(%1), %%xmm13\n"
        "movups 0x80(%1), %%xmm14\n"
        "movups 0x90(%1), %%xmm15\n"
        "subq $32, %%rsp\n"
        "movq %0, %%rcx\n"
        "call *%3\n"
        "addq $32, %%rsp\n"
        "movups %%xmm6,  0x00(%2)\n"
        "movups %%xmm7,  0x10(%2)\n"
        "movups %%xmm8,  0x20(%2)\n"
        "movups %%xmm9,  0x30(%2)\n"
        "movups %%xmm10, 0x40(%2)\n"
        "movups %%xmm11, 0x50(%2)\n"
        "movups %%xmm12, 0x60(%2)\n"
        "movups %%xmm13, 0x70(%2)\n"
        "movups %%xmm14, 0x80(%2)\n"
        "movups %%xmm15, 0x90(%2)\n"
        :
        : "r"(ctx), "r"(want), "r"(got), "r"(fn)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
          "xmm12", "xmm13", "xmm14", "xmm15", "memory", "cc"
    );
    return memcmp(want, got, sizeof want) == 0;
}
#else
typedef void (*xmm_thunk_fn)(void *ctx);
static int call_check_xmm(xmm_thunk_fn fn, void *ctx, uint64_t seed)
{
    (void)seed;
    fn(ctx);
    return 1;
}
#endif

/* ---- 1. ntdll.cpp: Registry, VM, File, Directory ---- */

typedef NTSTATUS_ (WINAPI *pNtCreateKey)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, ULONG, UNICODE_STRING_ *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtOpenKey)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS_ (WINAPI *pNtOpenKeyEx)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtSetValueKey)(HANDLE, UNICODE_STRING_ *, ULONG, ULONG, const void *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtQueryValueKey)(HANDLE, UNICODE_STRING_ *, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtDeleteValueKey)(HANDLE, UNICODE_STRING_ *);
typedef NTSTATUS_ (WINAPI *pNtEnumerateValueKey)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtEnumerateKey)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtQueryKey)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtDeleteKey)(HANDLE);
typedef NTSTATUS_ (WINAPI *pNtClose)(HANDLE);
typedef NTSTATUS_ (WINAPI *pNtReadVirtualMemory)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS_ (WINAPI *pNtWriteVirtualMemory)(HANDLE, void *, const void *, SIZE_T, SIZE_T *);
typedef NTSTATUS_ (WINAPI *pNtSetInformationFile)(HANDLE, IO_STATUS_BLOCK_ *, void *, ULONG, int);
typedef NTSTATUS_ (WINAPI *pNtQueryDirectoryFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, void *, ULONG, int, BOOLEAN, UNICODE_STRING_ *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pNtQueryDirectoryFileEx)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, void *, ULONG, int, ULONG, UNICODE_STRING_ *);

typedef struct {
    pNtCreateKey NtCreateKey;
    pNtOpenKey NtOpenKey;
    pNtOpenKeyEx NtOpenKeyEx;
    pNtSetValueKey NtSetValueKey;
    pNtQueryValueKey NtQueryValueKey;
    pNtDeleteValueKey NtDeleteValueKey;
    pNtEnumerateValueKey NtEnumerateValueKey;
    pNtEnumerateKey NtEnumerateKey;
    pNtQueryKey NtQueryKey;
    pNtDeleteKey NtDeleteKey;
    pNtClose NtClose;
    pNtReadVirtualMemory NtReadVirtualMemory;
    pNtWriteVirtualMemory NtWriteVirtualMemory;
    pNtSetInformationFile NtSetInformationFile;
    pNtQueryDirectoryFile NtQueryDirectoryFile;
    pNtQueryDirectoryFileEx NtQueryDirectoryFileEx;
    void *ro_page;
} ntdll_ctx_t;

static void run_ntdll_reg_vm_file(void *vctx)
{
    ntdll_ctx_t *c = (ntdll_ctx_t *)vctx;
    HKEY hk_sw = NULL;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_ALL_ACCESS, &hk_sw) == ERROR_SUCCESS, "open HKCU\\Software");

    WCHAR keyname[64];
    swprintf(keyname, 64, L"TitaniaH34Perf06_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_ us_key, us_sub, us_val;
    init_us(&us_key, keyname);
    init_us(&us_sub, L"SubChild");
    init_us(&us_val, L"PerfVal");

    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), hk_sw, &us_key, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE hkey = NULL, hkey2 = NULL, hsub = NULL;
    ULONG disp = 0;

    /* Bad output pointer probes */
    CHECK(c->NtOpenKey((HANDLE *)c->ro_page, KEY_READ, &oa) == ST_ACCESS_VIOLATION, "NtOpenKey RO out");
    CHECK(c->NtCreateKey((HANDLE *)c->ro_page, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp) == ST_ACCESS_VIOLATION, "NtCreateKey RO out");

    NTSTATUS_ st = c->NtCreateKey(&hkey, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp);
    CHECK(st == ST_SUCCESS && hkey != NULL, "NtCreateKey st=0x%08lx", (unsigned long)st);

    OBJECT_ATTRIBUTES_ oa_sub = { sizeof(oa_sub), hkey, &us_sub, 0x40, NULL, NULL };
    st = c->NtCreateKey(&hsub, KEY_ALL_ACCESS, &oa_sub, 0, NULL, 0, &disp);
    CHECK(st == ST_SUCCESS && hsub != NULL, "NtCreateKey sub st=0x%08lx", (unsigned long)st);

    st = c->NtOpenKey(&hkey2, KEY_READ, &oa);
    CHECK(st == ST_SUCCESS && hkey2 != NULL, "NtOpenKey st=0x%08lx", (unsigned long)st);
    if (hkey2) { c->NtClose(hkey2); hkey2 = NULL; }

    st = c->NtOpenKeyEx(&hkey2, KEY_READ, &oa, 0);
    CHECK(st == ST_SUCCESS && hkey2 != NULL, "NtOpenKeyEx st=0x%08lx", (unsigned long)st);

    DWORD val = 0x13572468u;
    st = c->NtSetValueKey(hkey, &us_val, 0, REG_DWORD, &val, sizeof(val));
    CHECK(st == ST_SUCCESS, "NtSetValueKey st=0x%08lx", (unsigned long)st);

    BYTE qbuf[256];
    ULONG qret = 0;
    st = c->NtQueryValueKey(hkey2, &us_val, 2 /* KeyValuePartialInformation */, qbuf, sizeof(qbuf), &qret);
    CHECK(st == ST_SUCCESS && qret == 16, "NtQueryValueKey st=0x%08lx ret=%lu", (unsigned long)st, (unsigned long)qret);
    DWORD got_type = 0, got_len = 0, got_val = 0;
    memcpy(&got_type, qbuf + 4, 4);
    memcpy(&got_len, qbuf + 8, 4);
    memcpy(&got_val, qbuf + 12, 4);
    CHECK(got_type == REG_DWORD && got_len == 4 && got_val == val, "NtQueryValueKey data type=%lu len=%lu val=0x%lx",
          (unsigned long)got_type, (unsigned long)got_len, (unsigned long)got_val);

    CHECK(c->NtQueryValueKey(hkey2, &us_val, 2, c->ro_page, 16, &qret) == ST_ACCESS_VIOLATION, "NtQueryValueKey RO buf");

    st = c->NtEnumerateValueKey(hkey2, 0, 2, qbuf, sizeof(qbuf), &qret);
    CHECK(st == ST_SUCCESS, "NtEnumerateValueKey st=0x%08lx", (unsigned long)st);
    st = c->NtEnumerateValueKey(hkey2, 1, 2, qbuf, sizeof(qbuf), &qret);
    CHECK(st == ST_NO_MORE_ENTRIES, "NtEnumerateValueKey end st=0x%08lx", (unsigned long)st);

    st = c->NtEnumerateKey(hkey2, 0, 0 /* KeyBasicInformation */, qbuf, sizeof(qbuf), &qret);
    CHECK(st == ST_SUCCESS, "NtEnumerateKey st=0x%08lx", (unsigned long)st);
    st = c->NtQueryKey(hkey2, 0 /* KeyBasicInformation */, qbuf, sizeof(qbuf), &qret);
    CHECK(st == ST_SUCCESS && qret > 16, "NtQueryKey st=0x%08lx ret=%lu", (unsigned long)st, (unsigned long)qret);

    st = c->NtDeleteValueKey(hkey, &us_val);
    CHECK(st == ST_SUCCESS, "NtDeleteValueKey st=0x%08lx", (unsigned long)st);

    if (hsub) { c->NtDeleteKey(hsub); c->NtClose(hsub); }
    if (hkey2) c->NtClose(hkey2);
    if (hkey) { c->NtDeleteKey(hkey); c->NtClose(hkey); }
    if (hk_sw) RegCloseKey(hk_sw);

    /* NtReadVirtualMemory / NtWriteVirtualMemory */
    uint64_t src = 0xCAFEBABE12345678ULL, dst = 0, src2 = 0xDEADBEEF87654321ULL;
    SIZE_T done = 99;
    st = c->NtReadVirtualMemory(GetCurrentProcess(), &src, &dst, sizeof(src), &done);
    CHECK(st == ST_SUCCESS && dst == src && done == sizeof(src), "NtReadVirtualMemory st=0x%08lx", (unsigned long)st);
    st = c->NtWriteVirtualMemory(GetCurrentProcess(), &dst, &src2, sizeof(src2), &done);
    CHECK(st == ST_SUCCESS && dst == src2 && done == sizeof(src2), "NtWriteVirtualMemory st=0x%08lx", (unsigned long)st);
    st = c->NtReadVirtualMemory(GetCurrentProcess(), &src, &dst, 0, &done);
    CHECK(st == ST_SUCCESS && done == 0, "NtReadVirtualMemory zero st=0x%08lx", (unsigned long)st);
    st = c->NtReadVirtualMemory(GetCurrentProcess(), &src, &dst, sizeof(src), (SIZE_T *)c->ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "NtReadVirtualMemory RO done st=0x%08lx", (unsigned long)st);
    st = c->NtWriteVirtualMemory(GetCurrentProcess(), &dst, &src2, sizeof(src2), (SIZE_T *)c->ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "NtWriteVirtualMemory RO done st=0x%08lx", (unsigned long)st);

    /* NtSetInformationFile + NtQueryDirectoryFile / NtQueryDirectoryFileEx */
    WCHAR tmpdir[MAX_PATH], sub_dir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(sub_dir, MAX_PATH, L"%s\\tt_h34_perf13_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub_dir, NULL);
    swprintf(fpath, MAX_PATH, L"%s\\probe.txt", sub_dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW probe.txt");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "hello-h34", 9, &wr, NULL);
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        int64_t pos = 4;
        st = c->NtSetInformationFile(hf, &iosb, &pos, sizeof(pos), 14 /* FilePositionInformation */);
        CHECK(st == ST_SUCCESS, "NtSetInformationFile pos st=0x%08lx", (unsigned long)st);
        CHECK(c->NtSetInformationFile(hf, (IO_STATUS_BLOCK_ *)c->ro_page, &pos, sizeof(pos), 14) == ST_ACCESS_VIOLATION,
              "NtSetInformationFile RO iosb");
        CHECK(c->NtSetInformationFile(hf, &iosb, &pos, 2, 14) == ST_INFO_LENGTH_MISMATCH,
              "NtSetInformationFile short len");
        CHECK(c->NtSetInformationFile(hf, &iosb, &pos, sizeof(pos), 999) == ST_INVALID_INFO_CLASS,
              "NtSetInformationFile bad class");
        CloseHandle(hf);
    }

    HANDLE hdir = CreateFileW(sub_dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hdir != INVALID_HANDLE_VALUE, "CreateFileW dir");
    if (hdir != INVALID_HANDLE_VALUE) {
        BYTE dbuf[512];
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        st = c->NtQueryDirectoryFile(hdir, NULL, NULL, NULL, &iosb, dbuf, sizeof(dbuf), 12 /* FileNamesInformation */, TRUE, NULL, TRUE);
        CHECK(st == ST_SUCCESS && iosb.Information > 0, "NtQueryDirectoryFile st=0x%08lx info=%lu",
              (unsigned long)st, (unsigned long)iosb.Information);
        if (c->NtQueryDirectoryFileEx) {
            st = c->NtQueryDirectoryFileEx(hdir, NULL, NULL, NULL, &iosb, dbuf, sizeof(dbuf), 12,
                                           0x01 /* SL_RESTART_SCAN */ | 0x02 /* SL_RETURN_SINGLE_ENTRY */, NULL);
            CHECK(st == ST_SUCCESS && iosb.Information > 0, "NtQueryDirectoryFileEx st=0x%08lx", (unsigned long)st);
            CHECK(c->NtQueryDirectoryFileEx(hdir, NULL, NULL, NULL, (IO_STATUS_BLOCK_ *)c->ro_page, dbuf, sizeof(dbuf), 12, 1, NULL) == ST_ACCESS_VIOLATION,
                  "NtQueryDirectoryFileEx RO iosb");
        }
        CloseHandle(hdir);
    }
    DeleteFileW(fpath);
    RemoveDirectoryW(sub_dir);
}

/* ---- 2. user32_geom.cpp: Window text, SWP/MoveWindow, Capture ---- */

typedef struct {
    HWND hwnd;
    void *ro_page;
    void *noacc_page;
    BYTE *rw_ro_pair; /* page 0 = RW, page 1 = RO */
} geom_ctx_t;

static void run_user32_geom(void *vctx)
{
    geom_ctx_t *g = (geom_ctx_t *)vctx;
    HWND h = g->hwnd;

    /* SetWindowTextW / GetWindowTextW / GetWindowTextLengthW */
    CHECK(SetWindowTextW(h, L"Titania-H34-Perf") == TRUE, "SetWindowTextW");
    CHECK(GetWindowTextLengthW(h) == 16, "GetWindowTextLengthW=%d", GetWindowTextLengthW(h));
    WCHAR wbuf[64] = { 0 };
    int wn = GetWindowTextW(h, wbuf, 64);
    CHECK(wn == 16 && wcscmp(wbuf, L"Titania-H34-Perf") == 0, "GetWindowTextW n=%d", wn);

    /* SetWindowTextA / GetWindowTextA / GetWindowTextLengthA */
    CHECK(SetWindowTextA(h, "AnsiTitle42") == TRUE, "SetWindowTextA");
    CHECK(GetWindowTextLengthA(h) == 11, "GetWindowTextLengthA=%d", GetWindowTextLengthA(h));
    char abuf[64] = { 0 };
    int an = GetWindowTextA(h, abuf, 64);
    CHECK(an == 11 && strcmp(abuf, "AnsiTitle42") == 0, "GetWindowTextA n=%d", an);

    /* Edge cases: n == 0, NULL buf, desktop/message, invalid HWND */
    CHECK(GetWindowTextW(h, wbuf, 0) == 0, "GetWindowTextW n=0");
    CHECK(GetWindowTextW(h, NULL, 16) == 0, "GetWindowTextW NULL");
    CHECK(GetWindowTextA(h, abuf, 0) == 0, "GetWindowTextA n=0");
    CHECK(GetWindowTextA(h, NULL, 16) == 0, "GetWindowTextA NULL");

    SetLastError(0);
    wbuf[0] = L'X';
    CHECK(GetWindowTextW(GetDesktopWindow(), wbuf, 16) == 0 && wbuf[0] == 0, "Desktop GetWindowTextW");
    CHECK(GetWindowTextLengthW(GetDesktopWindow()) == 0 && GetLastError() == 0, "Desktop GetWindowTextLengthW");

    SetLastError(0);
    CHECK(GetWindowTextW((HWND)(uintptr_t)0x123456, wbuf, 16) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "Invalid HWND GetWindowTextW gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetWindowTextLengthW((HWND)(uintptr_t)0x123456) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "Invalid HWND GetWindowTextLengthW gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(SetWindowTextW((HWND)(uintptr_t)0x123456, L"x") == FALSE && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "Invalid HWND SetWindowTextW gle=%lu", (unsigned long)GetLastError());

    /* Fault-safe probes: RO buf, cross-page boundary WCHAR (last byte RW + first byte RO), NOACCESS SetWindowText */
    SetLastError(0);
    CHECK(GetWindowTextW(h, (LPWSTR)g->ro_page, 16) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetWindowTextW RO buf gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetWindowTextA(h, (LPSTR)g->ro_page, 16) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetWindowTextA RO buf gle=%lu", (unsigned long)GetLastError());
    g->rw_ro_pair[4095] = 0xA5;
    SetLastError(0);
    CHECK(GetWindowTextW(h, (LPWSTR)(g->rw_ro_pair + 4095), 4) == 0 && GetLastError() == ERROR_NOACCESS && g->rw_ro_pair[4095] == 0xA5,
          "GetWindowTextW straddling RW/RO page gle=%lu byte=0x%02x", (unsigned long)GetLastError(), g->rw_ro_pair[4095]);
    SetLastError(0);
    CHECK(SetWindowTextW(h, (LPCWSTR)g->noacc_page) == FALSE && GetLastError() == ERROR_NOACCESS,
          "SetWindowTextW NOACCESS gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(SetWindowTextA(h, (LPCSTR)g->noacc_page) == FALSE && GetLastError() == ERROR_NOACCESS,
          "SetWindowTextA NOACCESS gle=%lu", (unsigned long)GetLastError());

    /* SetWindowPos & MoveWindow */
    CHECK(SetWindowPos(h, NULL, 40, 50, 220, 140, SWP_NOZORDER | SWP_NOACTIVATE) == TRUE, "SetWindowPos");
    RECT rc = { 0 };
    CHECK(GetWindowRect(h, &rc) && rc.left == 40 && rc.top == 50 && (rc.right - rc.left) == 220 && (rc.bottom - rc.top) == 140,
          "SetWindowPos rect (%ld,%ld,%ld,%ld)", rc.left, rc.top, rc.right, rc.bottom);
    CHECK(MoveWindow(h, 60, 70, 260, 180, FALSE) == TRUE, "MoveWindow");
    CHECK(GetWindowRect(h, &rc) && rc.left == 60 && rc.top == 70 && (rc.right - rc.left) == 260 && (rc.bottom - rc.top) == 180,
          "MoveWindow rect (%ld,%ld,%ld,%ld)", rc.left, rc.top, rc.right, rc.bottom);
    SetLastError(0);
    CHECK(SetWindowPos(h, NULL, 0, 0, 0, 0, 0x0800 /* SWP_NOCLIENTSIZE */) == FALSE && GetLastError() == ERROR_INVALID_FLAGS,
          "SetWindowPos invalid flags gle=%lu", (unsigned long)GetLastError());

    /* SetCapture / GetCapture / ReleaseCapture */
    CHECK(SetCapture(h) == NULL && GetCapture() == h, "SetCapture/GetCapture");
    CHECK(SetCapture(h) == h, "SetCapture prev");
    CHECK(ReleaseCapture() == TRUE && GetCapture() == NULL, "ReleaseCapture");
    SetLastError(0);
    CHECK(SetCapture((HWND)(uintptr_t)0x123456) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "SetCapture invalid HWND gle=%lu", (unsigned long)GetLastError());
}

/* ---- 3. user32_input.cpp: Keyboard layout, VkKeyScan, ToUnicode ---- */

typedef struct {
    void *ro_page;
    void *noacc_page;
} input_ctx_t;

static void run_user32_input(void *vctx)
{
    input_ctx_t *ic = (input_ctx_t *)vctx;

    HKL hkl0 = GetKeyboardLayout(0);
    HKL hkl_cur = GetKeyboardLayout(GetCurrentThreadId());
    CHECK(hkl0 != NULL && hkl0 == hkl_cur, "GetKeyboardLayout hkl0=%p cur=%p", hkl0, hkl_cur);

    SetLastError(0x1234);
    CHECK(GetKeyboardLayout(0xDEADBEEF) == NULL && GetLastError() == 0x1234, "GetKeyboardLayout invalid tid");

    HKL list[16] = { 0 };
    int cnt = GetKeyboardLayoutList(16, list);
    CHECK(cnt >= 1 && list[0] != NULL, "GetKeyboardLayoutList cnt=%d", cnt);

    SHORT vkw = VkKeyScanW(L'a');
    SHORT vkw_ex = VkKeyScanExW(L'a', hkl0);
    SHORT vka = VkKeyScanA('a');
    SHORT vka_ex = VkKeyScanExA('a', hkl0);
    CHECK((vkw & 0xFF) == 'A' && vkw == vkw_ex && vka == vkw && vka_ex == vkw,
          "VkKeyScan w=0x%x wex=0x%x a=0x%x aex=0x%x", vkw, vkw_ex, vka, vka_ex);

    BYTE kst[256] = { 0 };
    WCHAR ubuf[8] = { 0 };
    int tu1 = ToUnicode('A', 0x1E, kst, ubuf, 8, 0);
    CHECK(tu1 == 1 && ubuf[0] == L'a', "ToUnicode 'a' ret=%d ch=0x%x", tu1, ubuf[0]);
    kst[VK_SHIFT] = 0x80;
    int tu2 = ToUnicodeEx('A', 0x1E, kst, ubuf, 8, 0, hkl0);
    CHECK(tu2 == 1 && ubuf[0] == L'A', "ToUnicodeEx 'A' ret=%d ch=0x%x", tu2, ubuf[0]);
    /* Key-up scan bit */
    ubuf[0] = L'Z';
    CHECK(ToUnicode('A', 0x801E, kst, ubuf, 8, 0) == 0 && ubuf[0] == 0, "ToUnicode key-up");
    /* Probes & invalid params */
    SetLastError(0);
    CHECK(ToUnicode('A', 0x1E, kst, ubuf, 0, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "ToUnicode n=0");
    SetLastError(0);
    CHECK(ToUnicode('A', 0x1E, kst, (LPWSTR)ic->ro_page, 8, 0) == 0 && GetLastError() == ERROR_NOACCESS, "ToUnicode RO buf");
    SetLastError(0);
    CHECK(ToUnicodeEx('A', 0x1E, (const BYTE *)ic->noacc_page, ubuf, 8, 0, hkl0) == 0 && GetLastError() == ERROR_NOACCESS, "ToUnicodeEx bad state");
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleW(ntdll)");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *rw_ro_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    VirtualProtect(rw_ro_pair + 4096, 4096, PAGE_READONLY, &oldp);

    ntdll_ctx_t nctx = {
        (pNtCreateKey)GetProcAddress(nt, "NtCreateKey"),
        (pNtOpenKey)GetProcAddress(nt, "NtOpenKey"),
        (pNtOpenKeyEx)GetProcAddress(nt, "NtOpenKeyEx"),
        (pNtSetValueKey)GetProcAddress(nt, "NtSetValueKey"),
        (pNtQueryValueKey)GetProcAddress(nt, "NtQueryValueKey"),
        (pNtDeleteValueKey)GetProcAddress(nt, "NtDeleteValueKey"),
        (pNtEnumerateValueKey)GetProcAddress(nt, "NtEnumerateValueKey"),
        (pNtEnumerateKey)GetProcAddress(nt, "NtEnumerateKey"),
        (pNtQueryKey)GetProcAddress(nt, "NtQueryKey"),
        (pNtDeleteKey)GetProcAddress(nt, "NtDeleteKey"),
        (pNtClose)GetProcAddress(nt, "NtClose"),
        (pNtReadVirtualMemory)GetProcAddress(nt, "NtReadVirtualMemory"),
        (pNtWriteVirtualMemory)GetProcAddress(nt, "NtWriteVirtualMemory"),
        (pNtSetInformationFile)GetProcAddress(nt, "NtSetInformationFile"),
        (pNtQueryDirectoryFile)GetProcAddress(nt, "NtQueryDirectoryFile"),
        (pNtQueryDirectoryFileEx)GetProcAddress(nt, "NtQueryDirectoryFileEx"),
        ro_page,
    };
    CHECK(call_check_xmm(run_ntdll_reg_vm_file, &nctx, 0x1020304050607080ULL), "ntdll XMM6-15 preserved");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H34PerfGeomCls";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H34PerfGeomCls", L"Init", WS_OVERLAPPEDWINDOW, 10, 20, 200, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");

    geom_ctx_t gctx = { hwnd, ro_page, noacc_page, rw_ro_pair };
    if (hwnd) {
        CHECK(call_check_xmm(run_user32_geom, &gctx, 0xA1B2C3D4E5F60718ULL), "user32_geom XMM6-15 preserved");
        DestroyWindow(hwnd);
    }

    input_ctx_t ictx = { ro_page, noacc_page };
    CHECK(call_check_xmm(run_user32_input, &ictx, 0x9988776655443322ULL), "user32_input XMM6-15 preserved");

    VirtualFree(rw_ro_pair, 0, MEM_RELEASE);
    VirtualFree(noacc_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H34_P1_PERF06_13_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H34_P1_PERF06_13_1440 OK (%d checks)\n", g_checks);
    return 0;
}
