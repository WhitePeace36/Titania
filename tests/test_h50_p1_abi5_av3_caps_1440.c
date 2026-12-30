/*
 * Dual-arch regression test for Bug Hunt 50 P1s:
 *   1. H50-ABI-05: OBJ_PERMANENT -> STATUS_PRIVILEGE_NOT_HELD across NtCreateIoCompletion,
 *      NtAllocateReserveObject, NtCreateWaitCompletionPacket, NtCreateSection,
 *      NtCreateDebugObject, NtCreateProcessStateChange, NtCreateThreadStateChange, and
 *      KTM NtCreateTransactionManager (+ no transient publish on SeSecurityPrivilege fail);
 *      SeSecurityPrivilege-vs-invalid-access precedence on NtCreateIoCompletion,
 *      NtCreateWaitCompletionPacket, NtCreate{Process,Thread}StateChange, OpenWindowStationW,
 *      OpenDesktopW, and OpenInputDesktop.
 *   2. H50-ABI-06: Live PEB->SessionId in NtQueryObject(ObjectNameInformation) WindowStation
 *      and NtAlpcQueryInformation(AlpcServerSessionInformation).
 *   3. H50-ABI-04: Non-LAA i386 <2 GiB callback arguments in EnumProps{,Ex}{W,A} and
 *      comctl32 MRU custom lpfnCompare (W, A, and binary).
 *   4. H50-UNI-07 / H50-AV-04 / H50-ABI-03 smoke: ImageList_SetImageCount > 65535,
 *      SetWindowSubclass / RemoveWindowSubclass, GetCommandLineA <2 GiB.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} TT_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

static void init_us(TT_UNICODE_STRING *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(TT_OBJECT_ATTRIBUTES *oa, HANDLE root, TT_UNICODE_STRING *name, ULONG attr)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attr;
}

#define STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#define STATUS_OBJECT_NAME_EXISTS ((NTSTATUS)0x40000000L)
#define STATUS_ACCESS_DENIED      ((NTSTATUS)0xC0000022L)
#define STATUS_PRIVILEGE_NOT_HELD ((NTSTATUS)0xC0000061L)
#define OBJ_PERMANENT_            0x00000010UL
#define OBJ_CASE_INSENSITIVE_     0x00000040UL
#define OBJ_OPENIF_               0x00000080UL
#define ACCESS_SYSTEM_SECURITY_   0x01000000UL

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define CHECK_NT(got, want, msg) do { \
    NTSTATUS _g = (got), _w = (want); \
    if (_g == _w) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got 0x%08lx want 0x%08lx)\n", \
                __func__, __LINE__, (msg), (unsigned long)(ULONG)_g, (unsigned long)(ULONG)_w); \
        fflush(stderr); \
    } \
} while (0)

static int ptr_guest_ok(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

static BYTE *get_peb(void)
{
#ifdef _WIN64
    BYTE *peb = NULL;
    __asm__ volatile ("movq %%gs:0x60, %0" : "=r"(peb));
    return peb;
#else
    BYTE *peb = NULL;
    __asm__ volatile ("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
#endif
}

/* =====================================================================
 * 1. H50-ABI-05: OBJ_PERMANENT & SeSecurityPrivilege-vs-invalid-access
 * ===================================================================== */
typedef NTSTATUS (NTAPI *fn_NtCreateIoCompletion)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtAllocateReserveObject)(HANDLE *, const TT_OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreateWaitCompletionPacket)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *fn_NtCreateSection)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *fn_NtCreateDebugObject)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreateProcessStateChange)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, HANDLE, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreateThreadStateChange)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, HANDLE, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreateTransactionManager)(HANDLE *, ULONG, const TT_OBJECT_ATTRIBUTES *, const TT_UNICODE_STRING *, ULONG, ULONG);

static void test_h50_abi05(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    if (!nt) return;

    fn_NtCreateIoCompletion pCreateIocp = (fn_NtCreateIoCompletion)(void *)GetProcAddress(nt, "NtCreateIoCompletion");
    fn_NtAllocateReserveObject pAllocRes = (fn_NtAllocateReserveObject)(void *)GetProcAddress(nt, "NtAllocateReserveObject");
    fn_NtCreateWaitCompletionPacket pCreateWcp = (fn_NtCreateWaitCompletionPacket)(void *)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    fn_NtCreateSection pCreateSec = (fn_NtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection");
    fn_NtCreateDebugObject pCreateDbg = (fn_NtCreateDebugObject)(void *)GetProcAddress(nt, "NtCreateDebugObject");
    fn_NtCreateProcessStateChange pCreatePsc = (fn_NtCreateProcessStateChange)(void *)GetProcAddress(nt, "NtCreateProcessStateChange");
    fn_NtCreateThreadStateChange pCreateTsc = (fn_NtCreateThreadStateChange)(void *)GetProcAddress(nt, "NtCreateThreadStateChange");
    fn_NtCreateTransactionManager pCreateTm = (fn_NtCreateTransactionManager)(void *)GetProcAddress(nt, "NtCreateTransactionManager");

    CHECK(pCreateIocp && pAllocRes && pCreateWcp && pCreateSec && pCreateDbg && pCreatePsc && pCreateTsc && pCreateTm,
          "all ntdll exports resolved");
    if (!pCreateIocp || !pAllocRes || !pCreateWcp || !pCreateSec || !pCreateDbg || !pCreatePsc || !pCreateTsc || !pCreateTm)
        return;

    TT_OBJECT_ATTRIBUTES oa;
    TT_UNICODE_STRING us;
    HANDLE h = NULL;

    /* A. OBJ_PERMANENT -> STATUS_PRIVILEGE_NOT_HELD */
    init_oa(&oa, NULL, NULL, OBJ_PERMANENT_);
    CHECK_NT(pCreateIocp(&h, 0x001F0003u, &oa, 0), STATUS_PRIVILEGE_NOT_HELD, "NtCreateIoCompletion OBJ_PERMANENT");
    CHECK_NT(pAllocRes(&h, &oa, 0), STATUS_PRIVILEGE_NOT_HELD, "NtAllocateReserveObject(0) OBJ_PERMANENT");
    CHECK_NT(pAllocRes(&h, &oa, 1), STATUS_PRIVILEGE_NOT_HELD, "NtAllocateReserveObject(1) OBJ_PERMANENT");
    CHECK_NT(pCreateWcp(&h, 0x001F0001u, &oa), STATUS_PRIVILEGE_NOT_HELD, "NtCreateWaitCompletionPacket OBJ_PERMANENT");

    LARGE_INTEGER sec_sz;
    sec_sz.QuadPart = 4096;
    CHECK_NT(pCreateSec(&h, SECTION_ALL_ACCESS, &oa, &sec_sz, PAGE_READWRITE, SEC_COMMIT, NULL),
             STATUS_PRIVILEGE_NOT_HELD, "NtCreateSection OBJ_PERMANENT");
    CHECK_NT(pCreateDbg(&h, 0x001F000Fu, &oa, 0), STATUS_PRIVILEGE_NOT_HELD, "NtCreateDebugObject OBJ_PERMANENT");
    CHECK_NT(pCreatePsc(&h, 0x001F0003u, &oa, GetCurrentProcess(), 0),
             STATUS_PRIVILEGE_NOT_HELD, "NtCreateProcessStateChange OBJ_PERMANENT");
    CHECK_NT(pCreateTsc(&h, 0x001F0003u, &oa, GetCurrentThread(), 0),
             STATUS_PRIVILEGE_NOT_HELD, "NtCreateThreadStateChange OBJ_PERMANENT");
    CHECK_NT(pCreateTm(&h, 0x000F003Fu, &oa, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0),
             STATUS_PRIVILEGE_NOT_HELD, "NtCreateTransactionManager OBJ_PERMANENT");

    /* KTM: ACCESS_SYSTEM_SECURITY failure must not transiently publish named TM */
    {
        WCHAR tm_name[96];
        swprintf(tm_name, 96, L"\\BaseNamedObjects\\H50KtmNoLeak_%lu", (unsigned long)GetCurrentProcessId());
        init_us(&us, tm_name);
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE_);
        h = NULL;
        CHECK_NT(pCreateTm(&h, ACCESS_SYSTEM_SECURITY_ | 0x000F003Fu, &oa, NULL, 1, 0),
                 STATUS_PRIVILEGE_NOT_HELD, "NtCreateTransactionManager ACCESS_SYSTEM_SECURITY fails");
        CHECK(h == NULL, "KTM handle stays NULL on SeSecurityPrivilege failure");
        CHECK_NT(pCreateTm(&h, 0x000F003Fu, &oa, NULL, 1, 0),
                 STATUS_SUCCESS, "NtCreateTransactionManager succeeds cleanly after failed publish");
        if (h) CloseHandle(h);
    }

    /* B. SeSecurityPrivilege vs invalid/reserved access bits */
    CHECK_NT(pCreateIocp(&h, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, NULL, 0),
             STATUS_ACCESS_DENIED, "NtCreateIoCompletion reserved bit beats SeSecurityPrivilege");
    CHECK_NT(pCreateIocp(&h, ACCESS_SYSTEM_SECURITY_ | 0x00000004u, NULL, 0),
             STATUS_ACCESS_DENIED, "NtCreateIoCompletion invalid specific bit beats SeSecurityPrivilege");
    CHECK_NT(pCreateIocp(&h, ACCESS_SYSTEM_SECURITY_, NULL, 0),
             STATUS_PRIVILEGE_NOT_HELD, "NtCreateIoCompletion pure ACCESS_SYSTEM_SECURITY");
    {
        WCHAR nm[96];
        swprintf(nm, 96, L"\\BaseNamedObjects\\H50IocpPrec_%lu", (unsigned long)GetCurrentProcessId());
        init_us(&us, nm);
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE_);
        HANDLE h1 = NULL, h2 = NULL;
        CHECK_NT(pCreateIocp(&h1, 0x001F0003u, &oa, 0), STATUS_SUCCESS, "NtCreateIoCompletion named create");
        oa.Attributes |= OBJ_OPENIF_;
        CHECK_NT(pCreateIocp(&h2, 0, &oa, 0), STATUS_ACCESS_DENIED, "NtCreateIoCompletion OBJ_OPENIF access=0");
        CHECK_NT(pCreateIocp(&h2, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, &oa, 0),
                 STATUS_ACCESS_DENIED, "NtCreateIoCompletion OBJ_OPENIF reserved bit beats SeSecurityPrivilege");
        CHECK_NT(pCreateIocp(&h2, ACCESS_SYSTEM_SECURITY_, &oa, 0),
                 STATUS_PRIVILEGE_NOT_HELD, "NtCreateIoCompletion OBJ_OPENIF pure ACCESS_SYSTEM_SECURITY");
        if (h1) CloseHandle(h1);
    }

    CHECK_NT(pCreateWcp(&h, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, NULL),
             STATUS_ACCESS_DENIED, "NtCreateWaitCompletionPacket reserved bit beats SeSecurityPrivilege");
    CHECK_NT(pCreateWcp(&h, ACCESS_SYSTEM_SECURITY_ | 0x00000002u, NULL),
             STATUS_ACCESS_DENIED, "NtCreateWaitCompletionPacket invalid specific bit beats SeSecurityPrivilege");
    CHECK_NT(pCreateWcp(&h, ACCESS_SYSTEM_SECURITY_, NULL),
             STATUS_PRIVILEGE_NOT_HELD, "NtCreateWaitCompletionPacket pure ACCESS_SYSTEM_SECURITY");
    {
        WCHAR nm[96];
        swprintf(nm, 96, L"\\BaseNamedObjects\\H50WcpPrec_%lu", (unsigned long)GetCurrentProcessId());
        init_us(&us, nm);
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE_);
        HANDLE h1 = NULL, h2 = NULL;
        CHECK_NT(pCreateWcp(&h1, 0x001F0001u, &oa), STATUS_SUCCESS, "NtCreateWaitCompletionPacket named create");
        oa.Attributes |= OBJ_OPENIF_;
        CHECK_NT(pCreateWcp(&h2, 0, &oa), STATUS_ACCESS_DENIED, "NtCreateWaitCompletionPacket OBJ_OPENIF access=0");
        CHECK_NT(pCreateWcp(&h2, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, &oa),
                 STATUS_ACCESS_DENIED, "NtCreateWaitCompletionPacket OBJ_OPENIF reserved bit beats SeSecurityPrivilege");
        CHECK_NT(pCreateWcp(&h2, ACCESS_SYSTEM_SECURITY_, &oa),
                 STATUS_PRIVILEGE_NOT_HELD, "NtCreateWaitCompletionPacket OBJ_OPENIF pure ACCESS_SYSTEM_SECURITY");
        if (h1) CloseHandle(h1);
    }

    CHECK_NT(pCreatePsc(&h, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, NULL, GetCurrentProcess(), 0),
             STATUS_ACCESS_DENIED, "NtCreateProcessStateChange reserved bit beats SeSecurityPrivilege");
    CHECK_NT(pCreatePsc(&h, ACCESS_SYSTEM_SECURITY_ | 0x00000004u, NULL, GetCurrentProcess(), 0),
             STATUS_ACCESS_DENIED, "NtCreateProcessStateChange invalid specific bit beats SeSecurityPrivilege");
    CHECK_NT(pCreatePsc(&h, ACCESS_SYSTEM_SECURITY_, NULL, GetCurrentProcess(), 0),
             STATUS_PRIVILEGE_NOT_HELD, "NtCreateProcessStateChange pure ACCESS_SYSTEM_SECURITY");
    CHECK_NT(pCreateTsc(&h, ACCESS_SYSTEM_SECURITY_ | 0x04000000u, NULL, GetCurrentThread(), 0),
             STATUS_ACCESS_DENIED, "NtCreateThreadStateChange reserved bit beats SeSecurityPrivilege");
    CHECK_NT(pCreateTsc(&h, ACCESS_SYSTEM_SECURITY_, NULL, GetCurrentThread(), 0),
             STATUS_PRIVILEGE_NOT_HELD, "NtCreateThreadStateChange pure ACCESS_SYSTEM_SECURITY");

    /* user32: OpenWindowStationW / OpenDesktopW / OpenInputDesktop precedence */
    {
        SetLastError(0);
        HWINSTA ws = OpenWindowStationW(L"WinSta0", FALSE, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE);
        CHECK(!ws && GetLastError() == ERROR_ACCESS_DENIED,
              "OpenWindowStationW(ACCESS_SYSTEM_SECURITY|SYNCHRONIZE) -> ERROR_ACCESS_DENIED (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        ws = OpenWindowStationW(L"WinSta0", FALSE, ACCESS_SYSTEM_SECURITY_ | 0x04000000u);
        CHECK(!ws && GetLastError() == ERROR_ACCESS_DENIED,
              "OpenWindowStationW(ACCESS_SYSTEM_SECURITY|reserved) -> ERROR_ACCESS_DENIED (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        ws = OpenWindowStationW(L"WinSta0", FALSE, ACCESS_SYSTEM_SECURITY_);
        CHECK(!ws && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "OpenWindowStationW(ACCESS_SYSTEM_SECURITY) -> ERROR_PRIVILEGE_NOT_HELD (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        HDESK dk = OpenDesktopW(L"Default", 0, FALSE, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE);
        CHECK(!dk && GetLastError() == ERROR_ACCESS_DENIED,
              "OpenDesktopW(ACCESS_SYSTEM_SECURITY|SYNCHRONIZE) -> ERROR_ACCESS_DENIED (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        dk = OpenDesktopW(L"Default", 0, FALSE, ACCESS_SYSTEM_SECURITY_);
        CHECK(!dk && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "OpenDesktopW(ACCESS_SYSTEM_SECURITY) -> ERROR_PRIVILEGE_NOT_HELD (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        dk = OpenInputDesktop(0, FALSE, ACCESS_SYSTEM_SECURITY_ | SYNCHRONIZE);
        CHECK(!dk && GetLastError() == ERROR_ACCESS_DENIED,
              "OpenInputDesktop(ACCESS_SYSTEM_SECURITY|SYNCHRONIZE) -> ERROR_ACCESS_DENIED (gle=%lu)", (unsigned long)GetLastError());

        SetLastError(0);
        dk = OpenInputDesktop(0, FALSE, ACCESS_SYSTEM_SECURITY_);
        CHECK(!dk && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "OpenInputDesktop(ACCESS_SYSTEM_SECURITY) -> ERROR_PRIVILEGE_NOT_HELD (gle=%lu)", (unsigned long)GetLastError());
    }
}

/* =====================================================================
 * 2. H50-ABI-06: Live PEB->SessionId in NtQueryObject & NtAlpcQueryInformation
 * ===================================================================== */
typedef NTSTATUS (NTAPI *fn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtAlpcCreatePort)(HANDLE *, const TT_OBJECT_ATTRIBUTES *, PVOID);
typedef NTSTATUS (NTAPI *fn_NtAlpcQueryInformation)(HANDLE, ULONG, PVOID, ULONG, PULONG);

typedef struct {
    ULONG SessionId;
    ULONG ProcessId;
} TT_ALPC_SERVER_SESSION_INFO;

static void test_h50_abi06_live_peb_session(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtQueryObject pQueryObj = (fn_NtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    fn_NtAlpcCreatePort pAlpcCreate = (fn_NtAlpcCreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    fn_NtAlpcQueryInformation pAlpcQuery = (fn_NtAlpcQueryInformation)(void *)GetProcAddress(nt, "NtAlpcQueryInformation");
    CHECK(pQueryObj && pAlpcCreate && pAlpcQuery, "NtQueryObject / ALPC exports resolved");
    if (!pQueryObj || !pAlpcCreate || !pAlpcQuery) return;

    BYTE *peb = get_peb();
    CHECK(peb != NULL, "PEB readable");
    if (!peb) return;
#ifdef _WIN64
    volatile ULONG *peb_sid = (volatile ULONG *)(peb + 0x2C0);
#else
    volatile ULONG *peb_sid = (volatile ULONG *)(peb + 0x1D4);
#endif
    ULONG orig_sid = *peb_sid;

    HWINSTA ws = GetProcessWindowStation();
    CHECK(ws != NULL, "GetProcessWindowStation");
    if (ws) {
        BYTE buf[512];
        ULONG ret_len = 0;

        *peb_sid = 77u;
        memset(buf, 0, sizeof(buf));
        NTSTATUS st = pQueryObj(ws, 1 /* ObjectNameInformation */, buf, sizeof(buf), &ret_len);
        TT_UNICODE_STRING *us = (TT_UNICODE_STRING *)buf;
        CHECK(st == STATUS_SUCCESS && us->Buffer && wcsstr(us->Buffer, L"\\Sessions\\77\\Windows\\WindowStations\\") != NULL,
              "NtQueryObject(ObjectNameInformation) reflects live PEB->SessionId=77 (st=0x%08lx)", (unsigned long)st);

        *peb_sid = 0u;
        memset(buf, 0, sizeof(buf));
        st = pQueryObj(ws, 1 /* ObjectNameInformation */, buf, sizeof(buf), &ret_len);
        CHECK(st == STATUS_SUCCESS && us->Buffer && wcsncmp(us->Buffer, L"\\Windows\\WindowStations\\", 24) == 0,
              "NtQueryObject(ObjectNameInformation) reflects live PEB->SessionId=0 (st=0x%08lx)", (unsigned long)st);

        *peb_sid = orig_sid;
    }

    HANDLE port = NULL;
    TT_OBJECT_ATTRIBUTES oa;
    init_oa(&oa, NULL, NULL, 0);
    NTSTATUS cst = pAlpcCreate(&port, &oa, NULL);
    CHECK(cst == STATUS_SUCCESS && port != NULL, "NtAlpcCreatePort st=0x%08lx", (unsigned long)cst);
    if (port) {
        TT_ALPC_SERVER_SESSION_INFO ssi;
        ULONG rl = 0;
        *peb_sid = 88u;
        memset(&ssi, 0, sizeof(ssi));
        NTSTATUS qst = pAlpcQuery(port, 11 /* AlpcServerSessionInformation */, &ssi, sizeof(ssi), &rl);
        *peb_sid = orig_sid;
        CHECK(qst == STATUS_SUCCESS && rl == sizeof(ssi) && ssi.SessionId == 88u,
              "NtAlpcQueryInformation(ServerSessionInfo) reflects live PEB->SessionId=88 (st=0x%08lx sid=%lu)",
              (unsigned long)qst, (unsigned long)ssi.SessionId);
        CloseHandle(port);
    }
}

/* =====================================================================
 * 3. H50-ABI-04: EnumProps{,Ex}{W,A} & comctl32 MRU <2 GiB callback args
 * ===================================================================== */
static int g_prop_exw_seen = 0, g_prop_exa_seen = 0, g_prop_w_seen = 0, g_prop_a_seen = 0;
static int g_prop_ptr_ok = 1;

static BOOL CALLBACK cb_prop_exw(HWND h, LPWSTR key, HANDLE data, ULONG_PTR lp)
{
    (void)h;
    if ((ULONG_PTR)key >= 0x10000u) {
        if (!ptr_guest_ok(key)) g_prop_ptr_ok = 0;
        if (wcscmp(key, L"H50PropKeyTest") == 0 && data == (HANDLE)(ULONG_PTR)0x1234 && lp == 0x5678)
            g_prop_exw_seen++;
    }
    return TRUE;
}
static BOOL CALLBACK cb_prop_exa(HWND h, LPSTR key, HANDLE data, ULONG_PTR lp)
{
    (void)h;
    if ((ULONG_PTR)key >= 0x10000u) {
        if (!ptr_guest_ok(key)) g_prop_ptr_ok = 0;
        if (strcmp(key, "H50PropKeyTest") == 0 && data == (HANDLE)(ULONG_PTR)0x1234 && lp == 0x5678)
            g_prop_exa_seen++;
    }
    return TRUE;
}
static BOOL CALLBACK cb_prop_w(HWND h, LPCWSTR key, HANDLE data)
{
    (void)h;
    if ((ULONG_PTR)key >= 0x10000u) {
        if (!ptr_guest_ok(key)) g_prop_ptr_ok = 0;
        if (wcscmp(key, L"H50PropKeyTest") == 0 && data == (HANDLE)(ULONG_PTR)0x1234)
            g_prop_w_seen++;
    }
    return TRUE;
}
static BOOL CALLBACK cb_prop_a(HWND h, LPCSTR key, HANDLE data)
{
    (void)h;
    if ((ULONG_PTR)key >= 0x10000u) {
        if (!ptr_guest_ok(key)) g_prop_ptr_ok = 0;
        if (strcmp(key, "H50PropKeyTest") == 0 && data == (HANDLE)(ULONG_PTR)0x1234)
            g_prop_a_seen++;
    }
    return TRUE;
}

typedef struct {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCWSTR lpszSubKey;
    int (CALLBACK *lpfnCompare)(LPCWSTR, LPCWSTR);
} TT_MRUINFOW;

typedef struct {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCSTR lpszSubKey;
    int (CALLBACK *lpfnCompare)(LPCSTR, LPCSTR);
} TT_MRUINFOA;

typedef struct {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCWSTR lpszSubKey;
    int (CALLBACK *lpfnCompare)(const void *, const void *, UINT);
} TT_MRUINFOB;

static int g_mru_w_calls = 0, g_mru_a_calls = 0, g_mru_b_calls = 0;
static int g_mru_ptr_ok = 1;

static int CALLBACK mru_cmp_w(LPCWSTR a, LPCWSTR b)
{
    g_mru_w_calls++;
    if (!ptr_guest_ok(a) || !ptr_guest_ok(b)) g_mru_ptr_ok = 0;
    return wcscmp(a, b);
}
static int CALLBACK mru_cmp_a(LPCSTR a, LPCSTR b)
{
    g_mru_a_calls++;
    if (!ptr_guest_ok(a) || !ptr_guest_ok(b)) g_mru_ptr_ok = 0;
    return strcmp(a, b);
}
static int CALLBACK mru_cmp_b(const void *a, const void *b, UINT cb)
{
    g_mru_b_calls++;
    if (!ptr_guest_ok(a) || !ptr_guest_ok(b)) g_mru_ptr_ok = 0;
    return memcmp(a, b, cb);
}

static LRESULT CALLBACK dummy_subproc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    return DefSubclassProc(h, m, w, l);
}

static void test_h50_abi04_and_comctl32(void)
{
    /* EnumProps{,Ex}{W,A} */
    HWND hw = CreateWindowExW(0, L"STATIC", L"H50PropWin", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW for EnumProps");
    if (hw) {
        CHECK(SetPropW(hw, L"H50PropKeyTest", (HANDLE)(ULONG_PTR)0x1234), "SetPropW");
        EnumPropsExW(hw, cb_prop_exw, 0x5678);
        EnumPropsExA(hw, cb_prop_exa, 0x5678);
        EnumPropsW(hw, cb_prop_w);
        EnumPropsA(hw, cb_prop_a);
        CHECK(g_prop_exw_seen == 1 && g_prop_exa_seen == 1 && g_prop_w_seen == 1 && g_prop_a_seen == 1,
              "EnumProps* all saw property (exw=%d exa=%d w=%d a=%d)",
              g_prop_exw_seen, g_prop_exa_seen, g_prop_w_seen, g_prop_a_seen);
        CHECK(g_prop_ptr_ok == 1, "EnumProps* staged string keys <2 GiB on i386");

        /* SetWindowSubclass / RemoveWindowSubclass smoke (H50-AV-04) */
        CHECK(SetWindowSubclass(hw, dummy_subproc, 1, 0), "SetWindowSubclass");
        SendMessageW(hw, WM_NULL, 0, 0);
        CHECK(RemoveWindowSubclass(hw, dummy_subproc, 1), "RemoveWindowSubclass");

        RemovePropW(hw, L"H50PropKeyTest");
        DestroyWindow(hw);
    }

    /* comctl32 MRU custom comparator <2 GiB args */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "comctl32 loaded");
    if (cc) {
        typedef HANDLE (WINAPI *fn_CreateMRUListW)(const TT_MRUINFOW *);
        typedef HANDLE (WINAPI *fn_CreateMRUListA)(const TT_MRUINFOA *);
        typedef HANDLE (WINAPI *fn_CreateMRUListB)(const TT_MRUINFOB *);
        typedef void (WINAPI *fn_FreeMRUList)(HANDLE);
        typedef int (WINAPI *fn_AddMRUStringW)(HANDLE, LPCWSTR);
        typedef int (WINAPI *fn_AddMRUStringA)(HANDLE, LPCSTR);
        typedef int (WINAPI *fn_AddMRUData)(HANDLE, const void *, UINT);

        fn_CreateMRUListW pCreateW = (fn_CreateMRUListW)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)400);
        fn_CreateMRUListA pCreateA = (fn_CreateMRUListA)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)151);
        fn_CreateMRUListB pCreateB = (fn_CreateMRUListB)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)400);
        fn_FreeMRUList pFree = (fn_FreeMRUList)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)152);
        fn_AddMRUStringW pAddW = (fn_AddMRUStringW)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)401);
        fn_AddMRUStringA pAddA = (fn_AddMRUStringA)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)153);
        fn_AddMRUData pAddData = (fn_AddMRUData)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)167);
        CHECK(pCreateW && pCreateA && pFree && pAddW && pAddA && pAddData, "MRU exports resolved");

        HKEY hk = NULL;
        if (pCreateW && pCreateA && pFree && pAddW && pAddA && pAddData &&
            RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH50MruTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            TT_MRUINFOW miw = { sizeof(miw), 4, 0, hk, L"SubW", mru_cmp_w };
            HANDLE hw_mru = pCreateW(&miw);
            CHECK(hw_mru != NULL, "CreateMRUListW");
            if (hw_mru) {
                CHECK(pAddW(hw_mru, L"alpha_wide_entry_1234567890") >= 0, "AddMRUStringW #1");
                CHECK(pAddW(hw_mru, L"alpha_wide_entry_1234567890") >= 0, "AddMRUStringW #2 (match)");
                pFree(hw_mru);
            }

            TT_MRUINFOA mia = { sizeof(mia), 4, 0, hk, "SubA", mru_cmp_a };
            HANDLE ha_mru = pCreateA(&mia);
            CHECK(ha_mru != NULL, "CreateMRUListA");
            if (ha_mru) {
                CHECK(pAddA(ha_mru, "alpha_ansi_entry_1234567890") >= 0, "AddMRUStringA #1");
                CHECK(pAddA(ha_mru, "alpha_ansi_entry_1234567890") >= 0, "AddMRUStringA #2 (match)");
                pFree(ha_mru);
            }

            TT_MRUINFOB mib = { sizeof(mib), 4, 1 /* MRU_BINARY */, hk, L"SubB", mru_cmp_b };
            HANDLE hb_mru = pCreateB(&mib);
            CHECK(hb_mru != NULL, "CreateMRUListW(MRU_BINARY)");
            if (hb_mru) {
                const BYTE payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
                CHECK(pAddData(hb_mru, payload, sizeof(payload)) >= 0, "AddMRUData #1");
                CHECK(pAddData(hb_mru, payload, sizeof(payload)) >= 0, "AddMRUData #2 (match)");
                pFree(hb_mru);
            }

            CHECK(g_mru_w_calls >= 1 && g_mru_a_calls >= 1 && g_mru_b_calls >= 1,
                  "MRU custom comparators called (w=%d a=%d b=%d)", g_mru_w_calls, g_mru_a_calls, g_mru_b_calls);
            CHECK(g_mru_ptr_ok == 1, "MRU custom comparator args all <2 GiB on i386");

            RegCloseKey(hk);
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaH50MruTest");
        }

        /* H50-UNI-07: ImageList_SetImageCount > 65535 */
        HIMAGELIST himl = ImageList_Create(16, 16, ILC_COLOR32, 0, 4);
        CHECK(himl != NULL, "ImageList_Create");
        if (himl) {
            CHECK(ImageList_SetImageCount(himl, 70000u), "ImageList_SetImageCount(70000) > 65535 cap");
            CHECK(ImageList_GetImageCount(himl) == 70000, "ImageList_GetImageCount == 70000 (got %d)", ImageList_GetImageCount(himl));
            CHECK(ImageList_SetImageCount(himl, 0u), "ImageList_SetImageCount(0)");
            ImageList_Destroy(himl);
        }
    }

    /* H50-ABI-03 smoke: GetCommandLineA <2 GiB on i386 */
    LPSTR cmd_a = GetCommandLineA();
    CHECK(cmd_a != NULL && ptr_guest_ok(cmd_a), "GetCommandLineA()=%p <2 GiB", (void *)cmd_a);
}

int main(void)
{
    test_h50_abi05();
    test_h50_abi06_live_peb_session();
    test_h50_abi04_and_comctl32();
    if (g_fail) {
        fprintf(stderr, "TEST_H50_P1_ABI5_AV3_CAPS_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H50_P1_ABI5_AV3_CAPS_1440 OK (%d checks)\n", g_pass);
    return 0;
}
