/*
 * Regression test for Hunt-15 P4D CRT/NLS/Console/Win32u/DevEnum/Kernel32-Ext fixes + H15E-7-SIB:
 *   H15J-1:  msvcrt_io ungetc_to NULL deref on unbuffered fd 2 (stderr) stream
 *   H15J-2:  msvcrt build_pgmptr multithreaded publication race
 *   H15J-3:  msvcrt new_failed_ms missing _HEAP_MAXREQ guard
 *   H15J-4:  msvcrt_scanf *_s NULL destination deref vs invalid-parameter handler
 *   H15J-5:  win32u_ext + kernel32_console_vdm_ext non-LAA i386 host-stack pointers into probed exports
 *   H15J-6:  kernel32_p3_ext mailslot_read_core apc_th pin leak on watcher fail + unguarded guest memcpy
 *   H15J-7:  nls nls_version partial 4B probe + IsValidNLSVersion unprobed NLSVERSIONINFOEX
 *   H15J-10: kernel32_console_vdm_ext BaseCleanupAppcompatCacheSupportWorker NTSTATUS-as-BOOL inversion
 *   H15J-11: kernel32_p3_ext tt_mailslot_open_client ACCESS_SYSTEM_SECURITY & SeSecurityPrivilege
 *   H15J-12: devenum SetupDiOpenDeviceInterfaceW/A DIODI_NO_ADD ignored
 *   H15J-15: msvcrt_str utf8_mbtowc lone high surrogate for 4-byte UTF-8
 *   H15J-16: nls CompareStringEx/W zero-length probe on unreadable pointer
 *   H15J-17: win32u_ext w32_job_key accepting invalid/non-job handles
 *   H15J-18: kernel32_sysinfo GetUserNameW sanity (OOM NULL guard in source)
 *   H15J-19: crt_legacy _CrtDoForAllClientObjects tt_code_callable + AppCall + UnwindUndo
 *   H15E-7-SIB: kernel32_ext FindStringOrdinal zero-length probe on unreadable pointer
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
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
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;
typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJECT_BASIC_INFO_;

/* ---- H15J-2: multithreaded _get_pgmptr / __p__pgmptr ---- */
typedef int (__cdecl *get_pgmptr_t)(char **);
typedef int (__cdecl *get_wpgmptr_t)(WCHAR **);
typedef char **(__cdecl *p_pgmptr_t)(void);
static HANDLE g_pgm_go;
static get_pgmptr_t g_get_pgmptr;
static get_wpgmptr_t g_get_wpgmptr;
static p_pgmptr_t g_p_pgmptr;
static volatile LONG g_pgm_bad = 0;

static DWORD WINAPI pgmptr_worker(LPVOID arg)
{
    (void)arg;
    WaitForSingleObject(g_pgm_go, 5000);
    for (int i = 0; i < 64; i++) {
        char *p = NULL;
        WCHAR *wp = NULL;
        int r1 = g_get_pgmptr(&p);
        char **pp = g_p_pgmptr();
        int r2 = g_get_wpgmptr(&wp);
        if (r1 != 0 || !p || !p[0] || !pp || !*pp || !(*pp)[0] || r2 != 0 || !wp || !wp[0])
            InterlockedIncrement(&g_pgm_bad);
    }
    return 0;
}

static void test_h15j2_pgmptr(HMODULE msvcrt, HMODULE ucrt)
{
    g_get_pgmptr = (get_pgmptr_t)(void *)GetProcAddress(msvcrt, "_get_pgmptr");
    g_get_wpgmptr = (get_wpgmptr_t)(void *)GetProcAddress(msvcrt, "_get_wpgmptr");
    g_p_pgmptr = (p_pgmptr_t)(void *)GetProcAddress(msvcrt, "__p__pgmptr");
    if (!g_p_pgmptr) g_p_pgmptr = (p_pgmptr_t)(void *)GetProcAddress(ucrt, "__p__pgmptr");
    CHECK(g_get_pgmptr && g_get_wpgmptr && g_p_pgmptr, "H15J-2 exports missing");
    if (!g_get_pgmptr || !g_get_wpgmptr || !g_p_pgmptr) return;
    g_pgm_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, pgmptr_worker, NULL, 0, NULL);
    SetEvent(g_pgm_go);
    WaitForMultipleObjects(4, th, TRUE, 5000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CloseHandle(g_pgm_go);
    CHECK(g_pgm_bad == 0, "H15J-2 pgmptr race saw %ld NULL/bad reads", (long)g_pgm_bad);
}

/* ---- H15J-3: operator new((size_t)-1) _HEAP_MAXREQ guard ---- */
static volatile int g_newh_calls = 0;
static int __cdecl test_newh(size_t sz)
{
    (void)sz;
    g_newh_calls++;
    /* Cap at 5 so an unpatched runtime fails fast instead of hanging forever. */
    return g_newh_calls < 5 ? 1 : 0;
}

static void test_h15j3_op_new_maxreq(HMODULE msvcrt)
{
    typedef int (__cdecl *newh_t)(size_t);
    typedef newh_t (__cdecl *set_newh_t)(newh_t);
    typedef void *(__cdecl *op_new_t)(size_t);
    typedef int *(__cdecl *errno_fn_t)(void);
    set_newh_t p_set = (set_newh_t)(void *)GetProcAddress(msvcrt, "_set_new_handler");
    errno_fn_t p_errno = (errno_fn_t)(void *)GetProcAddress(msvcrt, "_errno");
#ifdef _WIN64
    op_new_t p_new = (op_new_t)(void *)GetProcAddress(msvcrt, "??2@YAPEAX_K@Z");
#else
    op_new_t p_new = (op_new_t)(void *)GetProcAddress(msvcrt, "??2@YAPAXI@Z");
#endif
    CHECK(p_set && p_new && p_errno, "H15J-3 exports missing");
    if (!p_set || !p_new || !p_errno) return;
    newh_t prev = p_set(test_newh);
    g_newh_calls = 0;
    *p_errno() = 0;
    void *p1 = p_new((size_t)-1);
    int e1 = *p_errno();
    int c1 = g_newh_calls;
    g_newh_calls = 0;
    *p_errno() = 0;
    void *p2 = p_new((size_t)-16);
    int e2 = *p_errno();
    int c2 = g_newh_calls;
    p_set(prev);
    CHECK(p1 == NULL && e1 == ENOMEM && c1 == 0, "H15J-3 op_new(-1): p=%p errno=%d calls=%d", p1, e1, c1);
    CHECK(p2 == NULL && e2 == ENOMEM && c2 == 0, "H15J-3 op_new(-16): p=%p errno=%d calls=%d", p2, e2, c2);
}

/* ---- H15J-5: non-LAA i386 host-stack pointers into probed exports ---- */
struct smto_params { UINT flags; UINT timeout; ULONG_PTR result; };
static LRESULT CALLBACK h15j5_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 7) return 0x1234;
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_h15j5_host_stack_probes(HMODULE win32u, HMODULE k32)
{
    typedef LRESULT (WINAPI *nt_msg_call_t)(HWND, UINT, WPARAM, LPARAM, void *, DWORD, BOOL);
    nt_msg_call_t pMsgCall = (nt_msg_call_t)(void *)GetProcAddress(win32u, "NtUserMessageCall");
    CHECK(pMsgCall != NULL, "H15J-5 NtUserMessageCall missing");
    if (pMsgCall) {
        WNDCLASSW wc; memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = h15j5_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"H15J5MsgCls";
        RegisterClassW(&wc);
        HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
        CHECK(hw != NULL, "H15J-5 CreateWindowExW");
        if (hw) {
            struct smto_params tp = { SMTO_NORMAL, 1000, 0 };
            LRESULT rv = pMsgCall(hw, WM_APP + 7, 0, 0, &tp, 0x02b3, FALSE);
            CHECK(tp.result != 0 && rv == 0x1234, "H15J-5 NtUserMessageCall(SMTO W) ok=%lu rv=%ld", (unsigned long)tp.result, (long)rv);
            tp.result = 0;
            LRESULT rva = pMsgCall(hw, WM_APP + 7, 0, 0, &tp, 0x02b3, TRUE);
            CHECK(tp.result != 0 && rva == 0x1234, "H15J-5 NtUserMessageCall(SMTO A) ok=%lu rv=%ld", (unsigned long)tp.result, (long)rva);
            DestroyWindow(hw);
        }
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
    }
#ifndef _WIN64
    {
        typedef LONG (WINAPI *nt_gdcb32_t)(UINT, UINT *);
        nt_gdcb32_t pGdcb = (nt_gdcb32_t)(void *)GetProcAddress(win32u, "NtUserGetDisplayConfigBufferSizes");
        CHECK(pGdcb != NULL, "H15J-5 NtUserGetDisplayConfigBufferSizes missing");
        if (pGdcb) {
            UINT paths = 0xDEAD;
            LONG rc = pGdcb(0x00000001u /* QDC_ALL_PATHS */, &paths);
            CHECK(rc == 0, "H15J-5 i386 NtUserGetDisplayConfigBufferSizes rc=%ld", (long)rc);
        }
    }
#endif
    {
        typedef BOOL (WINAPI *free_ac_t)(void *, void *, void *);
        free_ac_t pFreeAC = (free_ac_t)(void *)GetProcAddress(k32, "BasepFreeAppCompatData");
        CHECK(pFreeAC != NULL, "H15J-5 BasepFreeAppCompatData missing");
        if (pFreeAC) {
            CHECK(pFreeAC(NULL, NULL, NULL) == TRUE, "H15J-5 BasepFreeAppCompatData(NULLs)");
            void *p1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void *p2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void *p3 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(p1 && p2 && p3, "H15J-5 VirtualAlloc");
            if (p1 && p2 && p3) {
                BOOL ok = pFreeAC(p1, p2, p3);
                MEMORY_BASIC_INFORMATION m1, m2, m3;
                memset(&m1, 0, sizeof(m1)); memset(&m2, 0, sizeof(m2)); memset(&m3, 0, sizeof(m3));
                VirtualQuery(p1, &m1, sizeof(m1));
                VirtualQuery(p2, &m2, sizeof(m2));
                VirtualQuery(p3, &m3, sizeof(m3));
                CHECK(ok == TRUE && m1.State == MEM_FREE && m2.State == MEM_FREE && m3.State == MEM_FREE,
                      "H15J-5 BasepFreeAppCompatData ok=%d states=%lx/%lx/%lx",
                      (int)ok, (unsigned long)m1.State, (unsigned long)m2.State, (unsigned long)m3.State);
            }
        }
    }
}

/* ---- H15J-10: BaseCleanupAppcompatCacheSupportWorker ---- */
static void test_h15j10_appcompat_worker(HMODULE k32)
{
    typedef BOOL (WINAPI *cleanup_w_t)(void *);
    cleanup_w_t pClean = (cleanup_w_t)(void *)GetProcAddress(k32, "BaseCleanupAppcompatCacheSupportWorker");
    CHECK(pClean != NULL, "H15J-10 BaseCleanupAppcompatCacheSupportWorker missing");
    if (pClean) {
        BOOL ok = pClean(NULL);
        CHECK(ok == TRUE, "H15J-10 BaseCleanupAppcompatCacheSupportWorker returned %d, want TRUE", (int)ok);
    }
}

/* ---- H15J-11: mailslot ACCESS_SYSTEM_SECURITY & SeSecurityPrivilege ---- */
static BOOL set_security_priv(BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    LUID luid;
    if (!LookupPrivilegeValueW(NULL, L"SeSecurityPrivilege", &luid)) { CloseHandle(tok); return FALSE; }
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

static void test_h15j11_mailslot_sacl(HMODULE ntdll)
{
    typedef NTSTATUS (WINAPI *nt_qo_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    nt_qo_t pNtQO = (nt_qo_t)(void *)GetProcAddress(ntdll, "NtQueryObject");
    CHECK(pNtQO != NULL, "H15J-11 NtQueryObject missing");

    WCHAR ms_name[128];
    swprintf(ms_name, 128, L"\\\\.\\mailslot\\h15j11_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateMailslotW(ms_name, 0, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "H15J-11 CreateMailslotW err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    /* Ensure SeSecurityPrivilege is disabled first. */
    set_security_priv(FALSE);
    SetLastError(0);
    HANDLE cli_no_priv = CreateFileW(ms_name, GENERIC_WRITE | ACCESS_SYSTEM_SECURITY,
                                     FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD err_np = GetLastError();
    CHECK(cli_no_priv == INVALID_HANDLE_VALUE && err_np == ERROR_PRIVILEGE_NOT_HELD,
          "H15J-11 empty-SD mailslot without SeSecurityPrivilege h=%p err=%lu", cli_no_priv, (unsigned long)err_np);
    if (cli_no_priv != INVALID_HANDLE_VALUE) CloseHandle(cli_no_priv);

    /* Root \\.\mailslot without SeSecurityPrivilege. */
    SetLastError(0);
    HANDLE root_np = CreateFileW(L"\\\\.\\mailslot", ACCESS_SYSTEM_SECURITY,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD err_rnp = GetLastError();
    CHECK(root_np == INVALID_HANDLE_VALUE && err_rnp == ERROR_PRIVILEGE_NOT_HELD,
          "H15J-11 mailslot root without SeSecurityPrivilege h=%p err=%lu", root_np, (unsigned long)err_rnp);
    if (root_np != INVALID_HANDLE_VALUE) CloseHandle(root_np);

    /* Enable SeSecurityPrivilege and verify ACCESS_SYSTEM_SECURITY is preserved on empty-SD and explicit-SD mailslots. */
    if (set_security_priv(TRUE)) {
        HANDLE cli_ok = CreateFileW(ms_name, GENERIC_WRITE | ACCESS_SYSTEM_SECURITY,
                                    FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(cli_ok != INVALID_HANDLE_VALUE, "H15J-11 empty-SD open with SeSecurityPrivilege err=%lu", (unsigned long)GetLastError());
        if (cli_ok != INVALID_HANDLE_VALUE && pNtQO) {
            OBJECT_BASIC_INFO_ obi; memset(&obi, 0, sizeof(obi));
            NTSTATUS st = pNtQO(cli_ok, 0 /* ObjectBasicInformation */, &obi, sizeof(obi), NULL);
            CHECK(st == 0 && (obi.GrantedAccess & ACCESS_SYSTEM_SECURITY) != 0,
                  "H15J-11 empty-SD GrantedAccess=0x%lx missing ACCESS_SYSTEM_SECURITY", (unsigned long)obi.GrantedAccess);
            CloseHandle(cli_ok);
        }

        /* Explicit SD + MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY */
        SECURITY_DESCRIPTOR sd;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };
        WCHAR ms_sd[128];
        swprintf(ms_sd, 128, L"\\\\.\\mailslot\\h15j11_sd_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE srv2 = CreateMailslotW(ms_sd, 0, 0, &sa);
        CHECK(srv2 != INVALID_HANDLE_VALUE, "H15J-11 CreateMailslotW(SD) err=%lu", (unsigned long)GetLastError());
        if (srv2 != INVALID_HANDLE_VALUE) {
            HANDLE cli2 = CreateFileW(ms_sd, MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY,
                                      FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(cli2 != INVALID_HANDLE_VALUE, "H15J-11 SD MAXIMUM_ALLOWED|ACCESS_SYSTEM_SECURITY err=%lu", (unsigned long)GetLastError());
            if (cli2 != INVALID_HANDLE_VALUE && pNtQO) {
                OBJECT_BASIC_INFO_ obi; memset(&obi, 0, sizeof(obi));
                NTSTATUS st = pNtQO(cli2, 0, &obi, sizeof(obi), NULL);
                CHECK(st == 0 && (obi.GrantedAccess & ACCESS_SYSTEM_SECURITY) != 0,
                      "H15J-11 SD MAXIMUM_ALLOWED GrantedAccess=0x%lx missing ACCESS_SYSTEM_SECURITY", (unsigned long)obi.GrantedAccess);
                CloseHandle(cli2);
            }
            CloseHandle(srv2);
        }
        set_security_priv(FALSE);
    } else {
        CHECK(0, "H15J-11 failed to enable SeSecurityPrivilege");
    }
    CloseHandle(srv);
}

/* ---- H15J-12: SetupDiOpenDeviceInterfaceW/A DIODI_NO_ADD ---- */
static void test_h15j12_diodi_no_add(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "H15J-12 setupapi.dll load");
    if (!sa) return;
    typedef struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } DEVINFO_;
    typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } IFD_;
    typedef struct { DWORD cbSize; WCHAR DevicePath[512]; } DETW_;
    typedef HANDLE (WINAPI *create_list_t)(const GUID *, HWND);
    typedef BOOL (WINAPI *create_dev_t)(HANDLE, LPCWSTR, const GUID *, LPCWSTR, HWND, DWORD, DEVINFO_ *);
    typedef BOOL (WINAPI *reg_dev_t)(HANDLE, DEVINFO_ *, DWORD, PVOID, PVOID, DEVINFO_ *);
    typedef BOOL (WINAPI *create_if_t)(HANDLE, DEVINFO_ *, const GUID *, LPCWSTR, DWORD, IFD_ *);
    typedef BOOL (WINAPI *get_det_w_t)(HANDLE, IFD_ *, DETW_ *, DWORD, DWORD *, DEVINFO_ *);
    typedef BOOL (WINAPI *open_if_w_t)(HANDLE, LPCWSTR, DWORD, IFD_ *);
    typedef BOOL (WINAPI *open_if_a_t)(HANDLE, LPCSTR, DWORD, IFD_ *);
    typedef BOOL (WINAPI *enum_if_t)(HANDLE, DEVINFO_ *, const GUID *, DWORD, IFD_ *);
    typedef BOOL (WINAPI *del_if_t)(HANDLE, IFD_ *);
    typedef BOOL (WINAPI *destroy_t)(HANDLE);
    create_list_t pCreateList = (create_list_t)(void *)GetProcAddress(sa, "SetupDiCreateDeviceInfoList");
    create_dev_t pCreateDev = (create_dev_t)(void *)GetProcAddress(sa, "SetupDiCreateDeviceInfoW");
    reg_dev_t pRegDev = (reg_dev_t)(void *)GetProcAddress(sa, "SetupDiRegisterDeviceInfo");
    create_if_t pCreateIf = (create_if_t)(void *)GetProcAddress(sa, "SetupDiCreateDeviceInterfaceW");
    get_det_w_t pGetDetW = (get_det_w_t)(void *)GetProcAddress(sa, "SetupDiGetDeviceInterfaceDetailW");
    open_if_w_t pOpenW = (open_if_w_t)(void *)GetProcAddress(sa, "SetupDiOpenDeviceInterfaceW");
    open_if_a_t pOpenA = (open_if_a_t)(void *)GetProcAddress(sa, "SetupDiOpenDeviceInterfaceA");
    enum_if_t pEnum = (enum_if_t)(void *)GetProcAddress(sa, "SetupDiEnumDeviceInterfaces");
    del_if_t pDelIf = (del_if_t)(void *)GetProcAddress(sa, "SetupDiDeleteDeviceInterfaceData");
    destroy_t pDestroy = (destroy_t)(void *)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList");
    CHECK(pCreateList && pCreateDev && pRegDev && pCreateIf && pGetDetW && pOpenW && pOpenA && pEnum && pDelIf && pDestroy,
          "H15J-12 setupapi exports missing");
    if (!pCreateList || !pCreateDev || !pRegDev || !pCreateIf || !pGetDetW || !pOpenW || !pOpenA || !pEnum || !pDelIf || !pDestroy) return;

    static const GUID dev_cls = { 0x4d36e97du, 0xe325u, 0x11ceu, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    static const GUID if_cls  = { 0x99887766u, 0x5544u, 0x3322u, { 0x11, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff } };
    HANDLE h1 = pCreateList(NULL, NULL);
    HANDLE h2 = pCreateList(NULL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "H15J-12 create lists");
    if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
        DEVINFO_ di; memset(&di, 0, sizeof(di)); di.cbSize = sizeof(di);
        WCHAR devname[64];
        swprintf(devname, 64, L"ROOT\\H15J12\\%lu", (unsigned long)GetCurrentProcessId());
        BOOL ok1 = pCreateDev(h1, devname, &dev_cls, L"H15J12", NULL, 0, &di) && pRegDev(h1, &di, 0, NULL, NULL, NULL);
        IFD_ ifd1; memset(&ifd1, 0, sizeof(ifd1)); ifd1.cbSize = sizeof(ifd1);
        BOOL ok2 = ok1 && pCreateIf(h1, &di, &if_cls, L"ref1", 0, &ifd1);
        DETW_ det; memset(&det, 0, sizeof(det));
        det.cbSize = (sizeof(void *) == 8) ? 8 : 6;
        BOOL ok3 = ok2 && pGetDetW(h1, &ifd1, &det, sizeof(det), NULL, NULL);
        CHECK(ok1 && ok2 && ok3, "H15J-12 setup interface ok=%d/%d/%d err=%lu", (int)ok1, (int)ok2, (int)ok3, (unsigned long)GetLastError());
        if (ok3) {
            IFD_ out; memset(&out, 0, sizeof(out)); out.cbSize = sizeof(out);
            SetLastError(0);
            BOOL r_w = pOpenW(h2, det.DevicePath, 1u /* DIODI_NO_ADD */, &out);
            DWORD ew = GetLastError();
            CHECK(!r_w && ew == 0xE0000225u /* ERROR_NO_SUCH_DEVICE_INTERFACE */,
                  "H15J-12 OpenW(DIODI_NO_ADD) on empty set: r=%d err=0x%lx", (int)r_w, (unsigned long)ew);

            char path_a[512];
            WideCharToMultiByte(CP_ACP, 0, det.DevicePath, -1, path_a, sizeof(path_a), NULL, NULL);
            SetLastError(0);
            BOOL r_a = pOpenA(h2, path_a, 1u /* DIODI_NO_ADD */, &out);
            DWORD ea = GetLastError();
            CHECK(!r_a && ea == 0xE0000225u, "H15J-12 OpenA(DIODI_NO_ADD) on empty set: r=%d err=0x%lx", (int)r_a, (unsigned long)ea);

            /* Confirm h2 was NOT mutated by DIODI_NO_ADD. */
            IFD_ en; memset(&en, 0, sizeof(en)); en.cbSize = sizeof(en);
            CHECK(!pEnum(h2, NULL, &if_cls, 0, &en), "H15J-12 h2 mutated despite DIODI_NO_ADD");

            /* Opening without DIODI_NO_ADD adds it; subsequent DIODI_NO_ADD succeeds. */
            memset(&out, 0, sizeof(out)); out.cbSize = sizeof(out);
            CHECK(pOpenW(h2, det.DevicePath, 0, &out) == TRUE, "H15J-12 OpenW(0) failed err=0x%lx", (unsigned long)GetLastError());
            IFD_ out2; memset(&out2, 0, sizeof(out2)); out2.cbSize = sizeof(out2);
            CHECK(pOpenW(h2, det.DevicePath, 1u, &out2) == TRUE, "H15J-12 OpenW(DIODI_NO_ADD) after add failed err=0x%lx", (unsigned long)GetLastError());

            /* After deleting from h2, DIODI_NO_ADD must fail again. */
            CHECK(pDelIf(h2, &out2) == TRUE, "H15J-12 DeleteDeviceInterfaceData failed");
            SetLastError(0);
            BOOL r_del = pOpenW(h2, det.DevicePath, 1u, &out2);
            DWORD edel = GetLastError();
            CHECK(!r_del && edel == 0xE0000225u, "H15J-12 OpenW(DIODI_NO_ADD) after delete r=%d err=0x%lx", (int)r_del, (unsigned long)edel);
        }
    }
    if (h1 != INVALID_HANDLE_VALUE) pDestroy(h1);
    if (h2 != INVALID_HANDLE_VALUE) pDestroy(h2);
}

/* ---- H15J-15: utf8_mbtowc 4-byte UTF-8 non-BMP ---- */
static void test_h15j15_utf8_mbtowc(HMODULE ucrt)
{
    typedef char *(__cdecl *setloc_t)(int, const char *);
    typedef int (__cdecl *mbtowc_t)(WCHAR *, const char *, size_t);
    setloc_t p_setloc = (setloc_t)(void *)GetProcAddress(ucrt, "setlocale");
    mbtowc_t p_mbtowc = (mbtowc_t)(void *)GetProcAddress(ucrt, "mbtowc");
    CHECK(p_setloc && p_mbtowc, "H15J-15 ucrt exports missing");
    if (!p_setloc || !p_mbtowc) return;
    CHECK(p_setloc(0 /* LC_ALL */, ".UTF8") != NULL, "H15J-15 setlocale(.UTF8)");
    WCHAR wc = 0x1234;
    int r4 = p_mbtowc(&wc, "\xF0\x9F\x98\x80", 4);
    CHECK(r4 == 4 && wc == 0xFFFD, "H15J-15 mbtowc(4-byte UTF-8): r=%d wc=0x%04x, want 4/0xFFFD", r4, (unsigned)wc);
    wc = 0;
    int r3 = p_mbtowc(&wc, "\xE2\x82\xAC", 3);
    CHECK(r3 == 3 && wc == 0x20AC, "H15J-15 mbtowc(BMP 3-byte): r=%d wc=0x%04x", r3, (unsigned)wc);
    p_setloc(0, "C");
}

/* ---- H15J-16 & H15E-7-SIB: CompareStringEx/W & FindStringOrdinal zero-len probe ---- */
static void test_h15j16_and_h15e7sib_zero_len(const WCHAR *noaccess)
{
    SetLastError(0xBEEF);
    int r1 = CompareStringEx(L"en-US", 0, noaccess, 0, noaccess, 0, NULL, NULL, 0);
    CHECK(r1 == CSTR_EQUAL, "H15J-16 CompareStringEx(noaccess,0,noaccess,0) = %d err=%lu", r1, (unsigned long)GetLastError());
    int r2 = CompareStringEx(L"en-US", 0, noaccess, 0, L"a", 1, NULL, NULL, 0);
    CHECK(r2 == CSTR_LESS_THAN, "H15J-16 CompareStringEx(noaccess,0,a,1) = %d", r2);
    int r3 = CompareStringW(0x0409, 0, noaccess, 0, noaccess, 0);
    CHECK(r3 == CSTR_EQUAL, "H15J-16 CompareStringW(noaccess,0,noaccess,0) = %d", r3);
    int r4 = CompareStringW(0x0409, 0, L"a", 1, noaccess, 0);
    CHECK(r4 == CSTR_GREATER_THAN, "H15J-16 CompareStringW(a,1,noaccess,0) = %d", r4);
    SetLastError(0);
    CHECK(CompareStringEx(L"en-US", 0, NULL, 0, L"", 0, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15J-16 CompareStringEx NULL still rejected");
    SetLastError(0);
    CHECK(CompareStringW(0x0409, 0, L"", 0, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15J-16 CompareStringW NULL still rejected");

    /* H15E-7-SIB: FindStringOrdinal */
    SetLastError(0xBEEF);
    int f1 = FindStringOrdinal(FIND_FROMSTART, noaccess, 0, noaccess, 0, FALSE);
    CHECK(f1 == 0 && GetLastError() == 0, "H15E-7-SIB FindStringOrdinal(0,0) = %d err=%lu", f1, (unsigned long)GetLastError());
    int f2 = FindStringOrdinal(FIND_FROMEND, L"abc", 3, noaccess, 0, FALSE);
    CHECK(f2 == 3 && GetLastError() == 0, "H15E-7-SIB FindStringOrdinal(abc,3,noaccess,0) = %d err=%lu", f2, (unsigned long)GetLastError());
    int f3 = FindStringOrdinal(FIND_FROMSTART, noaccess, 0, L"a", 1, FALSE);
    CHECK(f3 == -1 && GetLastError() == 0, "H15E-7-SIB FindStringOrdinal(noaccess,0,a,1) = %d err=%lu", f3, (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindStringOrdinal(FIND_FROMSTART, NULL, 0, L"", 0, FALSE) == -1 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15E-7-SIB FindStringOrdinal NULL still rejected");
    SetLastError(0);
    CHECK(FindStringOrdinal(FIND_FROMSTART, L"a", -2, L"", 0, FALSE) == -1 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15E-7-SIB FindStringOrdinal len<-1 still rejected");
}

/* ---- H15J-17: w32_job_key rejects invalid/non-job handles ---- */
static void test_h15j17_job_key(HMODULE win32u)
{
    typedef BOOL (WINAPI *set_ui_t)(HANDLE, DWORD);
#ifdef _WIN64
    typedef BOOL (WINAPI *grant_ui_t)(HANDLE, DWORD);
#else
    typedef BOOL (WINAPI *grant_ui_t)(HANDLE, DWORD, ULONG);
#endif
    set_ui_t pSet = (set_ui_t)(void *)GetProcAddress(win32u, "NtUserSetJobUILimits");
    grant_ui_t pGrant = (grant_ui_t)(void *)GetProcAddress(win32u, "NtUserGrantJobUIRestrictionException");
    CHECK(pSet && pGrant, "H15J-17 win32u job exports missing");
    if (!pSet || !pGrant) return;

    HANDLE fake = (HANDLE)(ULONG_PTR)0x123450;
    SetLastError(0);
    BOOL r1 = pSet(fake, 1);
    DWORD e1 = GetLastError();
    CHECK(!r1 && e1 == ERROR_INVALID_HANDLE, "H15J-17 SetJobUILimits(fake) r=%d err=%lu", (int)r1, (unsigned long)e1);

    SetLastError(0);
#ifdef _WIN64
    BOOL r2 = pGrant(fake, 1);
#else
    BOOL r2 = pGrant(fake, 1, 0);
#endif
    DWORD e2 = GetLastError();
    CHECK(!r2 && e2 == ERROR_INVALID_HANDLE, "H15J-17 GrantJobUI(fake) r=%d err=%lu", (int)r2, (unsigned long)e2);

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    SetLastError(0);
    BOOL r3 = pSet(ev, 1);
    DWORD e3 = GetLastError();
    CHECK(!r3 && e3 == ERROR_INVALID_HANDLE, "H15J-17 SetJobUILimits(event) r=%d err=%lu", (int)r3, (unsigned long)e3);
    CloseHandle(ev);

    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(job != NULL, "H15J-17 CreateJobObjectW");
    if (job) {
        CHECK(pSet(job, 1) == TRUE, "H15J-17 SetJobUILimits(real job)");
#ifdef _WIN64
        CHECK(pGrant(job, 2) == TRUE, "H15J-17 GrantJobUI(real job)");
#else
        CHECK(pGrant(job, 2, 0) == TRUE, "H15J-17 GrantJobUI(real job)");
#endif
        CloseHandle(job);
        SetLastError(0);
        BOOL r4 = pSet(job, 1);
        DWORD e4 = GetLastError();
        CHECK(!r4 && e4 == ERROR_INVALID_HANDLE, "H15J-17 SetJobUILimits(closed job) r=%d err=%lu", (int)r4, (unsigned long)e4);
    }
}

/* ---- H15J-18: GetUserNameW sanity ---- */
static void test_h15j18_getusernamew(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    typedef BOOL (WINAPI *gunw_t)(LPWSTR, LPDWORD);
    gunw_t pGunW = adv ? (gunw_t)(void *)GetProcAddress(adv, "GetUserNameW") : NULL;
    CHECK(pGunW != NULL, "H15J-18 GetUserNameW missing");
    if (!pGunW) return;
    WCHAR buf[256];
    DWORD n = 256;
    BOOL ok = pGunW(buf, &n);
    CHECK(ok && n >= 2 && buf[0] != 0, "H15J-18 GetUserNameW ok=%d n=%lu", (int)ok, (unsigned long)n);
}

/* ---- H15J-1: ungetc on unbuffered fd 2 (UCRT) ---- */
static void test_h15j1_ungetc_stderr(HMODULE ucrt)
{
    typedef int (__cdecl *dup_t)(int);
    typedef int (__cdecl *dup2_t)(int, int);
    typedef int (__cdecl *close_t)(int);
    typedef int (__cdecl *open_t)(const char *, int, ...);
    typedef void *(__cdecl *fdopen_t)(int, const char *);
    typedef int (__cdecl *ungetc_t)(int, void *);
    typedef int (__cdecl *fgetc_t)(void *);
    typedef int (__cdecl *fclose_t)(void *);
    dup_t p_dup = (dup_t)(void *)GetProcAddress(ucrt, "_dup");
    dup2_t p_dup2 = (dup2_t)(void *)GetProcAddress(ucrt, "_dup2");
    close_t p_close = (close_t)(void *)GetProcAddress(ucrt, "_close");
    open_t p_open = (open_t)(void *)GetProcAddress(ucrt, "_open");
    fdopen_t p_fdopen = (fdopen_t)(void *)GetProcAddress(ucrt, "_fdopen");
    ungetc_t p_ungetc = (ungetc_t)(void *)GetProcAddress(ucrt, "ungetc");
    fgetc_t p_fgetc = (fgetc_t)(void *)GetProcAddress(ucrt, "fgetc");
    fclose_t p_fclose = (fclose_t)(void *)GetProcAddress(ucrt, "fclose");
    CHECK(p_dup && p_dup2 && p_close && p_open && p_fdopen && p_ungetc && p_fgetc && p_fclose, "H15J-1 ucrt exports missing");
    if (!p_dup || !p_dup2 || !p_close || !p_open || !p_fdopen || !p_ungetc || !p_fgetc || !p_fclose) return;

    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(path, sizeof(path), "%sh15j1_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, "abc", 3, &wr, NULL); CloseHandle(hf); }

    int saved2 = p_dup(2);
    int tfd = p_open(path, 0x8000 /* _O_BINARY | _O_RDONLY */);
    int u1 = -99, g1 = -99, g2 = -99, u2 = -99, u3 = -99, fc = -99;
    if (saved2 >= 0 && tfd >= 0) {
        p_dup2(tfd, 2);
        p_close(tfd);
        void *f = p_fdopen(2, "rb");
        if (f) {
            u1 = p_ungetc('Z', f);
            g1 = p_fgetc(f);
            g2 = p_fgetc(f);
            u2 = p_ungetc('X', f);
            u3 = p_ungetc('Y', f);
            fc = p_fclose(f);
        }
        p_dup2(saved2, 2);
        p_close(saved2);
    }
    DeleteFileA(path);
    CHECK(u1 == 'Z' && g1 == 'Z' && g2 == 'a' && u2 == 'X' && u3 == -1 && fc == 0,
          "H15J-1 ungetc(fd2): u1=%d g1=%d g2=%d u2=%d u3=%d fc=%d", u1, g1, g2, u2, u3, fc);
}

/* ---- H15J-4: sscanf_s / swscanf_s / __stdio_common_vsscanf NULL dst ---- */
static volatile int g_ip_hits = 0;
static void __cdecl test_ip_handler(const WCHAR *e, const WCHAR *fn, const WCHAR *file, unsigned line, uintptr_t res)
{
    (void)e; (void)fn; (void)file; (void)line; (void)res;
    g_ip_hits++;
}

static int call_ucrt_vsscanf(int (__cdecl *fn)(uint64_t, const char *, size_t, const char *, void *, va_list),
                             uint64_t opt, const char *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(opt, s, (size_t)-1, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static void test_h15j4_scanf_s_null(HMODULE msvcrt, HMODULE ucrt)
{
    typedef void (__cdecl *iph_t)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
    typedef iph_t (__cdecl *set_iph_t)(iph_t);
    typedef int (__cdecl *sscanf_s_t)(const char *, const char *, ...);
    typedef int (__cdecl *swscanf_s_t)(const WCHAR *, const WCHAR *, ...);
    typedef int *(__cdecl *errno_fn_t)(void);
    typedef int (__cdecl *uvsscanf_t)(uint64_t, const char *, size_t, const char *, void *, va_list);

    sscanf_s_t p_ss = (sscanf_s_t)(void *)GetProcAddress(msvcrt, "sscanf_s");
    swscanf_s_t p_sws = (swscanf_s_t)(void *)GetProcAddress(msvcrt, "swscanf_s");
    errno_fn_t m_errno = (errno_fn_t)(void *)GetProcAddress(msvcrt, "_errno");
    set_iph_t u_set = (set_iph_t)(void *)GetProcAddress(ucrt, "_set_invalid_parameter_handler");
    uvsscanf_t u_vss = (uvsscanf_t)(void *)GetProcAddress(ucrt, "__stdio_common_vsscanf");
    errno_fn_t u_errno = (errno_fn_t)(void *)GetProcAddress(ucrt, "_errno");
    CHECK(p_ss && p_sws && m_errno && u_set && u_vss && u_errno, "H15J-4 exports missing");
    if (!p_ss || !p_sws || !m_errno || !u_set || !u_vss || !u_errno) return;

    iph_t prev_u = u_set(test_ip_handler);
    g_ip_hits = 0; *m_errno() = 0;
    int r1 = p_ss("hello", "%s", NULL, (unsigned)16);
    CHECK(r1 == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H15J-4 sscanf_s(%%s,NULL,16) r=%d e=%d h=%d", r1, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    int r2 = p_ss("hello", "%s", NULL, (unsigned)0);
    CHECK(r2 == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H15J-4 sscanf_s(%%s,NULL,0) r=%d e=%d h=%d", r2, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    int r3 = p_ss("123", "%d", NULL);
    CHECK(r3 == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H15J-4 sscanf_s(%%d,NULL) r=%d e=%d h=%d", r3, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    int r4 = p_ss("3.14", "%f", NULL);
    CHECK(r4 == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H15J-4 sscanf_s(%%f,NULL) r=%d e=%d h=%d", r4, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    int r5 = p_ss("3.14", "%lf", NULL);
    CHECK(r5 == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H15J-4 sscanf_s(%%lf,NULL) r=%d e=%d h=%d", r5, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    int r6 = p_ss("abc", "abc%n", NULL);
    CHECK(r6 == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H15J-4 sscanf_s(%%n,NULL) r=%d e=%d h=%d", r6, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    int r7 = p_sws(L"123", L"%d", NULL);
    CHECK(r7 == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H15J-4 swscanf_s(%%d,NULL) r=%d e=%d h=%d", r7, *m_errno(), g_ip_hits);

    /* Valid call still works */
    int iv = 0; char sb[16] = {0};
    int r_ok = p_ss("42 hi", "%d %s", &iv, sb, (unsigned)sizeof(sb));
    CHECK(r_ok == 2 && iv == 42 && strcmp(sb, "hi") == 0, "H15J-4 valid sscanf_s r=%d iv=%d sb=%s", r_ok, iv, sb);

    /* UCRT secure vsscanf */
    g_ip_hits = 0; *u_errno() = 0;
    int ru = call_ucrt_vsscanf(u_vss, 1 /* SCANF_SECURECRT */, "99", "%d", NULL);
    CHECK(ru == -1 && *u_errno() == EINVAL && g_ip_hits == 1, "H15J-4 ucrt vsscanf(SECURE,NULL) r=%d e=%d h=%d", ru, *u_errno(), g_ip_hits);
    u_set(prev_u);
}

/* ---- H15J-6: mailslot unguarded guest memcpy + watcher-fail apc_th unpin ---- */
struct ms_block_ctx {
    WCHAR name[128];
    void *buf;
    HANDLE ready;
};

static DWORD WINAPI ms_block_writer(LPVOID arg)
{
    struct ms_block_ctx *c = (struct ms_block_ctx *)arg;
    WaitForSingleObject(c->ready, 5000);
    Sleep(30);
    DWORD oldp = 0;
    VirtualProtect(c->buf, 4096, PAGE_NOACCESS, &oldp);
    HANDLE cli = CreateFileW(c->name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (cli != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(cli, "hello", 5, &wr, NULL);
        CloseHandle(cli);
    }
    return 0;
}

static void CALLBACK dummy_nt_apc(PVOID ctx, IO_STATUS_BLOCK_ *iosb, ULONG res)
{
    (void)ctx; (void)iosb; (void)res;
}

struct wf_thread_ctx { HANDLE srv; HMODULE ntdll; NTSTATUS st; };
static DWORD WINAPI wf_reader_thread(LPVOID arg)
{
    struct wf_thread_ctx *w = (struct wf_thread_ctx *)arg;
    typedef NTSTATUS (WINAPI *nt_read_t)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
    nt_read_t pNtRead = (nt_read_t)(void *)GetProcAddress(w->ntdll, "NtReadFile");
    IO_STATUS_BLOCK_ iosb; memset(&iosb, 0, sizeof(iosb));
    char buf[32];
    w->st = pNtRead ? pNtRead(w->srv, NULL, (PVOID)(void *)dummy_nt_apc, (PVOID)1, &iosb, buf, sizeof(buf), NULL, NULL) : -1;
    return 0;
}

static int run_watcher_fail_child(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *nt_cms_t)(PHANDLE, ULONG, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, ULONG, ULONG, ULONG, PLARGE_INTEGER);
    nt_cms_t pNtCMS = (nt_cms_t)(void *)GetProcAddress(ntdll, "NtCreateMailslotFile");
    if (!pNtCMS) return 10;
    WCHAR name[128];
    swprintf(name, 128, L"\\Device\\Mailslot\\h15j6_wf_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_ us = { (USHORT)(wcslen(name) * 2), (USHORT)((wcslen(name) + 1) * 2), name };
    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    IO_STATUS_BLOCK_ iosb; memset(&iosb, 0, sizeof(iosb));
    LARGE_INTEGER to; to.QuadPart = -1;
    HANDLE srv = NULL;
    NTSTATUS cst = pNtCMS(&srv, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0 /* async */, 0, 0, &to);
    if (cst < 0 || !srv) return 11;
    struct wf_thread_ctx ctx = { srv, ntdll, 0 };
    HANDLE th = CreateThread(NULL, 0, wf_reader_thread, &ctx, 0, NULL);
    if (!th) { CloseHandle(srv); return 12; }
    DWORD w = WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(srv);
    if (w != WAIT_OBJECT_0) return 13;
    if (ctx.st != (NTSTATUS)0xC000009A) { fprintf(stderr, "watcher_fail st=0x%08lx\n", (unsigned long)ctx.st); return 14; }
    printf("TEST_H15J_CRT_1440 WATCHER_FAIL OK\n");
    return 0;
}

static void test_h15j6_mailslot(void)
{
    /* 1. Fast-path ReadFile into PAGE_NOACCESS buffer */
    WCHAR ms1[128];
    swprintf(ms1, 128, L"\\\\.\\mailslot\\h15j6_fast_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateMailslotW(ms1, 0, 0, NULL);
    HANDLE cli = CreateFileW(ms1, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE && na != NULL, "H15J-6 fast setup");
    if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE && na) {
        DWORD wr = 0, rd = 0;
        WriteFile(cli, "fast!", 5, &wr, NULL);
        SetLastError(0);
        BOOL ok = ReadFile(srv, na, 16, &rd, NULL);
        DWORD err = GetLastError();
        CHECK(!ok && err == ERROR_NOACCESS, "H15J-6 fast-path ReadFile(PAGE_NOACCESS) ok=%d err=%lu", (int)ok, (unsigned long)err);
    }
    if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
    if (na) VirtualFree(na, 0, MEM_RELEASE);

    /* 2. Blocking-wait ReadFile where buffer turns PAGE_NOACCESS during wait */
    struct ms_block_ctx ctx;
    swprintf(ctx.name, 128, L"\\\\.\\mailslot\\h15j6_blk_%lu", (unsigned long)GetCurrentProcessId());
    ctx.buf = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ctx.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE srv2 = CreateMailslotW(ctx.name, 0, 2000, NULL);
    CHECK(srv2 != INVALID_HANDLE_VALUE && ctx.buf != NULL, "H15J-6 blocking setup");
    if (srv2 != INVALID_HANDLE_VALUE && ctx.buf) {
        HANDLE th = CreateThread(NULL, 0, ms_block_writer, &ctx, 0, NULL);
        SetEvent(ctx.ready);
        DWORD rd = 0;
        SetLastError(0);
        BOOL ok = ReadFile(srv2, ctx.buf, 16, &rd, NULL);
        DWORD err = GetLastError();
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(!ok && err == ERROR_NOACCESS, "H15J-6 blocking ReadFile(PAGE_NOACCESS) ok=%d err=%lu", (int)ok, (unsigned long)err);
    }
    if (srv2 != INVALID_HANDLE_VALUE) CloseHandle(srv2);
    CloseHandle(ctx.ready);
    if (ctx.buf) VirtualFree(ctx.buf, 0, MEM_RELEASE);
}

/* ---- H15J-7: nls_version partial probe + IsValidNLSVersion unprobed access ---- */
static void test_h15j7_nls_version(void)
{
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "H15J-7 VirtualAlloc");
    if (!pages) return;
    DWORD oldp = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);

    /* Straddle page boundary: only first 4 bytes (dwNLSVersionInfoSize) are writable. */
    NLSVERSIONINFOEX *straddle = (NLSVERSIONINFOEX *)(void *)(pages + 4096 - 4);
    straddle->dwNLSVersionInfoSize = sizeof(NLSVERSIONINFOEX);
    SetLastError(0);
    BOOL r1 = GetNLSVersionEx(COMPARE_STRING, L"en-US", straddle);
    CHECK(!r1 && GetLastError() == ERROR_INVALID_PARAMETER, "H15J-7 GetNLSVersionEx(straddle 32) r=%d err=%lu", (int)r1, (unsigned long)GetLastError());

    straddle->dwNLSVersionInfoSize = 12;
    SetLastError(0);
    BOOL r2 = GetNLSVersion(COMPARE_STRING, 0x0409, (LPNLSVERSIONINFO)straddle);
    CHECK(!r2 && GetLastError() == ERROR_INVALID_PARAMETER, "H15J-7 GetNLSVersion(straddle 12) r=%d err=%lu", (int)r2, (unsigned long)GetLastError());

    /* IsValidNLSVersion on completely NOACCESS and straddling pointers. */
    SetLastError(0);
    DWORD v1 = IsValidNLSVersion(COMPARE_STRING, L"en-US", (NLSVERSIONINFOEX *)(void *)(pages + 4096));
    CHECK(v1 == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "H15J-7 IsValidNLSVersion(NOACCESS) v=%lu err=%lu", (unsigned long)v1, (unsigned long)GetLastError());

    straddle->dwNLSVersionInfoSize = sizeof(NLSVERSIONINFOEX);
    SetLastError(0);
    DWORD v2 = IsValidNLSVersion(COMPARE_STRING, L"en-US", straddle);
    CHECK(v2 == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "H15J-7 IsValidNLSVersion(straddle) v=%lu err=%lu", (unsigned long)v2, (unsigned long)GetLastError());

    /* Valid round-trip still succeeds. */
    NLSVERSIONINFOEX okv; memset(&okv, 0, sizeof(okv));
    okv.dwNLSVersionInfoSize = sizeof(okv);
    CHECK(GetNLSVersionEx(COMPARE_STRING, L"en-US", &okv) == TRUE, "H15J-7 valid GetNLSVersionEx");
    CHECK(IsValidNLSVersion(COMPARE_STRING, L"en-US", &okv) == 1, "H15J-7 valid IsValidNLSVersion");

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ---- H15J-19: _CrtDoForAllClientObjects tt_code_callable + longjmp UnwindUndo ---- */
static int g_crt_client_hits = 0;
static void *g_crt_client_seen = NULL;
static void __cdecl crt_client_cb(void *ptr, void *ctx)
{
    (void)ctx;
    g_crt_client_hits++;
    g_crt_client_seen = ptr;
}
static jmp_buf g_crt_jb;
static void __cdecl crt_client_longjmp_cb(void *ptr, void *ctx)
{
    (void)ptr; (void)ctx;
    longjmp(g_crt_jb, 1);
}

static void test_h15j19_crt_client_objects(HMODULE msvcrt, const void *noaccess)
{
    typedef void *(__cdecl *malloc_dbg_t)(size_t, int, const char *, int);
    typedef void (__cdecl *free_dbg_t)(void *, int);
    typedef void (__cdecl *do_all_t)(void (__cdecl *)(void *, void *), void *);
    malloc_dbg_t p_mdbg = (malloc_dbg_t)(void *)GetProcAddress(msvcrt, "_malloc_dbg");
    free_dbg_t p_fdbg = (free_dbg_t)(void *)GetProcAddress(msvcrt, "_free_dbg");
    do_all_t p_doall = (do_all_t)(void *)GetProcAddress(msvcrt, "_CrtDoForAllClientObjects");
    CHECK(p_mdbg && p_fdbg && p_doall, "H15J-19 debug heap exports missing");
    if (!p_mdbg || !p_fdbg || !p_doall) return;

    void *blk = p_mdbg(64, 4 /* _CLIENT_BLOCK */, __FILE__, __LINE__);
    CHECK(blk != NULL, "H15J-19 _malloc_dbg");
    if (!blk) return;

    /* Non-callable callback pointer must be safely ignored without SIGSEGV. */
    p_doall((void (__cdecl *)(void *, void *))(uintptr_t)noaccess, NULL);

    /* Valid callback sees our client block. */
    g_crt_client_hits = 0; g_crt_client_seen = NULL;
    p_doall(crt_client_cb, NULL);
    CHECK(g_crt_client_hits >= 1 && g_crt_client_seen == blk,
          "H15J-19 valid callback hits=%d seen=%p want=%p", g_crt_client_hits, g_crt_client_seen, blk);

    /* longjmp out of callback must unwind cleanly (UnwindUndo frees clients array). */
    int jumped = 0;
    for (int i = 0; i < 8; i++) {
        if (setjmp(g_crt_jb) == 0) p_doall(crt_client_longjmp_cb, NULL);
        else jumped++;
    }
    CHECK(jumped == 8, "H15J-19 longjmp unwind count=%d", jumped);
    p_fdbg(blk, 4);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--watcher-fail") == 0)
        return run_watcher_fail_child();

    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE win32u = LoadLibraryA("win32u.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(msvcrt && ucrt && win32u && k32 && ntdll && noaccess, "base setup");
    if (!msvcrt || !ucrt || !win32u || !k32 || !ntdll || !noaccess) return 1;

    /* Non-faulting checks first */
    test_h15j2_pgmptr(msvcrt, ucrt);
    test_h15j3_op_new_maxreq(msvcrt);
    test_h15j5_host_stack_probes(win32u, k32);
    test_h15j10_appcompat_worker(k32);
    test_h15j11_mailslot_sacl(ntdll);
    test_h15j12_diodi_no_add();
    test_h15j15_utf8_mbtowc(ucrt);
    test_h15j16_and_h15e7sib_zero_len((const WCHAR *)noaccess);
    test_h15j17_job_key(win32u);
    test_h15j18_getusernamew();

    /* Fault-before-fix checks */
    test_h15j1_ungetc_stderr(ucrt);
    test_h15j4_scanf_s_null(msvcrt, ucrt);
    test_h15j6_mailslot();
    test_h15j7_nls_version();
    test_h15j19_crt_client_objects(msvcrt, noaccess);

    VirtualFree(noaccess, 0, MEM_RELEASE);
    if (g_fails) {
        printf("TEST_H15J_CRT_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H15J_CRT_1440 OK\n");
    return 0;
}
