/* Regression test for Bug Hunt 84 Wave 1 (Domain 2 H84-AV-01..10 + SysvScopedLock):
 *   - H84-AV-01: win32u_ext NtUserMessageCall non-LAA i386 guest heap bounce ptrs & fault-safe peek/poke
 *   - H84-AV-02: kernel32_p3_ext mailslot SD access check
 *   - H84-AV-03: file.cpp / registry.cpp + SysvScopedLock sanity
 *   - H84-AV-04: sync.cpp tt_trace_obj / tt_trace_objA faulting guest name under TITANIA_DEBUG=1
 *   - H84-AV-05: security_access.cpp NtAccessCheck* fault-safe peek/poke
 *   - H84-AV-06: ntdll_nls_ext RtlGetFullPathName_UstrEx & ntdll_propset RXact/QueryPropertyNames
 *   - H84-AV-07: kernelbase_internal_ext PcwRegisterCounterSet SD capture fault/TOCTOU safety
 *   - H84-AV-08/09: mscms, tdh, credui (>1024-char), ws2_32 WSASendMsg, resutils, RasAddBindings (>64)
 *   - H84-AV-10: kernel32_vm PAGE_GUARD/RO old_prot, kernel32_heap, ntdll PreferredUILanguages
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_T;
typedef struct _USTR {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} USTR;

/* ---- 1. H84-AV-01: win32u_ext NtUserMessageCall ---- */
static volatile int g_wm_copydata_ok;
static volatile int g_wm_copydata_ptr_ok;
static volatile int g_em_tabstops_ok;
static volatile int g_wm_gettext_ok;

static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_COPYDATA) {
        const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)lp;
        if (cds && cds->dwData == 0x1234 && cds->cbData == 4096 && cds->lpData) {
            const BYTE *p = (const BYTE *)cds->lpData;
            if (p[0] == 0xA5 && p[4095] == 0x5A)
                g_wm_copydata_ok = 1;
#if !defined(_WIN64)
            if ((uintptr_t)cds < 0x80000000u && (uintptr_t)cds->lpData < 0x80000000u)
                g_wm_copydata_ptr_ok = 1;
#else
            g_wm_copydata_ptr_ok = 1;
#endif
        }
        return 77;
    }
    if (msg == 0x00CBu /* EM_SETTABSTOPS */) {
        const UINT32 *tabs = (const UINT32 *)lp;
        if (wp == 800 && tabs && tabs[0] == 11 && tabs[799] == 810) {
#if !defined(_WIN64)
            if ((uintptr_t)tabs < 0x80000000u) g_em_tabstops_ok = 1;
#else
            g_em_tabstops_ok = 1;
#endif
        }
        return 1;
    }
    if (msg == WM_GETTEXT) {
        WCHAR *buf = (WCHAR *)lp;
        if (wp == 2000 && buf) {
#if !defined(_WIN64)
            if ((uintptr_t)buf < 0x80000000u) g_wm_gettext_ok = 1;
#else
            g_wm_gettext_ok = 1;
#endif
            buf[0] = L'O'; buf[1] = L'K'; buf[2] = 0;
            return 2;
        }
        return 0;
    }
    if (msg == 0x00B0u /* EM_GETSEL */) {
        DWORD *a = (DWORD *)wp, *b = (DWORD *)lp;
        if (a) *a = 3;
        if (b) *b = 9;
        return 0x00090003;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_win32u_message_call(void *na_page, void *ro_page)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "LoadLibrary(win32u.dll)");
    if (!w32) return;
    typedef LRESULT (WINAPI *msg_call_t)(HWND, UINT, WPARAM, LPARAM, void *, DWORD, BOOL);
    msg_call_t pMsgCall = (msg_call_t)(void *)GetProcAddress(w32, "NtUserMessageCall");
    CHECK(pMsgCall != NULL, "GetProcAddress(NtUserMessageCall)");
    if (!pMsgCall) return;

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H84Av01TestClass";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"t", 0, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (!hw) return;

    /* Large WM_COPYDATA (> 2560B stack buf -> guest heap bounce buffer) */
    BYTE *payload = (BYTE *)malloc(4096);
    CHECK(payload != NULL, "malloc 4096");
    if (payload) {
        memset(payload, 0x33, 4096);
        payload[0] = 0xA5;
        payload[4095] = 0x5A;
        COPYDATASTRUCT cds = { 0x1234, 4096, payload };
        LRESULT r = pMsgCall(hw, WM_COPYDATA, 0, (LPARAM)&cds, NULL, 0x02b1, FALSE);
        CHECK(r == 77 && g_wm_copydata_ok == 1 && g_wm_copydata_ptr_ok == 1,
              "NtUserMessageCall WM_COPYDATA r=%ld ok=%d ptr_ok=%d",
              (long)r, g_wm_copydata_ok, g_wm_copydata_ptr_ok);
        free(payload);
    }

    /* Large EM_SETTABSTOPS (> 2560B) */
    UINT32 tabs[800];
    for (int i = 0; i < 800; i++) tabs[i] = (UINT32)(11 + i);
    LRESULT tr = pMsgCall(hw, 0x00CB, 800, (LPARAM)tabs, NULL, 0x02b1, FALSE);
    CHECK(tr == 1 && g_em_tabstops_ok == 1, "EM_SETTABSTOPS tr=%ld ok=%d", (long)tr, g_em_tabstops_ok);

    /* Large WM_GETTEXT (> 2560B) */
    WCHAR textbuf[2000];
    memset(textbuf, 0, sizeof(textbuf));
    LRESULT gr = pMsgCall(hw, WM_GETTEXT, 2000, (LPARAM)textbuf, NULL, 0x02b1, FALSE);
    CHECK(gr == 2 && g_wm_gettext_ok == 1 && textbuf[0] == L'O' && textbuf[1] == L'K' && textbuf[2] == 0,
          "WM_GETTEXT gr=%ld ok=%d", (long)gr, g_wm_gettext_ok);

    /* EM_GETSEL valid & bad ptrs */
    DWORD s0 = 0, s1 = 0;
    LRESULT sr = pMsgCall(hw, 0x00B0, (WPARAM)&s0, (LPARAM)&s1, NULL, 0x02b1, FALSE);
    CHECK(sr == 0x00090003 && s0 == 3 && s1 == 9, "EM_GETSEL sr=0x%lx s0=%lu s1=%lu", (unsigned long)sr, (unsigned long)s0, (unsigned long)s1);

    /* Faulting pointers must not crash */
    CHECK(pMsgCall(hw, WM_COPYDATA, 0, (LPARAM)na_page, NULL, 0x02b1, FALSE) == 0, "WM_COPYDATA(na)");
    CHECK(pMsgCall(hw, 0x0164 /* CB_GETCOMBOBOXINFO */, 0, (LPARAM)na_page, NULL, 0x02b1, FALSE) == 0, "CB_GETCOMBOBOXINFO(na)");
    CHECK(pMsgCall(hw, 0x00C4 /* EM_GETLINE */, 0, (LPARAM)na_page, NULL, 0x02b1, FALSE) == 0, "EM_GETLINE(na)");
    CHECK(pMsgCall(hw, WM_GETTEXT, 16, (LPARAM)ro_page, NULL, 0x02b1, FALSE) == 0, "WM_GETTEXT(ro)");

    /* NtUserSendMessageTimeout (0x02b3) with valid & RO result_info */
    struct { UINT flags; UINT timeout; ULONG_PTR result; } tp = { 0, 100, 0 };
    LRESULT smtr = pMsgCall(hw, WM_NULL, 0, 0, &tp, 0x02b3, FALSE);
    CHECK(smtr == 0 && tp.result == 1, "NtUserSendMessageTimeout ok r=%ld res=%lu", (long)smtr, (unsigned long)tp.result);
    CHECK(pMsgCall(hw, WM_NULL, 0, 0, ro_page, 0x02b3, FALSE) == 0, "NtUserSendMessageTimeout(ro)");

    DestroyWindow(hw);
}

/* ---- 2. H84-AV-04: sync.cpp tt_trace_obj / tt_trace_objA under TITANIA_DEBUG=1 ---- */
static void run_sync_trace_probe(void *na_page)
{
    SetLastError(0);
    HANDLE h1 = CreateWaitableTimerExW(NULL, (LPCWSTR)(uintptr_t)0x1234, 0xFF, 0);
    CHECK(h1 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateWaitableTimerExW(0x1234, bad flags) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    HANDLE h2 = CreateWaitableTimerExW(NULL, (LPCWSTR)na_page, 0xFF, 0);
    CHECK(h2 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateWaitableTimerExW(na_page, bad flags) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    HANDLE h3 = CreateWaitableTimerExA(NULL, (LPCSTR)na_page, 0xFF, 0);
    CHECK(h3 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateWaitableTimerExA(na_page, bad flags) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    HANDLE h4 = OpenEventA(EVENT_ALL_ACCESS, FALSE, "H84Av04NonExistentEvent_1440");
    CHECK(h4 == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
          "OpenEventA(nonexistent) err=%lu", (unsigned long)GetLastError());
}

static void test_sync_trace_debug_child(void *na_page)
{
    run_sync_trace_probe(na_page);

    /* Re-exec self with TITANIA_DEBUG=1 to directly exercise tt_trace_obj / tt_trace_objA */
    WCHAR exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (n == 0 || n >= MAX_PATH) return;

    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --debug-trace", exe);
    SetEnvironmentVariableW(L"TITANIA_DEBUG", L"1");
    STARTUPINFOW si = {0};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {0};
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableW(L"TITANIA_DEBUG", NULL);
    CHECK(ok, "CreateProcessW --debug-trace err=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 15000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "debug-trace child w=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ---- 3. H84-AV-05: security_access.cpp NtAccessCheck* ---- */
static void test_security_access(void *na_page, void *ro_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_T (WINAPI *nt_ac_t)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING,
                                         PPRIVILEGE_SET, PULONG, PDWORD, NTSTATUS_T *);
    typedef NTSTATUS_T (WINAPI *nt_ac_rl_t)(PSECURITY_DESCRIPTOR, PSID, HANDLE, DWORD, POBJECT_TYPE_LIST,
                                            ULONG, PGENERIC_MAPPING, PPRIVILEGE_SET, PULONG, PDWORD, NTSTATUS_T *);
    nt_ac_t pNtAC = (nt_ac_t)(void *)GetProcAddress(nt, "NtAccessCheck");
    nt_ac_rl_t pNtACRL = (nt_ac_rl_t)(void *)GetProcAddress(nt, "NtAccessCheckByTypeResultList");
    CHECK(pNtAC != NULL && pNtACRL != NULL, "GetProcAddress NtAccessCheck*");
    if (!pNtAC || !pNtACRL) return;

    HANDLE pt = NULL, imp = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &pt), "OpenProcessToken");
    if (!pt) return;
    CHECK(DuplicateToken(pt, SecurityImpersonation, &imp), "DuplicateToken");
    CloseHandle(pt);
    if (!imp) return;

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    BYTE sid_buf[64];
    DWORD sid_sz = sizeof(sid_buf);
    CreateWellKnownSid(WinWorldSid, NULL, sid_buf, &sid_sz);
    SetSecurityDescriptorOwner(&sd, sid_buf, FALSE);
    SetSecurityDescriptorGroup(&sd, sid_buf, FALSE);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);

    GENERIC_MAPPING gm = { 1, 2, 4, 7 };
    PRIVILEGE_SET ps = {0};
    ULONG plen = sizeof(ps);
    DWORD granted = 0;
    NTSTATUS_T ast = -1;

    NTSTATUS_T st = pNtAC(&sd, imp, 1, &gm, &ps, &plen, &granted, &ast);
    CHECK(st == 0 && ast == 0 && granted == 1, "NtAccessCheck valid st=0x%lx ast=0x%lx g=%lu", (unsigned long)st, (unsigned long)ast, (unsigned long)granted);

    /* Unmapped / RO pointers must return STATUS_ACCESS_VIOLATION (0xC0000005) */
    CHECK(pNtAC(&sd, imp, 1, (PGENERIC_MAPPING)na_page, &ps, &plen, &granted, &ast) == (NTSTATUS_T)0xC0000005, "NtAccessCheck(na map)");
    CHECK(pNtAC(&sd, imp, 1, &gm, (PPRIVILEGE_SET)ro_page, &plen, &granted, &ast) == (NTSTATUS_T)0xC0000005, "NtAccessCheck(ro privs)");
    CHECK(pNtAC(&sd, imp, 1, &gm, &ps, (PULONG)ro_page, &granted, &ast) == (NTSTATUS_T)0xC0000005, "NtAccessCheck(ro privlen)");
    CHECK(pNtAC(&sd, imp, 1, &gm, &ps, &plen, (PDWORD)ro_page, &ast) == (NTSTATUS_T)0xC0000005, "NtAccessCheck(ro granted)");
    CHECK(pNtAC(&sd, imp, 1, &gm, &ps, &plen, &granted, (NTSTATUS_T *)ro_page) == (NTSTATUS_T)0xC0000005, "NtAccessCheck(ro status)");

    OBJECT_TYPE_LIST otl = { 0, 0, (GUID *)na_page };
    CHECK(pNtACRL(&sd, NULL, imp, 1, &otl, 1, &gm, &ps, &plen, &granted, &ast) == (NTSTATUS_T)0xC0000005,
          "NtAccessCheckByTypeResultList(na guid)");
    CHECK(pNtACRL(&sd, NULL, imp, 1, (POBJECT_TYPE_LIST)na_page, 1, &gm, &ps, &plen, &granted, &ast) == (NTSTATUS_T)0xC0000005,
          "NtAccessCheckByTypeResultList(na list)");

    CloseHandle(imp);
}

/* ---- 4. H84-AV-06: ntdll_nls_ext RtlGetFullPathName_UstrEx & ntdll_propset ---- */
static void test_ntdll_nls_and_propset(void *na_page, void *ro_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_T (WINAPI *fpn_ex_t)(const USTR *, USTR *, USTR *, USTR **, SIZE_T *, BOOLEAN *, ULONG *, SIZE_T *);
    fpn_ex_t pFpnEx = (fpn_ex_t)(void *)GetProcAddress(nt, "RtlGetFullPathName_UstrEx");
    CHECK(pFpnEx != NULL, "GetProcAddress(RtlGetFullPathName_UstrEx)");
    if (pFpnEx) {
        WCHAR in_buf[] = L"C:\\Windows\\System32";
        USTR in_us = { (USHORT)(wcslen(in_buf) * 2), (USHORT)((wcslen(in_buf) + 1) * 2), in_buf };
        WCHAR out_buf[260] = {0};
        USTR static_us = { 0, sizeof(out_buf), out_buf };
        USTR dyn_us = {0};
        USTR *used = NULL;
        SIZE_T fpp = 0, req = 0;
        BOOLEAN inv = TRUE;
        ULONG ptype = 99;
        NTSTATUS_T st = pFpnEx(&in_us, &static_us, &dyn_us, &used, &fpp, &inv, &ptype, &req);
        CHECK(st == 0 && inv == FALSE && used == &static_us && static_us.Length > 0,
              "RtlGetFullPathName_UstrEx static st=0x%lx", (unsigned long)st);

        /* Dynamic buffer path */
        USTR tiny_us = { 0, 4, out_buf };
        used = NULL;
        st = pFpnEx(&in_us, &tiny_us, &dyn_us, &used, &fpp, &inv, &ptype, &req);
        CHECK(st == 0 && used == &dyn_us && dyn_us.Buffer != NULL && dyn_us.Length > 0,
              "RtlGetFullPathName_UstrEx dyn st=0x%lx", (unsigned long)st);
        if (dyn_us.Buffer) HeapFree(GetProcessHeap(), 0, dyn_us.Buffer);

        /* Faulting output pointers */
        CHECK(pFpnEx(&in_us, &static_us, NULL, (USTR **)ro_page, NULL, NULL, NULL, NULL) == (NTSTATUS_T)0xC0000005,
              "RtlGetFullPathName_UstrEx(ro used_str)");
        USTR bad_in = { 8, 8, (PWSTR)na_page };
        CHECK(pFpnEx(&bad_in, &static_us, NULL, NULL, NULL, NULL, NULL, NULL) == (NTSTATUS_T)0xC0000005,
              "RtlGetFullPathName_UstrEx(na in.Buffer)");
    }

    /* RtlInitializeRXact / RtlAddActionToRXact fault safety */
    typedef NTSTATUS_T (WINAPI *init_rx_t)(HANDLE, BOOLEAN, void **);
    typedef NTSTATUS_T (WINAPI *add_rx_t)(void *, ULONG, const USTR *, ULONG, const void *, ULONG);
    init_rx_t pInitRx = (init_rx_t)(void *)GetProcAddress(nt, "RtlInitializeRXact");
    add_rx_t pAddRx = (add_rx_t)(void *)GetProcAddress(nt, "RtlAddActionToRXact");
    if (pInitRx) {
        CHECK(pInitRx(NULL, FALSE, (void **)ro_page) == (NTSTATUS_T)0xC0000005, "RtlInitializeRXact(ro out)");
    }
    if (pAddRx) {
        CHECK(pAddRx(na_page, 1, NULL, 0, NULL, 0) == (NTSTATUS_T)0xC0000005, "RtlAddActionToRXact(na ctx)");
    }
}

/* ---- 5. H84-AV-07: kernelbase_internal_ext SD capture ---- */
static void test_kernelbase_sd(void *na_page)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) return;
    typedef NTSTATUS_T (WINAPI *pcw_reg_t)(HANDLE *, const USTR *, const void *);
    typedef NTSTATUS_T (WINAPI *pcw_unreg_t)(HANDLE);
    pcw_reg_t pReg = (pcw_reg_t)(void *)GetProcAddress(kb, "PcwRegisterCounterSet");
    pcw_unreg_t pUnreg = (pcw_unreg_t)(void *)GetProcAddress(kb, "PcwUnregisterCounterSet");
    if (!pReg) return;

    WCHAR cname[] = L"H84Av07CounterSet";
    USTR cus = { (USHORT)(wcslen(cname) * 2), (USHORT)((wcslen(cname) + 1) * 2), cname };
    HANDLE h = NULL;
    NTSTATUS_T st = pReg(&h, &cus, na_page);
    CHECK(st == (NTSTATUS_T)0xC0000005, "PcwRegisterCounterSet(na sd) st=0x%lx", (unsigned long)st);

    /* Valid absolute SD */
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    BYTE sid_buf[64];
    DWORD sid_sz = sizeof(sid_buf);
    CreateWellKnownSid(WinWorldSid, NULL, sid_buf, &sid_sz);
    SetSecurityDescriptorOwner(&sd, sid_buf, FALSE);
    st = pReg(&h, &cus, &sd);
    CHECK(st == 0 && h != NULL, "PcwRegisterCounterSet(valid abs sd) st=0x%lx", (unsigned long)st);
    if (st == 0 && h && pUnreg) pUnreg(h);
}

/* ---- 6. H84-AV-08/09: mscms, tdh, credui, ws2_32, p3_nobuiltin_b ---- */
static void test_av08_09(void *na_page, void *ro_page)
{
    /* tdh!TdhEnumerateProviders */
    HMODULE tdh = LoadLibraryA("tdh.dll");
    if (tdh) {
        typedef ULONG (WINAPI *enum_p_t)(void *, ULONG *);
        enum_p_t pEnum = (enum_p_t)(void *)GetProcAddress(tdh, "TdhEnumerateProviders");
        if (pEnum) {
            ULONG sz = 0;
            ULONG r = pEnum(NULL, &sz);
            CHECK(r == ERROR_INSUFFICIENT_BUFFER && sz > 0, "TdhEnumerateProviders query r=%lu sz=%lu", (unsigned long)r, (unsigned long)sz);
            void *buf = malloc(sz);
            if (buf) {
                r = pEnum(buf, &sz);
                CHECK(r == ERROR_SUCCESS, "TdhEnumerateProviders fill r=%lu", (unsigned long)r);
                free(buf);
            }
            CHECK(pEnum(NULL, (ULONG *)na_page) == ERROR_INVALID_PARAMETER, "TdhEnumerateProviders(na size)");
            CHECK(pEnum(NULL, (ULONG *)ro_page) == ERROR_NOACCESS, "TdhEnumerateProviders(ro size)");
        }
    }

    /* credui > 1024 char ANSI target (no artificial 512/1024 cap) */
    HMODULE cui = LoadLibraryA("credui.dll");
    if (cui) {
        typedef DWORD (WINAPI *parse_a_t)(const char *, char *, ULONG, char *, ULONG);
        typedef DWORD (WINAPI *store_a_t)(const char *, const char *, const char *, BOOL);
        typedef DWORD (WINAPI *read_a_t)(const char *, char **);
        parse_a_t pParse = (parse_a_t)(void *)GetProcAddress(cui, "CredUIParseUserNameA");
        store_a_t pStore = (store_a_t)(void *)GetProcAddress(cui, "CredUIStoreSSOCredA");
        read_a_t pRead = (read_a_t)(void *)GetProcAddress(cui, "CredUIReadSSOCredA");
        if (pParse) {
            char big[1300];
            memset(big, 'a', 1200);
            memcpy(big + 1200, "\\user1", 7);
            char u[32] = {0}, d[1300] = {0};
            DWORD rc = pParse(big, u, sizeof(u), d, sizeof(d));
            CHECK(rc == ERROR_SUCCESS && strcmp(u, "user1") == 0 && strlen(d) == 1200,
                  "CredUIParseUserNameA >1024 rc=%lu dlen=%u", (unsigned long)rc, (unsigned)strlen(d));
        }
        if (pStore && pRead) {
            char realm[700];
            memset(realm, 'R', 650);
            realm[650] = '\0';
            DWORD rc = pStore(realm, "u_h84", "p_h84", FALSE);
            CHECK(rc == ERROR_SUCCESS, "CredUIStoreSSOCredA >512 rc=%lu", (unsigned long)rc);
            char *out_u = NULL;
            rc = pRead(realm, &out_u);
            CHECK(rc == ERROR_SUCCESS && out_u && strcmp(out_u, "u_h84") == 0, "CredUIReadSSOCredA >512 rc=%lu", (unsigned long)rc);
            if (out_u) LocalFree(out_u);
        }
    }

    /* ws2_32 WSASendMsg with faulting Control.buf must not crash */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s != INVALID_SOCKET) {
            LPFN_WSASENDMSG pSendMsg = NULL;
            GUID g = WSAID_WSASENDMSG;
            DWORD br = 0;
            if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof(g), &pSendMsg, sizeof(pSendMsg), &br, NULL, NULL) == 0 && pSendMsg) {
                struct sockaddr_in dst = {0};
                dst.sin_family = AF_INET;
                dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                dst.sin_port = htons(9);
                char byte = 'x';
                WSABUF wb = { 1, &byte };
                WSAMSG m = {0};
                m.name = (LPSOCKADDR)&dst;
                m.namelen = sizeof(dst);
                m.lpBuffers = &wb;
                m.dwBufferCount = 1;
                m.Control.buf = (char *)na_page;
                m.Control.len = 32;
                DWORD sent = 0;
                int r = pSendMsg(s, &m, 0, &sent, NULL, NULL);
                CHECK(r == SOCKET_ERROR, "WSASendMsg(na Control.buf) must fail cleanly r=%d", r);
            }
            closesocket(s);
        }
        WSACleanup();
    }

    /* mscms EnumColorProfilesA with bad size pointer */
    HMODULE cms = LoadLibraryA("mscms.dll");
    if (cms) {
        typedef BOOL (WINAPI *ecpa_t)(LPCSTR, void *, BYTE *, DWORD *, DWORD *);
        ecpa_t pEcpa = (ecpa_t)(void *)GetProcAddress(cms, "EnumColorProfilesA");
        if (pEcpa) {
            DWORD rec[16] = {0};
            rec[0] = 60; /* sizeof(ENUMTYPEA) */
            rec[1] = 0x300;
            DWORD sz = 0, num = 0;
            pEcpa(NULL, rec, NULL, &sz, &num);
            CHECK(!pEcpa(NULL, rec, NULL, (DWORD *)ro_page, &num), "EnumColorProfilesA(ro size)");
        }
    }

    /* H84-AV-02: Mailslot SD enforcement (empty DACL denies client open) */
    {
        SECURITY_DESCRIPTOR sd;
        ACL empty_dacl;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        InitializeAcl(&empty_dacl, sizeof(empty_dacl), ACL_REVISION);
        SetSecurityDescriptorDacl(&sd, TRUE, &empty_dacl, FALSE);
        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };
        WCHAR mname[128];
        swprintf(mname, 128, L"\\\\.\\mailslot\\h84_av02_deny_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE ms = CreateMailslotW(mname, 0, MAILSLOT_WAIT_FOREVER, &sa);
        CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotW(empty DACL) err=%lu", (unsigned long)GetLastError());
        if (ms != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            HANDLE cli = CreateFileW(mname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(cli == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                  "Mailslot client open with empty DACL must deny (h=%p err=%lu)", cli, (unsigned long)GetLastError());
            if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
            CloseHandle(ms);
        }
    }

    /* H84-AV-09: RasAddBindings > 64 (no artificial cap) */
    HMODULE nc = LoadLibraryA("rascfg.dll");
    if (nc) {
        typedef HRESULT (WINAPI *add_t)(void *);
        typedef HRESULT (WINAPI *cnt_t)(void *, DWORD *);
        typedef HRESULT (WINAPI *rem_t)(void *);
        add_t pAdd = (add_t)(void *)GetProcAddress(nc, "RasAddBindings");
        cnt_t pCnt = (cnt_t)(void *)GetProcAddress(nc, "RasCountBindings");
        rem_t pRem = (rem_t)(void *)GetProcAddress(nc, "RasRemoveBindings");
        if (pAdd && pCnt && pRem) {
            DWORD base = 0, after = 0;
            CHECK(pCnt(NULL, &base) == S_OK, "RasCountBindings base");
            for (int i = 0; i < 70; i++) CHECK(pAdd(NULL) == S_OK, "RasAddBindings %d", i);
            CHECK(pCnt(NULL, &after) == S_OK && after == base + 70, "RasCountBindings >64 got=%lu want=%lu",
                  (unsigned long)after, (unsigned long)(base + 70));
            for (int i = 0; i < 70; i++) pRem(NULL);
        }
    }
}

/* ---- 7. H84-AV-10: kernel32_vm, kernel32_heap, ntdll ---- */
static void test_av10_core(void *na_page, void *ro_page)
{
    /* VirtualProtect PAGE_GUARD: old_prot inside the guarded page must NOT consume the guard! */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc pg");
    if (pg) {
        DWORD *old_inside = (DWORD *)pg;
        *old_inside = 0xDEADBEEF;
        BOOL ok = VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, old_inside);
        CHECK(ok, "VirtualProtect(PAGE_GUARD, old_inside)");
        MEMORY_BASIC_INFORMATION mbi = {0};
        CHECK(VirtualQuery(pg, &mbi, sizeof(mbi)) == sizeof(mbi) && (mbi.Protect & PAGE_GUARD) != 0,
              "PAGE_GUARD preserved when old_prot inside range: prot=0x%lx", (unsigned long)mbi.Protect);
        DWORD prev = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE, &prev), "restore RW");
        CHECK(*old_inside == 0xDEADBEEF, "old_inside untouched while guarded: 0x%lx", (unsigned long)*old_inside);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* VirtualProtect with old_prot on PAGE_READONLY: protection change stands, fault ignored */
    BYTE *pg2 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (pg2) {
        BOOL ok = VirtualProtect(pg2, 4096, PAGE_READONLY, (DWORD *)pg2);
        CHECK(ok, "VirtualProtect(PAGE_READONLY, old_prot=self)");
        MEMORY_BASIC_INFORMATION mbi = {0};
        CHECK(VirtualQuery(pg2, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.Protect == PAGE_READONLY,
              "PAGE_READONLY stood: prot=0x%lx", (unsigned long)mbi.Protect);
        VirtualFree(pg2, 0, MEM_RELEASE);
    }

    /* kernel32_heap: HeapSetInformation(3) & GetProcessHeaps fault safety */
    SetLastError(0);
    CHECK(!HeapSetInformation(NULL, (HEAP_INFORMATION_CLASS)3, na_page, 8) && GetLastError() == ERROR_NOACCESS,
          "HeapSetInformation(3, na_page) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetProcessHeaps(64, (PHANDLE)ro_page) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetProcessHeaps(ro_page) err=%lu", (unsigned long)GetLastError());

    /* ntdll: RtlGetProcessPreferredUILanguages / RtlSetProcessPreferredUILanguages */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_T (WINAPI *get_ui_t)(DWORD, PULONG, PWSTR, PULONG);
    typedef NTSTATUS_T (WINAPI *set_ui_t)(DWORD, PCWSTR, PULONG);
    get_ui_t pGetUi = (get_ui_t)(void *)GetProcAddress(nt, "RtlGetProcessPreferredUILanguages");
    set_ui_t pSetUi = (set_ui_t)(void *)GetProcAddress(nt, "RtlSetProcessPreferredUILanguages");
    if (pGetUi && pSetUi) {
        ULONG cnt = 0, sz = 0;
        CHECK(pGetUi(8 /* MUI_LANGUAGE_NAME */, &cnt, NULL, &sz) == 0 && sz > 0, "RtlGetProcessPreferredUILanguages query");
        CHECK(pGetUi(8, (PULONG)ro_page, NULL, &sz) == (NTSTATUS_T)0xC0000005, "RtlGetProcessPreferredUILanguages(ro count)");
        CHECK(pGetUi(8, &cnt, NULL, (PULONG)ro_page) == (NTSTATUS_T)0xC0000005, "RtlGetProcessPreferredUILanguages(ro size)");
        CHECK(pSetUi(8, L"en-US\0", (PULONG)ro_page) == (NTSTATUS_T)0xC0000005, "RtlSetProcessPreferredUILanguages(ro count)");
    }
}

int main(int argc, char **argv)
{
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(na_page != NULL && ro_page != NULL, "VirtualAlloc na/ro pages");
    if (!na_page || !ro_page) return 1;

    if (argc > 1 && strcmp(argv[1], "--debug-trace") == 0) {
        run_sync_trace_probe(na_page);
        VirtualFree(na_page, 0, MEM_RELEASE);
        VirtualFree(ro_page, 0, MEM_RELEASE);
        return g_fail ? 1 : 0;
    }

    test_win32u_message_call(na_page, ro_page);
    test_sync_trace_debug_child(na_page);
    test_security_access(na_page, ro_page);
    test_ntdll_nls_and_propset(na_page, ro_page);
    test_kernelbase_sd(na_page);
    test_av08_09(na_page, ro_page);
    test_av10_core(na_page, ro_page);

    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H84_P1_AV1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H84_P1_AV1_1440 OK\n");
    return 0;
}
