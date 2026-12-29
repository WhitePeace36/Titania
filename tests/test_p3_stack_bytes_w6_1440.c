/* Dual-arch regression test for Win11 26100 i386 __stdcall stack-pop arities
 * across 19 exports: 6 ntdll (ntdll_csr, ntdll_ldr, instrcb) and 13 user32
 * (user32_dwm_band_ext, user32_rim_inject_ext, user32_shell_legacy_ext, user32_ui_ext). */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS_            ((NTSTATUS_)0x00000000L)
#define ST_ACCESS_VIOLATION_   ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_HANDLE_     ((NTSTATUS_)0xC0000008L)
#define ST_INVALID_PARAMETER_  ((NTSTATUS_)0xC000000DL)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} US_;

typedef struct {
    DWORD cbSize;
    DWORD dwSequenceNumber;
    UINT uFormat;
    DWORD dwOwnerPid;
    DWORD dwFlags;
    DWORD dwDataSize;
} CLIP_META_;

struct pop_row {
    const char *dll;
    const char *name;
    WORD ordinal;
    int bytes;
    int call_x64;
};

static const struct pop_row g_rows[] = {
    { "ntdll",  "ApiSetGetImplementationHost",  0, 12, 1 },
    { "ntdll",  "ApiSetQuerySchema",            0,  8, 1 },
    { "ntdll",  "LdrAddLoadAsDataTable",        0, 20, 1 },
    { "ntdll",  "LdrHotPatchNotify",            0,  4, 1 },
    { "ntdll",  "LdrInitShimEngineDynamic",     0,  8, 1 },
    { "ntdll",  "LdrInitializeThunk",           0,  8, 0 },
    { "user32", "ReportPointerDeviceInertia", 2695, 8, 1 },
    { "user32", "ConvertToInterceptWindow",     0,  4, 1 },
    { "user32", "CreateSystemThreads",          0,  4, 1 },
    { "user32", "DwmWindowNotificationsEnabled",0,  4, 1 },
    { "user32", "GetClipboardMetadata",         0,  8, 1 },
    { "user32", "RIMOnTimerNotification",       0,  4, 1 },
    { "user32", "RIMRegisterForInput",          0, 36, 1 },
    { "user32", "RIMRegisterForInputEx",        0, 40, 1 },
    { "user32", "RegisterForCustomDockTargets", 0,  4, 1 },
    { "user32", "SetCoveredWindowStates",       0, 12, 1 },
    { "user32", "SetUserObjectCapability",      0, 16, 1 },
    { "user32", "SetWindowMessageCapability",   0, 16, 1 },
    { "user32", "ShellRegisterHotKey",          0, 20, 1 },
};

#ifdef _WIN64
static int call_zeros(void *fn, ULONG_PTR *ret)
{
    typedef ULONG_PTR (WINAPI *f_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
                                    ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
                                    ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    *ret = ((f_t)fn)(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    return -1;
}
#else
static __attribute__((noinline)) int call_zeros(void *fn, ULONG_PTR *ret)
{
    int bytes;
    __asm__ volatile("movl %%esp, %%esi\n\t"
                     ".rept 20\n\tpushl $0\n\t.endr\n\t"
                     "movl %%esp, %%edi\n\t"
                     "call *%%ebx\n\t"
                     "subl %%esp, %%edi\n\t"
                     "negl %%edi\n\t"
                     "movl %%esi, %%esp"
                     : "=a"(*ret), "=D"(bytes) : "b"(fn) : "ecx", "edx", "esi", "memory", "cc");
    return bytes;
}

static __attribute__((noinline)) uint32_t read_esp(void)
{
    uint32_t sp;
    __asm__ volatile("movl %%esp, %0" : "=r"(sp));
    return sp;
}
#endif

static void test_stack_pops(void)
{
    for (size_t i = 0; i < sizeof(g_rows) / sizeof(g_rows[0]); i++) {
        HMODULE m = LoadLibraryA(g_rows[i].dll);
        CHECK(m != NULL, "LoadLibraryA(%s) failed", g_rows[i].dll);
        if (!m) continue;
        void *fn = (void *)GetProcAddress(m, g_rows[i].name);
        CHECK(fn != NULL, "%s!%s missing", g_rows[i].dll, g_rows[i].name);
        if (g_rows[i].ordinal) {
            void *by_ord = (void *)GetProcAddress(m, MAKEINTRESOURCEA(g_rows[i].ordinal));
            CHECK(by_ord == fn, "%s!#%u != %s", g_rows[i].dll, (unsigned)g_rows[i].ordinal, g_rows[i].name);
        }
        if (!fn) continue;
#ifdef _WIN64
        if (!g_rows[i].call_x64) continue;
#endif
        ULONG_PTR ret = 0;
        int bytes = call_zeros(fn, &ret);
        CHECK(bytes < 0 || bytes == g_rows[i].bytes,
              "%s!%s popped %d bytes, expected %d", g_rows[i].dll, g_rows[i].name, bytes, g_rows[i].bytes);
    }
}

static void test_ntdll_typed(void *noacc)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll");
    if (!nt) return;

    typedef NTSTATUS_ (WINAPI *pApiSetQuery_t)(const US_ *, US_ *);
    typedef NTSTATUS_ (WINAPI *pApiSetHost_t)(const US_ *, const US_ *, US_ *);
    typedef NTSTATUS_ (WINAPI *pLdrAdd_t)(void *, const WCHAR *, SIZE_T, HANDLE, ULONG);
    typedef NTSTATUS_ (WINAPI *pLdrRm_t)(void *, void **, SIZE_T *, ULONG);
    typedef NTSTATUS_ (WINAPI *pLdrGetFn_t)(void *, WCHAR **);
    typedef NTSTATUS_ (WINAPI *pLdrHp_t)(void *);
    typedef BOOLEAN   (WINAPI *pLdrShim_t)(void *, ULONG);

    pApiSetQuery_t pQuery = (pApiSetQuery_t)(void *)GetProcAddress(nt, "ApiSetQuerySchema");
    pApiSetHost_t  pHost  = (pApiSetHost_t)(void *)GetProcAddress(nt, "ApiSetGetImplementationHost");
    pLdrAdd_t      pAdd   = (pLdrAdd_t)(void *)GetProcAddress(nt, "LdrAddLoadAsDataTable");
    pLdrRm_t       pRm    = (pLdrRm_t)(void *)GetProcAddress(nt, "LdrRemoveLoadAsDataTable");
    pLdrGetFn_t    pGetFn = (pLdrGetFn_t)(void *)GetProcAddress(nt, "LdrGetFileNameFromLoadAsDataTable");
    pLdrHp_t       pHp    = (pLdrHp_t)(void *)GetProcAddress(nt, "LdrHotPatchNotify");
    pLdrShim_t     pShim  = (pLdrShim_t)(void *)GetProcAddress(nt, "LdrInitShimEngineDynamic");
    CHECK(pQuery && pHost && pAdd && pRm && pGetFn && pHp && pShim, "ntdll exports resolved");
    if (!pQuery || !pHost || !pAdd || !pRm || !pGetFn || !pHp || !pShim) return;

    WCHAR api_buf[] = L"api-ms-win-core-file-l1-1-0";
    US_ api_name = { (USHORT)(wcslen(api_buf) * 2), (USHORT)((wcslen(api_buf) + 1) * 2), api_buf };
    WCHAR out_buf[128] = { 0 };
    US_ out_us = { 0, sizeof(out_buf), out_buf };
    CHECK(pQuery(NULL, &out_us) == ST_INVALID_PARAMETER_, "ApiSetQuerySchema(NULL)");
    CHECK(pQuery(&api_name, &out_us) == ST_SUCCESS_ && out_us.Length > 0, "ApiSetQuerySchema ok len=%u", (unsigned)out_us.Length);
    CHECK(pQuery(&api_name, (US_ *)noacc) == ST_ACCESS_VIOLATION_, "ApiSetQuerySchema noacc");

    out_us.Length = 0;
    CHECK(pHost(&api_name, NULL, &out_us) == ST_SUCCESS_ && out_us.Length > 0, "ApiSetGetImplementationHost ok");
    CHECK(pHost(&api_name, NULL, (US_ *)noacc) == ST_ACCESS_VIOLATION_, "ApiSetGetImplementationHost noacc");

    void *fake_mod = (void *)(uintptr_t)0x23450000u;
    CHECK(pAdd(fake_mod, L"C:\\w6_ladt.dll", 0x2000u, NULL, 1u) == ST_SUCCESS_, "LdrAddLoadAsDataTable");
    WCHAR *fn_out = NULL;
    CHECK(pGetFn(fake_mod, &fn_out) == ST_SUCCESS_ && fn_out && wcscmp(fn_out, L"C:\\w6_ladt.dll") == 0,
          "LdrGetFileNameFromLoadAsDataTable");
    if (fn_out) HeapFree(GetProcessHeap(), 0, fn_out);
    CHECK(pRm(fake_mod, NULL, NULL, 0) == ST_SUCCESS_, "LdrRemoveLoadAsDataTable");

    CHECK(pHp(NULL) == ST_SUCCESS_, "LdrHotPatchNotify(NULL)");
    CHECK(pShim(NULL, 0) == FALSE, "LdrInitShimEngineDynamic(NULL, 0)");
    CHECK(pShim(nt, 0) == TRUE, "LdrInitShimEngineDynamic(ntdll, 0)");
}

static void test_user32_typed(void *noacc)
{
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "user32.dll");
    if (!u32) return;

    typedef BOOL (WINAPI *pDwmNotif_t)(HWND);
    typedef BOOL (WINAPI *pDock_t)(HWND);
    typedef BOOL (WINAPI *pCovered_t)(const HWND *, UINT, DWORD);
    typedef NTSTATUS_ (WINAPI *pRimReg_t)(DWORD, const US_ *, DWORD, DWORD, HANDLE, void *, void *, DWORD, HANDLE *);
    typedef NTSTATUS_ (WINAPI *pRimRegEx_t)(DWORD, const US_ *, DWORD, DWORD, HANDLE, void *, void *, DWORD, DWORD, HANDLE *);
    typedef NTSTATUS_ (WINAPI *pRimUnreg_t)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pRimTimer_t)(HANDLE);
    typedef BOOL (WINAPI *pRepInertia_t)(HANDLE, UINT32);
    typedef BOOL (WINAPI *pObjCap_t)(HANDLE, DWORD, BOOL, DWORD);
    typedef BOOL (WINAPI *pMsgCap_t)(HWND, UINT, DWORD, DWORD);
    typedef BOOL (WINAPI *pShellHk_t)(HWND, int, UINT, UINT, HWND);
    typedef BOOL (WINAPI *pClipMeta_t)(UINT, void *);
    typedef BOOL (WINAPI *pSysThr_t)(void *);
#ifdef _WIN64
    typedef BOOL (WINAPI *pCvt_t)(HWND, BOOL);
#else
    typedef BOOL (WINAPI *pCvt_t)(HWND);
#endif
    typedef BOOL (WINAPI *pIsInt_t)(HWND, BOOL *);

    pDwmNotif_t   pDwmNotif = (pDwmNotif_t)(void *)GetProcAddress(u32, "DwmWindowNotificationsEnabled");
    pDock_t       pDock     = (pDock_t)(void *)GetProcAddress(u32, "RegisterForCustomDockTargets");
    pCovered_t    pCovered  = (pCovered_t)(void *)GetProcAddress(u32, "SetCoveredWindowStates");
    pRimReg_t     pRimReg   = (pRimReg_t)(void *)GetProcAddress(u32, "RIMRegisterForInput");
    pRimRegEx_t   pRimRegEx = (pRimRegEx_t)(void *)GetProcAddress(u32, "RIMRegisterForInputEx");
    pRimUnreg_t   pRimUnreg = (pRimUnreg_t)(void *)GetProcAddress(u32, "RIMUnregisterForInput");
    pRimTimer_t   pRimTimer = (pRimTimer_t)(void *)GetProcAddress(u32, "RIMOnTimerNotification");
    pRepInertia_t pRepInert = (pRepInertia_t)(void *)GetProcAddress(u32, MAKEINTRESOURCEA(2695));
    pObjCap_t     pObjCap   = (pObjCap_t)(void *)GetProcAddress(u32, "SetUserObjectCapability");
    pMsgCap_t     pMsgCap   = (pMsgCap_t)(void *)GetProcAddress(u32, "SetWindowMessageCapability");
    pShellHk_t    pShellHk  = (pShellHk_t)(void *)GetProcAddress(u32, "ShellRegisterHotKey");
    pClipMeta_t   pClipMeta = (pClipMeta_t)(void *)GetProcAddress(u32, "GetClipboardMetadata");
    pSysThr_t     pSysThr   = (pSysThr_t)(void *)GetProcAddress(u32, "CreateSystemThreads");
    pCvt_t        pCvt      = (pCvt_t)(void *)GetProcAddress(u32, "ConvertToInterceptWindow");
    pIsInt_t      pIsInt    = (pIsInt_t)(void *)GetProcAddress(u32, "IsInterceptWindow");
    CHECK(pDwmNotif && pDock && pCovered && pRimReg && pRimRegEx && pRimUnreg && pRimTimer &&
          pRepInert && pObjCap && pMsgCap && pShellHk && pClipMeta && pSysThr && pCvt && pIsInt,
          "user32 exports resolved");
    if (!pDwmNotif || !pDock || !pCovered || !pRimReg || !pRimRegEx || !pRimUnreg || !pRimTimer ||
        !pRepInert || !pObjCap || !pMsgCap || !pShellHk || !pClipMeta || !pSysThr || !pCvt || !pIsInt)
        return;

    HWND w1 = CreateWindowExA(0, "STATIC", "w6_1", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    HWND w2 = CreateWindowExA(0, "STATIC", "w6_2", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(w1 && w2, "create windows");
    if (!w1 || !w2) {
        if (w1) DestroyWindow(w1);
        if (w2) DestroyWindow(w2);
        return;
    }

    /* user32_dwm_band_ext */
    CHECK(pDwmNotif(w1) == TRUE, "DwmWindowNotificationsEnabled(w1)");
    CHECK(pDock(w1) == TRUE && pDock(NULL) == FALSE, "RegisterForCustomDockTargets");
    HWND list[2] = { w1, w2 };
    CHECK(pCovered(list, 2, 0) == TRUE, "SetCoveredWindowStates(2)");
    CHECK(pCovered(NULL, 0, 0) == TRUE, "SetCoveredWindowStates(0)");
    CHECK(pCovered((const HWND *)noacc, 1, 0) == FALSE && GetLastError() == ERROR_NOACCESS,
          "SetCoveredWindowStates(noacc)");

    /* user32_rim_inject_ext */
    HANDLE hRim = NULL, hRimEx = NULL;
    CHECK(pRimReg(0x1u, NULL, 0, 0, NULL, NULL, NULL, 0, &hRim) == ST_SUCCESS_ && hRim != NULL,
          "RIMRegisterForInput");
    CHECK(pRimReg(0x1u, NULL, 0, 0, NULL, NULL, NULL, 0, (HANDLE *)noacc) == ST_ACCESS_VIOLATION_,
          "RIMRegisterForInput(noacc)");
    CHECK(pRimRegEx(0x1u, NULL, 0, 0, NULL, NULL, NULL, 0, 1u, &hRimEx) == ST_SUCCESS_ && hRimEx != NULL,
          "RIMRegisterForInputEx");
    CHECK(pRimTimer(hRim) == ST_SUCCESS_, "RIMOnTimerNotification(hRim)");
    CHECK(pRimTimer(NULL) == ST_INVALID_HANDLE_, "RIMOnTimerNotification(NULL)");
    CHECK(pRimUnreg(hRim) == ST_SUCCESS_ && pRimUnreg(hRimEx) == ST_SUCCESS_, "RIMUnregisterForInput");
    CHECK(pRepInert((HANDLE)(uintptr_t)1, 7u) == TRUE, "ReportPointerDeviceInertia(mouse)");
    CHECK(pRepInert(NULL, 7u) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
          "ReportPointerDeviceInertia(NULL)");

    /* user32_shell_legacy_ext */
    CHECK(pObjCap(w1, 1u, TRUE, 0) == TRUE && pObjCap(w1, 1u, FALSE, 0) == TRUE, "SetUserObjectCapability");
    CHECK(pObjCap((HANDLE)(INT_PTR)-2, 1u, TRUE, 0) == FALSE, "SetUserObjectCapability(-2)");
    CHECK(pMsgCap(w1, WM_USER + 1, 1u, 0) == TRUE && pMsgCap(NULL, WM_USER + 1, 1u, 0) == FALSE,
          "SetWindowMessageCapability");
    CHECK(pShellHk(w1, 88, MOD_CONTROL | MOD_ALT, 'J', w2) == TRUE, "ShellRegisterHotKey");
    CHECK(UnregisterHotKey(w1, 88) == TRUE, "UnregisterHotKey");
    CLIP_META_ cm;
    memset(&cm, 0, sizeof(cm));
    CHECK(pClipMeta(CF_UNICODETEXT, NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetClipboardMetadata(NULL)");
    CHECK(pClipMeta(CF_UNICODETEXT, noacc) == FALSE && GetLastError() == ERROR_NOACCESS,
          "GetClipboardMetadata(noacc)");
    CHECK(pClipMeta(CF_UNICODETEXT, &cm) == TRUE && cm.cbSize == sizeof(cm) && cm.uFormat == CF_UNICODETEXT,
          "GetClipboardMetadata(&cm)");
    CHECK(pSysThr(NULL) == TRUE, "CreateSystemThreads(NULL)");
    CHECK(pSysThr(noacc) == FALSE && GetLastError() == ERROR_NOACCESS, "CreateSystemThreads(noacc)");
    CHECK(pSysThr((void *)(uintptr_t)1) == FALSE && GetLastError() == ERROR_ACCESS_DENIED,
          "CreateSystemThreads(1)");

    /* user32_ui_ext */
    BOOL is_int = FALSE;
#ifdef _WIN64
    CHECK(pCvt(w1, TRUE) == TRUE && pIsInt(w1, &is_int) && is_int == TRUE, "ConvertToInterceptWindow(w1, TRUE)");
    CHECK(pCvt(w1, FALSE) == TRUE && pIsInt(w1, &is_int) && is_int == FALSE, "ConvertToInterceptWindow(w1, FALSE)");
    CHECK(pCvt(NULL, TRUE) == FALSE && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ConvertToInterceptWindow(NULL)");
#else
    CHECK(pCvt(w1) == TRUE && pIsInt(w1, &is_int) && is_int == TRUE, "ConvertToInterceptWindow(w1)");
    CHECK(pCvt(NULL) == FALSE && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ConvertToInterceptWindow(NULL)");
#endif

    DestroyWindow(w1);
    DestroyWindow(w2);
}

int main(void)
{
    void *noacc = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noacc) return 1;

    test_stack_pops();
#ifndef _WIN64
    uint32_t sp_before = read_esp();
#endif
    test_ntdll_typed(noacc);
    test_user32_typed(noacc);
#ifndef _WIN64
    uint32_t sp_after = read_esp();
    CHECK(sp_before == sp_after, "i386 ESP drift: before=0x%x after=0x%x", sp_before, sp_after);
#endif

    VirtualFree(noacc, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_P3_STACK_BYTES_W6_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P3_STACK_BYTES_W6_1440 OK\n");
    return 0;
}
