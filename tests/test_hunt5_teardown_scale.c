/*
 * test_hunt5_teardown_scale.c — Wave 1427 dual-arch regression tests:
 *  - setupapi StringTableAddStringEx / LookUpStringEx TOCTOU & PAGE_NOACCESS / PAGE_GUARD safety + DriverStore enum
 *  - DestroyWindow / DeleteDC churn with empty (fast-path) and populated hooks (pointer, rawinput, imm, ui_ext, dwm, uxtheme, dde, opengl)
 *  - user32_window tt_self_pid (GetWindowThreadProcessId, SetWinEventHook / IsWinEventHookInstalled)
 *  - dbghelp SymEnumSymbolsForAddr (binary search + max_sym_size), SymDeleteSymbol, SymGetLineFromName
 *  - ws2_32 WSApSetPostRoutine FIFO ordering
 *  - oleacc (shell_ext) LresultFromObject / ObjectFromLresult roundtrip
 *  - ntdll RtlInitializeRXact / RtlStartRXact / RtlApplyRXact / RtlAbortRXact cleanup & reuse
 *  - clipboard CF_HDROP + shell_fileop FOF_ALLOWUNDO URL %XX encoding
 *  - slot allocator free-list reuse (SortGetHandle, I_CryptInstallAsn1Module) & cfgmgr32 / http ASCII helpers
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <objbase.h>
#include <wininet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *av_jb[5];
static volatile LONG av_armed;
static LONG CALLBACK on_av(EXCEPTION_POINTERS *ep)
{
    if (!av_armed || ep->ExceptionRecord->ExceptionCode != 0xC0000005) return EXCEPTION_CONTINUE_SEARCH;
    av_armed = 0;
    __builtin_longjmp(av_jb, 1);
}
#define RAISES_AV(call) ({ volatile BOOL r_ = TRUE; void *v_ = AddVectoredExceptionHandler(1, on_av); av_armed = 1; \
    if (!__builtin_setjmp(av_jb)) { (void)(call); r_ = FALSE; } av_armed = 0; RemoveVectoredExceptionHandler(v_); r_; })

/* ---- 1. setupapi StringTable TOCTOU / guard-page + DriverStore enum ---- */
static BOOL WINAPI ds_enum_cb(const WCHAR *inf_path, void *ctx)
{
    int *cnt = (int *)ctx;
    if (inf_path && inf_path[0]) (*cnt)++;
    return (*cnt < 8) ? TRUE : FALSE;
}

static void test_setupapi_stringtable_and_driverstore(void)
{
    HMODULE hSetup = LoadLibraryA("setupapi.dll");
    CHECK(hSetup != NULL, "LoadLibrary setupapi.dll");
    if (!hSetup) return;

    typedef void *(WINAPI *st_init_ex_t)(DWORD, DWORD);
    typedef void (WINAPI *st_destroy_t)(void *);
    typedef DWORD (WINAPI *st_add_ex_t)(void *, const WCHAR *, DWORD, const void *, DWORD);
    typedef DWORD (WINAPI *st_lookup_ex_t)(void *, const WCHAR *, DWORD, void *, DWORD);
    typedef LONG (WINAPI *ds_enum_w_t)(BOOL (WINAPI *)(const WCHAR *, void *), void *);

    st_init_ex_t pInit = (st_init_ex_t)GetProcAddress(hSetup, "pSetupStringTableInitializeEx");
    st_destroy_t pDestroy = (st_destroy_t)GetProcAddress(hSetup, "pSetupStringTableDestroy");
    st_add_ex_t pAdd = (st_add_ex_t)GetProcAddress(hSetup, "pSetupStringTableAddStringEx");
    st_lookup_ex_t pLookup = (st_lookup_ex_t)GetProcAddress(hSetup, "pSetupStringTableLookUpStringEx");
    CHECK(pInit && pDestroy && pAdd && pLookup, "setupapi StringTable exports");
    if (pInit && pDestroy && pAdd && pLookup) {
        void *st = pInit(16, 0);
        CHECK(st != NULL, "pSetupStringTableInitializeEx");
        if (st) {
            DWORD extra_in = 0x12345678u;
            DWORD id1 = pAdd(st, L"AlphaKey", 0, &extra_in, sizeof(extra_in));
            CHECK(id1 != (DWORD)-1, "AddStringEx valid string");

            DWORD extra_out = 0;
            DWORD id2 = pLookup(st, L"alphakey", 0, &extra_out, sizeof(extra_out));
            CHECK(id2 == id1 && extra_out == 0x12345678u,
                  "LookUpStringEx case-insensitive match id=%lu extra=0x%lx",
                  (unsigned long)id2, (unsigned long)extra_out);

            /* Update extra data with ST_NEW_EXTRADATA (0x02) */
            DWORD extra_in2 = 0xCAFEBABEu;
            DWORD id3 = pAdd(st, L"ALPHAKEY", 0x02, &extra_in2, sizeof(extra_in2));
            CHECK(id3 == id1, "AddStringEx update existing");
            extra_out = 0;
            DWORD id4 = pLookup(st, L"AlphaKey", 0, &extra_out, sizeof(extra_out));
            CHECK(id4 == id1 && extra_out == 0xCAFEBABEu, "Updated extra data persisted");

            /* PAGE_NOACCESS string must fail cleanly without crashing or locking up */
            void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
            if (noacc) {
                DWORD bad_id = pAdd(st, (const WCHAR *)noacc, 0, NULL, 0);
                CHECK(bad_id == (DWORD)-1, "AddStringEx rejects PAGE_NOACCESS string");
                DWORD bad_lu = pLookup(st, (const WCHAR *)noacc, 0, NULL, 0);
                CHECK(bad_lu == (DWORD)-1, "LookUpStringEx rejects PAGE_NOACCESS string");
                DWORD bad_ex = pAdd(st, L"BetaKey", 0, noacc, 4);
                CHECK(bad_ex == (DWORD)-1, "AddStringEx rejects PAGE_NOACCESS extra");
                VirtualFree(noacc, 0, MEM_RELEASE);
            }

            /* Straddling into PAGE_NOACCESS / PAGE_GUARD at end of readable page */
            BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(two != NULL, "VirtualAlloc 2 pages");
            if (two) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(two + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp),
                      "VirtualProtect PAGE_GUARD");
                WCHAR *unterm = (WCHAR *)(two + 4096 - 4 * sizeof(WCHAR));
                unterm[0] = L'A'; unterm[1] = L'B'; unterm[2] = L'C'; unterm[3] = L'D';
                DWORD g_id = pAdd(st, unterm, 0, NULL, 0);
                CHECK(g_id == (DWORD)-1, "AddStringEx rejects PAGE_GUARD straddling string");
                /* Confirm table is still usable (lock not leaked!) */
                DWORD ok_id = pAdd(st, L"AfterGuard", 0, &extra_in, sizeof(extra_in));
                CHECK(ok_id != (DWORD)-1, "StringTable usable after PAGE_GUARD rejection");
                VirtualFree(two, 0, MEM_RELEASE);
            }
            pDestroy(st);
        }
    }

    ds_enum_w_t pDsEnum = (ds_enum_w_t)GetProcAddress(hSetup, "DriverStoreEnumDriverPackageW");
    if (pDsEnum) {
        int count = 0;
        LONG hr = pDsEnum(ds_enum_cb, &count);
        CHECK(hr == 0, "DriverStoreEnumDriverPackageW hr=0x%lx", (unsigned long)hr);
    }
    FreeLibrary(hSetup);
}

/* ---- 2. DestroyWindow / DeleteDC churn + hooks + tt_self_pid ---- */
static void CALLBACK dummy_winevent(HWINEVENTHOOK h, DWORD ev, HWND hw, LONG obj, LONG ch, DWORD tid, DWORD tm)
{
    (void)h; (void)ev; (void)hw; (void)obj; (void)ch; (void)tid; (void)tm;
}

static void test_teardown_fastpaths_and_hooks(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Hunt5TeardownCls";
    RegisterClassW(&wc);

    /* A. Empty-table DestroyWindow / DeleteDC churn (all teardown fast-paths active) */
    DWORD self_pid = GetCurrentProcessId();
    for (int i = 0; i < 64; i++) {
        HWND h = CreateWindowExW(0, wc.lpszClassName, L"Empty", WS_OVERLAPPEDWINDOW,
                                 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        CHECK(h != NULL, "CreateWindow empty #%d", i);
        if (h) {
            DWORD pid = 0;
            DWORD tid = GetWindowThreadProcessId(h, &pid);
            CHECK(tid == GetCurrentThreadId() && pid == self_pid,
                  "GetWindowThreadProcessId pid=%lu self=%lu", (unsigned long)pid, (unsigned long)self_pid);
            CHECK(DestroyWindow(h), "DestroyWindow empty #%d", i);
        }
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(dc != NULL, "CreateCompatibleDC #%d", i);
        if (dc) CHECK(DeleteDC(dc), "DeleteDC #%d", i);
    }

    /* WinEventHook with tt_self_pid */
    HWINEVENTHOOK wh = SetWinEventHook(EVENT_OBJECT_CREATE, EVENT_OBJECT_DESTROY, NULL,
                                       dummy_winevent, self_pid, GetCurrentThreadId(),
                                       WINEVENT_OUTOFCONTEXT);
    CHECK(wh != NULL, "SetWinEventHook self_pid");
    if (wh) {
        CHECK(IsWinEventHookInstalled(EVENT_OBJECT_CREATE), "IsWinEventHookInstalled TRUE");
        CHECK(UnhookWinEvent(wh), "UnhookWinEvent");
    }

    /* B. Populated-table hooks: verify cleanup fires on DestroyWindow and tables drop back to empty */
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"Hooked", WS_OVERLAPPEDWINDOW,
                             0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindow hooked");
    if (h) {
        /* RawInput targeted registration -> must be removed on DestroyWindow */
        RAWINPUTDEVICE rid;
        rid.usUsagePage = 1;
        rid.usUsage = 2;
        rid.dwFlags = RIDEV_INPUTSINK;
        rid.hwndTarget = h;
        CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)), "RegisterRawInputDevices targeted");
        UINT nreg = 8;
        RAWINPUTDEVICE regs[8];
        UINT got = GetRegisteredRawInputDevices(regs, &nreg, sizeof(RAWINPUTDEVICE));
        CHECK(got >= 1 && got != (UINT)-1, "GetRegisteredRawInputDevices before destroy got=%u", got);

        /* Pointer / Gesture hooks */
        HMODULE hU32 = GetModuleHandleA("user32.dll");
        typedef BOOL (WINAPI *reg_pdn_t)(HWND, BOOL);
        typedef BOOL (WINAPI *reg_shw_t)(HWND);
        typedef BOOL (WINAPI *winnls_en_t)(HWND, BOOL);
        typedef BOOL (WINAPI *set_mq_t)(int);
        typedef BOOL (WINAPI *sbr_create_t)(HWND, LPCWSTR);
        typedef BOOL (WINAPI *sbr_query_t)(HWND, LPWSTR, DWORD *);
        typedef BOOL (WINAPI *dde_qos_t)(HWND, const SECURITY_QUALITY_OF_SERVICE *, SECURITY_QUALITY_OF_SERVICE *);

        reg_pdn_t pRegPdn = (reg_pdn_t)GetProcAddress(hU32, "RegisterPointerDeviceNotifications");
        if (pRegPdn) CHECK(pRegPdn(h, FALSE), "RegisterPointerDeviceNotifications");

        reg_shw_t pRegShw = (reg_shw_t)GetProcAddress(hU32, "RegisterShellHookWindow");
        if (pRegShw) CHECK(pRegShw(h), "RegisterShellHookWindow");

        winnls_en_t pWinNls = (winnls_en_t)GetProcAddress(hU32, "WINNLSEnableIME");
        if (pWinNls) pWinNls(h, FALSE);

        set_mq_t pSetMq = (set_mq_t)GetProcAddress(hU32, "SetMessageQueue");
        if (pSetMq) CHECK(pSetMq(32), "SetMessageQueue");

        sbr_create_t pSbrC = (sbr_create_t)GetProcAddress(hU32, "ShutdownBlockReasonCreate");
        sbr_query_t pSbrQ = (sbr_query_t)GetProcAddress(hU32, "ShutdownBlockReasonQuery");
        if (pSbrC && pSbrQ) {
            CHECK(pSbrC(h, L"Saving work"), "ShutdownBlockReasonCreate");
            DWORD len = 0;
            CHECK(pSbrQ(h, NULL, &len) && len > 0, "ShutdownBlockReasonQuery before destroy");
        }

        dde_qos_t pDdeQos = (dde_qos_t)GetProcAddress(hU32, "DdeSetQualityOfService");
        if (pDdeQos) {
            SECURITY_QUALITY_OF_SERVICE qos = { sizeof(qos), SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, TRUE };
            SECURITY_QUALITY_OF_SERVICE prev = {};
            CHECK(pDdeQos(h, &qos, &prev), "DdeSetQualityOfService");
        }

        /* IMM32 hooks + LRU eviction (>128 HWNDs) */
        HMODULE hImm = LoadLibraryA("imm32.dll");
        if (hImm) {
            typedef BOOL (WINAPI *imm_console_t)(HWND, BOOL);
            imm_console_t pConIme = (imm_console_t)GetProcAddress(hImm, "ImmSetActiveContextConsoleIME");
            if (pConIme) {
                for (uintptr_t k = 1; k <= 140; k++)
                    CHECK(pConIme((HWND)(k * 16), TRUE), "ImmSetActiveContextConsoleIME #%u", (unsigned)k);
                CHECK(pConIme(h, TRUE), "ImmSetActiveContextConsoleIME real hwnd");
            }
            HIMC hc = ImmCreateContext();
            if (hc) {
                ImmAssociateContext(h, hc);
                ImmDestroyContext(hc);
            }
        }

        /* DWMAPI hooks + LRU eviction (>64 pointer IDs) */
        HMODULE hDwm = LoadLibraryA("dwmapi.dll");
        if (hDwm) {
            typedef HRESULT (WINAPI *dwm_mil_t)(HWND);
            typedef HRESULT (WINAPI *dwm_tether_t)(DWORD, BOOL, POINT);
            dwm_mil_t pMil = (dwm_mil_t)GetProcAddress(hDwm, "DwmAttachMilContent");
            if (pMil) CHECK(pMil(h) == S_OK, "DwmAttachMilContent");
            dwm_tether_t pTether = (dwm_tether_t)GetProcAddress(hDwm, "DwmTetherContact");
            if (pTether) {
                POINT pt = { 10, 20 };
                for (DWORD pid = 1; pid <= 80; pid++)
                    CHECK(pTether(pid, TRUE, pt) == S_OK, "DwmTetherContact #%lu", (unsigned long)pid);
                CHECK(pTether(80, FALSE, pt) == S_OK, "DwmTetherContact disable");
            }
        }

        /* UxTheme hooks */
        HMODULE hUx = LoadLibraryA("uxtheme.dll");
        if (hUx) {
            typedef BOOL (WINAPI *pan_begin_t)(HWND);
            typedef HRESULT (WINAPI *set_wta_t)(HWND, DWORD, void *, DWORD);
            pan_begin_t pPan = (pan_begin_t)GetProcAddress(hUx, "BeginPanningFeedback");
            if (pPan) CHECK(pPan(h), "BeginPanningFeedback");
            set_wta_t pWta = (set_wta_t)GetProcAddress(hUx, "SetWindowThemeAttribute");
            if (pWta) {
                DWORD opts[2] = { 1, 1 };
                CHECK(pWta(h, 1 /* WTA_NONCLIENT */, opts, sizeof(opts)) == S_OK, "SetWindowThemeAttribute");
            }
        }

        /* DestroyWindow must clean up all registered hooks! */
        CHECK(DestroyWindow(h), "DestroyWindow hooked");

        /* Verify RawInput targeted entry was cleaned up by rawinput_window_destroyed */
        nreg = 8;
        got = GetRegisteredRawInputDevices(regs, &nreg, sizeof(RAWINPUTDEVICE));
        int still_has_h = 0;
        if (got != (UINT)-1) {
            for (UINT i = 0; i < got; i++) if (regs[i].hwndTarget == h) still_has_h = 1;
        }
        CHECK(!still_has_h, "RawInput target hwnd erased on DestroyWindow");

        /* Create and destroy another window to ensure fast-path works after tables drain back to empty */
        HWND h2 = CreateWindowExW(0, wc.lpszClassName, L"After", WS_OVERLAPPEDWINDOW,
                                  0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        CHECK(h2 != NULL && DestroyWindow(h2), "Create/DestroyWindow after hook drain");
    }

    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ---- 3. dbghelp SymEnumSymbolsForAddr, SymGetLineFromName, SymDeleteSymbol ---- */
typedef struct {
    ULONG SizeOfStruct;
    ULONG TypeIndex;
    ULONG64 Reserved[2];
    ULONG Index;
    ULONG Size;
    ULONG64 ModBase;
    ULONG Flags;
    ULONG64 Value;
    ULONG64 Address;
    ULONG Register;
    ULONG Scope;
    ULONG Tag;
    ULONG NameLen;
    ULONG MaxNameLen;
    CHAR Name[1];
} SYM_INFO_T;

typedef struct {
    DWORD SizeOfStruct;
    void *Key;
    DWORD LineNumber;
    CHAR *FileName;
    DWORD64 Address;
} LINE64_T;

typedef struct {
    int count;
    char names[8][64];
} EnumSymCtx;

static BOOL CALLBACK enum_sym_cb(SYM_INFO_T *si, ULONG sym_size, void *ctx)
{
    (void)sym_size;
    EnumSymCtx *c = (EnumSymCtx *)ctx;
    if (c->count < 8 && si && si->Name) {
        snprintf(c->names[c->count], sizeof(c->names[0]), "%s", si->Name);
    }
    c->count++;
    return TRUE;
}

static void test_dbghelp_symbols(void)
{
    HMODULE hDbg = LoadLibraryA("dbghelp.dll");
    CHECK(hDbg != NULL, "LoadLibrary dbghelp.dll");
    if (!hDbg) return;

    typedef BOOL (WINAPI *init_t)(HANDLE, PCSTR, BOOL);
    typedef BOOL (WINAPI *clean_t)(HANDLE);
    typedef DWORD64 (WINAPI *load_t)(HANDLE, HANDLE, PCSTR, PCSTR, DWORD64, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *add_t)(HANDLE, ULONG64, PCSTR, DWORD64, DWORD, DWORD);
    typedef BOOL (WINAPI *del_t)(HANDLE, ULONG64, PCSTR, DWORD64, DWORD);
    typedef BOOL (WINAPI *enum_addr_t)(HANDLE, DWORD64, BOOL (CALLBACK *)(SYM_INFO_T *, ULONG, void *), void *);
    typedef BOOL (WINAPI *line_name_t)(HANDLE, PCSTR, PCSTR, DWORD, LONG *, LINE64_T *);

    init_t pInit = (init_t)GetProcAddress(hDbg, "SymInitialize");
    clean_t pClean = (clean_t)GetProcAddress(hDbg, "SymCleanup");
    load_t pLoad = (load_t)GetProcAddress(hDbg, "SymLoadModuleEx");
    add_t pAdd = (add_t)GetProcAddress(hDbg, "SymAddSymbol");
    del_t pDel = (del_t)GetProcAddress(hDbg, "SymDeleteSymbol");
    enum_addr_t pEnumAddr = (enum_addr_t)GetProcAddress(hDbg, "SymEnumSymbolsForAddr");
    line_name_t pLineName = (line_name_t)GetProcAddress(hDbg, "SymGetLineFromName64");
    CHECK(pInit && pClean && pLoad && pAdd && pDel && pEnumAddr && pLineName, "dbghelp exports");
    if (!(pInit && pClean && pLoad && pAdd && pDel && pEnumAddr && pLineName)) {
        FreeLibrary(hDbg);
        return;
    }

    HANDLE proc = (HANDLE)(uintptr_t)0x1427;
    CHECK(pInit(proc, NULL, FALSE), "SymInitialize virtual");
    DWORD64 base = pLoad(proc, NULL, "hunt5_virt.dll", "hunt5_virt", 0x50000000ULL, 0x100000, NULL, 1 /* SLMFLAG_VIRTUAL */);
    CHECK(base == 0x50000000ULL, "SymLoadModuleEx virtual base=0x%llx", (unsigned long long)base);

    /* Add symbols: big outer range [0x50001000..0x50003000), nested inner [0x50002000..0x50002100),
     * zero-size label at 0x50002050, and unrelated symbols before/after */
    CHECK(pAdd(proc, base, "early_fn", 0x50000100ULL, 0x20, 0), "SymAddSymbol early_fn");
    CHECK(pAdd(proc, base, "outer_fn", 0x50001000ULL, 0x2000, 0), "SymAddSymbol outer_fn");
    CHECK(pAdd(proc, base, "inner_fn", 0x50002000ULL, 0x100, 0), "SymAddSymbol inner_fn");
    CHECK(pAdd(proc, base, "exact_lbl", 0x50002050ULL, 0, 0), "SymAddSymbol exact_lbl");
    CHECK(pAdd(proc, base, "late_fn", 0x50009000ULL, 0x100, 0), "SymAddSymbol late_fn");

    /* SymEnumSymbolsForAddr at 0x50002050 must find outer_fn, inner_fn, and exact_lbl (and NOT early_fn or late_fn) */
    EnumSymCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    CHECK(pEnumAddr(proc, 0x50002050ULL, enum_sym_cb, &ctx), "SymEnumSymbolsForAddr 0x50002050");
    CHECK(ctx.count == 3, "SymEnumSymbolsForAddr count=%d (expected 3)", ctx.count);
    int saw_outer = 0, saw_inner = 0, saw_exact = 0;
    for (int i = 0; i < ctx.count && i < 8; i++) {
        if (strcmp(ctx.names[i], "outer_fn") == 0) saw_outer = 1;
        if (strcmp(ctx.names[i], "inner_fn") == 0) saw_inner = 1;
        if (strcmp(ctx.names[i], "exact_lbl") == 0) saw_exact = 1;
    }
    CHECK(saw_outer && saw_inner && saw_exact, "SymEnumSymbolsForAddr matched outer=%d inner=%d exact=%d",
          saw_outer, saw_inner, saw_exact);

    /* SymDeleteSymbol by address+name, then by name only, then verify enumeration updates (and max_sym_size recomputes!) */
    CHECK(pDel(proc, base, "inner_fn", 0x50002000ULL, 0), "SymDeleteSymbol inner_fn by addr+name");
    CHECK(!pDel(proc, base, "inner_fn", 0x50002000ULL, 0), "SymDeleteSymbol already deleted returns FALSE");
    CHECK(pDel(proc, base, "OUTER_FN", 0, 0), "SymDeleteSymbol outer_fn case-insensitive by name");

    memset(&ctx, 0, sizeof(ctx));
    CHECK(pEnumAddr(proc, 0x50002050ULL, enum_sym_cb, &ctx), "SymEnumSymbolsForAddr after deletes");
    CHECK(ctx.count == 1 && strcmp(ctx.names[0], "exact_lbl") == 0,
          "After deleting outer+inner, only exact_lbl remains (count=%d name=%s)", ctx.count, ctx.names[0]);

    /* Delete remaining by addr only */
    CHECK(pDel(proc, base, NULL, 0x50002050ULL, 0), "SymDeleteSymbol by addr only");

    /* SymGetLineFromName64 on module without lines -> ERROR_NOT_FOUND, missing mod -> ERROR_MOD_NOT_FOUND */
    LINE64_T ln;
    memset(&ln, 0, sizeof(ln));
    ln.SizeOfStruct = sizeof(ln);
    LONG disp = 0;
    SetLastError(0);
    CHECK(!pLineName(proc, "hunt5_virt", "foo.c", 10, &disp, &ln) && GetLastError() == ERROR_NOT_FOUND,
          "SymGetLineFromName64 empty lines -> ERROR_NOT_FOUND (%lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pLineName(proc, "no_such_mod", "foo.c", 10, &disp, &ln) && GetLastError() == ERROR_MOD_NOT_FOUND,
          "SymGetLineFromName64 missing mod -> ERROR_MOD_NOT_FOUND (%lu)", (unsigned long)GetLastError());

    CHECK(pClean(proc), "SymCleanup");
    FreeLibrary(hDbg);
}

/* ---- 4. ws2_32 WSApSetPostRoutine FIFO ordering ---- */
static CRITICAL_SECTION g_ws_cs;
static HANDLE g_ws_ev = NULL;
static LPARAM g_ws_seen[64];
static int g_ws_count = 0;

static BOOL WINAPI ws_post_hook(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp;
    if (msg == WM_APP + 77) {
        EnterCriticalSection(&g_ws_cs);
        if (g_ws_count < 64) g_ws_seen[g_ws_count++] = lp;
        if (g_ws_count >= 1) SetEvent(g_ws_ev);
        LeaveCriticalSection(&g_ws_cs);
    }
    return TRUE;
}

static void test_ws2_post_fifo(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    HMODULE hWs = GetModuleHandleA("ws2_32.dll");
    typedef int (WINAPI *set_post_t)(void *);
    set_post_t pSetPost = hWs ? (set_post_t)GetProcAddress(hWs, "WSApSetPostRoutine") : NULL;
    if (pSetPost) {
        InitializeCriticalSection(&g_ws_cs);
        g_ws_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_ws_count = 0;
        CHECK(pSetPost((void *)ws_post_hook) == 0, "WSApSetPostRoutine install");

        /* Loopback socket pair triggers FD_ACCEPT / FD_CONNECT / FD_READ via post_queue deque */
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        int slen = sizeof(sa);
        if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
            listen(ls, 4) == 0 && getsockname(ls, (struct sockaddr *)&sa, &slen) == 0) {
            HWND hw = CreateWindowExW(0, L"STATIC", L"ws", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
            CHECK(hw != NULL, "CreateWindow ws");
            if (hw) {
                CHECK(WSAAsyncSelect(ls, hw, WM_APP + 77, FD_ACCEPT) == 0, "WSAAsyncSelect FD_ACCEPT");
                SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (cs != INVALID_SOCKET) {
                    connect(cs, (struct sockaddr *)&sa, sizeof(sa));
                    DWORD wr = WaitForSingleObject(g_ws_ev, 3000);
                    CHECK(wr == WAIT_OBJECT_0 && g_ws_count >= 1,
                          "WSApSetPostRoutine delivered FD_ACCEPT wr=%lu cnt=%d", (unsigned long)wr, g_ws_count);
                    if (g_ws_count >= 1)
                        CHECK(WSAGETSELECTEVENT(g_ws_seen[0]) == FD_ACCEPT,
                              "First FIFO event is FD_ACCEPT (got %d)", WSAGETSELECTEVENT(g_ws_seen[0]));
                    closesocket(cs);
                }
                DestroyWindow(hw);
            }
        }
        if (ls != INVALID_SOCKET) closesocket(ls);
        CHECK(pSetPost(NULL) == 0, "WSApSetPostRoutine restore NULL");
        CloseHandle(g_ws_ev);
        DeleteCriticalSection(&g_ws_cs);
    }
    WSACleanup();
}

/* ---- 5. oleacc (shell_ext) LresultFromObject / ObjectFromLresult roundtrip ---- */
static void test_oleacc_lresult_roundtrip(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    HMODULE hAcc = LoadLibraryA("oleacc.dll");
    CHECK(hAcc != NULL, "LoadLibrary oleacc.dll");
    if (hAcc) {
        typedef LRESULT (WINAPI *lfo_t)(REFIID, WPARAM, LPUNKNOWN);
        typedef HRESULT (WINAPI *ofl_t)(LRESULT, REFIID, WPARAM, void **);
        lfo_t pLfo = (lfo_t)GetProcAddress(hAcc, "LresultFromObject");
        ofl_t pOfl = (ofl_t)GetProcAddress(hAcc, "ObjectFromLresult");
        CHECK(pLfo && pOfl, "oleacc LresultFromObject / ObjectFromLresult");
        if (pLfo && pOfl) {
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                /* Churn 32 LresultFromObject / ObjectFromLresult cycles verifying exact cleanup */
                for (int i = 0; i < 32; i++) {
                    LRESULT lr = pLfo(&IID_IUnknown, 0, (IUnknown *)stm);
                    CHECK(lr > 0, "LresultFromObject #%d lr=%ld", i, (long)lr);
                    if (lr > 0) {
                        IUnknown *out = NULL;
                        HRESULT r1 = pOfl(lr, &IID_IUnknown, 0, (void **)&out);
                        CHECK(SUCCEEDED(r1) && out != NULL, "ObjectFromLresult #%d hr=0x%lx", i, (unsigned long)r1);
                        if (out) out->lpVtbl->Release(out);
                        if (i == 0 || i == 31) {
                            IUnknown *out2 = NULL;
                            HRESULT r2 = pOfl(lr, &IID_IUnknown, 0, (void **)&out2);
                            CHECK(FAILED(r2) && out2 == NULL, "ObjectFromLresult consumed token rejected #%d", i);
                        }
                    }
                }
                stm->lpVtbl->Release(stm);
            }
        }
        FreeLibrary(hAcc);
    }
    if (SUCCEEDED(hr)) CoUninitialize();
}

/* ---- 6. ntdll RXact init/start/apply/abort cleanup & multi-tx reuse ---- */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } USTR_T;
typedef struct { ULONG OperationCount; ULONG LogSize; ULONG LogSizeInUse; } RXACT_LOG_T;
typedef struct {
    HANDLE RootRegistryKey;
    HANDLE RXactKey;
    BOOLEAN HandlesValid;
    RXACT_LOG_T *RXactLog;
    ULONG KeyCount;
    HANDLE *KeyHandles;
} RXACT_CTX_T;

static void test_ntdll_rxact_cleanup(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *init_rx_t)(HANDLE, BOOLEAN, RXACT_CTX_T **);
    typedef LONG (WINAPI *op_rx_t)(RXACT_CTX_T *);
    typedef LONG (WINAPI *add_act_t)(RXACT_CTX_T *, ULONG, USTR_T *, ULONG, void *, ULONG);

    init_rx_t pInit = (init_rx_t)GetProcAddress(nt, "RtlInitializeRXact");
    op_rx_t pStart = (op_rx_t)GetProcAddress(nt, "RtlStartRXact");
    add_act_t pAdd = (add_act_t)GetProcAddress(nt, "RtlAddActionToRXact");
    op_rx_t pApply = (op_rx_t)GetProcAddress(nt, "RtlApplyRXact");
    op_rx_t pAbort = (op_rx_t)GetProcAddress(nt, "RtlAbortRXact");
    CHECK(pInit && pStart && pAdd && pApply && pAbort, "ntdll RXact exports");
    if (!(pInit && pStart && pAdd && pApply && pAbort)) return;

    WCHAR root_path[128];
    swprintf(root_path, 128, L"Software\\TitaniaTest_Hunt5_1427_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hroot = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hroot, NULL);
    CHECK(rc == ERROR_SUCCESS && hroot != NULL, "RegCreateKeyExW root");
    if (!hroot) return;

    RXACT_CTX_T *ctx = NULL;
    LONG st = pInit(hroot, FALSE, &ctx);
    CHECK((st == 0 || st == 0x40000004 /* STATUS_RXACT_STATE_CREATED */) && ctx != NULL,
          "RtlInitializeRXact st=0x%lx", (unsigned long)st);
    if (ctx) {
        /* Before start, recorded on Win11 26100: Apply reads the log, a NULL pointer; Abort returns STATUS_RXACT_INVALID_STATE */
        CHECK(RAISES_AV(pApply(ctx)), "Apply before start -> access violation");
        CHECK(pAbort(ctx) == (LONG)0xC000011Cu, "Abort before start -> INVALID_STATE");

        /* Cycle 32 times alternating Abort and Apply to verify g_rxacts erases on both */
        WCHAR sub_w[] = L"SubKey";
        USTR_T sub = { (USHORT)(6 * 2), (USHORT)(7 * 2), sub_w };
        for (int i = 0; i < 32; i++) {
            CHECK(pStart(ctx) == 0 && ctx->RXactLog != NULL, "RtlStartRXact #%d", i);
            DWORD val = (DWORD)(0x14270000u + (DWORD)i);
            CHECK(pAdd(ctx, 2 /* SetValue */, &sub, REG_DWORD, &val, sizeof(val)) == 0, "AddAction #%d", i);
            if ((i & 1) == 0) {
                CHECK(pAbort(ctx) == 0 && ctx->RXactLog == NULL, "RtlAbortRXact #%d", i);
                CHECK(pAbort(ctx) == (LONG)0xC000011Cu, "Double abort rejected #%d", i);
            } else {
                CHECK(pApply(ctx) == 0 && ctx->RXactLog == NULL, "RtlApplyRXact #%d", i);
                CHECK(RAISES_AV(pApply(ctx)), "Double apply -> access violation #%d", i);
            }
        }
        /* Verify last committed value (i=31) is in registry */
        HKEY hsub = NULL;
        DWORD got = 0, sz = sizeof(got), ty = 0;
        CHECK(RegOpenKeyExW(hroot, L"SubKey", 0, KEY_READ, &hsub) == ERROR_SUCCESS && hsub != NULL,
              "Committed SubKey exists");
        if (hsub) {
            CHECK(RegQueryValueExW(hsub, L"", NULL, &ty, (BYTE *)&got, &sz) == ERROR_SUCCESS &&
                  got == 0x1427001Fu, "Committed value=0x%lx", (unsigned long)got);
            RegCloseKey(hsub);
        }
        if (ctx->RXactKey) CloseHandle(ctx->RXactKey);
        HeapFree(GetProcessHeap(), 0, ctx);
    }
    RegDeleteKeyW(hroot, L"SubKey");
    RegDeleteKeyW(hroot, L"RXACT");
    RegCloseKey(hroot);
    RegDeleteKeyW(HKEY_CURRENT_USER, root_path);
}

/* ---- 7. Clipboard CF_HDROP + shell_fileop URL %XX encoding ---- */
static void test_clipboard_and_shell_fileop_pct(void)
{
    WCHAR tmp_dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW");
    if (!n) return;

    WCHAR fpath[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%shunt5 1427%%20[test]_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW special-char file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "wave1427", 8, &wr, NULL);
        CloseHandle(hf);

        /* Put CF_HDROP onto clipboard (exercises urilist_from_hdrop URL %XX path) */
        if (OpenClipboard(NULL)) {
            EmptyClipboard();
            size_t flen = wcslen(fpath);
            size_t bytes = sizeof(DROPFILES) + (flen + 2) * sizeof(WCHAR);
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes);
            if (hg) {
                BYTE *p = (BYTE *)GlobalLock(hg);
                if (p) {
                    DROPFILES *df = (DROPFILES *)p;
                    df->pFiles = sizeof(DROPFILES);
                    df->fWide = TRUE;
                    memcpy(p + sizeof(DROPFILES), fpath, (flen + 1) * sizeof(WCHAR));
                    GlobalUnlock(hg);
                }
                CHECK(SetClipboardData(CF_HDROP, hg) != NULL, "SetClipboardData CF_HDROP");
            }
            CloseClipboard();
        }

        /* SHFileOperationW FO_DELETE + FOF_ALLOWUNDO exercises trashinfo URL %XX encoding */
        WCHAR dbl[MAX_PATH + 2];
        memset(dbl, 0, sizeof(dbl));
        wcscpy(dbl, fpath);
        SHFILEOPSTRUCTW op;
        memset(&op, 0, sizeof(op));
        op.wFunc = FO_DELETE;
        op.pFrom = dbl;
        op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
        int rc = SHFileOperationW(&op);
        CHECK(rc == 0 && !op.fAnyOperationsAborted, "SHFileOperationW FO_DELETE|FOF_ALLOWUNDO rc=%d", rc);
        CHECK(GetFileAttributesW(fpath) == INVALID_FILE_ATTRIBUTES, "Trashed file removed from original path");
    }
}

/* ---- 8. Slot allocators, cfgmgr32, and http ASCII helpers ---- */
static void test_slots_cfgmgr32_http(void)
{
    /* crypt32_ext ASN.1 module slot allocator free-list reuse */
    HMODULE hCrypt = LoadLibraryA("crypt32.dll");
    if (hCrypt) {
        typedef DWORD (WINAPI *inst_t)(void *, DWORD, void *);
        typedef BOOL (WINAPI *uninst_t)(DWORD);
        inst_t pInst = (inst_t)GetProcAddress(hCrypt, "I_CryptInstallAsn1Module");
        uninst_t pUninst = (uninst_t)GetProcAddress(hCrypt, "I_CryptUninstallAsn1Module");
        if (pInst && pUninst) {
            DWORD hs[32];
            for (int i = 0; i < 32; i++) {
                hs[i] = pInst((void *)(uintptr_t)(0x1000 + i * 16), 0, NULL);
                CHECK(hs[i] != 0, "I_CryptInstallAsn1Module #%d", i);
            }
            for (int i = 0; i < 32; i += 2)
                CHECK(pUninst(hs[i]), "I_CryptUninstallAsn1Module #%d", i);
            /* Reinstall 16 modules: free-list must reuse the 16 freed slots rather than growing past 32 */
            DWORD max_h = 0;
            for (int i = 0; i < 16; i++) {
                hs[i * 2] = pInst((void *)(uintptr_t)(0x2000 + i * 16), 0, NULL);
                if (hs[i * 2] > max_h) max_h = hs[i * 2];
            }
            CHECK(max_h <= 32, "ASN.1 slot allocator reused freed slots (max_h=%lu)", (unsigned long)max_h);
            for (int i = 0; i < 32; i++) pUninst(hs[i]);
        }
        FreeLibrary(hCrypt);
    }

    /* kernel32_nls_cal_ext SortGetHandle / SortCloseHandle free-list reuse */
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    typedef HANDLE (WINAPI *sgh_t)(LPCWSTR, DWORD, void *);
    typedef BOOL (WINAPI *sch_t)(HANDLE);
    sgh_t pSgh = (sgh_t)GetProcAddress(hK32, "SortGetHandle");
    sch_t pSch = (sch_t)GetProcAddress(hK32, "SortCloseHandle");
    if (pSgh && pSch) {
        HANDLE sh[24];
        for (int i = 0; i < 24; i++) {
            sh[i] = pSgh(L"en-US", 0, NULL);
            CHECK(sh[i] != NULL, "SortGetHandle #%d", i);
        }
        for (int i = 0; i < 24; i += 2) CHECK(pSch(sh[i]), "SortCloseHandle #%d", i);
        for (int i = 0; i < 24; i += 2) {
            sh[i] = pSgh(L"en-US", 0, NULL);
            CHECK(sh[i] != NULL, "SortGetHandle reuse #%d", i);
        }
        for (int i = 0; i < 24; i++) CHECK(pSch(sh[i]), "SortCloseHandle final #%d", i);
    }

    /* cfgmgr32_ext hardware profile flags (0 erases, ASCII upper-casing matches) */
    HMODULE hCfg = LoadLibraryA("cfgmgr32.dll");
    if (hCfg) {
        typedef DWORD (WINAPI *set_hpf_t)(const WCHAR *, ULONG, ULONG, ULONG);
        typedef DWORD (WINAPI *get_hpf_t)(const WCHAR *, ULONG, ULONG *, ULONG);
        set_hpf_t pSet = (set_hpf_t)GetProcAddress(hCfg, "CM_Set_HW_Prof_FlagsW");
        get_hpf_t pGet = (get_hpf_t)GetProcAddress(hCfg, "CM_Get_HW_Prof_FlagsW");
        if (pSet && pGet) {
            ULONG v = 0;
            CHECK(pSet(L"root\\hunt5_dev\\0001", 1, 1 /* CSCONFIGFLAG_DISABLED */, 0) == 0, "CM_Set_HW_Prof_FlagsW non-zero");
            CHECK(pGet(L"ROOT\\HUNT5_DEV\\0001", 1, &v, 0) == 0 && v == 1, "CM_Get_HW_Prof_FlagsW case-insensitive=%lu", (unsigned long)v);
            CHECK(pSet(L"root\\hunt5_dev\\0001", 1, 0, 0) == 0, "CM_Set_HW_Prof_FlagsW clear to 0");
            v = 99;
            CHECK(pGet(L"ROOT\\HUNT5_DEV\\0001", 1, &v, 0) == 0 && v == 0, "CM_Get_HW_Prof_FlagsW cleared=%lu", (unsigned long)v);

            /* Uncapped retention: writing >4096 HW_Prof_Flags entries must NOT evict earlier
             * entries (keyA, keyB, and newly written entries all remain intact with exact values) */
            CHECK(pSet(L"root\\hunt5_aba\\keyA", 1, 1, 0) == 0, "HW_Prof set A #1");
            CHECK(pSet(L"root\\hunt5_aba\\keyB", 1, 1, 0) == 0, "HW_Prof set B");
            CHECK(pSet(L"root\\hunt5_aba\\keyA", 1, 0, 0) == 0, "HW_Prof clear A");
            CHECK(pSet(L"root\\hunt5_aba\\keyA", 1, 2, 0) == 0, "HW_Prof re-set A");
            WCHAR kbuf[64];
            int fill_set_ok = 1;
            for (int i = 0; i < 4096; i++) {
                swprintf(kbuf, 64, L"root\\hunt5_fill\\%04d", i);
                if (pSet(kbuf, 1, (ULONG)(1 + (i & 1)), 0) != 0) fill_set_ok = 0;
            }
            CHECK(fill_set_ok, "HW_Prof >4096 filler inserts all succeeded");
            v = 0;
            CHECK(pGet(L"ROOT\\HUNT5_ABA\\KEYA", 1, &v, 0) == 0 && v == 2,
                  "HW_Prof keyA retained after >4096 inserts (v=%lu)", (unsigned long)v);
            v = 0;
            CHECK(pGet(L"ROOT\\HUNT5_ABA\\KEYB", 1, &v, 0) == 0 && v == 1,
                  "HW_Prof keyB retained after >4096 inserts (v=%lu)", (unsigned long)v);
            int fill_get_ok = 1;
            for (int i = 0; i < 4096; i++) {
                swprintf(kbuf, 64, L"ROOT\\HUNT5_FILL\\%04d", i);
                v = 0;
                if (pGet(kbuf, 1, &v, 0) != 0 || v != (ULONG)(1 + (i & 1))) fill_get_ok = 0;
            }
            CHECK(fill_get_ok, "HW_Prof all 4096 newly written entries retained with exact values");
        }
        FreeLibrary(hCfg);
    }

    /* http.cpp ASCII ctype date & URL crack */
    SYSTEMTIME st;
    memset(&st, 0, sizeof(st));
    CHECK(InternetTimeToSystemTimeA("Sun, 06 Nov 1994 08:49:37 GMT", &st, 0) &&
          st.wYear == 1994 && st.wMonth == 11 && st.wDay == 6 && st.wHour == 8,
          "InternetTimeToSystemTimeA RFC1123");
    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    WCHAR host[64] = { 0 }, path[64] = { 0 };
    uc.lpszHostName = host; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
    CHECK(InternetCrackUrlW(L"https://example.com:8443/v1/test", 0, 0, &uc) &&
          wcscmp(host, L"example.com") == 0 && uc.nPort == 8443 && wcscmp(path, L"/v1/test") == 0,
          "InternetCrackUrlW ASCII scheme");
}

int main(void)
{
    test_setupapi_stringtable_and_driverstore();
    test_teardown_fastpaths_and_hooks();
    test_dbghelp_symbols();
    test_ws2_post_fifo();
    test_oleacc_lresult_roundtrip();
    test_ntdll_rxact_cleanup();
    test_clipboard_and_shell_fileop_pct();
    test_slots_cfgmgr32_http();

    if (g_fail) {
        fprintf(stderr, "TEST_HUNT5_TEARDOWN_SCALE FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_HUNT5_TEARDOWN_SCALE OK\n");
    return 0;
}
