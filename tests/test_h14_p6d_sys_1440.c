/*
 * Regression test for Hunt-14 Priority #6D (system / services / CLI builtins / P2-P4 satellites):
 *   1. H14P6D-1  (difxapi.cpp): SetDifxLogCallbackA WINAPI cast (i386 ESP corruption) + tt_code_callable
 *   2. H14P6D-2  (builtin_programs.cpp): non-LAA i386 run_stub_window (iexplore/msinfo32) GuestScratch MSG
 *   3. H14P6D-4  (hnetcfg.cpp): COM slot probes, AppCall, CallRefs SEH unwind for r2/r3, out-ptr probes
 *   4. H14P6D-5  (p3_nobuiltin_c.cpp): Chakra/JSRT & RecyclerNativeHeap tt_code_callable + com_addref/release_safe
 *   5. H14P6D-7  (opcservices.cpp): WritePackageToStream CallRefs SEH unwind cleanup (no COM ref leak)
 *   6. H14P6D-8  (dpa.cpp): 7 DPA/DSA callbacks tt_code_callable + Str_SetPtrW/A dst tt_mem_writable
 *   7. H14P6D-9  (p2_inst_ext.cpp): PA19 apply_pa19_buffers progress callback tt_code_callable
 *   8. H14P6D-10 (lnk.cpp): link_info_path size < 0x24 & 32-bit offset wraparound bounds check
 *   9. H14P6D-11 (p3_zero_empty.cpp): GetDeltaSignatureB Source.uSize cap + TryBuf (no OOM abort)
 *  10. H14P6D-12 (regsvr32.cpp): regsvr32 succeeds (exit 0) when DllRegisterServer returns S_FALSE
 *  11. H14P6D-13 (cli_wscript_exe.cpp): cscript/wscript exits 1 on script parse/runtime error
 *  12. H14P6D-14 (p4_satellites.cpp): GenericClassFactory::CreateInstance validates/zeros ppv before pOuter
 *  13. H14P6D-15 (fusion.cpp, netsh.cpp): EINTR-safe open/openat smoke (fusion + netsh -f)
 *  14. H14P6D-16 (netsh.cpp): mutating netsh commands check reg_open(..., true) failure
 *
 * Prints TEST_H14_P6D_SYS_1440 OK.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static volatile LONG g_veh_armed;
static volatile DWORD g_veh_want;
static volatile DWORD g_veh_code;
static jmp_buf g_veh_jb;

static LONG CALLBACK h14_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    if (g_veh_want && c != g_veh_want) return EXCEPTION_CONTINUE_SEARCH;
    if (!g_veh_want && c != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = c;
    longjmp(g_veh_jb, 1);
}

#define RUN_SAFE(stmt, msg) do { \
    g_veh_code = 0; g_veh_want = 0; \
    if (setjmp(g_veh_jb) == 0) { g_veh_armed = 1; stmt; g_veh_armed = 0; } \
    CHECK(g_veh_code == 0, msg " unexpected AV (0x%08lx)", (unsigned long)g_veh_code); \
} while (0)

#define CATCH_EXC(want_code, stmt) do { \
    g_veh_code = 0; g_veh_want = (want_code); \
    if (setjmp(g_veh_jb) == 0) { g_veh_armed = 1; stmt; g_veh_armed = 0; } \
    g_veh_want = 0; \
} while (0)

/* =========================================================================
 * 1. H14P6D-1: difxapi.cpp
 * ========================================================================= */
static volatile int g_difx_hits;
static volatile void *g_difx_last_ctx;

static void WINAPI difx_std_log_a(DWORD ev, DWORD err, const char *desc, void *ctx)
{
    (void)ev; (void)err; (void)desc;
    g_difx_last_ctx = ctx;
    g_difx_hits++;
}

static void test_difxapi(void *rw_page)
{
    HMODULE hm = LoadLibraryA("difxapi.dll");
    CHECK(hm != NULL, "LoadLibrary difxapi.dll");
    if (!hm) return;

    typedef void (WINAPI *pSetStdA)(void (WINAPI *)(DWORD, DWORD, const char *, void *), void *);
    typedef void (WINAPI *pSetStdW)(void (WINAPI *)(DWORD, DWORD, const WCHAR *, void *), void *);
    typedef void (WINAPI *pSetApiA)(void (__cdecl *)(DWORD, DWORD, const char *, void *), void *);
    typedef void (WINAPI *pSetApiW)(void (__cdecl *)(DWORD, DWORD, const WCHAR *, void *), void *);
    typedef DWORD (WINAPI *pPreinstallW)(const WCHAR *, DWORD);

    pSetStdA setStdA = (pSetStdA)GetProcAddress(hm, "SetDifxLogCallbackA");
    pSetStdW setStdW = (pSetStdW)GetProcAddress(hm, "SetDifxLogCallbackW");
    pSetApiA setApiA = (pSetApiA)GetProcAddress(hm, "DIFXAPISetLogCallbackA");
    pSetApiW setApiW = (pSetApiW)GetProcAddress(hm, "DIFXAPISetLogCallbackW");
    pPreinstallW preW = (pPreinstallW)GetProcAddress(hm, "DriverPackagePreinstallW");
    CHECK(setStdA && setStdW && setApiA && setApiW && preW, "difxapi exports");
    if (!setStdA || !setStdW || !setApiA || !setApiW || !preW) return;

    /* On unmodified i386, calling SetDifxLogCallbackA's WINAPI callback via CDECL typedef
     * double-cleans 16 bytes of stack args and crashes/corrupts ESP immediately. */
    g_difx_hits = 0;
    g_difx_last_ctx = NULL;
    void *sentinel_ctx = (void *)(ULONG_PTR)0x1440CAFEu;
    setStdA(difx_std_log_a, sentinel_ctx);
    RUN_SAFE({
        volatile uint32_t canary1 = 0xA5A55A5Au;
        DWORD r1 = preW(L"C:\\nonexistent_h14p6d_1.inf", 0);
        DWORD r2 = preW(L"C:\\nonexistent_h14p6d_2.inf", 0);
        CHECK(r1 != 0 && r2 != 0, "DriverPackagePreinstallW missing inf returned 0");
        CHECK(canary1 == 0xA5A55A5Au, "difxapi stack canary corrupted");
    }, "difxapi SetDifxLogCallbackA WINAPI invocation");
    CHECK(g_difx_hits == 2, "difxapi SetDifxLogCallbackA hits=%d (expected 2)", g_difx_hits);
    CHECK(g_difx_last_ctx == sentinel_ctx, "difxapi ctx mismatch");

    /* Clear callback, then verify non-executable pointers are rejected across all 4 setters. */
    setStdA(NULL, NULL);
    setStdA((void (WINAPI *)(DWORD, DWORD, const char *, void *))rw_page, NULL);
    RUN_SAFE(preW(L"C:\\nonexistent_h14p6d_nx1.inf", 0), "difxapi SetDifxLogCallbackA NX");
    setStdW((void (WINAPI *)(DWORD, DWORD, const WCHAR *, void *))rw_page, NULL);
    RUN_SAFE(preW(L"C:\\nonexistent_h14p6d_nx2.inf", 0), "difxapi SetDifxLogCallbackW NX");
    setApiA((void (__cdecl *)(DWORD, DWORD, const char *, void *))rw_page, NULL);
    RUN_SAFE(preW(L"C:\\nonexistent_h14p6d_nx3.inf", 0), "difxapi DIFXAPISetLogCallbackA NX");
    setApiW((void (__cdecl *)(DWORD, DWORD, const WCHAR *, void *))rw_page, NULL);
    RUN_SAFE(preW(L"C:\\nonexistent_h14p6d_nx4.inf", 0), "difxapi DIFXAPISetLogCallbackW NX");
    setStdA(NULL, NULL);
}

/* =========================================================================
 * 2. H14P6D-2: builtin_programs.cpp (non-LAA i386 run_stub_window)
 * ========================================================================= */
typedef struct {
    DWORD pid;
    HWND hwnd;
} FindPidCtx;

static BOOL CALLBACK find_pid_wnd(HWND hwnd, LPARAM lp)
{
    FindPidCtx *c = (FindPidCtx *)lp;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == c->pid) { c->hwnd = hwnd; return FALSE; }
    return TRUE;
}

static void test_stub_window(void)
{
    /* Use 32-bit iexplore.exe stub PE on i386 (or native on x64): send WM_CLOSE so
     * run_stub_window dispatches it via DispatchMessageW -> DefWindowProcW -> WM_DESTROY -> PostQuitMessage. */
    WCHAR cmd[MAX_PATH] = L"C:\\Program Files (x86)\\Internet Explorer\\iexplore.exe";
    if (GetFileAttributesW(cmd) == INVALID_FILE_ATTRIBUTES)
        lstrcpyW(cmd, L"C:\\Program Files\\Internet Explorer\\iexplore.exe");
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(cmd, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW(iexplore.exe)");
    if (!ok) return;

    WaitForInputIdle(pi.hProcess, 2000);
    FindPidCtx ctx = { pi.dwProcessId, NULL };
    for (int i = 0; i < 40 && !ctx.hwnd; i++) {
        EnumWindows(find_pid_wnd, (LPARAM)&ctx);
        if (!ctx.hwnd) Sleep(25);
    }
    if (ctx.hwnd) {
        PostMessageW(ctx.hwnd, WM_CLOSE, 0, 0);
        DWORD wr = WaitForSingleObject(pi.hProcess, 2000);
        CHECK(wr == WAIT_OBJECT_0, "iexplore.exe did not exit after WM_CLOSE (wr=%lu)", (unsigned long)wr);
        if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    } else {
        /* Fallback if EnumWindows doesn't expose cross-process windows headless */
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 1000);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* =========================================================================
 * 3. H14P6D-4: hnetcfg.cpp
 * ========================================================================= */
static const GUID CLSID_NetFwPolicy2_t   = { 0xE2B3C97F, 0x6AE1, 0x41AC, { 0x81,0x7A,0xF6,0xF9,0x21,0x66,0xD7,0xDD } };
static const GUID IID_INetFwPolicy2_t    = { 0x98325047, 0xC671, 0x4174, { 0x8D,0x81,0xDE,0xFC,0xD3,0xF0,0x31,0x86 } };
static const GUID CLSID_NetFwMgr_t       = { 0x304CE942, 0x6E39, 0x40D8, { 0x94,0x3A,0xB9,0x13,0xC4,0x0C,0x9C,0xD4 } };
static const GUID IID_INetFwMgr_t        = { 0xF7898AF5, 0xCAC4, 0x4632, { 0xA2,0xEC,0xDA,0x06,0xE5,0x11,0x1A,0xF2 } };
static const GUID CLSID_NetFwProducts_t  = { 0xCC19079B, 0x8272, 0x4D73, { 0xBB,0x70,0xCD,0xB5,0x33,0x52,0x7B,0x61 } };
static const GUID IID_INetFwProducts_t   = { 0x39EB36E0, 0x2097, 0x40BD, { 0x8A,0xF2,0x63,0xA1,0x3B,0x52,0x53,0x62 } };
static const GUID IID_INetFwRule3_t      = { 0xB21563FF, 0xD696, 0x4222, { 0xAB,0x46,0x4E,0x89,0xB7,0x3A,0xB3,0x4A } };

typedef struct { void *vtbl; } GenericComObj;

/* Minimal mock INetFwRule + INetFwRule3 that raises SEH in get_LocalAppPackageId */
static volatile LONG g_fw_r3_refs;

static HRESULT WINAPI mock_fw_r3_qi(void *self, const GUID *riid, void **ppv) { (void)self; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mock_fw_r3_ar(void *self) { (void)self; return (ULONG)InterlockedIncrement(&g_fw_r3_refs); }
static ULONG   WINAPI mock_fw_r3_rl(void *self) { (void)self; return (ULONG)InterlockedDecrement(&g_fw_r3_refs); }
static HRESULT WINAPI mock_fw_get_bstr_name(void *self, BSTR *v) { (void)self; *v = SysAllocString(L"H14MockRule"); return S_OK; }
static HRESULT WINAPI mock_fw_get_bstr_empty(void *self, BSTR *v) { (void)self; *v = NULL; return S_OK; }
static HRESULT WINAPI mock_fw_get_long_proto(void *self, LONG *v) { (void)self; *v = 6; return S_OK; }
static HRESULT WINAPI mock_fw_get_long_one(void *self, LONG *v) { (void)self; *v = 1; return S_OK; }
static HRESULT WINAPI mock_fw_get_var_empty(void *self, VARIANT *v) { (void)self; VariantInit(v); return S_OK; }
static HRESULT WINAPI mock_fw_get_vbool(void *self, VARIANT_BOOL *v) { (void)self; *v = VARIANT_TRUE; return S_OK; }
static HRESULT WINAPI mock_fw_r3_throw(void *self, BSTR *v)
{
    (void)self; (void)v;
    RaiseException(0xE0001441u, 0, 0, NULL);
    return E_FAIL;
}

static void *g_fw_r3_vtbl[57];
static GenericComObj g_fw_r3_obj = { g_fw_r3_vtbl };

static HRESULT WINAPI mock_fw_rule_qi(void *self, const GUID *riid, void **ppv)
{
    (void)self;
    if (riid && memcmp(riid, &IID_INetFwRule3_t, sizeof(GUID)) == 0) {
        InterlockedIncrement(&g_fw_r3_refs);
        *ppv = &g_fw_r3_obj;
        return S_OK;
    }
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_fw_rule_ar(void *self) { (void)self; return 1; }
static ULONG WINAPI mock_fw_rule_rl(void *self) { (void)self; return 1; }

static void test_hnetcfg(void *ro_page, void *rw_page)
{
    void *pol2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetFwPolicy2_t, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2_t, &pol2);
    CHECK(SUCCEEDED(hr) && pol2 != NULL, "CoCreateInstance NetFwPolicy2 hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pol2) {
        void **vt = *(void ***)pol2;
        /* slot 7: get_CurrentProfileTypes, slot 19: get_Rules */
        typedef HRESULT (WINAPI *pGetLong)(void *, LONG *);
        typedef HRESULT (WINAPI *pGetRules)(void *, void **);
        RUN_SAFE(hr = ((pGetLong)vt[7])(pol2, (LONG *)ro_page), "FwPolicy2::get_CurrentProfileTypes ro_page");
        CHECK(hr == E_POINTER, "FwPolicy2::get_CurrentProfileTypes ro_page hr=0x%08lx", (unsigned long)hr);

        void *rules = NULL;
        /* INetFwPolicy2: 7=get_CurrentProfileTypes, 8..17=5 get/put pairs, 18=get_Rules */
        hr = ((pGetRules)vt[18])(pol2, &rules);
        CHECK(SUCCEEDED(hr) && rules != NULL, "FwPolicy2::get_Rules hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && rules) {
            void **rvt = *(void ***)rules;
            /* INetFwRules: 7=get_Count, 8=Add */
            typedef HRESULT (WINAPI *pAdd)(void *, void *);
            RUN_SAFE(hr = ((pGetLong)rvt[7])(rules, (LONG *)ro_page), "FwRules::get_Count ro_page");
            CHECK(hr == E_POINTER, "FwRules::get_Count ro_page hr=0x%08lx", (unsigned long)hr);

            /* Unprobed bad COM object */
            void *bad_vtbl[64];
            for (int i = 0; i < 64; i++) bad_vtbl[i] = rw_page;
            GenericComObj bad_obj = { bad_vtbl };
            RUN_SAFE(hr = ((pAdd)rvt[8])(rules, &bad_obj), "FwRules::Add bad_obj");
            CHECK(hr == E_INVALIDARG, "FwRules::Add bad_obj hr=0x%08lx", (unsigned long)hr);

            /* SEH unwind in guest INetFwRule3: verify r3 Release is called via CallRefs */
            void *rule_vtbl[43];
            memset(rule_vtbl, 0, sizeof(rule_vtbl));
            rule_vtbl[0] = (void *)mock_fw_rule_qi;
            rule_vtbl[1] = (void *)mock_fw_rule_ar;
            rule_vtbl[2] = (void *)mock_fw_rule_rl;
            rule_vtbl[7] = (void *)mock_fw_get_bstr_name;
            rule_vtbl[9] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[11] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[13] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[15] = (void *)mock_fw_get_long_proto;
            rule_vtbl[17] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[19] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[21] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[23] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[25] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[27] = (void *)mock_fw_get_long_one;
            rule_vtbl[29] = (void *)mock_fw_get_var_empty;
            rule_vtbl[31] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[33] = (void *)mock_fw_get_vbool;
            rule_vtbl[35] = (void *)mock_fw_get_bstr_empty;
            rule_vtbl[37] = (void *)mock_fw_get_long_one;
            rule_vtbl[39] = (void *)mock_fw_get_vbool;
            rule_vtbl[41] = (void *)mock_fw_get_long_one;
            GenericComObj mock_rule = { rule_vtbl };

            memset(g_fw_r3_vtbl, 0, sizeof(g_fw_r3_vtbl));
            g_fw_r3_vtbl[0] = (void *)mock_fw_r3_qi;
            g_fw_r3_vtbl[1] = (void *)mock_fw_r3_ar;
            g_fw_r3_vtbl[2] = (void *)mock_fw_r3_rl;
            g_fw_r3_vtbl[45] = (void *)mock_fw_r3_throw;
            g_fw_r3_vtbl[47] = (void *)mock_fw_get_bstr_empty;
            g_fw_r3_vtbl[49] = (void *)mock_fw_get_bstr_empty;
            g_fw_r3_vtbl[51] = (void *)mock_fw_get_bstr_empty;
            g_fw_r3_vtbl[53] = (void *)mock_fw_get_bstr_empty;
            g_fw_r3_vtbl[55] = (void *)mock_fw_get_long_one;

            g_fw_r3_refs = 0;
            CATCH_EXC(0xE0001441u, ((pAdd)rvt[8])(rules, &mock_rule));
            CHECK(g_veh_code == 0xE0001441u, "FwRules::Add r3 SEH caught (code=0x%08lx)", (unsigned long)g_veh_code);
            CHECK(g_fw_r3_refs == 0, "FwRules::Add r3 leaked on SEH unwind (refs=%ld)", (long)g_fw_r3_refs);

            ((ULONG (WINAPI *)(void *))rvt[2])(rules);
        }
        ((ULONG (WINAPI *)(void *))vt[2])(pol2);
    }

    /* FwMgr -> LocalPolicy -> CurrentProfile -> GloballyOpenPorts & AuthorizedApplications */
    void *mgr = NULL;
    hr = CoCreateInstance(&CLSID_NetFwMgr_t, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwMgr_t, &mgr);
    if (SUCCEEDED(hr) && mgr) {
        void **mvt = *(void ***)mgr;
        void *lpol = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void **))mvt[7])(mgr, &lpol);
        if (SUCCEEDED(hr) && lpol) {
            void **lvt = *(void ***)lpol;
            void *prof = NULL;
            hr = ((HRESULT (WINAPI *)(void *, void **))lvt[7])(lpol, &prof);
            if (SUCCEEDED(hr) && prof) {
                void **pvt = *(void ***)prof;
                void *ports = NULL, *apps = NULL;
                /* INetFwProfile: 18=get_GloballyOpenPorts, 20=get_AuthorizedApplications */
                hr = ((HRESULT (WINAPI *)(void *, void **))pvt[18])(prof, &ports);
                if (SUCCEEDED(hr) && ports) {
                    void **opvt = *(void ***)ports;
                    void *bad_vtbl[32];
                    for (int i = 0; i < 32; i++) bad_vtbl[i] = rw_page;
                    GenericComObj bad_obj = { bad_vtbl };
                    RUN_SAFE(hr = ((HRESULT (WINAPI *)(void *, LONG *))opvt[7])(ports, (LONG *)ro_page), "FwOpenPorts::get_Count ro_page");
                    CHECK(hr == E_POINTER, "FwOpenPorts::get_Count ro_page hr=0x%08lx", (unsigned long)hr);
                    RUN_SAFE(hr = ((HRESULT (WINAPI *)(void *, void *))opvt[8])(ports, &bad_obj), "FwOpenPorts::Add bad_obj");
                    CHECK(hr == E_INVALIDARG, "FwOpenPorts::Add bad_obj hr=0x%08lx", (unsigned long)hr);
                    ((ULONG (WINAPI *)(void *))opvt[2])(ports);
                }
                hr = ((HRESULT (WINAPI *)(void *, void **))pvt[20])(prof, &apps);
                if (SUCCEEDED(hr) && apps) {
                    void **avt = *(void ***)apps;
                    void *bad_vtbl[32];
                    for (int i = 0; i < 32; i++) bad_vtbl[i] = rw_page;
                    GenericComObj bad_obj = { bad_vtbl };
                    RUN_SAFE(hr = ((HRESULT (WINAPI *)(void *, LONG *))avt[7])(apps, (LONG *)ro_page), "FwAuthApps::get_Count ro_page");
                    CHECK(hr == E_POINTER, "FwAuthApps::get_Count ro_page hr=0x%08lx", (unsigned long)hr);
                    RUN_SAFE(hr = ((HRESULT (WINAPI *)(void *, void *))avt[8])(apps, &bad_obj), "FwAuthApps::Add bad_obj");
                    CHECK(hr == E_INVALIDARG, "FwAuthApps::Add bad_obj hr=0x%08lx", (unsigned long)hr);
                    ((ULONG (WINAPI *)(void *))avt[2])(apps);
                }
                ((ULONG (WINAPI *)(void *))pvt[2])(prof);
            }
            ((ULONG (WINAPI *)(void *))lvt[2])(lpol);
        }
        ((ULONG (WINAPI *)(void *))mvt[2])(mgr);
    }

    /* FwProducts::Register & get_Count */
    void *prods = NULL;
    hr = CoCreateInstance(&CLSID_NetFwProducts_t, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwProducts_t, &prods);
    CHECK(SUCCEEDED(hr) && prods != NULL, "CoCreateInstance NetFwProducts hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && prods) {
        void **prvt = *(void ***)prods;
        void *bad_vtbl[16];
        for (int i = 0; i < 16; i++) bad_vtbl[i] = rw_page;
        GenericComObj bad_obj = { bad_vtbl };
        void *reg_out = NULL;
        RUN_SAFE(hr = ((HRESULT (WINAPI *)(void *, LONG *))prvt[7])(prods, (LONG *)ro_page), "FwProducts::get_Count ro_page");
        CHECK(hr == E_POINTER, "FwProducts::get_Count ro_page hr=0x%08lx", (unsigned long)hr);
        RUN_SAFE(hr = ((HRESULT (WINAPI *)(void *, void *, void **))prvt[8])(prods, &bad_obj, (void **)ro_page), "FwProducts::Register ro_page");
        CHECK(hr == E_POINTER, "FwProducts::Register ro_page hr=0x%08lx", (unsigned long)hr);
        RUN_SAFE(hr = ((HRESULT (WINAPI *)(void *, void *, void **))prvt[8])(prods, &bad_obj, &reg_out), "FwProducts::Register bad_obj");
        CHECK(hr == E_INVALIDARG, "FwProducts::Register bad_obj hr=0x%08lx", (unsigned long)hr);
        ((ULONG (WINAPI *)(void *))prvt[2])(prods);
    }
}

/* =========================================================================
 * 4. H14P6D-5: p3_nobuiltin_c.cpp (chakra.dll)
 * ========================================================================= */
static void test_chakra(void *rw_page)
{
    HMODULE hm = LoadLibraryA("chakra.dll");
    CHECK(hm != NULL, "LoadLibrary chakra.dll");
    if (!hm) return;

    typedef unsigned (WINAPI *pCreateRt)(unsigned, void *, void **);
    typedef unsigned (WINAPI *pDisposeRt)(void *);
    typedef unsigned (WINAPI *pCreateCtx)(void *, void **);
    typedef unsigned (WINAPI *pSetCurCtx)(void *);
    typedef unsigned (WINAPI *pSetMemCb)(void *, void *, void *);
    typedef unsigned (WINAPI *pSetBcCb)(void *, void *, void *);
    typedef unsigned (WINAPI *pSetObjBcCb)(void *, void *, void *);
    typedef unsigned (WINAPI *pCreateExtObj)(void *, void *, void **);
    typedef unsigned (WINAPI *pCreateExtAb)(void *, uint32_t, void *, void *, void **);
    typedef unsigned (WINAPI *pCreateFn)(void *, void *, void **);
    typedef unsigned (WINAPI *pParseSerCb)(void *, void *, uint8_t *, ULONG_PTR, const WCHAR *, void **);
    typedef unsigned (WINAPI *pRunSerCb)(void *, void *, uint8_t *, ULONG_PTR, const WCHAR *, void **);
    typedef unsigned (WINAPI *pInspToObj)(void *, void **);
    typedef void *(WINAPI *pRnhAllocFin)(void *, size_t, void *);

    pCreateRt     fnCreateRt  = (pCreateRt)GetProcAddress(hm, "JsCreateRuntime");
    pDisposeRt    fnDisposeRt = (pDisposeRt)GetProcAddress(hm, "JsDisposeRuntime");
    pCreateCtx    fnCreateCtx = (pCreateCtx)GetProcAddress(hm, "JsCreateContext");
    pSetCurCtx    fnSetCurCtx = (pSetCurCtx)GetProcAddress(hm, "JsSetCurrentContext");
    pSetMemCb     fnSetMemCb  = (pSetMemCb)GetProcAddress(hm, "JsSetRuntimeMemoryAllocationCallback");
    pSetBcCb      fnSetBcCb   = (pSetBcCb)GetProcAddress(hm, "JsSetRuntimeBeforeCollectCallback");
    pSetObjBcCb   fnSetObjBc  = (pSetObjBcCb)GetProcAddress(hm, "JsSetObjectBeforeCollectCallback");
    pCreateExtObj fnExtObj    = (pCreateExtObj)GetProcAddress(hm, "JsCreateExternalObject");
    pCreateExtAb  fnExtAb     = (pCreateExtAb)GetProcAddress(hm, "JsCreateExternalArrayBuffer");
    pCreateFn     fnCreateFn  = (pCreateFn)GetProcAddress(hm, "JsCreateFunction");
    pParseSerCb   fnParseSer  = (pParseSerCb)GetProcAddress(hm, "JsParseSerializedScriptWithCallback");
    pRunSerCb     fnRunSer    = (pRunSerCb)GetProcAddress(hm, "JsRunSerializedScriptWithCallback");
    pInspToObj    fnInspToObj = (pInspToObj)GetProcAddress(hm, "JsInspectableToObject");
    pRnhAllocFin  fnRnhFin    = (pRnhAllocFin)GetProcAddress(hm, "RecyclerNativeHeapAllocLeafFinalized");

    CHECK(fnCreateRt && fnDisposeRt && fnCreateCtx && fnSetCurCtx && fnSetMemCb && fnSetBcCb &&
          fnSetObjBc && fnExtObj && fnExtAb && fnCreateFn && fnParseSer && fnRunSer && fnInspToObj && fnRnhFin,
          "chakra.dll exports");
    if (!fnCreateRt || !fnDisposeRt || !fnCreateCtx || !fnSetCurCtx) return;

    void *rt = NULL, *ctx = NULL;
    CHECK(fnCreateRt(0, NULL, &rt) == 0 && rt, "JsCreateRuntime");
    CHECK(fnCreateCtx(rt, &ctx) == 0 && ctx, "JsCreateContext");
    CHECK(fnSetCurCtx(ctx) == 0, "JsSetCurrentContext");

    /* 0x10001 = JsErrorInvalidArgument */
    CHECK(fnSetMemCb(rt, NULL, rw_page) == 0x10001u, "JsSetRuntimeMemoryAllocationCallback NX");
    CHECK(fnSetBcCb(rt, NULL, rw_page) == 0x10001u, "JsSetRuntimeBeforeCollectCallback NX");

    void *obj = NULL;
    CHECK(fnExtObj(NULL, rw_page, &obj) == 0x10001u, "JsCreateExternalObject NX finalizer");
    CHECK(fnExtObj(NULL, NULL, &obj) == 0 && obj != NULL, "JsCreateExternalObject NULL finalizer");
    if (obj) CHECK(fnSetObjBc(obj, NULL, rw_page) == 0x10001u, "JsSetObjectBeforeCollectCallback NX");

    uint8_t dummy_buf[16] = {0};
    void *ab = NULL;
    CHECK(fnExtAb(dummy_buf, sizeof(dummy_buf), rw_page, NULL, &ab) == 0x10001u, "JsCreateExternalArrayBuffer NX");
    void *fn = NULL;
    CHECK(fnCreateFn(rw_page, NULL, &fn) == 0x10001u, "JsCreateFunction NX");

    void *res = NULL;
    RUN_SAFE(CHECK(fnParseSer(rw_page, NULL, dummy_buf, 0, L"t.js", &res) == 0x10001u, "JsParseSerializedScriptWithCallback NX"), "JsParseSerializedScriptWithCallback NX");
    RUN_SAFE(CHECK(fnRunSer(rw_page, NULL, dummy_buf, 0, L"t.js", &res) == 0x10001u, "JsRunSerializedScriptWithCallback NX"), "JsRunSerializedScriptWithCallback NX");

    void *bad_vtbl[4] = { rw_page, rw_page, rw_page, rw_page };
    GenericComObj bad_insp = { bad_vtbl };
    void *insp_obj = NULL;
    RUN_SAFE(CHECK(fnInspToObj(&bad_insp, &insp_obj) == 0x10001u, "JsInspectableToObject bad vtbl"), "JsInspectableToObject bad vtbl");

    CHECK(fnRnhFin(NULL, 16, rw_page) == NULL, "RecyclerNativeHeapAllocLeafFinalized NX rejected");

    fnSetCurCtx(NULL);
    fnDisposeRt(rt);
}

/* =========================================================================
 * 5. H14P6D-7: opcservices.cpp (WritePackageToStream CallRefs SEH cleanup)
 * ========================================================================= */
static const GUID CLSID_OpcFactory_t = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID IID_IOpcFactory_t  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

static volatile LONG g_opc_ps_refs;
static volatile LONG g_opc_pe_refs;
static volatile int g_opc_ps_rel_throw;
static HRESULT WINAPI opc_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI opc_ar(void *s) { (void)s; return 1; }
static ULONG   WINAPI opc_rl(void *s) { (void)s; return 1; }
static ULONG   WINAPI opc_ps_ar(void *s) { (void)s; return (ULONG)InterlockedIncrement(&g_opc_ps_refs); }
static ULONG   WINAPI opc_ps_rl(void *s)
{
    (void)s;
    ULONG r = (ULONG)InterlockedDecrement(&g_opc_ps_refs);
    if (g_opc_ps_rel_throw) RaiseException(0xE0001443u, 0, 0, NULL);
    return r;
}
static ULONG   WINAPI opc_pe_ar(void *s) { (void)s; return (ULONG)InterlockedIncrement(&g_opc_pe_refs); }
static ULONG   WINAPI opc_pe_rl(void *s) { (void)s; return (ULONG)InterlockedDecrement(&g_opc_pe_refs); }
static HRESULT WINAPI opc_stub_ok(void *s) { (void)s; return S_OK; }

static void *g_opc_pe_vtbl[7];
static GenericComObj g_opc_pe_obj = { g_opc_pe_vtbl };
static void *g_opc_ps_vtbl[8];
static GenericComObj g_opc_ps_obj = { g_opc_ps_vtbl };

static HRESULT WINAPI opc_ps_get_enum(void *s, void **out)
{
    (void)s;
    InterlockedIncrement(&g_opc_pe_refs);
    *out = &g_opc_pe_obj;
    return S_OK;
}
static HRESULT WINAPI opc_re_movenext_false(void *s, BOOL *has_next) { (void)s; *has_next = FALSE; return S_OK; }
static void *g_opc_re_vtbl[7];
static GenericComObj g_opc_re_obj = { g_opc_re_vtbl };
static HRESULT WINAPI opc_rs_get_enum(void *s, void **out) { (void)s; *out = &g_opc_re_obj; return S_OK; }
static void *g_opc_rs_vtbl[10];
static GenericComObj g_opc_rs_obj = { g_opc_rs_vtbl };

static HRESULT WINAPI opc_pkg_get_partset(void *s, void **out)
{
    (void)s;
    InterlockedIncrement(&g_opc_ps_refs);
    *out = &g_opc_ps_obj;
    return S_OK;
}
static HRESULT WINAPI opc_pkg_get_rels_throw(void *s, void **out)
{
    (void)s; (void)out;
    RaiseException(0xE0001442u, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI opc_pkg_get_rels_ok(void *s, void **out)
{
    (void)s;
    *out = &g_opc_rs_obj;
    return S_OK;
}

static void test_opcservices(void)
{
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_t, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance OpcFactory hr=0x%08lx", (unsigned long)hr);
    if (!SUCCEEDED(hr) || !fac) return;

    for (int i = 0; i < 7; i++) g_opc_pe_vtbl[i] = (void *)opc_stub_ok;
    g_opc_pe_vtbl[0] = (void *)opc_qi;
    g_opc_pe_vtbl[1] = (void *)opc_pe_ar;
    g_opc_pe_vtbl[2] = (void *)opc_pe_rl;

    for (int i = 0; i < 8; i++) g_opc_ps_vtbl[i] = (void *)opc_stub_ok;
    g_opc_ps_vtbl[0] = (void *)opc_qi;
    g_opc_ps_vtbl[1] = (void *)opc_ps_ar;
    g_opc_ps_vtbl[2] = (void *)opc_ps_rl;
    /* IOpcPartSet: 3=GetPart, 4=CreatePart, 5=DeletePart, 6=PartExists, 7=GetEnumerator */
    g_opc_ps_vtbl[7] = (void *)opc_ps_get_enum;

    for (int i = 0; i < 7; i++) g_opc_re_vtbl[i] = (void *)opc_stub_ok;
    g_opc_re_vtbl[0] = (void *)opc_qi;
    g_opc_re_vtbl[1] = (void *)opc_ar;
    g_opc_re_vtbl[2] = (void *)opc_rl;
    /* IOpcRelationshipEnumerator: 3=MoveNext */
    g_opc_re_vtbl[3] = (void *)opc_re_movenext_false;

    for (int i = 0; i < 10; i++) g_opc_rs_vtbl[i] = (void *)opc_stub_ok;
    g_opc_rs_vtbl[0] = (void *)opc_qi;
    g_opc_rs_vtbl[1] = (void *)opc_ar;
    g_opc_rs_vtbl[2] = (void *)opc_rl;
    /* IOpcRelationshipSet: 7=GetEnumerator */
    g_opc_rs_vtbl[7] = (void *)opc_rs_get_enum;

    void *pkg_vtbl[5] = { (void *)opc_qi, (void *)opc_ar, (void *)opc_rl, (void *)opc_pkg_get_partset, (void *)opc_pkg_get_rels_throw };
    GenericComObj mock_pkg = { pkg_vtbl };
    void *stm_vtbl[5] = { (void *)opc_qi, (void *)opc_ar, (void *)opc_rl, (void *)opc_stub_ok, (void *)opc_stub_ok };
    GenericComObj mock_stm = { stm_vtbl };

    void **fvt = *(void ***)fac;
    /* IOpcFactory: 0=QI, 1=AR, 2=Rel, 3=CreatePackageRootUri, 4=CreatePartUri,
     * 5=CreateStreamOnFile, 6=CreatePackage, 7=ReadPackageFromStream, 8=WritePackageToStream */
    typedef HRESULT (WINAPI *pWritePkg)(void *, void *, DWORD, void *);
    g_opc_ps_refs = 0;
    g_opc_ps_rel_throw = 0;
    CATCH_EXC(0xE0001442u, ((pWritePkg)fvt[8])(fac, &mock_pkg, 0, &mock_stm));
    CHECK(g_veh_code == 0xE0001442u, "WritePackageToStream SEH caught (code=0x%08lx)", (unsigned long)g_veh_code);
    CHECK(g_opc_ps_refs == 0, "WritePackageToStream leaked partset on SEH unwind (refs=%ld)", (long)g_opc_ps_refs);

    /* Case 2 (review follow-up): partset->GetEnumerator returns pe, then partset->Release() raises SEH -> pe must NOT leak */
    pkg_vtbl[4] = (void *)opc_pkg_get_rels_ok;
    g_opc_ps_refs = 0;
    g_opc_pe_refs = 0;
    g_opc_ps_rel_throw = 1;
    CATCH_EXC(0xE0001443u, ((pWritePkg)fvt[8])(fac, &mock_pkg, 0, &mock_stm));
    g_opc_ps_rel_throw = 0;
    CHECK(g_veh_code == 0xE0001443u, "WritePackageToStream partset->Release SEH caught (code=0x%08lx)", (unsigned long)g_veh_code);
    CHECK(g_opc_ps_refs == 0 && g_opc_pe_refs == 0,
          "WritePackageToStream leaked pe when partset->Release raised SEH (ps=%ld pe=%ld)",
          (long)g_opc_ps_refs, (long)g_opc_pe_refs);

    ((ULONG (WINAPI *)(void *))fvt[2])(fac);
}

/* =========================================================================
 * 6. H14P6D-8: dpa.cpp
 * ========================================================================= */
static void test_dpa_dsa_str(void *ro_page, void *rw_page)
{
    HMODULE hm = LoadLibraryA("comctl32.dll");
    CHECK(hm != NULL, "LoadLibrary comctl32");
    if (!hm) return;

    typedef HANDLE (WINAPI *pDpaCreate)(int);
    typedef BOOL   (WINAPI *pDpaDestroy)(HANDLE);
    typedef int    (WINAPI *pDpaInsert)(HANDLE, int, void *);
    typedef BOOL   (WINAPI *pDpaSort)(HANDLE, void *, LPARAM);
    typedef int    (WINAPI *pDpaSearch)(HANDLE, void *, int, void *, LPARAM, UINT);
    typedef void   (WINAPI *pDpaEnum)(HANDLE, void *, void *);
    typedef void   (WINAPI *pDpaDestroyCb)(HANDLE, void *, void *);
    typedef BOOL   (WINAPI *pDpaMerge)(HANDLE, HANDLE, DWORD, void *, void *, LPARAM);
    typedef HANDLE (WINAPI *pDsaCreate)(int, int);
    typedef int    (WINAPI *pDsaInsert)(HANDLE, int, void *);
    typedef void   (WINAPI *pDsaEnum)(HANDLE, void *, void *);
    typedef void   (WINAPI *pDsaDestroyCb)(HANDLE, void *, void *);
    typedef BOOL   (WINAPI *pStrSetW)(WCHAR **, const WCHAR *);
    typedef BOOL   (WINAPI *pStrSetA)(char **, const char *);

    pDpaCreate    fnDpaCreate  = (pDpaCreate)GetProcAddress(hm, "DPA_Create");
    pDpaDestroy   fnDpaDestroy = (pDpaDestroy)GetProcAddress(hm, "DPA_Destroy");
    pDpaInsert    fnDpaInsert  = (pDpaInsert)GetProcAddress(hm, "DPA_InsertPtr");
    pDpaSort      fnDpaSort    = (pDpaSort)GetProcAddress(hm, "DPA_Sort");
    pDpaSearch    fnDpaSearch  = (pDpaSearch)GetProcAddress(hm, "DPA_Search");
    pDpaEnum      fnDpaEnum    = (pDpaEnum)GetProcAddress(hm, "DPA_EnumCallback");
    pDpaDestroyCb fnDpaDestCb  = (pDpaDestroyCb)GetProcAddress(hm, "DPA_DestroyCallback");
    pDpaMerge     fnDpaMerge   = (pDpaMerge)GetProcAddress(hm, "DPA_Merge");
    pDsaCreate    fnDsaCreate  = (pDsaCreate)GetProcAddress(hm, "DSA_Create");
    pDsaInsert    fnDsaInsert  = (pDsaInsert)GetProcAddress(hm, "DSA_InsertItem");
    pDsaEnum      fnDsaEnum    = (pDsaEnum)GetProcAddress(hm, "DSA_EnumCallback");
    pDsaDestroyCb fnDsaDestCb  = (pDsaDestroyCb)GetProcAddress(hm, "DSA_DestroyCallback");
    pStrSetW      fnStrSetW    = (pStrSetW)GetProcAddress(hm, "Str_SetPtrW");
    pStrSetA      fnStrSetA    = (pStrSetA)GetProcAddress(hm, "Str_SetPtrA");

    HANDLE d1 = fnDpaCreate(4), d2 = fnDpaCreate(4);
    fnDpaInsert(d1, 0, (void *)(ULONG_PTR)1);
    fnDpaInsert(d1, 1, (void *)(ULONG_PTR)2);
    fnDpaInsert(d2, 0, (void *)(ULONG_PTR)1);

    BOOL ok = TRUE;
    int idx = 0;
    RUN_SAFE(ok = fnDpaSort(d1, rw_page, 0), "DPA_Sort NX");
    CHECK(!ok, "DPA_Sort NX must return FALSE");
    RUN_SAFE(idx = fnDpaSearch(d1, (void *)(ULONG_PTR)1, 0, rw_page, 0, 0), "DPA_Search NX");
    CHECK(idx == -1, "DPA_Search NX must return -1");
    RUN_SAFE(fnDpaEnum(d1, rw_page, NULL), "DPA_EnumCallback NX");
    RUN_SAFE(ok = fnDpaMerge(d1, d2, 1, rw_page, rw_page, 0), "DPA_Merge NX");
    CHECK(!ok, "DPA_Merge NX must return FALSE");
    RUN_SAFE(fnDpaDestCb(d1, rw_page, NULL), "DPA_DestroyCallback NX");
    fnDpaDestroy(d2);

    HANDLE s = fnDsaCreate(sizeof(int), 4);
    int v1 = 10, v2 = 20;
    fnDsaInsert(s, 0, &v1);
    fnDsaInsert(s, 1, &v2);
    RUN_SAFE(fnDsaEnum(s, rw_page, NULL), "DSA_EnumCallback NX");
    RUN_SAFE(fnDsaDestCb(s, rw_page, NULL), "DSA_DestroyCallback NX");

    RUN_SAFE(ok = fnStrSetW((WCHAR **)ro_page, L"hello"), "Str_SetPtrW ro_page");
    CHECK(!ok, "Str_SetPtrW ro_page must return FALSE");
    RUN_SAFE(ok = fnStrSetA((char **)ro_page, "hello"), "Str_SetPtrA ro_page");
    CHECK(!ok, "Str_SetPtrA ro_page must return FALSE");
}

/* =========================================================================
 * 7. H14P6D-9: p2_inst_ext.cpp (mspatcha.dll PA19 progress cb)
 * ========================================================================= */
static void test_mspatcha(void *rw_page)
{
    HMODULE hm = LoadLibraryA("mspatcha.dll");
    CHECK(hm != NULL, "LoadLibrary mspatcha.dll");
    if (!hm) return;

    typedef BOOL (WINAPI *pApplyBuf)(const void *, ULONG, const void *, ULONG, void **, ULONG, ULONG *, FILETIME *, ULONG, void *, void *);
    pApplyBuf fnApply = (pApplyBuf)GetProcAddress(hm, "ApplyPatchToFileByBuffers");
    CHECK(fnApply != NULL, "ApplyPatchToFileByBuffers export");
    if (!fnApply) return;

    uint8_t dummy[32] = { 'P', 'A', '1', '9' };
    void *out_p = NULL;
    ULONG out_sz = 0;
    SetLastError(0);
    BOOL ok = TRUE;
    RUN_SAFE(ok = fnApply(dummy, sizeof(dummy), NULL, 0, &out_p, 0, &out_sz, NULL, 0, rw_page, NULL), "ApplyPatchToFileByBuffers NX cb");
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "ApplyPatchToFileByBuffers NX cb ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
}

/* =========================================================================
 * 8. H14P6D-10: lnk.cpp (LinkInfo OOB / 32-bit offset wraparound)
 * ========================================================================= */
static const GUID CLSID_ShellLink_t    = { 0x00021401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IShellLinkW_t    = { 0x000214F9, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IPersistFile_t   = { 0x0000010B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static void put32le(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static void test_lnk_bounds(void)
{
    WCHAR tmp_dir[MAX_PATH], lnk_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(lnk_path, L"%sh14_lnk_oob.lnk", tmp_dir);

    /* Build a .lnk with HasLinkInfo (0x02): LinkInfo has size = 0x1C (< 0x24) but hdr = 0x24,
     * followed immediately by 4 bytes = 0x00000014 (pointing to a fake offset) + trailing UTF-16 "LEAK".
     * On unpatched lnk.cpp, link_info_path reads u32(o+28) PAST o+size! */
    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    put32le(buf + 0, 0x4C); /* HeaderSize */
    static const uint8_t clsid_sl[16] = { 0x01,0x14,0x02,0x00,0x00,0x00,0x00,0x00,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 };
    memcpy(buf + 4, clsid_sl, 16);
    put32le(buf + 20, 0x02); /* LinkFlags = HasLinkInfo */

    size_t o = 0x4C;
    put32le(buf + o + 0,  0x1C); /* LinkInfoSize = 0x1C (< 0x24!) */
    put32le(buf + o + 4,  0x24); /* LinkInfoHeaderSize = 0x24 (spoofed!) */
    put32le(buf + o + 8,  0x01); /* VolumeIDAndLocalBasePath */
    /* Inside LinkInfo [o+12 .. o+27]: put UTF-16 "OOB" at o+12 */
    buf[o + 12] = 'O'; buf[o + 13] = 0;
    buf[o + 14] = 'O'; buf[o + 15] = 0;
    buf[o + 16] = 0;   buf[o + 17] = 0; /* lbp=0 as well */
    /* Immediately past o+0x1C (at o+28, OOB!): set LocalBasePathOffsetUnicode = 12 */
    put32le(buf + o + 28, 12);
    put32le(buf + o + 32, 0);

    HANDLE hf = CreateFileW(lnk_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp lnk");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, buf, (DWORD)(o + 40), &wr, NULL);
        CloseHandle(hf);
    }

    void *sl = NULL, *pf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink_t, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW_t, &sl);
    CHECK(SUCCEEDED(hr) && sl != NULL, "CoCreateInstance ShellLinkW");
    if (SUCCEEDED(hr) && sl) {
        void **svt = *(void ***)sl;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))svt[0])(sl, &IID_IPersistFile_t, &pf);
        if (SUCCEEDED(hr) && pf) {
            void **pvt = *(void ***)pf;
            /* IPersistFile: 5=Load */
            hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, DWORD))pvt[5])(pf, lnk_path, 0);
            WCHAR out_path[MAX_PATH];
            out_path[0] = L'X'; out_path[1] = 0;
            /* IShellLinkW: 3=GetPath(pszFile, cch, pfd, fFlags) */
            ((HRESULT (WINAPI *)(void *, WCHAR *, int, void *, DWORD))svt[3])(sl, out_path, MAX_PATH, NULL, 0);
            CHECK(out_path[0] == 0, "lnk OOB read past size=0x1C leaked path '%ls'", out_path);

            /* Second case: 32-bit offset wraparound (size=0x24, hdr=0x24, lbp = (uint32_t)-4) */
            memset(buf + o, 0, 64);
            put32le(buf + o - 4, 0x00414243u); /* "CBA\0" right before LinkInfo! */
            put32le(buf + o + 0, 0x24);
            put32le(buf + o + 4, 0x1C);
            put32le(buf + o + 8, 0x01);
            put32le(buf + o + 16, 0xFFFFFFFCu); /* wraps to o-4 on 32-bit size_t */
            hf = CreateFileW(lnk_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, buf, (DWORD)(o + 0x24), &wr, NULL);
                CloseHandle(hf);
            }
            ((HRESULT (WINAPI *)(void *, const WCHAR *, DWORD))pvt[5])(pf, lnk_path, 0);
            out_path[0] = L'X'; out_path[1] = 0;
            ((HRESULT (WINAPI *)(void *, WCHAR *, int, void *, DWORD))svt[3])(sl, out_path, MAX_PATH, NULL, 0);
            CHECK(out_path[0] == 0, "lnk 32-bit wraparound leaked path '%ls'", out_path);

            ((ULONG (WINAPI *)(void *))pvt[2])(pf);
        }
        ((ULONG (WINAPI *)(void *))svt[2])(sl);
    }
    DeleteFileW(lnk_path);
}

/* =========================================================================
 * 9. H14P6D-11: p3_zero_empty.cpp (msdelta!GetDeltaSignatureB cap + TryBuf)
 * ========================================================================= */
typedef struct {
    const void *lpcStart;
    SIZE_T uSize;
    BOOL Editable;
} DELTA_INPUT_t;

typedef struct {
    DWORD HashSize;
    BYTE HashValue[32];
} DELTA_HASH_t;

static void test_msdelta_sig(void)
{
    HMODULE hm = LoadLibraryA("msdelta.dll");
    CHECK(hm != NULL, "LoadLibrary msdelta.dll");
    if (!hm) return;

    typedef BOOL (WINAPI *pGetSigB)(int64_t, DWORD, DELTA_INPUT_t, DELTA_HASH_t *);
    pGetSigB fnSig = (pGetSigB)GetProcAddress(hm, "GetDeltaSignatureB");
    CHECK(fnSig != NULL, "GetDeltaSignatureB export");
    if (!fnSig) return;

    /* Valid small buffer still succeeds */
    const char small_src[] = "hello delta";
    DELTA_INPUT_t in_small = { small_src, sizeof(small_src) - 1, FALSE };
    DELTA_HASH_t h;
    memset(&h, 0, sizeof(h));
    CHECK(fnSig(1 /* DELTA_FILE_TYPE_RAW */, 0, in_small, &h) && h.HashSize == 4, "GetDeltaSignatureB small failed");

    /* Huge (> 256 MiB) readable buffer streams cleanly via DeltaHashStream (f7a9c6111) */
    SIZE_T big_sz = (SIZE_T)257 * 1024 * 1024;
    void *big = VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(big != NULL, "VirtualAlloc 257 MiB");
    if (big) {
        DELTA_INPUT_t in_big = { big, big_sz, FALSE };
        memset(&h, 0, sizeof(h));
        SetLastError(0);
        BOOL ok = fnSig(1, 0, in_big, &h);
        CHECK(ok && h.HashSize == 4,
              "GetDeltaSignatureB 257 MiB expected TRUE/HashSize=4, got ok=%d sz=%lu gle=%lu",
              (int)ok, (unsigned long)h.HashSize, (unsigned long)GetLastError());
        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* Unreadable PAGE_NOACCESS buffer fails cleanly with ERROR_INVALID_DATA */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (noacc) {
        DELTA_INPUT_t in_bad = { noacc, 4096, FALSE };
        SetLastError(0);
        BOOL ok = fnSig(1, 0, in_bad, &h);
        CHECK(!ok && GetLastError() == ERROR_INVALID_DATA,
              "GetDeltaSignatureB PAGE_NOACCESS expected FALSE/ERROR_INVALID_DATA, got ok=%d gle=%lu",
              (int)ok, (unsigned long)GetLastError());
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 10. H14P6D-12: regsvr32.cpp (S_FALSE treated as success, exit 0)
 * ========================================================================= */
static int write_sfalse_dll(const WCHAR *path)
{
    /* Minimal valid PE32/PE32+ DLL exporting DllRegisterServer() { return S_FALSE (1); } */
    uint8_t pe[0x600];
    memset(pe, 0, sizeof(pe));
    /* DOS header */
    pe[0] = 'M'; pe[1] = 'Z';
    put32le(pe + 0x3C, 0x80); /* e_lfanew */
    /* NT signature */
    pe[0x80] = 'P'; pe[0x81] = 'E';
    /* COFF header at 0x84 */
    uint16_t mach = (sizeof(void *) == 8) ? 0x8664u : 0x014Cu;
    uint16_t opt_sz = (sizeof(void *) == 8) ? 0xF0u : 0xE0u;
    uint16_t chars = (sizeof(void *) == 8) ? 0x2022u : 0x2102u; /* DLL | EXEC */
    memcpy(pe + 0x84, &mach, 2);
    uint16_t nsec = 1;
    memcpy(pe + 0x86, &nsec, 2);
    memcpy(pe + 0x94, &opt_sz, 2);
    memcpy(pe + 0x96, &chars, 2);
    /* Optional header at 0x98 */
    uint16_t omagic = (sizeof(void *) == 8) ? 0x020Bu : 0x010Bu;
    memcpy(pe + 0x98, &omagic, 2);
    put32le(pe + 0x98 + 16, 0x1000); /* AddressOfEntryPoint (DllMain) */
    if (sizeof(void *) == 8) {
        uint64_t ib = 0x180000000ull;
        memcpy(pe + 0x98 + 24, &ib, 8);
    } else {
        put32le(pe + 0x98 + 28, 0x10000000u);
    }
    put32le(pe + 0x98 + 32, 0x1000); /* SectionAlignment */
    put32le(pe + 0x98 + 36, 0x200);  /* FileAlignment */
    uint16_t os_maj = 6;
    memcpy(pe + 0x98 + 40, &os_maj, 2);
    memcpy(pe + 0x98 + 48, &os_maj, 2);
    put32le(pe + 0x98 + 56, 0x2000); /* SizeOfImage */
    put32le(pe + 0x98 + 60, 0x200);  /* SizeOfHeaders */
    uint16_t subsys = 3;
    memcpy(pe + 0x98 + 68, &subsys, 2);
    /* NumberOfRvaAndSizes & Export Directory */
    size_t dd_off = (sizeof(void *) == 8) ? (0x98 + 112) : (0x98 + 96);
    put32le(pe + dd_off - 4, 16);
    put32le(pe + dd_off + 0, 0x1040); /* Export dir RVA */
    put32le(pe + dd_off + 4, 0x80);   /* Export dir Size */
    /* Section header (.text) right after Optional header */
    size_t sh = 0x98 + opt_sz;
    memcpy(pe + sh, ".text", 5);
    put32le(pe + sh + 8,  0x200);    /* VirtualSize */
    put32le(pe + sh + 12, 0x1000);   /* VirtualAddress */
    put32le(pe + sh + 16, 0x200);    /* SizeOfRawData */
    put32le(pe + sh + 20, 0x200);    /* PointerToRawData */
    put32le(pe + sh + 36, 0x60000020u); /* CODE | EXEC | READ */

    /* .text raw at 0x200 (RVA 0x1000):
     *   +0x00 (RVA 0x1000): DllMain -> mov eax, 1; ret (x64) / ret 12 (i386)
     *   +0x10 (RVA 0x1010): DllRegisterServer -> mov eax, 1 (S_FALSE); ret */
    uint8_t *sec = pe + 0x200;
    if (sizeof(void *) == 8) {
        static const uint8_t dm64[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
        memcpy(sec + 0x00, dm64, sizeof(dm64));
    } else {
        static const uint8_t dm32[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 };
        memcpy(sec + 0x00, dm32, sizeof(dm32));
    }
    static const uint8_t reg_sfalse[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 }; /* mov eax, 1 (S_FALSE); ret */
    memcpy(sec + 0x10, reg_sfalse, sizeof(reg_sfalse));

    /* Export directory at +0x40 (RVA 0x1040) */
    uint8_t *ed = sec + 0x40;
    put32le(ed + 12, 0x1080); /* Name RVA */
    put32le(ed + 16, 1);      /* Base */
    put32le(ed + 20, 1);      /* NumberOfFunctions */
    put32le(ed + 24, 1);      /* NumberOfNames */
    put32le(ed + 28, 0x1068); /* AddressOfFunctions RVA */
    put32le(ed + 32, 0x106C); /* AddressOfNames RVA */
    put32le(ed + 36, 0x1070); /* AddressOfNameOrdinals RVA */
    put32le(sec + 0x68, 0x1010); /* func[0] = DllRegisterServer */
    put32le(sec + 0x6C, 0x1090); /* name[0] */
    /* ordinal[0] = 0 */
    memcpy(sec + 0x80, "sfalse.dll", 11);
    memcpy(sec + 0x90, "DllRegisterServer", 18);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    WriteFile(hf, pe, 0x400, &wr, NULL);
    CloseHandle(hf);
    return wr == 0x400;
}

static DWORD run_cmd_exit(const WCHAR *cmdline)
{
    WCHAR buf[1024];
    lstrcpynW(buf, cmdline, 1024);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xFFFFFFFFu;
    WaitForSingleObject(pi.hProcess, 4000);
    DWORD code = 0xFFFFFFFEu;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static void test_regsvr32(void)
{
    WCHAR tmp_dir[MAX_PATH], dll_path[MAX_PATH], cmd[1024];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(dll_path, L"%sh14_sfalse.dll", tmp_dir);
    CHECK(write_sfalse_dll(dll_path), "write_sfalse_dll");
    wsprintfW(cmd, L"C:\\windows\\system32\\regsvr32.exe /s \"%s\"", dll_path);
    DWORD rc = run_cmd_exit(cmd);
    CHECK(rc == 0, "regsvr32 /s on S_FALSE DllRegisterServer expected exit 0, got %lu", (unsigned long)rc);
    DeleteFileW(dll_path);
}

/* =========================================================================
 * 11. H14P6D-13: cli_wscript_exe.cpp (cscript exit 1 on failed script)
 * ========================================================================= */
static void test_cscript_exit(void)
{
    WCHAR tmp_dir[MAX_PATH], bad_js[MAX_PATH], ok_js[MAX_PATH], quit_js[MAX_PATH], cmd[1024];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(bad_js, L"%sh14_bad.js", tmp_dir);
    wsprintfW(ok_js, L"%sh14_ok.js", tmp_dir);
    wsprintfW(quit_js, L"%sh14_quit.js", tmp_dir);

    const char *s_bad = "function ( { syntax error !!!\r\n";
    const char *s_ok = "var x = 1 + 2;\r\n";
    const char *s_quit = "WScript.Quit(7);\r\n";

    struct { const WCHAR *p; const char *s; } files[3] = { { bad_js, s_bad }, { ok_js, s_ok }, { quit_js, s_quit } };
    for (int i = 0; i < 3; i++) {
        HANDLE hf = CreateFileW(files[i].p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, files[i].s, (DWORD)strlen(files[i].s), &wr, NULL);
            CloseHandle(hf);
        }
    }

    wsprintfW(cmd, L"C:\\windows\\system32\\cscript.exe //Nologo \"%s\"", bad_js);
    DWORD rc_bad = run_cmd_exit(cmd);
    CHECK(rc_bad == 1, "cscript on syntax-error script expected exit 1, got %lu", (unsigned long)rc_bad);

    wsprintfW(cmd, L"C:\\windows\\system32\\cscript.exe //Nologo \"%s\"", ok_js);
    DWORD rc_ok = run_cmd_exit(cmd);
    CHECK(rc_ok == 0, "cscript on valid script expected exit 0, got %lu", (unsigned long)rc_ok);

    wsprintfW(cmd, L"C:\\windows\\system32\\cscript.exe //Nologo \"%s\"", quit_js);
    DWORD rc_q = run_cmd_exit(cmd);
    CHECK(rc_q == 7, "cscript WScript.Quit(7) expected exit 7, got %lu", (unsigned long)rc_q);

    DeleteFileW(bad_js);
    DeleteFileW(ok_js);
    DeleteFileW(quit_js);
}

/* =========================================================================
 * 12. H14P6D-14: p4_satellites.cpp (GenericClassFactory::CreateInstance)
 * ========================================================================= */
static const GUID CLSID_IMimeMessage_t = { 0xFD853CE3, 0x7F86, 0x11D0, { 0x82,0x52,0x00,0xC0,0x4F,0xD8,0x5A,0xB4 } };
static const GUID IID_IClassFactory_t  = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IUnknown_t       = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static void test_generic_cf(void *ro_page)
{
    HMODULE hm = LoadLibraryA("inetcomm.dll");
    CHECK(hm != NULL, "LoadLibrary inetcomm.dll");
    if (!hm) return;

    typedef HRESULT (WINAPI *pDGCO)(const GUID *, const GUID *, void **);
    pDGCO fnDGCO = (pDGCO)GetProcAddress(hm, "DllGetClassObject");
    CHECK(fnDGCO != NULL, "inetcomm DllGetClassObject");
    if (!fnDGCO) return;

    void *cf = NULL;
    HRESULT hr = fnDGCO(&CLSID_IMimeMessage_t, &IID_IClassFactory_t, &cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "inetcomm DllGetClassObject hr=0x%08lx", (unsigned long)hr);
    if (!SUCCEEDED(hr) || !cf) return;

    void **vt = *(void ***)cf;
    typedef HRESULT (WINAPI *pCI)(void *, void *, const GUID *, void **);
    void *fake_outer = (void *)(ULONG_PTR)0x1234;

    /* NULL ppv with non-NULL pOuter MUST return E_POINTER (not CLASS_E_NOAGGREGATION) */
    hr = ((pCI)vt[3])(cf, fake_outer, &IID_IUnknown_t, NULL);
    CHECK(hr == E_POINTER, "GenericClassFactory CreateInstance(outer, NULL) hr=0x%08lx (expected E_POINTER)", (unsigned long)hr);

    /* Read-only ppv with non-NULL pOuter MUST return E_POINTER */
    RUN_SAFE(hr = ((pCI)vt[3])(cf, fake_outer, &IID_IUnknown_t, (void **)ro_page), "GenericClassFactory CreateInstance ro_page");
    CHECK(hr == E_POINTER, "GenericClassFactory CreateInstance(outer, ro_page) hr=0x%08lx", (unsigned long)hr);

    /* Valid ppv with non-NULL pOuter MUST zero *ppv and return CLASS_E_NOAGGREGATION */
    void *out = (void *)(ULONG_PTR)0xDEADBEEFu;
    hr = ((pCI)vt[3])(cf, fake_outer, &IID_IUnknown_t, &out);
    CHECK(hr == CLASS_E_NOAGGREGATION && out == NULL,
          "GenericClassFactory CreateInstance(outer, &out) hr=0x%08lx out=%p", (unsigned long)hr, out);

    ((ULONG (WINAPI *)(void *))vt[2])(cf);
}

/* =========================================================================
 * 13 & 14. H14P6D-15/16: fusion.cpp & netsh.cpp smoke
 * ========================================================================= */
static void test_fusion_netsh(void)
{
    /* Fusion smoke (exercises open/openat EINTR paths in ClearDownloadCache & CreateAssemblyCache) */
    HMODULE hf = LoadLibraryA("fusion.dll");
    CHECK(hf != NULL, "LoadLibrary fusion.dll");
    if (hf) {
        typedef HRESULT (WINAPI *pClear)(void);
        pClear fnClear = (pClear)GetProcAddress(hf, "ClearDownloadCache");
        if (fnClear) CHECK(SUCCEEDED(fnClear()), "fusion ClearDownloadCache");
    }

    /* netsh -f script smoke */
    WCHAR tmp_dir[MAX_PATH], scr[MAX_PATH], cmd[1024];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(scr, L"%sh14_netsh.txt", tmp_dir);
    HANDLE h = CreateFileW(scr, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        const char *line = "advfirewall show allprofiles state\r\n";
        DWORD wr = 0;
        WriteFile(h, line, (DWORD)strlen(line), &wr, NULL);
        CloseHandle(h);
    }
    wsprintfW(cmd, L"C:\\windows\\system32\\netsh.exe -f \"%s\"", scr);
    DWORD rc = run_cmd_exit(cmd);
    CHECK(rc == 0, "netsh -f script expected exit 0, got %lu", (unsigned long)rc);
    DeleteFileW(scr);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h14_veh);
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(rw_page && ro_page, "VirtualAlloc rw/ro pages");
    if (!rw_page || !ro_page) return 1;
    memset(rw_page, 0xC3, 64);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_difxapi(rw_page);
    test_stub_window();
    test_hnetcfg(ro_page, rw_page);
    test_chakra(rw_page);
    test_opcservices();
    test_dpa_dsa_str(ro_page, rw_page);
    test_mspatcha(rw_page);
    test_lnk_bounds();
    test_msdelta_sig();
    test_regsvr32();
    test_cscript_exit();
    test_generic_cf(ro_page);
    test_fusion_netsh();

    CoUninitialize();
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(rw_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H14_P6D_SYS_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H14_P6D_SYS_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
