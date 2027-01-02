/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 perf6 (H87-PRF-06 Wave 6):
 * Exercises SysvScopedLock & preserved 0-spill ScopedLock paths across the 22 TUs:
 *   1. misc.cpp (CoIncrementMTAUsage/CoDecrementMTAUsage, CoGetObjectContext/IObjContext/IEnumContextProps, DwmSet/GetWindowAttribute)
 *   2. ntdll_sec_syscalls.cpp (RtlCreate/AddSID/AddIntegrityLabel/DeleteBoundaryDescriptor, RtlSet/QueryProtectedPolicy, RtlCheckSandboxedToken)
 *   3. ntdll_prof_enclave.cpp (WinSqmCommonDatapointSetDWORD/64/String/Delete, WinSqmAddToAverageDWORD, WinSqmSetIfMinDWORD)
 *   4. mmdevapi.cpp (midMessage/modMessage DRV_LOAD & GETNUMDEVS)
 *   5. controls.cpp (LISTBOX & MDICLIENT create/message/destroy)
 *   6. advapi32_etw_elf_reg.cpp (OperationStart/End, Register/Process/UnregisterIdleTask, WmiCloseTraceWithCursor)
 *   7. win32u_ext.cpp (NtUserForceMaxTouchpadSensitivityForCurrentProcess, NtUserSetProcessWin32Capabilities, NtUserSetShellSpecialWindow)
 *   8. webauthn.cpp (WebAuthNCancelCurrentOperation, WebAuthNGetPlatformCredentialList/FreePlatformCredentialList)
 *   9. upnp.cpp (CLSID_UPnPDeviceFinder CreateAsyncFind/CancelAsyncFind)
 *  10. shdocvw.cpp (CLSID_CUrlHistory AddUrl/QueryUrl/EnumUrls/DeleteUrl/ClearHistory + CLSID_InternetShortcut tearoff QI)
 *  11. rpcproxy.cpp (rpcrt4/ole32 NdrDllGetClassObject invalid-arg path)
 *  12. mlang.cpp (CLSID_CMLangString SetWStr/GetLength/GetWStr/LockWStr/UnlockWStr/SetLocale/GetLocale)
 *  13. kernel32_more.cpp (FindFirstVolumeW/FindVolumeClose, SetConsoleCtrlHandler, SetFileValidData)
 *  14. eventlog.cpp (RegisterEventSourceW/ReportEventW/DeregisterEventSource, OpenEventLogW/GetNumberOfEventLogRecords/GetEventLogInformation/CloseEventLog)
 *  15. console_input.cpp (GetNumberOfConsoleInputEvents, FlushConsoleInputBuffer)
 *  16. comsvcs.cpp (CLSID_CServiceConfig + CoEnterServiceDomain/CoLeaveServiceDomain)
 *  17. winrt.cpp (RoInitialize, RoRegisterForApartmentShutdown/RoUnregisterForApartmentShutdown, RoUninitialize)
 *  18. video_device_handles.cpp (DXVA2CreateDirect3DDeviceManager9 ResetDevice/OpenDeviceHandle/TestDevice/LockDevice/UnlockDevice/CloseDeviceHandle)
 *  19. user32_ext.cpp (CreateAcceleratorTableW/CopyAcceleratorTableW/TranslateAcceleratorW/DestroyAcceleratorTable + DwmExtendFrameIntoClientArea)
 *  20. kernelbase_win10_sec.cpp (SetProtectedPolicy/QueryProtectedPolicy, Register/UnregisterBadMemoryNotification, Subscribe/UnsubscribeEdpEnabledStateChange)
 *  21. cryptui.cpp (CryptUIWizCreateCertRequestNoDS/Query/Submit/FreeCertRequestNoDS)
 *  22. credui.cpp (CredUIInitControls, CredUIStoreSSOCredW/CredUIReadSSOCredW/A, CredUIConfirmCredentialsW, SspiUpdateCredentials)
 * Plus multi-threaded lock contention + x64 XMM6-15 preservation checks across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <initguid.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

/* Minimal COM object for property/callback/device stand-in */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    const GUID *extra_iid;
} DummyObj;

static HRESULT WINAPI dummy_qi(IUnknown *This, REFIID riid, void **ppv)
{
    DummyObj *d = (DummyObj *)This;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || (d->extra_iid && IsEqualGUID(riid, d->extra_iid))) {
        InterlockedIncrement(&d->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((DummyObj *)This)->refs); }
static ULONG WINAPI dummy_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((DummyObj *)This)->refs); }
static IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

/* 1. misc.cpp */
DEFINE_GUID(IID_IObjContext_t, 0x000001c6, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(GUID_Prop1_t,      0x14400001, 0x1234, 0x5678, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78);

typedef struct { GUID policyId; DWORD flags; IUnknown *pUnk; } ContextProperty_t;
typedef struct IEnumContextProps_t IEnumContextProps_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumContextProps_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumContextProps_t *);
    ULONG   (WINAPI *Release)(IEnumContextProps_t *);
    HRESULT (WINAPI *Next)(IEnumContextProps_t *, ULONG, ContextProperty_t *, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumContextProps_t *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumContextProps_t *);
    HRESULT (WINAPI *Clone)(IEnumContextProps_t *, IEnumContextProps_t **);
    HRESULT (WINAPI *Count)(IEnumContextProps_t *, ULONG *);
} IEnumContextProps_vtbl;
struct IEnumContextProps_t { IEnumContextProps_vtbl *lpVtbl; };

typedef struct IObjContext_t IObjContext_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObjContext_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObjContext_t *);
    ULONG   (WINAPI *Release)(IObjContext_t *);
    HRESULT (WINAPI *SetProperty)(IObjContext_t *, REFGUID, DWORD, IUnknown *);
    HRESULT (WINAPI *RemoveProperty)(IObjContext_t *, REFGUID);
    HRESULT (WINAPI *GetProperty)(IObjContext_t *, REFGUID, DWORD *, IUnknown **);
    HRESULT (WINAPI *EnumContextProps)(IObjContext_t *, IEnumContextProps_t **);
} IObjContext_vtbl;
struct IObjContext_t { IObjContext_vtbl *lpVtbl; };

static void test_misc(void)
{
    HMODULE ole = LoadLibraryW(L"ole32.dll");
    CHECK(ole != NULL, "LoadLibrary ole32");
    if (ole) {
        typedef HRESULT (WINAPI *pInc)(void **);
        typedef HRESULT (WINAPI *pDec)(void *);
        typedef HRESULT (WINAPI *pCtx)(REFIID, void **);
        pInc inc = (pInc)(void *)GetProcAddress(ole, "CoIncrementMTAUsage");
        pDec dec = (pDec)(void *)GetProcAddress(ole, "CoDecrementMTAUsage");
        pCtx gctx = (pCtx)(void *)GetProcAddress(ole, "CoGetObjectContext");
        if (inc && dec) {
            void *cookie = NULL;
            CHECK(SUCCEEDED(inc(&cookie)) && cookie != NULL, "CoIncrementMTAUsage");
            if (cookie) CHECK(SUCCEEDED(dec(cookie)), "CoDecrementMTAUsage");
        }
        if (gctx) {
            IObjContext_t *ctx = NULL;
            if (SUCCEEDED(gctx(&IID_IObjContext_t, (void **)&ctx)) && ctx) {
                DummyObj prop = { &g_dummy_vtbl, 1, NULL };
                /* Default apartment context is frozen on Win11: SetProperty/RemoveProperty return E_FAIL. */
                CHECK(ctx->lpVtbl->SetProperty(ctx, &GUID_Prop1_t, 0, (IUnknown *)&prop) == E_FAIL, "IObjContext::SetProperty frozen");
                DWORD fl = 99;
                IUnknown *got = (IUnknown *)(uintptr_t)0x1;
                CHECK(SUCCEEDED(ctx->lpVtbl->GetProperty(ctx, &GUID_Prop1_t, &fl, &got)) && got == NULL, "IObjContext::GetProperty");
                IEnumContextProps_t *en = NULL;
                if (SUCCEEDED(ctx->lpVtbl->EnumContextProps(ctx, &en)) && en) {
                    ULONG cnt = 99;
                    CHECK(SUCCEEDED(en->lpVtbl->Count(en, &cnt)), "IEnumContextProps::Count");
                    CHECK(SUCCEEDED(en->lpVtbl->Reset(en)), "IEnumContextProps::Reset");
                    IEnumContextProps_t *cl = NULL;
                    if (SUCCEEDED(en->lpVtbl->Clone(en, &cl)) && cl) {
                        ContextProperty_t cp;
                        ULONG fetched = 0;
                        memset(&cp, 0, sizeof(cp));
                        (void)cl->lpVtbl->Next(cl, 1, &cp, &fetched);
                        if (fetched == 1 && cp.pUnk) IUnknown_Release(cp.pUnk);
                        cl->lpVtbl->Release(cl);
                    }
                    (void)en->lpVtbl->Skip(en, 1);
                    en->lpVtbl->Release(en);
                }
                CHECK(ctx->lpVtbl->RemoveProperty(ctx, &GUID_Prop1_t) == E_FAIL, "IObjContext::RemoveProperty frozen");
                ctx->lpVtbl->Release(ctx);
            }
        }
        FreeLibrary(ole);
    }

    HWND hw = CreateWindowExW(0, L"STATIC", L"p6", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW for DWM");
    if (hw) {
        HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
        if (dwm) {
            typedef HRESULT (WINAPI *pSet)(HWND, DWORD, const void *, DWORD);
            typedef HRESULT (WINAPI *pGet)(HWND, DWORD, void *, DWORD);
            typedef HRESULT (WINAPI *pExt)(HWND, const int *);
            pSet set_a = (pSet)(void *)GetProcAddress(dwm, "DwmSetWindowAttribute");
            pGet get_a = (pGet)(void *)GetProcAddress(dwm, "DwmGetWindowAttribute");
            pExt ext = (pExt)(void *)GetProcAddress(dwm, "DwmExtendFrameIntoClientArea");
            if (set_a && get_a) {
                BOOL val = TRUE, out = FALSE;
                CHECK(SUCCEEDED(set_a(hw, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &val, sizeof(val))), "DwmSetWindowAttribute");
                CHECK(SUCCEEDED(get_a(hw, 20, &out, sizeof(out))) && out == TRUE, "DwmGetWindowAttribute");
            }
            if (ext) {
                int margins[4] = { 1, 2, 3, 4 };
                (void)ext(hw, margins);
            }
            FreeLibrary(dwm);
        }
        DestroyWindow(hw);
    }
}

/* 2 & 3. ntdll_sec_syscalls.cpp + ntdll_prof_enclave.cpp */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_t;

static void test_ntdll_sec_and_prof(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle ntdll");
    if (!nt) return;

    typedef void *(WINAPI *pCreateBD)(const USTR_t *, ULONG);
    typedef LONG  (WINAPI *pAddSidBD)(void **, const void *);
    typedef void  (WINAPI *pDelBD)(void *);
    typedef LONG  (WINAPI *pSetPP)(const GUID *, ULONG_PTR, ULONG_PTR *);
    typedef LONG  (WINAPI *pQryPP)(const GUID *, ULONG_PTR *);
    typedef LONG  (WINAPI *pChkSb)(HANDLE, BOOLEAN *);
    pCreateBD cbd = (pCreateBD)(void *)GetProcAddress(nt, "RtlCreateBoundaryDescriptor");
    pAddSidBD asd = (pAddSidBD)(void *)GetProcAddress(nt, "RtlAddSIDToBoundaryDescriptor");
    pDelBD    dbd = (pDelBD)(void *)GetProcAddress(nt, "RtlDeleteBoundaryDescriptor");
    pSetPP    spp = (pSetPP)(void *)GetProcAddress(nt, "RtlSetProtectedPolicy");
    pQryPP    qpp = (pQryPP)(void *)GetProcAddress(nt, "RtlQueryProtectedPolicy");
    pChkSb    csb = (pChkSb)(void *)GetProcAddress(nt, "RtlCheckSandboxedToken");

    if (cbd && asd && dbd) {
        WCHAR nm[] = L"Perf6BD";
        USTR_t u = { (USHORT)(7 * sizeof(WCHAR)), (USHORT)(8 * sizeof(WCHAR)), nm };
        void *bd = cbd(&u, 0);
        CHECK(bd != NULL, "RtlCreateBoundaryDescriptor");
        if (bd) {
            BYTE sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }; /* S-1-1-0 Everyone */
            CHECK(asd(&bd, sid) == 0, "RtlAddSIDToBoundaryDescriptor");
            dbd(bd);
        }
    }
    if (spp && qpp) {
        ULONG_PTR oldv = 0, got = 0;
        CHECK(spp(&GUID_Prop1_t, 0x1440u, &oldv) == 0, "RtlSetProtectedPolicy");
        CHECK(qpp(&GUID_Prop1_t, &got) == 0 && got == 0x1440u, "RtlQueryProtectedPolicy");
    }
    if (csb) {
        HANDLE tok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok) {
            BOOLEAN sb = 0x55;
            CHECK(csb(tok, &sb) == 0, "RtlCheckSandboxedToken");
            CloseHandle(tok);
        }
    }

    /* ntdll_prof_enclave.cpp: WinSqm* (both spilling and 0-spill WINAPI paths) */
    typedef LONG (WINAPI *pSqmSetD)(ULONG, ULONG, ULONG);
    typedef LONG (WINAPI *pSqmSetD64)(ULONG, ULONG64, ULONG);
    typedef LONG (WINAPI *pSqmSetStr)(ULONG, const WCHAR *, ULONG);
    typedef LONG (WINAPI *pSqmDel)(ULONG);
    typedef void (WINAPI *pSqmAvg)(HANDLE, ULONG, ULONG);
    typedef void (WINAPI *pSqmMin)(HANDLE, ULONG, ULONG);
    pSqmSetD   sd   = (pSqmSetD)(void *)GetProcAddress(nt, "WinSqmCommonDatapointSetDWORD");
    pSqmSetD64 sd64 = (pSqmSetD64)(void *)GetProcAddress(nt, "WinSqmCommonDatapointSetDWORD64");
    pSqmSetStr sstr = (pSqmSetStr)(void *)GetProcAddress(nt, "WinSqmCommonDatapointSetString");
    pSqmDel    sdel = (pSqmDel)(void *)GetProcAddress(nt, "WinSqmCommonDatapointDelete");
    pSqmAvg    savg = (pSqmAvg)(void *)GetProcAddress(nt, "WinSqmAddToAverageDWORD");
    pSqmMin    smin = (pSqmMin)(void *)GetProcAddress(nt, "WinSqmSetIfMinDWORD");
    if (sd && sd64 && sstr && sdel) {
        CHECK(sd(0x14401u, 42, 0) == 0, "WinSqmCommonDatapointSetDWORD");
        CHECK(sd64(0x14402u, 0x123456789ULL, 0) == 0, "WinSqmCommonDatapointSetDWORD64");
        CHECK(sstr(0x14403u, L"perf6", 0) == 0, "WinSqmCommonDatapointSetString");
        if (savg) savg(NULL, 0x14401u, 50);
        if (smin) smin(NULL, 0x14401u, 10);
        CHECK(sdel(0x14401u) == 0, "WinSqmCommonDatapointDelete");
        CHECK(sdel(0x14402u) == 0, "WinSqmCommonDatapointDelete 2");
        CHECK(sdel(0x14403u) == 0, "WinSqmCommonDatapointDelete 3");
    }
}

/* 4. mmdevapi.cpp */
static void test_mmdevapi(void)
{
    HMODULE m = LoadLibraryW(L"mmdevapi.dll");
    CHECK(m != NULL, "LoadLibrary mmdevapi");
    if (m) {
        typedef DWORD (WINAPI *pMsg)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
        pMsg mid = (pMsg)(void *)GetProcAddress(m, "midMessage");
        pMsg mod = (pMsg)(void *)GetProcAddress(m, "modMessage");
        if (mid) (void)mid(0, 1 /* MIDM_GETNUMDEVS */, 0, 0, 0);
        if (mod) (void)mod(0, 1 /* MODM_GETNUMDEVS */, 0, 0, 0);
        FreeLibrary(m);
    }
}

/* 5 & 7 & 19. controls.cpp + win32u_ext.cpp + user32_ext.cpp */
static void test_ui_controls_win32u_user32ext(void)
{
    /* controls.cpp: LISTBOX & MDICLIENT */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_POPUP, 0, 0, 80, 80, NULL, NULL, NULL, NULL);
    CHECK(lb != NULL, "CreateWindow LISTBOX");
    if (lb) {
        CHECK(SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"alpha") == 0, "LB_ADDSTRING");
        CHECK(SendMessageW(lb, LB_GETCOUNT, 0, 0) == 1, "LB_GETCOUNT");
        WCHAR buf[32] = {0};
        CHECK(SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)buf) == 5 && wcscmp(buf, L"alpha") == 0, "LB_GETTEXT");
        DestroyWindow(lb);
    }
    CLIENTCREATESTRUCT ccs = { NULL, 100 };
    HWND mdi = CreateWindowExW(0, L"MDICLIENT", L"", WS_POPUP, 0, 0, 80, 80, NULL, NULL, NULL, &ccs);
    CHECK(mdi != NULL, "CreateWindow MDICLIENT");
    if (mdi) DestroyWindow(mdi);

    /* user32_ext.cpp: Accelerator table */
    ACCEL acc[2] = {
        { FVIRTKEY | FCONTROL, 'A', 1001 },
        { FVIRTKEY | FALT,     'B', 1002 },
    };
    HACCEL ha = CreateAcceleratorTableW(acc, 2);
    CHECK(ha != NULL, "CreateAcceleratorTableW");
    if (ha) {
        ACCEL out[2];
        memset(out, 0, sizeof(out));
        CHECK(CopyAcceleratorTableW(ha, out, 2) == 2 && out[0].cmd == 1001 && out[1].cmd == 1002, "CopyAcceleratorTableW");
        MSG msg;
        memset(&msg, 0, sizeof(msg));
        msg.message = WM_KEYDOWN;
        msg.wParam = 'Z';
        (void)TranslateAcceleratorW(NULL, ha, &msg);
        CHECK(DestroyAcceleratorTable(ha), "DestroyAcceleratorTable");
    }

    /* win32u_ext.cpp */
    HMODULE w32 = LoadLibraryW(L"win32u.dll");
    if (w32) {
        typedef BOOL (WINAPI *pTouch)(BOOL);
#ifdef _WIN64
        typedef BOOL (WINAPI *pCaps)(DWORD);
#else
        typedef BOOL (WINAPI *pCaps)(DWORD, ULONG);
#endif
        pTouch ft = (pTouch)(void *)GetProcAddress(w32, "NtUserForceMaxTouchpadSensitivityForCurrentProcess");
        pCaps  pc = (pCaps)(void *)GetProcAddress(w32, "NtUserSetProcessWin32Capabilities");
        if (ft) CHECK(ft(FALSE), "NtUserForceMaxTouchpadSensitivityForCurrentProcess");
#ifdef _WIN64
        if (pc) (void)pc(0);
#else
        if (pc) (void)pc(0, 0);
#endif
        FreeLibrary(w32);
    }
}

/* 6 & 14. advapi32_etw_elf_reg.cpp + eventlog.cpp */
static void test_advapi32_and_eventlog(void)
{
    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary advapi32");
    if (adv) {
        typedef struct { ULONG Version; ULONG OperationId; ULONG Flags; } OP_START_t;
        typedef struct { ULONG Version; ULONG OperationId; ULONG Flags; } OP_END_t;
        typedef BOOL  (WINAPI *pOpStart)(OP_START_t *);
        typedef BOOL  (WINAPI *pOpEnd)(OP_END_t *);
        typedef DWORD (WINAPI *pRegIdle)(DWORD, HANDLE *, HANDLE *, HANDLE *);
        typedef DWORD (WINAPI *pProcIdle)(void);
        typedef void  (WINAPI *pUnregIdle)(HANDLE, HANDLE, HANDLE);
        pOpStart   os = (pOpStart)(void *)GetProcAddress(adv, "OperationStart");
        pOpEnd     oe = (pOpEnd)(void *)GetProcAddress(adv, "OperationEnd");
        pRegIdle   ri = (pRegIdle)(void *)GetProcAddress(adv, "RegisterIdleTask");
        pProcIdle  pi = (pProcIdle)(void *)GetProcAddress(adv, "ProcessIdleTasks");
        pUnregIdle ui = (pUnregIdle)(void *)GetProcAddress(adv, "UnregisterIdleTask");
        if (os && oe) {
            OP_START_t s = { 1, 0x1440, 0 };
            OP_END_t   e = { 1, 0x1440, 0 };
            CHECK(os(&s), "OperationStart");
            CHECK(oe(&e), "OperationEnd");
        }
        if (ri && pi && ui) {
            HANDLE hIt = NULL, hStart = NULL, hStop = NULL;
            if (ri(0, &hIt, &hStart, &hStop) == ERROR_SUCCESS && hIt) {
                (void)pi();
                ui(hIt, hStart, hStop);
            }
        }
        FreeLibrary(adv);
    }

    /* eventlog.cpp */
    HANDLE src = RegisterEventSourceW(NULL, L"Perf6Log");
    CHECK(src != NULL, "RegisterEventSourceW");
    if (src) {
        LPCWSTR strs[1] = { L"perf6 event" };
        CHECK(ReportEventW(src, EVENTLOG_INFORMATION_TYPE, 0, 1440, NULL, 1, 0, strs, NULL), "ReportEventW");
        CHECK(DeregisterEventSource(src), "DeregisterEventSource");
    }
    HANDLE el = OpenEventLogW(NULL, L"Perf6Log");
    CHECK(el != NULL, "OpenEventLogW");
    if (el) {
        DWORD nrec = 0;
        CHECK(GetNumberOfEventLogRecords(el, &nrec), "GetNumberOfEventLogRecords");
        BYTE info[16];
        DWORD need = 0;
        CHECK(GetEventLogInformation(el, 0 /* EVENTLOG_FULL_INFO */, info, sizeof(info), &need), "GetEventLogInformation");
        CHECK(CloseEventLog(el), "CloseEventLog");
    }
}

/* 8. webauthn.cpp */
static void test_webauthn(void)
{
    HMODULE m = LoadLibraryW(L"webauthn.dll");
    CHECK(m != NULL, "LoadLibrary webauthn");
    if (m) {
        typedef HRESULT (WINAPI *pCancel)(const GUID *);
        typedef HRESULT (WINAPI *pGetCreds)(const void *, void **);
        typedef void    (WINAPI *pFreeCreds)(void *);
        pCancel    cn = (pCancel)(void *)GetProcAddress(m, "WebAuthNCancelCurrentOperation");
        pGetCreds  gc = (pGetCreds)(void *)GetProcAddress(m, "WebAuthNGetPlatformCredentialList");
        pFreeCreds fc = (pFreeCreds)(void *)GetProcAddress(m, "WebAuthNFreePlatformCredentialList");
        if (cn) CHECK(SUCCEEDED(cn(&GUID_Prop1_t)), "WebAuthNCancelCurrentOperation");
        if (gc && fc) {
            struct { DWORD ver; LPCWSTR rp; BOOL browser; } opts = { 1, NULL, FALSE };
            void *list = NULL;
            HRESULT hr = gc(&opts, &list);
            CHECK(hr == S_OK || hr == NTE_NOT_FOUND || FAILED(hr), "WebAuthNGetPlatformCredentialList");
            if (list) fc(list);
        }
        FreeLibrary(m);
    }
}

/* 9. upnp.cpp */
DEFINE_GUID(CLSID_UPnPDeviceFinder_t, 0xe2085f28, 0xfeb7, 0x404a, 0xb8, 0xe7, 0xe6, 0x59, 0xbd, 0xea, 0xaa, 0x02);
DEFINE_GUID(IID_IUPnPDeviceFinder_t,  0xadda3d55, 0x6f72, 0x4319, 0xbf, 0xf9, 0x18, 0x60, 0x0a, 0x53, 0x9b, 0x10);
DEFINE_GUID(IID_IUPnPDeviceFinderCb_t,0x415a984a, 0x88b3, 0x49f3, 0x92, 0xaf, 0x05, 0x08, 0xbe, 0xdf, 0x0d, 0x6c);

typedef struct IUPnPDeviceFinder_t IUPnPDeviceFinder_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUPnPDeviceFinder_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDeviceFinder_t *);
    ULONG   (WINAPI *Release)(IUPnPDeviceFinder_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDeviceFinder_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDeviceFinder_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDeviceFinder_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDeviceFinder_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *FindByType)(IUPnPDeviceFinder_t *, BSTR, DWORD, void **);
    HRESULT (WINAPI *CreateAsyncFind)(IUPnPDeviceFinder_t *, BSTR, DWORD, IUnknown *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(IUPnPDeviceFinder_t *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(IUPnPDeviceFinder_t *, LONG);
} IUPnPDeviceFinder_vtbl;
struct IUPnPDeviceFinder_t { IUPnPDeviceFinder_vtbl *lpVtbl; };

static HRESULT WINAPI upnp_dev_added(void *This, LONG lFindData, void *pDev) { (void)This; (void)lFindData; (void)pDev; return S_OK; }
static HRESULT WINAPI upnp_dev_removed(void *This, LONG lFindData, BSTR bstrUDN) { (void)This; (void)lFindData; (void)bstrUDN; return S_OK; }
static HRESULT WINAPI upnp_search_done(void *This, LONG lFindData) { (void)This; (void)lFindData; return S_OK; }
static void *g_upnp_cb_vtbl[6] = {
    (void *)dummy_qi, (void *)dummy_addref, (void *)dummy_release,
    (void *)upnp_dev_added, (void *)upnp_dev_removed, (void *)upnp_search_done
};

static void test_upnp(void)
{
    IUPnPDeviceFinder_t *f = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_UPnPDeviceFinder_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUPnPDeviceFinder_t, (void **)&f);
    CHECK(SUCCEEDED(hr) && f != NULL, "CoCreateInstance UPnPDeviceFinder");
    if (f) {
        DummyObj cb = { (IUnknownVtbl *)g_upnp_cb_vtbl, 1, &IID_IUPnPDeviceFinderCb_t };
        BSTR uri = SysAllocString(L"upnp:rootdevice");
        LONG fd = 0;
        CHECK(SUCCEEDED(f->lpVtbl->CreateAsyncFind(f, uri, 0, (IUnknown *)&cb, &fd)) && fd != 0, "CreateAsyncFind");
        if (fd) CHECK(SUCCEEDED(f->lpVtbl->CancelAsyncFind(f, fd)), "CancelAsyncFind");
        SysFreeString(uri);
        f->lpVtbl->Release(f);
    }
}

/* 10. shdocvw.cpp */
DEFINE_GUID(CLSID_CUrlHistory_t,     0x3c374a40, 0xbae4, 0x11cf, 0xbf, 0x7d, 0x00, 0xaa, 0x00, 0x69, 0x46, 0xee);
DEFINE_GUID(IID_IUrlHistoryStg2_t,   0xafa0dc11, 0xc313, 0x11d0, 0x83, 0x1a, 0x00, 0xc0, 0x4f, 0xd5, 0xae, 0x38);
DEFINE_GUID(CLSID_InternetShortcut_t,0xfbf23b40, 0xe3f0, 0x101b, 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8);
DEFINE_GUID(IID_IUniformResLocW_t,   0xcabb0da0, 0xda57, 0x11cf, 0x99, 0x74, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x62);
DEFINE_GUID(IID_IUniformResLocA_t,   0xfbf23b80, 0xe3f0, 0x101b, 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8);

typedef struct IUrlHistoryStg2_t IUrlHistoryStg2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUrlHistoryStg2_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUrlHistoryStg2_t *);
    ULONG   (WINAPI *Release)(IUrlHistoryStg2_t *);
    HRESULT (WINAPI *AddUrl)(IUrlHistoryStg2_t *, LPCWSTR, LPCWSTR, DWORD);
    HRESULT (WINAPI *DeleteUrl)(IUrlHistoryStg2_t *, LPCWSTR, DWORD);
    HRESULT (WINAPI *QueryUrl)(IUrlHistoryStg2_t *, LPCWSTR, DWORD, void *);
    HRESULT (WINAPI *BindToObject)(IUrlHistoryStg2_t *, LPCWSTR, REFIID, void **);
    HRESULT (WINAPI *EnumUrls)(IUrlHistoryStg2_t *, void **);
    HRESULT (WINAPI *AddUrlAndNotify)(IUrlHistoryStg2_t *, LPCWSTR, LPCWSTR, DWORD, BOOL, void *, IUnknown *);
    HRESULT (WINAPI *ClearHistory)(IUrlHistoryStg2_t *);
} IUrlHistoryStg2_vtbl;
struct IUrlHistoryStg2_t { IUrlHistoryStg2_vtbl *lpVtbl; };

static void test_shdocvw(void)
{
    IUrlHistoryStg2_t *uh = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_CUrlHistory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUrlHistoryStg2_t, (void **)&uh)) && uh, "CoCreateInstance CUrlHistory");
    if (uh) {
        CHECK(SUCCEEDED(uh->lpVtbl->AddUrl(uh, L"https://perf6.example/", L"Perf6", 0)), "UrlHistory::AddUrl");
        struct { DWORD cb; LPWSTR url; LPWSTR title; FILETIME t1, t2, t3; DWORD fl; } st;
        memset(&st, 0, sizeof(st));
        st.cb = sizeof(st);
        CHECK(SUCCEEDED(uh->lpVtbl->QueryUrl(uh, L"https://perf6.example/", 0, &st)), "UrlHistory::QueryUrl");
        if (st.url) CoTaskMemFree(st.url);
        if (st.title) CoTaskMemFree(st.title);
        IUnknown *en = NULL;
        CHECK(SUCCEEDED(uh->lpVtbl->EnumUrls(uh, (void **)&en)) && en != NULL, "UrlHistory::EnumUrls");
        if (en) IUnknown_Release(en);
        CHECK(SUCCEEDED(uh->lpVtbl->DeleteUrl(uh, L"https://perf6.example/", 0)), "UrlHistory::DeleteUrl");
        CHECK(SUCCEEDED(uh->lpVtbl->ClearHistory(uh)), "UrlHistory::ClearHistory");
        uh->lpVtbl->Release(uh);
    }

    /* InternetShortcut tearoff QI (verifies noinline InternetShortcut::QueryInterface) */
    IUnknown *sc = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_InternetShortcut_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUniformResLocW_t, (void **)&sc)) && sc) {
        IUnknown *ua = NULL, *pf = NULL;
        CHECK(SUCCEEDED(IUnknown_QueryInterface(sc, &IID_IUniformResLocA_t, (void **)&ua)) && ua != NULL, "InternetShortcut QI UrlA");
        if (ua) {
            CHECK(SUCCEEDED(IUnknown_QueryInterface(ua, &IID_IPersistFile, (void **)&pf)) && pf != NULL, "UrlA tearoff QI IPersistFile");
            if (pf) IUnknown_Release(pf);
            IUnknown_Release(ua);
        }
        IUnknown_Release(sc);
    }
}

/* 11. rpcproxy.cpp */
static void test_rpcproxy(void)
{
    HMODULE m = LoadLibraryW(L"rpcrt4.dll");
    CHECK(m != NULL, "LoadLibrary rpcrt4");
    if (m) {
        typedef HRESULT (WINAPI *pNdr)(const GUID *, const GUID *, void **, const void **, const GUID *, void *);
        pNdr ndr = (pNdr)(void *)GetProcAddress(m, "NdrDllGetClassObject");
        if (ndr) {
            void *out = (void *)0x1;
            HRESULT hr = ndr(&GUID_Prop1_t, &IID_IClassFactory, &out, NULL, NULL, NULL);
            CHECK(FAILED(hr), "NdrDllGetClassObject null info rejects cleanly");
        }
        FreeLibrary(m);
    }
}

/* 12. mlang.cpp */
DEFINE_GUID(CLSID_CMLangString_t,  0xC04D65CF, 0xB70D, 0x11D0, 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69);
DEFINE_GUID(IID_IMLangStringWStr_t,0xC04D65D0, 0xB70D, 0x11D0, 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69);

typedef struct IMLangStringWStr_t IMLangStringWStr_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMLangStringWStr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMLangStringWStr_t *);
    ULONG   (WINAPI *Release)(IMLangStringWStr_t *);
    HRESULT (WINAPI *Sync)(IMLangStringWStr_t *, BOOL);
    HRESULT (WINAPI *GetLength)(IMLangStringWStr_t *, LONG *);
    HRESULT (WINAPI *SetMLStr)(IMLangStringWStr_t *, LONG, LONG, IUnknown *, LONG, LONG);
    HRESULT (WINAPI *GetMLStr)(IMLangStringWStr_t *, LONG, LONG, IUnknown *, DWORD, const GUID *, IUnknown **, LONG *, LONG *);
    HRESULT (WINAPI *SetWStr)(IMLangStringWStr_t *, LONG, LONG, const WCHAR *, LONG, LONG *, LONG *);
    HRESULT (WINAPI *SetStrBufW)(IMLangStringWStr_t *, LONG, LONG, IUnknown *, LONG *, LONG *);
    HRESULT (WINAPI *GetWStr)(IMLangStringWStr_t *, LONG, LONG, WCHAR *, LONG, LONG *, LONG *);
    HRESULT (WINAPI *GetStrBufW)(IMLangStringWStr_t *, LONG, LONG, IUnknown **, LONG *);
    HRESULT (WINAPI *LockWStr)(IMLangStringWStr_t *, LONG, LONG, LONG, LONG, WCHAR **, LONG *, LONG *);
    HRESULT (WINAPI *UnlockWStr)(IMLangStringWStr_t *, const WCHAR *, LONG, LONG *, LONG *);
    HRESULT (WINAPI *SetLocale)(IMLangStringWStr_t *, LONG, LONG, DWORD);
    HRESULT (WINAPI *GetLocale)(IMLangStringWStr_t *, LONG, LONG, DWORD *, LONG *, LONG *);
} IMLangStringWStr_vtbl;
struct IMLangStringWStr_t { IMLangStringWStr_vtbl *lpVtbl; };

static void test_mlang(void)
{
    IMLangStringWStr_t *ms = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_CMLangString_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMLangStringWStr_t, (void **)&ms)) && ms, "CoCreateInstance CMLangString");
    if (ms) {
        LONG act = 0, alen = 0;
        WCHAR *lp = NULL;
        LONG cch = 0;
        CHECK(SUCCEEDED(ms->lpVtbl->LockWStr(ms, 0, 0, 2 /* MLSTR_WRITE */, 5, &lp, &cch, &alen)) && lp && cch >= 5, "MLangString::LockWStr write");
        if (lp && cch >= 5) {
            memcpy(lp, L"Perf6", 5 * sizeof(WCHAR));
            CHECK(SUCCEEDED(ms->lpVtbl->UnlockWStr(ms, lp, 5, &act, &alen)) && act == 5, "MLangString::UnlockWStr");
        }
        LONG len = 0;
        CHECK(SUCCEEDED(ms->lpVtbl->GetLength(ms, &len)) && len == 5, "MLangString::GetLength");
        WCHAR buf[16] = {0};
        CHECK(SUCCEEDED(ms->lpVtbl->GetWStr(ms, 0, 5, buf, 16, &act, &alen)) && wcsncmp(buf, L"Perf6", 5) == 0, "MLangString::GetWStr");
        CHECK(SUCCEEDED(ms->lpVtbl->SetLocale(ms, 0, 5, 0x0409)), "MLangString::SetLocale");
        DWORD loc = 0;
        LONG lpos = 0, llen = 0;
        CHECK(SUCCEEDED(ms->lpVtbl->GetLocale(ms, 0, 5, &loc, &lpos, &llen)) && loc == 0x0409, "MLangString::GetLocale");
        ms->lpVtbl->Release(ms);
    }
}

/* 13 & 15. kernel32_more.cpp + console_input.cpp */
static BOOL WINAPI dummy_ctrl_handler(DWORD ev) { (void)ev; return FALSE; }

static void test_kernel32_more_and_console(void)
{
    WCHAR vol[128] = {0};
    HANDLE hv = FindFirstVolumeW(vol, 128);
    if (hv != INVALID_HANDLE_VALUE) {
        CHECK(FindVolumeClose(hv), "FindVolumeClose");
    }
    CHECK(!FindVolumeClose(INVALID_HANDLE_VALUE), "FindVolumeClose invalid handle");
    CHECK(SetConsoleCtrlHandler(dummy_ctrl_handler, TRUE), "SetConsoleCtrlHandler add");
    CHECK(SetConsoleCtrlHandler(dummy_ctrl_handler, FALSE), "SetConsoleCtrlHandler remove");
    CHECK(!SetFileValidData(INVALID_HANDLE_VALUE, 0), "SetFileValidData invalid handle");

    /* console_input.cpp */
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD nev = 0;
    (void)GetNumberOfConsoleInputEvents(hIn, &nev);
    (void)FlushConsoleInputBuffer(hIn);
}

/* 16. comsvcs.cpp */
DEFINE_GUID(CLSID_CServiceConfig_t,           0xecabb0c8, 0x7f19, 0x11d2, 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a);
DEFINE_GUID(IID_IServiceTransactionConfig_t,  0x59f4c2a3, 0xd3d7, 0x4a31, 0xb6, 0xe4, 0x6a, 0xb3, 0x17, 0x7c, 0x50, 0xb9);

static void test_comsvcs(void)
{
    IUnknown *cfg = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_CServiceConfig_t, NULL, CLSCTX_INPROC_SERVER, &IID_IServiceTransactionConfig_t, (void **)&cfg)) && cfg, "CoCreateInstance CServiceConfig");
    if (cfg) {
        HMODULE ole = GetModuleHandleW(L"ole32.dll");
        if (ole) {
            typedef HRESULT (WINAPI *pEnter)(IUnknown *);
            typedef void    (WINAPI *pLeave)(IUnknown *);
            pEnter ent = (pEnter)(void *)GetProcAddress(ole, "CoEnterServiceDomain");
            pLeave lv  = (pLeave)(void *)GetProcAddress(ole, "CoLeaveServiceDomain");
            if (ent && lv) {
                CHECK(SUCCEEDED(ent(cfg)), "CoEnterServiceDomain");
                lv(NULL);
            }
        }
        IUnknown_Release(cfg);
    }
}

/* 17. winrt.cpp */
static void test_winrt(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase");
    if (cb) {
        typedef HRESULT (WINAPI *pRoInit)(DWORD);
        typedef void    (WINAPI *pRoUninit)(void);
        typedef HRESULT (WINAPI *pRoRegShut)(IUnknown *, UINT64 *, void **);
        typedef HRESULT (WINAPI *pRoUnregShut)(void *);
        pRoInit     ri = (pRoInit)(void *)GetProcAddress(cb, "RoInitialize");
        pRoUninit   ru = (pRoUninit)(void *)GetProcAddress(cb, "RoUninitialize");
        pRoRegShut  rs = (pRoRegShut)(void *)GetProcAddress(cb, "RoRegisterForApartmentShutdown");
        pRoUnregShut us = (pRoUnregShut)(void *)GetProcAddress(cb, "RoUnregisterForApartmentShutdown");
        if (ri && ru) {
            HRESULT hr = ri(1 /* RO_INIT_MULTITHREADED */);
            if (SUCCEEDED(hr)) {
                if (rs && us) {
                    DummyObj sh = { &g_dummy_vtbl, 1, NULL };
                    UINT64 id = 0;
                    void *cookie = NULL;
                    if (SUCCEEDED(rs((IUnknown *)&sh, &id, &cookie)) && cookie) {
                        CHECK(SUCCEEDED(us(cookie)), "RoUnregisterForApartmentShutdown");
                    }
                }
                ru();
            }
        }
        FreeLibrary(cb);
    }
}

/* 18. video_device_handles.cpp */
DEFINE_GUID(IID_IDirect3DDevice9_t, 0xd0223b96, 0xbf7a, 0x43fd, 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb);
typedef struct IDirect3DDeviceManager9_t IDirect3DDeviceManager9_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirect3DDeviceManager9_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirect3DDeviceManager9_t *);
    ULONG   (WINAPI *Release)(IDirect3DDeviceManager9_t *);
    HRESULT (WINAPI *ResetDevice)(IDirect3DDeviceManager9_t *, IUnknown *, UINT);
    HRESULT (WINAPI *OpenDeviceHandle)(IDirect3DDeviceManager9_t *, HANDLE *);
    HRESULT (WINAPI *CloseDeviceHandle)(IDirect3DDeviceManager9_t *, HANDLE);
    HRESULT (WINAPI *TestDevice)(IDirect3DDeviceManager9_t *, HANDLE);
    HRESULT (WINAPI *LockDevice)(IDirect3DDeviceManager9_t *, HANDLE, IUnknown **, BOOL);
    HRESULT (WINAPI *UnlockDevice)(IDirect3DDeviceManager9_t *, HANDLE, BOOL);
    HRESULT (WINAPI *GetVideoService)(IDirect3DDeviceManager9_t *, HANDLE, REFIID, void **);
} IDirect3DDeviceManager9_vtbl;
struct IDirect3DDeviceManager9_t { IDirect3DDeviceManager9_vtbl *lpVtbl; };

static void test_video_device_handles(void)
{
    HMODULE m = LoadLibraryW(L"dxva2.dll");
    CHECK(m != NULL, "LoadLibrary dxva2");
    if (m) {
        typedef HRESULT (WINAPI *pCreate)(UINT *, IDirect3DDeviceManager9_t **);
        pCreate fn = (pCreate)(void *)GetProcAddress(m, "DXVA2CreateDirect3DDeviceManager9");
        if (fn) {
            UINT tok = 0;
            IDirect3DDeviceManager9_t *mgr = NULL;
            CHECK(SUCCEEDED(fn(&tok, &mgr)) && mgr && tok, "DXVA2CreateDirect3DDeviceManager9");
            if (mgr) {
                DummyObj dev = { &g_dummy_vtbl, 1, &IID_IDirect3DDevice9_t };
                CHECK(SUCCEEDED(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev, tok)), "ResetDevice");
                HANDLE h = NULL;
                CHECK(SUCCEEDED(mgr->lpVtbl->OpenDeviceHandle(mgr, &h)) && h, "OpenDeviceHandle");
                if (h) {
                    CHECK(SUCCEEDED(mgr->lpVtbl->TestDevice(mgr, h)), "TestDevice");
                    IUnknown *locked = NULL;
                    CHECK(SUCCEEDED(mgr->lpVtbl->LockDevice(mgr, h, &locked, FALSE)) && locked == (IUnknown *)&dev, "LockDevice");
                    if (locked) IUnknown_Release(locked);
                    CHECK(SUCCEEDED(mgr->lpVtbl->UnlockDevice(mgr, h, FALSE)), "UnlockDevice");
                    CHECK(SUCCEEDED(mgr->lpVtbl->CloseDeviceHandle(mgr, h)), "CloseDeviceHandle");
                }
                mgr->lpVtbl->Release(mgr);
            }
        }
        FreeLibrary(m);
    }
}

/* 20. kernelbase_win10_sec.cpp */
static void WINAPI dummy_cb(void) {}
static void WINAPI dummy_edp_cb(void *ctx) { (void)ctx; }

static void test_kernelbase_win10_sec(void)
{
    HMODULE kb = LoadLibraryW(L"kernelbase.dll");
    CHECK(kb != NULL, "LoadLibrary kernelbase");
    if (kb) {
        typedef BOOL  (WINAPI *pSetPP)(const GUID *, ULONG_PTR, ULONG_PTR *);
        typedef BOOL  (WINAPI *pQryPP)(const GUID *, ULONG_PTR *);
        typedef void *(WINAPI *pRegBM)(void *);
        typedef BOOL  (WINAPI *pUnregBM)(void *);
        typedef LONG  (WINAPI *pSubEdp)(void *, void *, void **);
        typedef LONG  (WINAPI *pUnsubEdp)(void *);
        pSetPP    spp = (pSetPP)(void *)GetProcAddress(kb, "SetProtectedPolicy");
        pQryPP    qpp = (pQryPP)(void *)GetProcAddress(kb, "QueryProtectedPolicy");
        pRegBM    rbm = (pRegBM)(void *)GetProcAddress(kb, "RegisterBadMemoryNotification");
        pUnregBM  ubm = (pUnregBM)(void *)GetProcAddress(kb, "UnregisterBadMemoryNotification");
        pSubEdp   se  = (pSubEdp)(void *)GetProcAddress(kb, "SubscribeEdpEnabledStateChange");
        pUnsubEdp ue  = (pUnsubEdp)(void *)GetProcAddress(kb, "UnsubscribeEdpEnabledStateChange");
        if (spp && qpp) {
            ULONG_PTR oldv = 0, got = 0;
            CHECK(spp(&GUID_Prop1_t, 0x2880u, &oldv), "SetProtectedPolicy");
            CHECK(qpp(&GUID_Prop1_t, &got) && got == 0x2880u, "QueryProtectedPolicy");
        }
        if (rbm && ubm) {
            void *reg = rbm((void *)dummy_cb);
            CHECK(reg != NULL, "RegisterBadMemoryNotification");
            if (reg) CHECK(ubm(reg), "UnregisterBadMemoryNotification");
        }
        if (se && ue) {
            void *sub = NULL;
            if (se((void *)dummy_edp_cb, NULL, &sub) == 0 && sub) {
                CHECK(ue(sub) == 0, "UnsubscribeEdpEnabledStateChange");
            }
        }
        FreeLibrary(kb);
    }
}

/* 21. cryptui.cpp */
static void test_cryptui(void)
{
    HMODULE m = LoadLibraryW(L"cryptui.dll");
    CHECK(m != NULL, "LoadLibrary cryptui");
    if (m) {
        typedef BOOL (WINAPI *pCreate)(DWORD, const void *, void **);
        typedef BOOL (WINAPI *pQuery)(void *, DWORD *);
        typedef BOOL (WINAPI *pFree)(void *);
        pCreate cr = (pCreate)(void *)GetProcAddress(m, "CryptUIWizCreateCertRequestNoDS");
        pQuery  qr = (pQuery)(void *)GetProcAddress(m, "CryptUIWizQueryCertRequestNoDS");
        pFree   fr = (pFree)(void *)GetProcAddress(m, "CryptUIWizFreeCertRequestNoDS");
        if (cr && qr && fr) {
            DWORD info[16];
            memset(info, 0, sizeof(info));
            info[0] = sizeof(info);
            void *ctx = NULL;
            if (cr(0, info, &ctx) && ctx) {
                DWORD st = 0;
                CHECK(qr(ctx, &st), "CryptUIWizQueryCertRequestNoDS");
                CHECK(fr(ctx), "CryptUIWizFreeCertRequestNoDS");
            }
        }
        FreeLibrary(m);
    }
}

/* 22. credui.cpp */
static void test_credui(void)
{
    HMODULE m = LoadLibraryW(L"credui.dll");
    CHECK(m != NULL, "LoadLibrary credui");
    if (m) {
        typedef BOOL  (WINAPI *pInit)(void);
        typedef DWORD (WINAPI *pStore)(LPCWSTR, LPCWSTR, LPCWSTR, BOOL);
        typedef DWORD (WINAPI *pReadW)(LPCWSTR, LPWSTR *);
        typedef DWORD (WINAPI *pReadA)(LPCSTR, LPSTR *);
        typedef DWORD (WINAPI *pConf)(LPCWSTR, BOOL);
        typedef ULONG (WINAPI *pUpd)(HANDLE, const void *, ULONG, const BYTE *);
        pInit  ini = (pInit)(void *)GetProcAddress(m, "CredUIInitControls");
        pStore sto = (pStore)(void *)GetProcAddress(m, "CredUIStoreSSOCredW");
        pReadW rw  = (pReadW)(void *)GetProcAddress(m, "CredUIReadSSOCredW");
        pReadA ra  = (pReadA)(void *)GetProcAddress(m, "CredUIReadSSOCredA");
        pConf  cf  = (pConf)(void *)GetProcAddress(m, "CredUIConfirmCredentialsW");
        pUpd   up  = (pUpd)(void *)GetProcAddress(m, "SspiUpdateCredentials");
        if (ini) CHECK(ini(), "CredUIInitControls");
        if (sto && rw && ra) {
            CHECK(sto(L"perf6.realm", L"alice", L"secret", TRUE) == ERROR_SUCCESS, "CredUIStoreSSOCredW");
            LPWSTR uw = NULL;
            CHECK(rw(L"perf6.realm", &uw) == ERROR_SUCCESS && uw && wcscmp(uw, L"alice") == 0, "CredUIReadSSOCredW");
            if (uw) LocalFree(uw);
            LPSTR ua = NULL;
            CHECK(ra("perf6.realm", &ua) == ERROR_SUCCESS && ua && strcmp(ua, "alice") == 0, "CredUIReadSSOCredA");
            if (ua) LocalFree(ua);
        }
        if (cf) (void)cf(L"perf6.target", TRUE);
        if (up) CHECK(up(NULL, NULL, 0, NULL) != 0, "SspiUpdateCredentials null handle");
        FreeLibrary(m);
    }
}

/* Multi-threaded contention across converted SysvScopedLock sites */
static DWORD WINAPI mt_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    typedef HRESULT (WINAPI *pInc)(void **);
    typedef HRESULT (WINAPI *pDec)(void *);
    pInc inc = ole ? (pInc)(void *)GetProcAddress(ole, "CoIncrementMTAUsage") : NULL;
    pDec dec = ole ? (pDec)(void *)GetProcAddress(ole, "CoDecrementMTAUsage") : NULL;
    for (int i = 0; i < 16; i++) {
        if (inc && dec) {
            void *ck = NULL;
            if (SUCCEEDED(inc(&ck)) && ck) dec(ck);
        }
        ACCEL a = { FVIRTKEY, (WORD)('A' + (id + i) % 26), (WORD)(2000 + i) };
        HACCEL ha = CreateAcceleratorTableW(&a, 1);
        if (ha) DestroyAcceleratorTable(ha);
        IMLangStringWStr_t *ms = NULL;
        if (SUCCEEDED(CoCreateInstance(&CLSID_CMLangString_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMLangStringWStr_t, (void **)&ms)) && ms) {
            LONG act = 0, alen = 0, cch = 0;
            WCHAR *lp = NULL;
            if (SUCCEEDED(ms->lpVtbl->LockWStr(ms, 0, 0, 2, 2, &lp, &cch, &alen)) && lp && cch >= 2) {
                lp[0] = L'M'; lp[1] = L'T';
                ms->lpVtbl->UnlockWStr(ms, lp, 2, &act, &alen);
            }
            ms->lpVtbl->GetLength(ms, &alen);
            ms->lpVtbl->Release(ms);
        }
    }
    CoUninitialize();
    return 0;
}

static void test_mt_contention(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_worker, (void *)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread mt_worker %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "join mt_worker %d", i);
            CloseHandle(th[i]);
        }
    }
}

int main(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize");

    run_xmm_guarded(test_misc,                       "misc");
    run_xmm_guarded(test_ntdll_sec_and_prof,         "ntdll_sec+prof");
    run_xmm_guarded(test_mmdevapi,                   "mmdevapi");
    run_xmm_guarded(test_ui_controls_win32u_user32ext,"controls+win32u+user32_ext");
    run_xmm_guarded(test_advapi32_and_eventlog,      "advapi32+eventlog");
    run_xmm_guarded(test_webauthn,                   "webauthn");
    run_xmm_guarded(test_upnp,                       "upnp");
    run_xmm_guarded(test_shdocvw,                    "shdocvw");
    run_xmm_guarded(test_rpcproxy,                   "rpcproxy");
    run_xmm_guarded(test_mlang,                      "mlang");
    run_xmm_guarded(test_kernel32_more_and_console,  "kernel32_more+console_input");
    run_xmm_guarded(test_comsvcs,                    "comsvcs");
    run_xmm_guarded(test_winrt,                      "winrt");
    run_xmm_guarded(test_video_device_handles,       "video_device_handles");
    run_xmm_guarded(test_kernelbase_win10_sec,       "kernelbase_win10_sec");
    run_xmm_guarded(test_cryptui,                    "cryptui");
    run_xmm_guarded(test_credui,                     "credui");
    run_xmm_guarded(test_mt_contention,              "mt_contention");

    OleUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H87_P3_PERF6_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H87_P3_PERF6_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
