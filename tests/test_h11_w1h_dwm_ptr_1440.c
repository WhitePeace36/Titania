/*
 * Regression test for Hunt-11 Wave 1H (dwmapi_ext, user32_pointer, user32_ui_ext):
 *   H11U-3  (P1): dwmapi_ext.cpp 4 guest pointer accesses under dwm_lock
 *                 (DwmRegisterThumbnail, DwmUpdateThumbnailProperties,
 *                  DwmpGetColorizationParameters, DwmpSetColorizationParameters)
 *   H11U-4  (P1): user32_pointer.cpp off-lock guest writes (GetGestureInfo, GetGestureExtraArgs,
 *                 plus sibling GetPointerFrameTimes / GetPointerFrameArrivalTimes under pointer_lock)
 *   H11U-5  (P1): user32_ui_ext.cpp 3 guest pointer accesses under uext_lock
 *                 (RegisterUserApiHook, UserRegisterWowHandlers, IsInterceptWindow)
 *   H11U-14 (P3): dwmapi_ext thumbs cleanup on dest/src destroy & contact_modes bounded LRU;
 *                 user32_ui_ext g_legacy_hooks pruning on UnhookWindowsHookEx & thread exit
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Exact ABI structs ---- */
#pragma pack(push, 1)
typedef struct {
    DWORD dwFlags;
    RECT rcDestination;
    RECT rcSource;
    BYTE opacity;
    BOOL fVisible;
    BOOL fSourceClientAreaOnly;
} DWM_THUMB_PROPS_T;
#pragma pack(pop)

typedef struct {
    DWORD clrColor;
    DWORD clrAfterGlow;
    DWORD nIntensity;
    DWORD clrAfterGlowBalance;
    DWORD clrBlurBalance;
    DWORD clrGlassReflectionIntensity;
    BOOL  fOpaque;
} DWM_COLOR_PARAMS_T;

typedef struct {
    DWORD pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND hwndTarget;
    POINT ptPixelLocation;
    POINT ptHimetricLocation;
    POINT ptPixelLocationRaw;
    POINT ptHimetricLocationRaw;
    DWORD dwTime;
    UINT32 historyCount;
    INT32 InputData;
    DWORD dwKeyStates;
    UINT64 PerformanceCount;
    DWORD ButtonChangeType;
} TT_POINTER_INFO;

typedef struct {
    TT_POINTER_INFO pointerInfo;
    UINT32 touchFlags;
    UINT32 touchMask;
    RECT rcContact;
    RECT rcContactRaw;
    UINT32 orientation;
    UINT32 pressure;
} TT_POINTER_TOUCH_INFO;

typedef struct {
    UINT cbSize;
    DWORD dwFlags;
    DWORD dwID;
    HWND hwndTarget;
    POINTS ptsLocation;
    DWORD dwInstanceID;
    DWORD dwSequenceID;
    ULONGLONG ullArguments;
    UINT cbExtraArgs;
} GESTUREINFO_T;

/* ---- Concurrent VirtualProtect + VEH off-lock fault harness ---- */
static void *g_flip_page = NULL;
static volatile LONG g_veh_hits = 0;
static volatile LONG g_flip_stop = 0;
static volatile LONG g_flip_prot = PAGE_NOACCESS;

static LONG CALLBACK flip_veh(PEXCEPTION_POINTERS ep)
{
    if (g_flip_page && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t base = (uintptr_t)g_flip_page;
        if (addr >= base && addr < base + 4096) {
            DWORD old = 0;
            VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
            InterlockedIncrement(&g_veh_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI page_flipper_thread(void *arg)
{
    (void)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&g_flip_stop, 0, 0)) {
        DWORD prot = (DWORD)InterlockedCompareExchange(&g_flip_prot, 0, 0);
        VirtualProtect(g_flip_page, 4096, prot, &old);
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ---- Legacy hook callback & worker thread for H11U-14 ---- */
static LRESULT CALLBACK dummy_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

typedef HANDLE (WINAPI *fn_swh_a)(int, HOOKPROC);
typedef BOOL   (WINAPI *fn_uwh)(int, HOOKPROC);

static fn_swh_a g_pSetWindowsHookA = NULL;

static DWORD WINAPI hook_worker_thread(void *arg)
{
    HANDLE *out_h = (HANDLE *)arg;
    *out_h = g_pSetWindowsHookA(WH_GETMESSAGE, dummy_hook_proc);
    /* Intentionally exit thread without calling UnhookWindowsHook / UnhookWindowsHookEx */
    return 0;
}

static void test_h11u14_dwm_and_hooks(HMODULE dwm, HMODULE u32)
{
    typedef HRESULT (WINAPI *fn_reg)(HWND, HWND, HANDLE *);
    typedef HRESULT (WINAPI *fn_unreg)(HANDLE);
    typedef HRESULT (WINAPI *fn_upd)(HANDLE, const DWM_THUMB_PROPS_T *);
    typedef HRESULT (WINAPI *fn_qtype)(HANDLE, DWORD *);
    typedef HRESULT (WINAPI *fn_show)(DWORD, DWORD);

    fn_reg   pReg   = (fn_reg)GetProcAddress(dwm, "DwmRegisterThumbnail");
    fn_unreg pUnreg = (fn_unreg)GetProcAddress(dwm, "DwmUnregisterThumbnail");
    fn_upd   pUpd   = (fn_upd)GetProcAddress(dwm, "DwmUpdateThumbnailProperties");
    fn_qtype pQtype = (fn_qtype)GetProcAddress(dwm, MAKEINTRESOURCEA(114));
    fn_show  pShow  = (fn_show)GetProcAddress(dwm, "DwmShowContact");
    CHECK(pReg && pUnreg && pUpd && pQtype && pShow, "H11U-14 dwmapi exports resolved");
    if (pReg && pUnreg && pUpd && pQtype && pShow) {
        DWM_THUMB_PROPS_T props;
        memset(&props, 0, sizeof props);
        props.dwFlags = 0x0Cu; /* OPACITY | VISIBLE */
        props.opacity = 200;
        props.fVisible = TRUE;

        /* 1. Destroying src window must clean up thumbnail entry */
        HWND dst1 = CreateWindowExA(0, "STATIC", "d1", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        HWND src1 = CreateWindowExA(0, "STATIC", "s1", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        HANDLE ht1 = NULL;
        CHECK(dst1 && src1, "H11U-14 create dst1/src1");
        CHECK(pReg(dst1, src1, &ht1) == S_OK && ht1 != NULL, "H11U-14 DwmRegisterThumbnail 1");
        DWORD ty = 0;
        CHECK(pQtype(ht1, &ty) == S_OK && ty == 2u, "H11U-14 DwmpQueryThumbnailType before destroy");
        CHECK(DestroyWindow(src1), "H11U-14 DestroyWindow(src1)");
        CHECK(pUpd(ht1, &props) == E_INVALIDARG, "H11U-14 UpdateThumbnailProperties after src destroy -> E_INVALIDARG");
        CHECK(pQtype(ht1, &ty) == E_INVALIDARG, "H11U-14 QueryThumbnailType after src destroy -> E_INVALIDARG");
        CHECK(pUnreg(ht1) == E_INVALIDARG, "H11U-14 UnregisterThumbnail after src destroy -> E_INVALIDARG");
        DestroyWindow(dst1);

        /* 2. Destroying dest window must clean up thumbnail entry */
        HWND dst2 = CreateWindowExA(0, "STATIC", "d2", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        HWND src2 = CreateWindowExA(0, "STATIC", "s2", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        HANDLE ht2 = NULL;
        CHECK(dst2 && src2, "H11U-14 create dst2/src2");
        CHECK(pReg(dst2, src2, &ht2) == S_OK && ht2 != NULL, "H11U-14 DwmRegisterThumbnail 2");
        CHECK(DestroyWindow(dst2), "H11U-14 DestroyWindow(dst2)");
        CHECK(pUpd(ht2, &props) == E_INVALIDARG, "H11U-14 UpdateThumbnailProperties after dest destroy -> E_INVALIDARG");
        CHECK(pUnreg(ht2) == E_INVALIDARG, "H11U-14 UnregisterThumbnail after dest destroy -> E_INVALIDARG");
        DestroyWindow(src2);

        /* 3. Normal register/unregister lifecycle still works and double-unregister fails */
        HWND dst3 = CreateWindowExA(0, "STATIC", "d3", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        HWND src3 = CreateWindowExA(0, "STATIC", "s3", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        HANDLE ht3 = NULL;
        CHECK(pReg(dst3, src3, &ht3) == S_OK && ht3 != NULL, "H11U-14 DwmRegisterThumbnail 3");
        CHECK(pUpd(ht3, &props) == S_OK, "H11U-14 UpdateThumbnailProperties live");
        CHECK(pUnreg(ht3) == S_OK, "H11U-14 UnregisterThumbnail live");
        CHECK(pUnreg(ht3) == E_INVALIDARG, "H11U-14 double UnregisterThumbnail -> E_INVALIDARG");
        DestroyWindow(dst3);
        DestroyWindow(src3);

        /* 4. DwmShowContact bounded LRU (>256 distinct IDs + updates) */
        int sc_ok = 1;
        for (DWORD i = 1; i <= 1024; i++) {
            if (pShow(i, 0x1Fu) != S_OK) { sc_ok = 0; break; }
        }
        for (DWORD i = 900; i <= 1024; i++) {
            if (pShow(i, 0x01u) != S_OK) { sc_ok = 0; break; }
        }
        CHECK(sc_ok, "H11U-14 DwmShowContact 1024 IDs + LRU refresh");
    }

    /* 5. g_legacy_hooks pruning on UnhookWindowsHookEx & thread exit */
    g_pSetWindowsHookA = (fn_swh_a)GetProcAddress(u32, "SetWindowsHookA");
    fn_uwh pUnhook = (fn_uwh)GetProcAddress(u32, "UnhookWindowsHook");
    CHECK(g_pSetWindowsHookA && pUnhook, "H11U-14 SetWindowsHookA/UnhookWindowsHook resolved");
    if (g_pSetWindowsHookA && pUnhook) {
        /* Case A: UnhookWindowsHookEx removes newest duplicate -> UnhookWindowsHook must skip stale and unhook live h1 */
        HANDLE h1 = g_pSetWindowsHookA(WH_GETMESSAGE, dummy_hook_proc);
        HANDLE h2 = g_pSetWindowsHookA(WH_GETMESSAGE, dummy_hook_proc);
        CHECK(h1 != NULL && h2 != NULL && h1 != h2, "H11U-14 SetWindowsHookA x2");
        CHECK(UnhookWindowsHookEx((HHOOK)h2) == TRUE, "H11U-14 UnhookWindowsHookEx(h2)");
        CHECK(pUnhook(WH_GETMESSAGE, dummy_hook_proc) == TRUE,
              "H11U-14 UnhookWindowsHook skips UnhookWindowsHookEx-removed h2 and unhooks h1");
        CHECK(UnhookWindowsHookEx((HHOOK)h1) == FALSE, "H11U-14 h1 actually unhooked");

        /* Case B: Worker thread installs legacy hook and exits -> main thread's UnhookWindowsHook unhooks main hook */
        HANDLE hm = g_pSetWindowsHookA(WH_GETMESSAGE, dummy_hook_proc);
        CHECK(hm != NULL, "H11U-14 SetWindowsHookA main");
        HANDLE hw = NULL;
        HANDLE th = CreateThread(NULL, 0, hook_worker_thread, &hw, 0, NULL);
        CHECK(th != NULL, "H11U-14 CreateThread hook_worker_thread");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(hw != NULL, "H11U-14 worker installed hook");
        CHECK(pUnhook(WH_GETMESSAGE, dummy_hook_proc) == TRUE,
              "H11U-14 UnhookWindowsHook after worker thread exit unhooks main hook");
        CHECK(UnhookWindowsHookEx((HHOOK)hm) == FALSE, "H11U-14 main hook actually unhooked");
        CHECK(pUnhook(WH_GETMESSAGE, dummy_hook_proc) == FALSE, "H11U-14 no stale legacy hook remains");

        /* Case C: Repeated SetWindowsHookA + UnhookWindowsHookEx loop stays bounded & fast */
        int loop_ok = 1;
        for (int i = 0; i < 6000; i++) {
            HANDLE h = g_pSetWindowsHookA(WH_GETMESSAGE, dummy_hook_proc);
            if (!h || !UnhookWindowsHookEx((HHOOK)h)) { loop_ok = 0; break; }
        }
        CHECK(loop_ok, "H11U-14 6000x SetWindowsHookA + UnhookWindowsHookEx");
    }
}

static void test_h11u3_u4_u5_offlock_faults(HMODULE dwm, HMODULE u32)
{
    typedef HRESULT (WINAPI *fn_reg)(HWND, HWND, HANDLE *);
    typedef HRESULT (WINAPI *fn_unreg)(HANDLE);
    typedef HRESULT (WINAPI *fn_upd)(HANDLE, const DWM_THUMB_PROPS_T *);
    typedef HRESULT (WINAPI *fn_getcp)(DWM_COLOR_PARAMS_T *);
    typedef HRESULT (WINAPI *fn_setcp)(const DWM_COLOR_PARAMS_T *, UINT);
    typedef BOOL    (WINAPI *fn_ggi)(HANDLE, void *);
    typedef BOOL    (WINAPI *fn_ggea)(HANDLE, UINT, BYTE *);
    typedef BOOL    (WINAPI *fn_iti)(UINT32, DWORD);
    typedef BOOL    (WINAPI *fn_inj)(UINT32, const void *);
    typedef BOOL    (WINAPI *fn_gpft)(UINT32, UINT32, UINT64 *);
    typedef BOOL    (WINAPI *fn_ruah)(const void *);
    typedef void    (WINAPI *fn_uruah)(void);
    typedef BOOL    (WINAPI *fn_wow)(const void *, void *);
#ifdef _WIN64
    typedef BOOL    (WINAPI *fn_cvt)(HWND, BOOL);
#else
    typedef BOOL    (WINAPI *fn_cvt)(HWND);
#endif
    typedef BOOL    (WINAPI *fn_isint)(HWND, BOOL *);

    fn_reg   pReg   = (fn_reg)GetProcAddress(dwm, "DwmRegisterThumbnail");
    fn_unreg pUnreg = (fn_unreg)GetProcAddress(dwm, "DwmUnregisterThumbnail");
    fn_upd   pUpd   = (fn_upd)GetProcAddress(dwm, "DwmUpdateThumbnailProperties");
    fn_getcp pGetCp = (fn_getcp)GetProcAddress(dwm, MAKEINTRESOURCEA(127));
    fn_setcp pSetCp = (fn_setcp)GetProcAddress(dwm, MAKEINTRESOURCEA(131));

    fn_ggi   pGgi   = (fn_ggi)GetProcAddress(u32, "GetGestureInfo");
    fn_ggea  pGgea  = (fn_ggea)GetProcAddress(u32, "GetGestureExtraArgs");
    fn_iti   pIti   = (fn_iti)GetProcAddress(u32, "InitializeTouchInjection");
    fn_inj   pInj   = (fn_inj)GetProcAddress(u32, "InjectTouchInput");
    fn_gpft  pFrmT  = (fn_gpft)GetProcAddress(u32, "GetPointerFrameTimes");
    fn_gpft  pArrT  = (fn_gpft)GetProcAddress(u32, "GetPointerFrameArrivalTimes");

    fn_ruah  pRuah  = (fn_ruah)GetProcAddress(u32, "RegisterUserApiHook");
    fn_uruah pUruah = (fn_uruah)GetProcAddress(u32, "UnregisterUserApiHook");
    fn_wow   pWow   = (fn_wow)GetProcAddress(u32, "UserRegisterWowHandlers");
    fn_cvt   pCvt   = (fn_cvt)GetProcAddress(u32, "ConvertToInterceptWindow");
    fn_isint pIsInt = (fn_isint)GetProcAddress(u32, "IsInterceptWindow");

    CHECK(pReg && pUnreg && pUpd && pGetCp && pSetCp, "H11U-3 exports resolved");
    CHECK(pGgi && pGgea && pIti && pInj && pFrmT && pArrT, "H11U-4 exports resolved");
    CHECK(pRuah && pUruah && pWow && pCvt && pIsInt, "H11U-5 exports resolved");

    /* H11U-4 GetGestureInfo / GetGestureExtraArgs validation checks */
    if (pGgi && pGgea) {
        GESTUREINFO_T gi;
        memset(&gi, 0, sizeof gi);
        CHECK(!pGgi((HANDLE)(ULONG_PTR)1, &gi) && GetLastError() == ERROR_INVALID_PARAMETER, "H11U-4 GetGestureInfo bad cbSize");
        gi.cbSize = sizeof(gi);
        CHECK(!pGgi(NULL, &gi) && GetLastError() == ERROR_INVALID_HANDLE, "H11U-4 GetGestureInfo NULL handle");
        CHECK(!pGgi((HANDLE)(ULONG_PTR)0x1234, &gi) && GetLastError() == ERROR_INVALID_HANDLE, "H11U-4 GetGestureInfo invalid handle");
        BYTE eb[16];
        CHECK(!pGgea((HANDLE)(ULONG_PTR)1, 0, eb) && GetLastError() == ERROR_INVALID_PARAMETER, "H11U-4 GetGestureExtraArgs 0 bytes");
        CHECK(!pGgea((HANDLE)(ULONG_PTR)0x1234, sizeof eb, eb) && GetLastError() == ERROR_INVALID_HANDLE, "H11U-4 GetGestureExtraArgs invalid handle");
    }

    /* Setup shared windows, thumbnail, pointer history, and intercept window */
    HWND dst = CreateWindowExA(0, "STATIC", "rf_dst", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    HWND src = CreateWindowExA(0, "STATIC", "rf_src", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(dst && src, "create race windows");
    HANDLE live_ht = NULL;
    CHECK(pReg && pReg(dst, src, &live_ht) == S_OK && live_ht != NULL, "register live_ht for race");
#ifdef _WIN64
    CHECK(pCvt && pCvt(dst, TRUE) == TRUE, "ConvertToInterceptWindow(dst, TRUE)");
#else
    CHECK(pCvt && pCvt(dst) == TRUE, "ConvertToInterceptWindow(dst)");
#endif

    BOOL touch_ready = FALSE;
    if (pIti && pInj) {
        if (pIti(4, 3 /* TOUCH_FEEDBACK_NONE */)) {
            TT_POINTER_TOUCH_INFO ti;
            memset(&ti, 0, sizeof ti);
            ti.pointerInfo.pointerType = 2; /* PT_TOUCH */
            ti.pointerInfo.pointerId = 77;
            ti.pointerInfo.pointerFlags = 0x00010007u; /* DOWN | INCONTACT | INRANGE | NEW */
            ti.pointerInfo.hwndTarget = dst;
            ti.pointerInfo.ptPixelLocation.x = 10;
            ti.pointerInfo.ptPixelLocation.y = 10;
            ti.pointerInfo.PerformanceCount = 0x1122334455667788ULL;
            touch_ready = pInj(1, &ti);
        }
    }
    CHECK(touch_ready, "H11U-4 sibling touch frame injected");

    /* Save original color params */
    DWM_COLOR_PARAMS_T orig_cp;
    memset(&orig_cp, 0, sizeof orig_cp);
    CHECK(pGetCp && pGetCp(&orig_cp) == S_OK, "DwmpGetColorizationParameters baseline");

    /* Start concurrent VirtualProtect + VEH stress harness */
    g_flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_flip_page != NULL, "VirtualAlloc flip_page");
    PVOID veh = AddVectoredExceptionHandler(1, flip_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    InterlockedExchange(&g_flip_stop, 0);
    InterlockedExchange(&g_veh_hits, 0);
    InterlockedExchange(&g_flip_prot, PAGE_READONLY);
    HANDLE flipper = CreateThread(NULL, 0, page_flipper_thread, NULL, 0, NULL);
    CHECK(flipper != NULL, "CreateThread page_flipper_thread");

    if (flipper && g_flip_page) {
        /* 1. Write-under-lock targets (PAGE_READONLY <-> PAGE_READWRITE) */
        /* H11U-3: DwmRegisterThumbnail */
        for (int i = 0; i < 400; i++) {
            HANDLE *pht = (HANDLE *)g_flip_page;
            HRESULT hr = pReg(dst, src, pht);
            if (hr == S_OK) {
                HANDLE got = *pht;
                if (got) pUnreg(got);
            }
        }
        /* H11U-3: DwmpGetColorizationParameters */
        for (int i = 0; i < 6000; i++)
            pGetCp((DWM_COLOR_PARAMS_T *)g_flip_page);

        /* H11U-4 sibling: GetPointerFrameTimes & GetPointerFrameArrivalTimes */
        if (touch_ready) {
            for (int i = 0; i < 4000; i++) {
                pFrmT(77, 1, (UINT64 *)g_flip_page);
                pArrT(77, 1, (UINT64 *)g_flip_page);
            }
        }

        /* H11U-5: UserRegisterWowHandlers & IsInterceptWindow */
        void *wow_in = (void *)(ULONG_PTR)0x1;
        for (int i = 0; i < 6000; i++) {
            pWow(&wow_in, g_flip_page);
            pIsInt(dst, (BOOL *)g_flip_page);
        }

        /* 2. Read-under-lock targets (PAGE_NOACCESS <-> PAGE_READWRITE) */
        InterlockedExchange(&g_flip_prot, PAGE_NOACCESS);

        /* Prepare payloads on g_flip_page (VEH ensures writes succeed cleanly) */
        DWM_THUMB_PROPS_T *fp_props = (DWM_THUMB_PROPS_T *)g_flip_page;
        fp_props->dwFlags = 0x1Fu;
        fp_props->opacity = 128;
        fp_props->fVisible = TRUE;
        fp_props->fSourceClientAreaOnly = FALSE;
        for (int i = 0; i < 6000; i++)
            pUpd(live_ht, fp_props);

        DWM_COLOR_PARAMS_T *fp_cp = (DWM_COLOR_PARAMS_T *)g_flip_page;
        *fp_cp = orig_cp;
        for (int i = 0; i < 6000; i++)
            pSetCp(fp_cp, 0);

        DWORD *fp_hook = (DWORD *)g_flip_page;
        fp_hook[0] = 64u; /* cbSize */
        fp_hook[1] = 0xDEADBEEFu;
        for (int i = 0; i < 6000; i++)
            pRuah(fp_hook);

        InterlockedExchange(&g_flip_stop, 1);
        WaitForSingleObject(flipper, 5000);
        CloseHandle(flipper);
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_flip_page) {
        VirtualFree(g_flip_page, 0, MEM_RELEASE);
        g_flip_page = NULL;
    }

    /* Restore state & verify post-race functional correctness */
    if (pUruah) pUruah();
    if (pSetCp) CHECK(pSetCp(&orig_cp, 0) == S_OK, "DwmpSetColorizationParameters restore");
    if (pIsInt) {
        BOOL ic = FALSE;
        CHECK(pIsInt(dst, &ic) == TRUE && ic == TRUE, "IsInterceptWindow post-race == TRUE");
    }
    if (touch_ready) {
        UINT64 ts = 0;
        CHECK(pFrmT(77, 1, &ts) == TRUE && ts == 0x1122334455667788ULL, "GetPointerFrameTimes post-race");
        ts = 0;
        CHECK(pArrT(77, 1, &ts) == TRUE && ts == 0x1122334455667788ULL, "GetPointerFrameArrivalTimes post-race");
    }
    if (live_ht) pUnreg(live_ht);
    if (dst) DestroyWindow(dst);
    if (src) DestroyWindow(src);

    LONG hits = InterlockedCompareExchange(&g_veh_hits, 0, 0);
    CHECK(1, "off-lock VEH stress survived without tt_host_fault_fatal (veh_hits=%ld)", (long)hits);
}

int main(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(dwm != NULL, "LoadLibrary dwmapi.dll");
    CHECK(u32 != NULL, "GetModuleHandle user32.dll");
    if (dwm && u32) {
        test_h11u14_dwm_and_hooks(dwm, u32);
        test_h11u3_u4_u5_offlock_faults(dwm, u32);
    }
    if (dwm) FreeLibrary(dwm);

    if (g_fail == 0) {
        printf("TEST_H11_W1H_DWM_PTR_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H11_W1H_DWM_PTR_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
