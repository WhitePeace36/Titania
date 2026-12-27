/*
 * Regression test for Bug Hunt 21 Slice 3 P0 Control Type-Safety & UI Stack Frames (w1440-h21-s3-p0-ui):
 *   1. H21-S3-01 (P0): Same-thread & cross-thread CallWindowProcW cross-control type safety
 *      (RichEdit / Progress / SysLink / ListView — no type confusion, no state corruption,
 *      no premature ctl_detach on cross-control WM_NCDESTROY).
 *   2. H21-S3-05 / H21-S3-06: cwp_marshal_call tight-stack safety (< 4 KiB frame on 4 KiB-commit
 *      fiber) + WH_CALLWNDPROC SEH-unwind leak immunity across LB_GETTEXT / WM_GETTEXT.
 *   3. H21-S3-07 / H21-S3-08: GetRawInputDeviceInfoW tight-stack safety + RegisterRawInputDevices
 *      uncapped n = 0x10001 acceptance & checked_mul overflow rejection.
 *   4. H21-S3-09: shobj named section / ns_dir tight-stack safety.
 *   5. H21-S3-10 / H21-S3-11: DirectInput8 GetProperty tight-stack safety + SEH-unwind safety
 *      in EnumDevices, EnumObjects, EnumDevicesBySemantics, and IDirectInputJoyConfig8::EnumTypes.
 *   6. H21-S3-12 / H21-S3-13 / H21-S3-14: windows.storage SerializeLinkToText tight-stack & SEH
 *      unwind, BrokerAppSiloShellItemsForApplicationUserModelId SEH unwind, and uncapped >4096
 *      arrays in STORAGE_PathIsEqualOrSubFolderOfKnownFolders & STORAGE_FillResultWithNullForKeys.
 *   7. H21-S3-04: ImmGetConversionListW/A uncapped >4095-char string conversion.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <imm.h>
#include <objbase.h>
#include <psapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

#define EXC_H21_UNWIND 0xE0002103u

static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK h21_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        ep->ExceptionRecord->ExceptionCode == EXC_H21_UNWIND) {
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static SIZE_T current_ws_bytes(void)
{
    PROCESS_MEMORY_COUNTERS pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) return 0;
    return pmc.WorkingSetSize;
}

/* Helper to run a callback on a fresh 4 KiB-commit / 64 KiB-reserve fiber so any
 * >= 4 KiB unprobed stack frame jumps straight past the guard page and faults. */
typedef void (*fiber_fn_t)(void *ctx);
typedef struct {
    void *main_fiber;
    fiber_fn_t fn;
    void *ctx;
    int ran;
} fiber_task_t;

static VOID WINAPI fiber_trampoline(PVOID param)
{
    fiber_task_t *t = (fiber_task_t *)param;
    t->fn(t->ctx);
    t->ran = 1;
    SwitchToFiber(t->main_fiber);
}

static void run_on_tight_fiber(void *main_fiber, fiber_fn_t fn, void *ctx, const char *label)
{
    fiber_task_t t = { main_fiber, fn, ctx, 0 };
    void *f = CreateFiberEx(4096, 65536, 0, fiber_trampoline, &t);
    CHECK(f != NULL, "CreateFiberEx(%s) failed: %lu", label, GetLastError());
    if (!f) return;
    SwitchToFiber(f);
    DeleteFiber(f);
    CHECK(t.ran == 1, "tight-stack fiber %s did not complete", label);
}

/* =========================================================================
 * 1. H21-S3-01 (P0): Cross-control CallWindowProcW type safety
 * ========================================================================= */
typedef struct {
    WNDPROC re_proc;
    WNDPROC lv_proc;
    WNDPROC prog_proc;
    HWND prog_hwnd;
    HWND re_hwnd;
} xthread_ctl_ctx_t;

static DWORD WINAPI xthread_ctl_worker(LPVOID param)
{
    xthread_ctl_ctx_t *c = (xthread_ctl_ctx_t *)param;
    CallWindowProcW(c->re_proc, c->prog_hwnd, WM_SETTEXT, 0, (LPARAM)L"xthread-bad");
    CallWindowProcW(c->re_proc, c->prog_hwnd, WM_NCDESTROY, 0, 0);
    CallWindowProcW(c->lv_proc, c->prog_hwnd, LVM_GETITEMCOUNT, 0, 0);
    CallWindowProcW(c->prog_proc, c->re_hwnd, PBM_SETPOS, 99, 0);
    CallWindowProcW(c->prog_proc, c->re_hwnd, WM_NCDESTROY, 0, 0);
    return 0;
}

static void test_h21_s3_01_control_type_safety(void)
{
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_PROGRESS_CLASS | ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    HMODULE hre = LoadLibraryA("msftedit.dll");
    CHECK(hre != NULL, "LoadLibraryA(msftedit.dll) failed: %lu", GetLastError());
    if (!hre) return;

    HWND host = CreateWindowExW(0, L"STATIC", L"host", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    HWND prog = CreateWindowExW(0, L"msctls_progress32", L"", WS_CHILD, 0, 0, 100, 20, host, NULL, NULL, NULL);
    HWND lv   = CreateWindowExW(0, L"SysListView32", L"", WS_CHILD, 0, 20, 100, 40, host, NULL, NULL, NULL);
    HWND tv   = CreateWindowExW(0, L"SysTreeView32", L"", WS_CHILD, 0, 60, 100, 20, host, NULL, NULL, NULL);
    HWND re   = CreateWindowExW(0, L"RICHEDIT50W", L"RichInit", WS_CHILD, 0, 80, 100, 40, host, NULL, NULL, NULL);
    CHECK(host && prog && lv && tv && re, "control creation failed (%p %p %p %p %p)", host, prog, lv, tv, re);
    if (!host || !prog || !lv || !tv || !re) {
        if (host) DestroyWindow(host);
        return;
    }

    SendMessageW(prog, PBM_SETRANGE, 0, MAKELPARAM(0, 100));
    SendMessageW(prog, PBM_SETPOS, 42, 0);
    CHECK(SendMessageW(prog, PBM_GETPOS, 0, 0) == 42, "initial PBM_GETPOS != 42");

    WNDPROC re_proc   = (WNDPROC)GetWindowLongPtrW(re, GWLP_WNDPROC);
    WNDPROC prog_proc = (WNDPROC)GetWindowLongPtrW(prog, GWLP_WNDPROC);
    WNDPROC lv_proc   = (WNDPROC)GetWindowLongPtrW(lv, GWLP_WNDPROC);
    WNDPROC tv_proc   = (WNDPROC)GetWindowLongPtrW(tv, GWLP_WNDPROC);
    CHECK(re_proc && prog_proc && lv_proc && tv_proc, "GetWindowLongPtrW(GWLP_WNDPROC) NULL");

    /* Same-thread cross-control CallWindowProcW: on unfixed code, casting progress* / treeview* to re*
     * immediately corrupts heap / crashes on WM_SETTEXT / WM_GETTEXT / WM_NCCREATE / WM_NCDESTROY. */
    CREATESTRUCTW fake_cs;
    memset(&fake_cs, 0, sizeof(fake_cs));
    fake_cs.lpszName = L"fake";
    WCHAR gbuf[64] = {0};

    CallWindowProcW(re_proc, prog, WM_SETTEXT, 0, (LPARAM)L"same-thread-type-confusion-test-string-1234567890");
    CallWindowProcW(re_proc, prog, WM_GETTEXT, 64, (LPARAM)gbuf);
    CallWindowProcW(re_proc, prog, WM_NCCREATE, 0, (LPARAM)&fake_cs);
    CallWindowProcW(re_proc, prog, WM_NCDESTROY, 0, 0);

    CallWindowProcW(re_proc, tv, WM_SETTEXT, 0, (LPARAM)L"treeview-as-richedit");
    CallWindowProcW(re_proc, tv, WM_NCDESTROY, 0, 0);

    CallWindowProcW(lv_proc, prog, LVM_GETITEMCOUNT, 0, 0);
    CallWindowProcW(lv_proc, prog, WM_NCDESTROY, 0, 0);

    CallWindowProcW(tv_proc, prog, TVM_GETCOUNT, 0, 0);
    CallWindowProcW(tv_proc, prog, WM_NCDESTROY, 0, 0);

    CallWindowProcW(prog_proc, re, PBM_SETPOS, 77, 0);
    CallWindowProcW(prog_proc, re, WM_NCDESTROY, 0, 0);

    /* Original states must be completely intact and NOT detached! */
    CHECK(SendMessageW(prog, PBM_GETPOS, 0, 0) == 42, "PBM_GETPOS corrupted/detached after cross-control same-thread calls");
    memset(gbuf, 0, sizeof(gbuf));
    SendMessageW(re, WM_GETTEXT, 64, (LPARAM)gbuf);
    CHECK(wcscmp(gbuf, L"RichInit") == 0, "RichEdit text corrupted/detached: '%ls'", gbuf);

    /* Cross-thread cross-control CallWindowProcW must also preserve state and not crash/detach. */
    xthread_ctl_ctx_t xc = { re_proc, lv_proc, prog_proc, prog, re };
    HANDLE th = CreateThread(NULL, 0, xthread_ctl_worker, &xc, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHECK(SendMessageW(prog, PBM_GETPOS, 0, 0) == 42, "PBM_GETPOS corrupted after cross-thread calls");
    memset(gbuf, 0, sizeof(gbuf));
    SendMessageW(re, WM_GETTEXT, 64, (LPARAM)gbuf);
    CHECK(wcscmp(gbuf, L"RichInit") == 0, "RichEdit text corrupted after cross-thread calls");

    DestroyWindow(host);
}

/* =========================================================================
 * 2. H21-S3-05 & H21-S3-06: cwp_marshal_call tight-stack & SEH unwind
 * ========================================================================= */
static volatile LONG g_cwp_throw = 0;
static volatile LONG g_cwp_hits = 0;
static volatile LONG g_cwpret_hits = 0;

static LRESULT CALLBACK cwp_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        CWPSTRUCT *c = (CWPSTRUCT *)lp;
        if (c && (c->message == LB_GETTEXT || c->message == WM_GETTEXT || c->message == WM_COPYDATA)) {
            InterlockedIncrement(&g_cwp_hits);
            if (g_cwp_throw && c->message == LB_GETTEXT) {
                RaiseException(EXC_H21_UNWIND, 0, 0, NULL);
            }
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK cwpret_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        CWPRETSTRUCT *c = (CWPRETSTRUCT *)lp;
        if (c && (c->message == LB_GETTEXT || c->message == WM_GETTEXT || c->message == WM_COPYDATA)) {
            InterlockedIncrement(&g_cwpret_hits);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

typedef struct {
    HWND lb;
    int ok;
} cwp_fiber_ctx_t;

static void cwp_tight_fiber_fn(void *param)
{
    cwp_fiber_ctx_t *c = (cwp_fiber_ctx_t *)param;
    WCHAR buf[128] = {0};
    LRESULT r1 = SendMessageW(c->lb, LB_GETTEXT, 0, (LPARAM)buf);
    WCHAR gbuf[128] = {0};
    SendMessageW(c->lb, WM_GETTEXT, 128, (LPARAM)gbuf);
    COPYDATASTRUCT cds;
    char payload[64] = "cwp-tight-stack-payload";
    cds.dwData = 0x1234;
    cds.cbData = sizeof(payload);
    cds.lpData = payload;
    SendMessageW(c->lb, WM_COPYDATA, 0, (LPARAM)&cds);
    c->ok = (r1 == (LRESULT)wcslen(L"hello-cwp-item") && wcscmp(buf, L"hello-cwp-item") == 0);
}

static void test_h21_s3_05_06_cwp_hooks(void *main_fiber)
{
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"lbtitle", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(lb != NULL, "LISTBOX creation failed");
    if (!lb) return;
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"hello-cwp-item");

    DWORD tid = GetCurrentThreadId();
    HHOOK h1 = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook_proc, NULL, tid);
    HHOOK h2 = SetWindowsHookExW(WH_CALLWNDPROCRET, cwpret_hook_proc, NULL, tid);
    CHECK(h1 != NULL && h2 != NULL, "SetWindowsHookExW failed");

    /* 2a: Tight-stack fiber call through cwp_marshal_call (LB_GETTEXT, WM_GETTEXT, WM_COPYDATA) */
    g_cwp_throw = 0;
    g_cwp_hits = 0;
    g_cwpret_hits = 0;
    cwp_fiber_ctx_t fc = { lb, 0 };
    run_on_tight_fiber(main_fiber, cwp_tight_fiber_fn, &fc, "cwp_marshal_call");
    CHECK(fc.ok == 1, "cwp_marshal_call tight-stack LB_GETTEXT failed");
    CHECK(g_cwp_hits >= 3 && g_cwpret_hits >= 3, "CWP hooks not invoked (%ld / %ld)", g_cwp_hits, g_cwpret_hits);

    /* 2b: Repeated SEH unwinds inside WH_CALLWNDPROC on LB_GETTEXT (H21-S3-06 leak test) */
    g_cwp_throw = 1;
    g_veh_tid = tid;
    WCHAR lbuf[64];
    /* Warm up once */
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)lbuf);
        g_veh_armed = 0;
    }
    SIZE_T ws_before = current_ws_bytes();
    int caught = 0;
    for (int i = 0; i < 300; i++) {
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)lbuf);
            g_veh_armed = 0;
        } else {
            caught++;
        }
    }
    SIZE_T ws_after = current_ws_bytes();
    g_cwp_throw = 0;
    CHECK(caught == 300, "cwp SEH unwind count %d != 300", caught);
    if (ws_before && ws_after && ws_after > ws_before) {
        CHECK((ws_after - ws_before) < (SIZE_T)(8 * 1024 * 1024),
              "cwp_marshal_call SEH unwind leaked %zu bytes", (size_t)(ws_after - ws_before));
    }

    /* Verify normal LB_GETTEXT still works cleanly after 300 unwinds */
    memset(lbuf, 0, sizeof(lbuf));
    LRESULT r = SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)lbuf);
    CHECK(r == (LRESULT)wcslen(L"hello-cwp-item") && wcscmp(lbuf, L"hello-cwp-item") == 0,
          "LB_GETTEXT broken after unwinds");

    if (h2) UnhookWindowsHookEx(h2);
    if (h1) UnhookWindowsHookEx(h1);
    DestroyWindow(lb);
}

/* =========================================================================
 * 3. H21-S3-07 & H21-S3-08: RawInput tight-stack & uncapped registration
 * ========================================================================= */
typedef struct {
    int ok;
} raw_fiber_ctx_t;

static void raw_tight_fiber_fn(void *param)
{
    raw_fiber_ctx_t *c = (raw_fiber_ctx_t *)param;
    UINT sz = 0;
    UINT r1 = GetRawInputDeviceInfoW((HANDLE)(uintptr_t)1, RIDI_DEVICENAME, NULL, &sz);
    WCHAR name[256] = {0};
    UINT cap = 256;
    UINT r2 = GetRawInputDeviceInfoW((HANDLE)(uintptr_t)1, RIDI_DEVICENAME, name, &cap);
    RID_DEVICE_INFO info;
    memset(&info, 0, sizeof(info));
    info.cbSize = sizeof(info);
    UINT isz = sizeof(info);
    UINT r3 = GetRawInputDeviceInfoW((HANDLE)(uintptr_t)1, RIDI_DEVICEINFO, &info, &isz);
    c->ok = (r1 == 0 && sz > 0 && r2 != (UINT)-1 && r3 == sizeof(info) && info.dwType == RIM_TYPEMOUSE);
}

static void test_h21_s3_07_08_rawinput(void *main_fiber)
{
    raw_fiber_ctx_t rc = { 0 };
    run_on_tight_fiber(main_fiber, raw_tight_fiber_fn, &rc, "GetRawInputDeviceInfoW");
    CHECK(rc.ok == 1, "GetRawInputDeviceInfoW tight-stack failed");

    /* H21-S3-08: RegisterRawInputDevices with n = 0x10001 (> old artificial 0x10000 cap) */
    const UINT big_n = 0x10001u;
    RAWINPUTDEVICE *arr = (RAWINPUTDEVICE *)calloc(big_n, sizeof(RAWINPUTDEVICE));
    CHECK(arr != NULL, "calloc RAWINPUTDEVICE failed");
    if (arr) {
        for (UINT i = 0; i < big_n; i++) {
            arr[i].usUsagePage = 1;
            arr[i].usUsage = 6;
            arr[i].dwFlags = RIDEV_REMOVE;
            arr[i].hwndTarget = NULL;
        }
        SetLastError(0);
        BOOL ok = RegisterRawInputDevices(arr, big_n, sizeof(RAWINPUTDEVICE));
        CHECK(ok == TRUE, "RegisterRawInputDevices(n=0x10001) failed: err=%lu", GetLastError());
        free(arr);
    }

    /* Multiplication overflow check: must fail cleanly with ERROR_NOACCESS */
    RAWINPUTDEVICE one = { 1, 6, RIDEV_REMOVE, NULL };
    SetLastError(0);
    BOOL ovf = RegisterRawInputDevices(&one, 0x80000001u, sizeof(RAWINPUTDEVICE));
    CHECK(ovf == FALSE && GetLastError() == ERROR_NOACCESS,
          "RegisterRawInputDevices overflow: ok=%d err=%lu", (int)ovf, GetLastError());
}

/* =========================================================================
 * 4. H21-S3-09: shobj ns_dir / tt_named_section_open tight-stack safety
 * ========================================================================= */
typedef struct {
    int ok;
} shobj_fiber_ctx_t;

static void shobj_tight_fiber_fn(void *param)
{
    shobj_fiber_ctx_t *c = (shobj_fiber_ctx_t *)param;
    WCHAR sec_name[96], mtx_name[96];
    swprintf(sec_name, 96, L"Local\\titania_h21_s3_sec_%lu", GetCurrentProcessId());
    swprintf(mtx_name, 96, L"Local\\titania_h21_s3_mtx_%lu", GetCurrentProcessId());
    HANDLE hsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, sec_name);
    HANDLE hmtx = CreateMutexW(NULL, FALSE, mtx_name);
    c->ok = (hsec != NULL && hmtx != NULL);
    if (hmtx) CloseHandle(hmtx);
    if (hsec) CloseHandle(hsec);
}

static void test_h21_s3_09_shobj(void *main_fiber)
{
    shobj_fiber_ctx_t sc = { 0 };
    run_on_tight_fiber(main_fiber, shobj_tight_fiber_fn, &sc, "shobj_named_section");
    CHECK(sc.ok == 1, "CreateFileMappingW/CreateMutexW tight-stack failed");
}

/* =========================================================================
 * 5. H21-S3-10 & H21-S3-11: DirectInput8 GetProperty tight-stack & Enum* SEH unwind
 * ========================================================================= */
static const GUID kIID_IDirectInput8W =
    { 0xBF798031, 0x483A, 0x4DA2, { 0xAA,0x99,0x5D,0x64,0xED,0x36,0x97,0x00 } };
static const GUID kGUID_SysKeyboard =
    { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID kIID_IDirectInputJoyConfig8 =
    { 0xEB0D7DFA, 0x1990, 0x4F27, { 0xB4,0xD6,0xED,0xF2,0xEE,0xC4,0xA4,0x4C } };
static const GUID kCLSID_DirectInput8 =
    { 0x25E609E4, 0xB259, 0x11CF, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };

typedef struct { DWORD dwSize, dwHeaderSize, dwObj, dwHow; } DIPROPHEADER_T;
typedef struct { DIPROPHEADER_T diph; DWORD dwData; } DIPROPDWORD_T;

typedef struct {
    DWORD dwSize, dwActionSize, dwDataSize, dwNumActions;
    void *rgoAction;
    GUID guidActionMap;
    DWORD dwGenre, dwBufferSize;
    LONG lAxisMin, lAxisMax;
    HINSTANCE hInstString;
    FILETIME ftTimeStamp;
    DWORD dwCRC;
    WCHAR tszActionMap[260];
} DIACTIONFORMATW_T;

typedef struct {
    UINT_PTR uAppData;
    DWORD dwSemantic, dwFlags;
    union { const WCHAR *lptszActionName; UINT uResIdString; } u;
    GUID guidInstance;
    DWORD dwObjID, dwHow;
} DIACTIONW_T;

typedef struct {
    void **vtbl;
} com_obj_t;

typedef HRESULT (WINAPI *DI8Create_fn)(HINSTANCE, DWORD, const GUID *, void **, void *);
typedef HRESULT (WINAPI *DI8_CreateDevice_fn)(void *, const GUID *, void **, void *);
typedef HRESULT (WINAPI *DI8_EnumDevices_fn)(void *, DWORD, BOOL (WINAPI *)(const void *, void *), void *, DWORD);
typedef HRESULT (WINAPI *DI8_EnumBySem_fn)(void *, const WCHAR *, void *, void *, void *, DWORD);
typedef HRESULT (WINAPI *DIDev_EnumObjects_fn)(void *, BOOL (WINAPI *)(const void *, void *), void *, DWORD);
typedef HRESULT (WINAPI *DIDev_GetProperty_fn)(void *, const GUID *, DIPROPHEADER_T *);
typedef ULONG   (WINAPI *Com_Release_fn)(void *);
typedef HRESULT (WINAPI *Com_QI_fn)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *JoyCfg_EnumTypes_fn)(void *, BOOL (WINAPI *)(const WCHAR *, void *), void *);

typedef struct {
    void *dev;
    HRESULT hr;
    DWORD val;
} di_prop_ctx_t;

static void di_getprop_fiber_fn(void *param)
{
    di_prop_ctx_t *c = (di_prop_ctx_t *)param;
    DIPROPDWORD_T dp;
    memset(&dp, 0, sizeof(dp));
    dp.diph.dwSize = sizeof(dp);
    dp.diph.dwHeaderSize = sizeof(DIPROPHEADER_T);
    dp.diph.dwObj = 0;
    dp.diph.dwHow = 0; /* DIPH_DEVICE */
    com_obj_t *o = (com_obj_t *)c->dev;
    DIDev_GetProperty_fn gp = (DIDev_GetProperty_fn)o->vtbl[5]; /* QI,AddRef,Rel,GetCaps,EnumObj,GetProp */
    c->hr = gp(c->dev, (const GUID *)(uintptr_t)1 /* DIPROP_BUFFERSIZE */, &dp.diph);
    c->val = dp.dwData;
}

static BOOL WINAPI di_throw_enum_dev_cb(const void *inst, void *ctx)
{
    (void)inst; (void)ctx;
    RaiseException(EXC_H21_UNWIND, 0, 0, NULL);
    return TRUE;
}

static BOOL WINAPI di_throw_enum_obj_cb(const void *obj, void *ctx)
{
    (void)obj; (void)ctx;
    RaiseException(EXC_H21_UNWIND, 0, 0, NULL);
    return TRUE;
}

static BOOL WINAPI di_throw_enum_sem_cb(const void *inst, void *dev, DWORD f, DWORD rem, void *ctx)
{
    (void)inst; (void)dev; (void)f; (void)rem; (void)ctx;
    RaiseException(EXC_H21_UNWIND, 0, 0, NULL);
    return TRUE;
}

static BOOL WINAPI di_throw_enum_types_cb(const WCHAR *name, void *ctx)
{
    (void)name; (void)ctx;
    RaiseException(EXC_H21_UNWIND, 0, 0, NULL);
    return TRUE;
}

static void test_h21_s3_10_11_dinput(void *main_fiber)
{
    HMODULE hdi = LoadLibraryA("dinput8.dll");
    CHECK(hdi != NULL, "LoadLibraryA(dinput8.dll) failed: %lu", GetLastError());
    if (!hdi) return;
    DI8Create_fn pCreate = (DI8Create_fn)GetProcAddress(hdi, "DirectInput8Create");
    CHECK(pCreate != NULL, "GetProcAddress(DirectInput8Create) failed");
    if (!pCreate) return;

    void *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleA(NULL), 0x0800, &kIID_IDirectInput8W, &di, NULL);
    CHECK(SUCCEEDED(hr) && di != NULL, "DirectInput8Create failed: 0x%08lx", (unsigned long)hr);
    if (!di) return;

    com_obj_t *dio = (com_obj_t *)di;
    DI8_CreateDevice_fn fn_cdev = (DI8_CreateDevice_fn)dio->vtbl[3];
    DI8_EnumDevices_fn  fn_edev = (DI8_EnumDevices_fn)dio->vtbl[4];
    DI8_EnumBySem_fn    fn_esem = (DI8_EnumBySem_fn)dio->vtbl[9];

    void *dev = NULL;
    hr = fn_cdev(di, &kGUID_SysKeyboard, &dev, NULL);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice(SysKeyboard) failed: 0x%08lx", (unsigned long)hr);
    if (dev) {
        /* 5a: Tight-stack fiber GetProperty */
        di_prop_ctx_t pc = { dev, E_FAIL, 0 };
        run_on_tight_fiber(main_fiber, di_getprop_fiber_fn, &pc, "IDirectInputDevice8::GetProperty");
        CHECK(pc.hr == S_OK, "GetProperty(DIPROP_BUFFERSIZE) tight-stack failed: 0x%08lx", (unsigned long)pc.hr);

        /* 5b: EnumObjects SEH unwind (repeated) */
        com_obj_t *devo = (com_obj_t *)dev;
        DIDev_EnumObjects_fn fn_eobj = (DIDev_EnumObjects_fn)devo->vtbl[4];
        g_veh_tid = GetCurrentThreadId();
        int caught_obj = 0;
        for (int i = 0; i < 64; i++) {
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                fn_eobj(dev, di_throw_enum_obj_cb, NULL, 0);
                g_veh_armed = 0;
            } else {
                caught_obj++;
            }
        }
        CHECK(caught_obj == 64, "EnumObjects SEH unwind count %d != 64", caught_obj);
        ((Com_Release_fn)devo->vtbl[2])(dev);
    }

    /* 5c: EnumDevices SEH unwind */
    g_veh_tid = GetCurrentThreadId();
    int caught_dev = 0;
    for (int i = 0; i < 64; i++) {
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            fn_edev(di, 0, di_throw_enum_dev_cb, NULL, 0);
            g_veh_armed = 0;
        } else {
            caught_dev++;
        }
    }
    CHECK(caught_dev == 64, "EnumDevices SEH unwind count %d != 64", caught_dev);

    /* 5d: EnumDevicesBySemantics SEH unwind */
    DIACTIONFORMATW_T af;
    memset(&af, 0, sizeof(af));
    af.dwSize = sizeof(af);
    af.dwActionSize = sizeof(DIACTIONW_T);
    af.guidActionMap = kCLSID_DirectInput8;
    int caught_sem = 0;
    for (int i = 0; i < 64; i++) {
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            fn_esem(di, L"player1", &af, (void *)di_throw_enum_sem_cb, NULL, 0);
            g_veh_armed = 0;
        } else {
            caught_sem++;
        }
    }
    CHECK(caught_sem == 64, "EnumDevicesBySemantics SEH unwind count %d != 64", caught_sem);

    /* 5e: IDirectInputJoyConfig8::EnumTypes SEH unwind (may invoke 0 times if no pads attached, still exercises codepath) */
    void *jc = NULL;
    if (SUCCEEDED(((Com_QI_fn)dio->vtbl[0])(di, &kIID_IDirectInputJoyConfig8, &jc)) && jc) {
        com_obj_t *jco = (com_obj_t *)jc;
        JoyCfg_EnumTypes_fn fn_et = (JoyCfg_EnumTypes_fn)jco->vtbl[8];
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            fn_et(jc, di_throw_enum_types_cb, NULL);
            g_veh_armed = 0;
        }
        ((Com_Release_fn)jco->vtbl[2])(jc);
    }

    ((Com_Release_fn)dio->vtbl[2])(di);
}

/* =========================================================================
 * 6. H21-S3-12 / 13 / 14: windows.storage.dll
 * ========================================================================= */
typedef struct { GUID fmtid; DWORD pid; } PROPKEY_T;

typedef struct {
    void **vtbl;
    LONG refs;
    int set_count;
} mock_pstore_t;

static HRESULT WINAPI mp_qi(mock_pstore_t *s, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = s;
    InterlockedIncrement(&s->refs);
    return S_OK;
}
static ULONG WINAPI mp_addref(mock_pstore_t *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mp_release(mock_pstore_t *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mp_stub(mock_pstore_t *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mp_setval(mock_pstore_t *s, const PROPKEY_T *k, const void *pv)
{
    (void)k; (void)pv;
    s->set_count++;
    return S_OK;
}

typedef struct {
    void **vtbl;
    LONG refs;
    int throw_in_getpath;
    int throw_in_qi;
} mock_link_t;

static HRESULT WINAPI ml_qi(mock_link_t *s, const GUID *riid, void **ppv)
{
    (void)riid;
    if (s->throw_in_qi) RaiseException(EXC_H21_UNWIND, 0, 0, NULL);
    *ppv = s;
    InterlockedIncrement(&s->refs);
    return S_OK;
}
static ULONG WINAPI ml_addref(mock_link_t *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ml_release(mock_link_t *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ml_getpath(mock_link_t *s, WCHAR *buf, int cch, void *fd, DWORD fl)
{
    (void)fd; (void)fl;
    if (s->throw_in_getpath) RaiseException(EXC_H21_UNWIND, 0, 0, NULL);
    if (buf && cch > 0) wcsncpy(buf, L"C:\\test\\app.exe", (size_t)(cch - 1));
    return S_OK;
}
static HRESULT WINAPI ml_getargs(mock_link_t *s, WCHAR *buf, int cch)
{
    (void)s;
    if (buf && cch > 0) wcsncpy(buf, L"--flag", (size_t)(cch - 1));
    return S_OK;
}
static HRESULT WINAPI ml_stub(mock_link_t *s) { (void)s; return E_NOTIMPL; }

typedef HRESULT (WINAPI *SerializeLinkToText_fn)(void *, WCHAR **);
typedef HRESULT (WINAPI *BrokerAppSilo_fn)(const WCHAR *, void *, const GUID *, void **);
typedef HRESULT (WINAPI *PathIsSubKF_fn)(const WCHAR *, const GUID *, UINT, BOOL *);
typedef HRESULT (WINAPI *FillNullKeys_fn)(void *, const PROPKEY_T *, UINT);

typedef struct {
    SerializeLinkToText_fn fn;
    mock_link_t *link;
    HRESULT hr;
    int ok;
} ws_ser_ctx_t;

static void ws_ser_fiber_fn(void *param)
{
    ws_ser_ctx_t *c = (ws_ser_ctx_t *)param;
    WCHAR *txt = NULL;
    c->hr = c->fn(c->link, &txt);
    if (SUCCEEDED(c->hr) && txt) {
        c->ok = (wcscmp(txt, L"LNK1|C:\\test\\app.exe|--flag") == 0);
        CoTaskMemFree(txt);
    }
}

static void test_h21_s3_12_13_14_windows_storage(void *main_fiber)
{
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    CHECK(hws != NULL, "LoadLibraryA(windows.storage.dll) failed: %lu", GetLastError());
    if (!hws) return;

    SerializeLinkToText_fn fn_ser = (SerializeLinkToText_fn)GetProcAddress(hws, "SerializeLinkToText");
    BrokerAppSilo_fn fn_broker = (BrokerAppSilo_fn)GetProcAddress(hws, "BrokerAppSiloShellItemsForApplicationUserModelId");
    PathIsSubKF_fn fn_kf = (PathIsSubKF_fn)GetProcAddress(hws, "STORAGE_PathIsEqualOrSubFolderOfKnownFolders");
    FillNullKeys_fn fn_fill = (FillNullKeys_fn)GetProcAddress(hws, "STORAGE_FillResultWithNullForKeys");
    CHECK(fn_ser && fn_broker && fn_kf && fn_fill, "windows.storage exports missing");
    if (!fn_ser || !fn_broker || !fn_kf || !fn_fill) return;

    static void *ml_vtbl[12];
    for (int i = 0; i < 12; i++) ml_vtbl[i] = (void *)ml_stub;
    ml_vtbl[0] = (void *)ml_qi;
    ml_vtbl[1] = (void *)ml_addref;
    ml_vtbl[2] = (void *)ml_release;
    ml_vtbl[3] = (void *)ml_getpath;
    ml_vtbl[10] = (void *)ml_getargs;

    /* H21-S3-12: SerializeLinkToText tight-stack + SEH unwind */
    mock_link_t link = { ml_vtbl, 1, 0, 0 };
    ws_ser_ctx_t sc = { fn_ser, &link, E_FAIL, 0 };
    run_on_tight_fiber(main_fiber, ws_ser_fiber_fn, &sc, "SerializeLinkToText");
    CHECK(sc.hr == S_OK && sc.ok == 1, "SerializeLinkToText tight-stack failed: hr=0x%08lx ok=%d", (unsigned long)sc.hr, sc.ok);
    CHECK(link.refs == 1, "SerializeLinkToText leaked link ref (%ld)", link.refs);

    link.throw_in_getpath = 1;
    g_veh_tid = GetCurrentThreadId();
    int caught_ser = 0;
    for (int i = 0; i < 64; i++) {
        WCHAR *txt = NULL;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            fn_ser(&link, &txt);
            g_veh_armed = 0;
        } else {
            caught_ser++;
        }
    }
    CHECK(caught_ser == 64 && link.refs == 1, "SerializeLinkToText SEH unwind: caught=%d refs=%ld", caught_ser, link.refs);

    /* H21-S3-13: BrokerAppSiloShellItemsForApplicationUserModelId SEH unwind */
    link.throw_in_getpath = 0;
    link.throw_in_qi = 1;
    int caught_brk = 0;
    for (int i = 0; i < 64; i++) {
        void *out = NULL;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            fn_broker(L"App.Test!Aumid", &link, &IID_IUnknown, &out);
            g_veh_armed = 0;
        } else {
            caught_brk++;
        }
    }
    CHECK(caught_brk == 64, "BrokerAppSilo SEH unwind count %d != 64", caught_brk);

    /* H21-S3-14: >4096 elements accepted in STORAGE_PathIsEqualOrSubFolderOfKnownFolders & STORAGE_FillResultWithNullForKeys */
    const UINT cnt = 4097;
    GUID *kfs = (GUID *)calloc(cnt, sizeof(GUID));
    CHECK(kfs != NULL, "calloc GUID failed");
    if (kfs) {
        BOOL match = TRUE;
        HRESULT hr = fn_kf(L"C:\\h21_nonexistent_test_path", kfs, cnt, &match);
        CHECK(hr == S_OK && match == FALSE, "STORAGE_PathIsEqualOrSubFolderOfKnownFolders(4097): hr=0x%08lx match=%d",
              (unsigned long)hr, (int)match);
        free(kfs);
    }

    static void *mp_vtbl[8];
    for (int i = 0; i < 8; i++) mp_vtbl[i] = (void *)mp_stub;
    mp_vtbl[0] = (void *)mp_qi;
    mp_vtbl[1] = (void *)mp_addref;
    mp_vtbl[2] = (void *)mp_release;
    mp_vtbl[6] = (void *)mp_setval;
    mock_pstore_t ps = { mp_vtbl, 1, 0 };
    PROPKEY_T *keys = (PROPKEY_T *)calloc(cnt, sizeof(PROPKEY_T));
    CHECK(keys != NULL, "calloc PROPKEY failed");
    if (keys) {
        HRESULT hr = fn_fill(&ps, keys, cnt);
        CHECK(hr == S_OK && ps.set_count == (int)cnt,
              "STORAGE_FillResultWithNullForKeys(4097): hr=0x%08lx calls=%d", (unsigned long)hr, ps.set_count);
        free(keys);
    }
}

/* =========================================================================
 * 7. H21-S3-04: ImmGetConversionListW/A > 4095 chars
 * ========================================================================= */
static void test_h21_s3_04_imm_convlist(void)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"imm", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "IMM window failed");
    if (!w) return;
    HIMC himc = ImmGetContext(w);
    CHECK(himc != NULL, "ImmGetContext failed");
    if (himc) {
        const size_t n = 5000;
        WCHAR *wsrc = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
        char  *asrc = (char *)malloc(n + 1);
        CHECK(wsrc != NULL && asrc != NULL, "malloc imm src failed");
        if (wsrc && asrc) {
            for (size_t i = 0; i < n; i++) { wsrc[i] = L'A'; asrc[i] = 'B'; }
            wsrc[n] = 0; asrc[n] = 0;

            DWORD wlen = ImmGetConversionListW(NULL, himc, wsrc, NULL, 0, GCL_REVERSE_LENGTH);
            CHECK(wlen == (DWORD)n, "ImmGetConversionListW(GCL_REVERSE_LENGTH, 5000) = %lu", (unsigned long)wlen);
            DWORD wneed = ImmGetConversionListW(NULL, himc, wsrc, NULL, 0, GCL_CONVERSION);
            CHECK(wneed >= sizeof(CANDIDATELIST) + (n + 1) * sizeof(WCHAR),
                  "ImmGetConversionListW need=%lu", (unsigned long)wneed);
            if (wneed) {
                CANDIDATELIST *cl = (CANDIDATELIST *)calloc(1, wneed);
                DWORD wgot = ImmGetConversionListW(NULL, himc, wsrc, cl, wneed, GCL_CONVERSION);
                CHECK(wgot == wneed && cl->dwCount == 1, "ImmGetConversionListW fill=%lu cnt=%lu",
                      (unsigned long)wgot, (unsigned long)cl->dwCount);
                if (wgot == wneed) {
                    const WCHAR *out = (const WCHAR *)((const BYTE *)cl + cl->dwOffset[0]);
                    CHECK(wcslen(out) == n && out[0] == L'A' && out[n - 1] == L'A', "ImmGetConversionListW content mismatch");
                }
                free(cl);
            }

            DWORD alen = ImmGetConversionListA(NULL, himc, asrc, NULL, 0, GCL_REVERSE_LENGTH);
            CHECK(alen == (DWORD)n, "ImmGetConversionListA(GCL_REVERSE_LENGTH, 5000) = %lu", (unsigned long)alen);
            DWORD aneed = ImmGetConversionListA(NULL, himc, asrc, NULL, 0, GCL_CONVERSION);
            CHECK(aneed >= sizeof(CANDIDATELIST) + n + 1, "ImmGetConversionListA need=%lu", (unsigned long)aneed);
            if (aneed) {
                CANDIDATELIST *cl = (CANDIDATELIST *)calloc(1, aneed);
                DWORD agot = ImmGetConversionListA(NULL, himc, asrc, cl, aneed, GCL_CONVERSION);
                CHECK(agot == aneed && cl->dwCount == 1, "ImmGetConversionListA fill=%lu", (unsigned long)agot);
                if (agot == aneed) {
                    const char *out = (const char *)((const BYTE *)cl + cl->dwOffset[0]);
                    CHECK(strlen(out) == n && out[0] == 'B' && out[n - 1] == 'B', "ImmGetConversionListA content mismatch");
                }
                free(cl);
            }
        }
        free(wsrc);
        free(asrc);
        ImmReleaseContext(w, himc);
    }
    DestroyWindow(w);
}

int main(void)
{
    void *main_fiber = ConvertThreadToFiber(NULL);
    CHECK(main_fiber != NULL, "ConvertThreadToFiber failed: %lu", GetLastError());
    void *veh = AddVectoredExceptionHandler(1, h21_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    test_h21_s3_01_control_type_safety();
    if (main_fiber) {
        test_h21_s3_05_06_cwp_hooks(main_fiber);
        test_h21_s3_07_08_rawinput(main_fiber);
        test_h21_s3_09_shobj(main_fiber);
        test_h21_s3_10_11_dinput(main_fiber);
        test_h21_s3_12_13_14_windows_storage(main_fiber);
    }
    test_h21_s3_04_imm_convlist();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (main_fiber) ConvertFiberToThread();

    if (g_fail == 0) {
        printf("TEST_H21_S3_P0_UI_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H21_S3_P0_UI_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
