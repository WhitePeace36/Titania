/* DPI awareness: contexts (values and checks from Wine's user32 sysparams tests, which record what
 * Windows 10/11 return), the process / thread / window contexts, the manifest's dpiAware and
 * dpiAwareness, per-DPI metrics and frames, monitor DPI, logical <-> physical points.
 *   dpi.exe              no manifest: unaware until the program says otherwise
 *   dpi_pm.exe pm        manifest: <dpiAwareness>bogus, PerMonitorV2</dpiAwareness> (+ <dpiAware>true)
 *   dpi_sys.exe sys      manifest: <dpiAware>True</dpiAware> only
 *   dpi.exe wl SCALE [unaware|api|unawareapi|thread], dpi_pm.exe wl SCALE manifest
 *                        on a Weston output with that scale (2560x1440 at scale 2): the coordinate
 *                        space and the DPI values, per how the awareness was chosen
 * Titania's rule until DPI coordinate virtualisation exists: geometry and DPI values follow the
 * awareness only once the program asked for it (SetProcessDpiAwareness*, SetProcessDPIAware); an
 * awareness declared only by the manifest is reported but works like an unaware process (96 DPI,
 * logical units). Headless (and at scale 1) the system DPI is 96 either way. */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <windows.h>
#include "test_hooks.h"
#define GET_X_LPARAM_(l) ((int)(short)LOWORD(l))
#define GET_Y_LPARAM_(l) ((int)(short)HIWORD(l))

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CTX(v) ((DPI_AWARENESS_CONTEXT)(ULONG_PTR)(v))

static BOOL (WINAPI *pGetDpiForMonitorInternal)(HMONITOR, UINT, UINT *, UINT *);
static BOOL (WINAPI *pSetProcessDpiAwarenessInternal)(DPI_AWARENESS);
static BOOL (WINAPI *pGetProcessDpiAwarenessInternal)(HANDLE, DPI_AWARENESS *);
static HRESULT (WINAPI *pGetDpiForMonitor)(HMONITOR, int, UINT *, UINT *);
static HRESULT (WINAPI *pSetProcessDpiAwareness)(int);
static HRESULT (WINAPI *pGetProcessDpiAwareness)(HANDLE, int *);
static DPI_AWARENESS_CONTEXT (WINAPI *pGetDpiAwarenessContextForProcess)(HANDLE);
static UINT (WINAPI *pGetSystemDpiForProcess)(HANDLE);
static BOOL (WINAPI *pLogicalToPhysicalPointForPerMonitorDPI)(HWND, POINT *);
static BOOL (WINAPI *pPhysicalToLogicalPointForPerMonitorDPI)(HWND, POINT *);
static BOOL (WINAPI *pSetDialogDpiChangeBehavior)(HWND, UINT, UINT);
static UINT (WINAPI *pGetDialogDpiChangeBehavior)(HWND);
static BOOL (WINAPI *pSetDialogControlDpiChangeBehavior)(HWND, UINT, UINT);
static UINT (WINAPI *pGetDialogControlDpiChangeBehavior)(HWND);
static BOOL (WINAPI *pInheritWindowMonitor)(HWND, HWND);

static UINT real_dpi;   /* the system DPI the process sees (96 until it is aware by API) */

static void load(void)
{
    HMODULE u = GetModuleHandleA("user32.dll"), s = LoadLibraryA("shcore.dll");
#define L(m, f) do { *(FARPROC *)&p##f = GetProcAddress(m, #f); CHECK(p##f != NULL); } while (0)
    L(u, GetDpiForMonitorInternal); L(u, SetProcessDpiAwarenessInternal); L(u, GetProcessDpiAwarenessInternal);
    L(u, GetDpiAwarenessContextForProcess); L(u, GetSystemDpiForProcess);
    L(u, LogicalToPhysicalPointForPerMonitorDPI); L(u, PhysicalToLogicalPointForPerMonitorDPI);
    L(u, SetDialogDpiChangeBehavior); L(u, GetDialogDpiChangeBehavior);
    L(u, SetDialogControlDpiChangeBehavior); L(u, GetDialogControlDpiChangeBehavior);
    L(u, InheritWindowMonitor);
    L(s, GetDpiForMonitor); L(s, SetProcessDpiAwareness); L(s, GetProcessDpiAwareness);
#undef L
    real_dpi = GetDpiFromDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
}

/* ---- pure context functions */
static void test_IsValidDpiAwarenessContext(void)
{
    CHECK(!IsValidDpiAwarenessContext(0));
    CHECK(IsValidDpiAwarenessContext(CTX(0x12)) && IsValidDpiAwarenessContext(CTX(0x22)));
    CHECK(IsValidDpiAwarenessContext(CTX(0x6010)) && IsValidDpiAwarenessContext(CTX(0x6011)) && IsValidDpiAwarenessContext(CTX(0x40006010)));
    CHECK(IsValidDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE) && IsValidDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE));
    CHECK(IsValidDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE) && IsValidDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    CHECK(IsValidDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE_GDISCALED));
    CHECK(!IsValidDpiAwarenessContext(CTX(-6)));                                /* past the pseudo handles */
    int bad = 0;
    for (ULONG_PTR i = 1; i < 0xff; i++) {
        BOOL r = IsValidDpiAwarenessContext(CTX(i));
        if (i == 0x12 || i == 0x22 ? !r : (i != 0x11 && r)) bad++;           /* 0x11 differs between Windows versions */
        r = IsValidDpiAwarenessContext(CTX(i | 0x6000));
        if (i == 0x10 || i == 0x11 ? !r : (i != 0x13 && r)) bad++;
        if (IsValidDpiAwarenessContext(CTX((i << 8) | 0x10)) != (i == 0x60)) bad++;     /* unaware: only 96 DPI */
        if (IsValidDpiAwarenessContext(CTX((i << 8) | 0x11)) != ((i >= 96 && (i % 24) == 0) || i == real_dpi)) bad++;   /* Win11 system aware: standard 25%-step DPIs */
        if (IsValidDpiAwarenessContext(CTX((i << 8) | 0x12)) || IsValidDpiAwarenessContext(CTX((i << 8) | 0x22))) bad++;   /* per monitor: no DPI */
        if (IsValidDpiAwarenessContext(CTX((i << 16) | 0x6010))) bad++;
        if (IsValidDpiAwarenessContext(CTX((i << 16) | (real_dpi << 8) | 0x11))) bad++;   /* 256+real_dpi is never a multiple of 24 */
        if (IsValidDpiAwarenessContext(CTX((i << 16) | 0x12)) || IsValidDpiAwarenessContext(CTX((i << 16) | 0x22))) bad++;
        if (!(i & 0x20)) {   /* 0x20000000 differs between Windows versions */
            if (IsValidDpiAwarenessContext(CTX((i << 24) | 0x6010)) != !(i & 0x1f)) bad++;   /* GDI-scaled and process flags only */
            if (IsValidDpiAwarenessContext(CTX((i << 24) | (real_dpi << 8) | 0x11)) != !(i & 0x5f)) bad++;   /* no GDI scaling when aware */
            if (IsValidDpiAwarenessContext(CTX((i << 24) | 0x12)) != !(i & 0x5f)) bad++;
            if (IsValidDpiAwarenessContext(CTX((i << 24) | 0x22)) != !(i & 0x5f)) bad++;
        }
    }
    CHECK(bad == 0);
}
static void test_GetDpiFromDpiAwarenessContext(void)
{
    CHECK(GetDpiFromDpiAwarenessContext(0) == 0);
    CHECK(GetDpiFromDpiAwarenessContext(CTX(0x11)) == 0 && GetDpiFromDpiAwarenessContext(CTX(0x12)) == 0 && GetDpiFromDpiAwarenessContext(CTX(0x22)) == 0);
    CHECK(GetDpiFromDpiAwarenessContext(CTX(0x6010)) == 96 && GetDpiFromDpiAwarenessContext(CTX(0x6011)) == 96);
    CHECK(GetDpiFromDpiAwarenessContext(CTX(0x6111)) == 0 && GetDpiFromDpiAwarenessContext(CTX(0x7811)) == 120);
    CHECK(GetDpiFromDpiAwarenessContext(CTX(0x10011)) == 0 && GetDpiFromDpiAwarenessContext(CTX(0x12011)) == 288 && GetDpiFromDpiAwarenessContext(CTX(0x40006010)) == 96);
    CHECK(GetDpiFromDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE) == 96);
    CHECK(real_dpi >= 96);
    CHECK(GetDpiFromDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE) == 0 && GetDpiFromDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0);
    CHECK(GetDpiFromDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE_GDISCALED) == 96);
}
static void test_AreDpiAwarenessContextsEqual(void)
{
    CHECK(!AreDpiAwarenessContextsEqual(0, 0));
    CHECK(AreDpiAwarenessContextsEqual(CTX(0x12), CTX(0x12)) && AreDpiAwarenessContextsEqual(CTX(0x7811), CTX(0x7811)) && !AreDpiAwarenessContextsEqual(CTX(0x6111), CTX(0x6111)));
    CHECK(AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_UNAWARE, CTX(0x6010)) && AreDpiAwarenessContextsEqual(CTX(0x6010), DPI_AWARENESS_CONTEXT_UNAWARE));
    CHECK(!AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_UNAWARE, CTX(0x10)));
    CHECK(AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE, CTX(0x11 | (real_dpi << 8))));
    CHECK(!AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE, CTX(0x11)));
    CHECK(AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE, CTX(0x12)) && AreDpiAwarenessContextsEqual(CTX(0x22), DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    CHECK(AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_UNAWARE_GDISCALED, CTX(0x40006010)));
    CHECK(!AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_UNAWARE_GDISCALED, CTX(0x40000010)));
    CHECK(!AreDpiAwarenessContextsEqual(CTX(0x10), CTX(0x6010)) && !AreDpiAwarenessContextsEqual(CTX(0x22), CTX(0x6022)));
    CHECK(!AreDpiAwarenessContextsEqual(CTX(0x20006010), CTX(0x6010)) && !AreDpiAwarenessContextsEqual(CTX(0x40006010), CTX(0x6010)));
    CHECK(AreDpiAwarenessContextsEqual(CTX(0x80006010), CTX(0x6010)));    /* the process flag does not count */
    CHECK(!AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_UNAWARE, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE));
}
static void test_GetAwarenessFromDpiAwarenessContext(void)
{
    CHECK(GetAwarenessFromDpiAwarenessContext(0) == DPI_AWARENESS_INVALID);
    CHECK(GetAwarenessFromDpiAwarenessContext(CTX(0x12)) == DPI_AWARENESS_PER_MONITOR_AWARE && GetAwarenessFromDpiAwarenessContext(CTX(0x22)) == DPI_AWARENESS_PER_MONITOR_AWARE);
    CHECK(GetAwarenessFromDpiAwarenessContext(CTX(0x6010)) == DPI_AWARENESS_UNAWARE && GetAwarenessFromDpiAwarenessContext(CTX(0x6011)) == DPI_AWARENESS_SYSTEM_AWARE);
    CHECK(GetAwarenessFromDpiAwarenessContext(CTX(0x6111)) == DPI_AWARENESS_INVALID && GetAwarenessFromDpiAwarenessContext(CTX(0x10011)) == DPI_AWARENESS_INVALID && GetAwarenessFromDpiAwarenessContext(CTX(0x7811)) == DPI_AWARENESS_SYSTEM_AWARE && GetAwarenessFromDpiAwarenessContext(CTX(0x40006010)) == DPI_AWARENESS_UNAWARE);
    CHECK(GetAwarenessFromDpiAwarenessContext(CTX(0x80000012)) == DPI_AWARENESS_PER_MONITOR_AWARE && GetAwarenessFromDpiAwarenessContext(CTX(0x80006010)) == DPI_AWARENESS_UNAWARE);
    CHECK(GetAwarenessFromDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE) == DPI_AWARENESS_SYSTEM_AWARE);
    CHECK(GetAwarenessFromDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE_GDISCALED) == DPI_AWARENESS_UNAWARE);
    CHECK(GetAwarenessFromDpiAwarenessContext(CTX(0x6012)) == DPI_AWARENESS_INVALID && GetAwarenessFromDpiAwarenessContext(CTX(-6)) == DPI_AWARENESS_INVALID);
}

/* ---- the thread context (unaware process) */
static void test_SetThreadDpiAwarenessContext(void)
{
    DPI_AWARENESS_CONTEXT ctx = GetThreadDpiAwarenessContext(), old;
    CHECK(ctx == CTX(0x6010));
    SetLastError(0xdeadbeef);
    CHECK(!SetThreadDpiAwarenessContext(0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!SetThreadDpiAwarenessContext(CTX(0x11)) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetThreadDpiAwarenessContext(CTX(-6)) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x6010));                       /* failures change nothing */
    old = SetThreadDpiAwarenessContext(CTX(0x12));
    CHECK(old == CTX(0x80006010));                                              /* "the process context" */
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x12));
    CHECK(SetThreadDpiAwarenessContext(CTX(0x22)) == CTX(0x12) && GetThreadDpiAwarenessContext() == CTX(0x22));
    CHECK(!SetThreadDpiAwarenessContext(CTX(0x7810)));
    CHECK(SetThreadDpiAwarenessContext(CTX(0x6010)) == CTX(0x22) && GetThreadDpiAwarenessContext() == CTX(0x6010));
    CHECK(!SetThreadDpiAwarenessContext(CTX(0x11 | ((real_dpi + 1) << 8))));   /* only the system DPI */
    CHECK(SetThreadDpiAwarenessContext(CTX(0x11 | (real_dpi << 8))) == CTX(0x6010));
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x11 | (real_dpi << 8)));
    /* the thread asks, but the process is not aware by API: it works in logical units and is told
     * so (Windows: TRUE; Titania until DPI virtualisation) */
    CHECK(!IsProcessDPIAware());
    CHECK(GetDpiForSystem() == real_dpi && real_dpi == 96);
    CHECK(SetThreadDpiAwarenessContext(CTX(0x40006010)) == CTX(0x11 | (real_dpi << 8)));
    CHECK(SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE) == CTX(0x40006010));
    CHECK(SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE) == CTX(0x11 | (real_dpi << 8)));
    CHECK(SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == CTX(0x12));
    CHECK(SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE_GDISCALED) == CTX(0x22));
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x40006010));
    CHECK(!IsProcessDPIAware() && GetDpiForSystem() == 96);
    /* back to the process context: 0x80000000 with a valid context */
    SetLastError(0xdeadbeef);
    CHECK(!SetThreadDpiAwarenessContext(CTX(0x80000000)) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetThreadDpiAwarenessContext(CTX(0x80000010)) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetThreadDpiAwarenessContext(CTX(0x80006010)) == CTX(0x40006010));
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x6010));
    CHECK(SetThreadDpiAwarenessContext(CTX(0x80000022)) == CTX(0x80006010));   /* any valid one resets */
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x6010));
}

/* every thread starts in the process context; one thread's context is not another's */
static DWORD WINAPI ctx_thread(void *p)
{
    DPI_AWARENESS_CONTEXT *out = p;
    out[0] = GetThreadDpiAwarenessContext();
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    out[1] = GetThreadDpiAwarenessContext();
    return 0;
}
static void test_thread_isolation(DPI_AWARENESS_CONTEXT process)
{
    DPI_AWARENESS_CONTEXT saved = SetThreadDpiAwarenessContext(CTX(0x12)), got[2] = { 0, 0 };
    HANDLE t = CreateThread(NULL, 0, ctx_thread, got, 0, NULL);
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(got[0] == process);
    CHECK(got[1] == CTX(0x6010));
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x12));
    SetThreadDpiAwarenessContext(saved);
}

static void test_hosting_behavior(void)
{
    CHECK(GetThreadDpiHostingBehavior() == DPI_HOSTING_BEHAVIOR_DEFAULT);
    CHECK(SetThreadDpiHostingBehavior(DPI_HOSTING_BEHAVIOR_INVALID) == DPI_HOSTING_BEHAVIOR_INVALID);
    CHECK(SetThreadDpiHostingBehavior((DPI_HOSTING_BEHAVIOR)7) == DPI_HOSTING_BEHAVIOR_INVALID);
    CHECK(GetThreadDpiHostingBehavior() == DPI_HOSTING_BEHAVIOR_DEFAULT);       /* unchanged */
    CHECK(SetThreadDpiHostingBehavior(DPI_HOSTING_BEHAVIOR_MIXED) == DPI_HOSTING_BEHAVIOR_DEFAULT);
    CHECK(GetThreadDpiHostingBehavior() == DPI_HOSTING_BEHAVIOR_MIXED);
    CHECK(SetThreadDpiHostingBehavior(DPI_HOSTING_BEHAVIOR_DEFAULT) == DPI_HOSTING_BEHAVIOR_MIXED);
    SetLastError(0xdeadbeef);
    CHECK(GetWindowDpiHostingBehavior((HWND)0xdeadbeef) == DPI_HOSTING_BEHAVIOR_INVALID && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
}

/* ---- windows: their context, their procedure's context, children, SetParent */
static int proc_mismatch, proc_calls;
static BOOL nc_nccreate_res;
static DWORD nc_nccreate_gle;
static LRESULT CALLBACK dpi_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    DPI_AWARENESS_CONTEXT wc = GetWindowDpiAwarenessContext(h), tc = GetThreadDpiAwarenessContext();
    proc_calls++;
    if (GetAwarenessFromDpiAwarenessContext(wc) != GetAwarenessFromDpiAwarenessContext(tc)) proc_mismatch++;
    if (m == WM_NCCREATE) {
        SetLastError(0xdeadbeef);
        nc_nccreate_res = EnableNonClientDpiScaling(h);
        nc_nccreate_gle = GetLastError();
    }
    if (m == WM_USER + 5) SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);   /* not restored by the procedure */
    return DefWindowProcW(h, m, w, l);
}
static void test_dpi_window(void)
{
    DPI_AWARENESS_CONTEXT orig = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    for (ULONG_PTR i = DPI_AWARENESS_UNAWARE; i <= DPI_AWARENESS_PER_MONITOR_AWARE; i++) {
        SetThreadDpiAwarenessContext(CTX(~i));
        nc_nccreate_res = FALSE; nc_nccreate_gle = 0;
        HWND hwnd = CreateWindowW(L"DpiTest", L"t", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, 0, 0, GetModuleHandleW(NULL), NULL);
        CHECK(hwnd != NULL);
        CHECK(GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(hwnd)) == (DPI_AWARENESS)i);
        CHECK(GetDpiForWindow(hwnd) == (i == DPI_AWARENESS_UNAWARE ? 96 : real_dpi));
        /* Win11 26100 (p8s5): EnableNonClientDpiScaling succeeds only during WM_NCCREATE for PMv1 top-level,
         * and fails without modifying LastError otherwise (including post-CreateWindowW calls). */
        if (i != DPI_AWARENESS_PER_MONITOR_AWARE) CHECK(!nc_nccreate_res && nc_nccreate_gle == 0xdeadbeef);
        else CHECK(nc_nccreate_res);
        SetLastError(0xdeadbeef);
        CHECK(!EnableNonClientDpiScaling(hwnd) && GetLastError() == 0xdeadbeef);
        {
            nc_nccreate_res = TRUE; nc_nccreate_gle = 0;
            HWND c = CreateWindowW(L"DpiTest", L"nc", WS_CHILD, 0, 0, 10, 10, hwnd, 0, GetModuleHandleW(NULL), NULL);
            CHECK(!nc_nccreate_res && nc_nccreate_gle == 0xdeadbeef);
            SetLastError(0xdeadbeef);
            CHECK(!EnableNonClientDpiScaling(c) && GetLastError() == 0xdeadbeef);
            DestroyWindow(c);
        }
        UINT dx = 0, dy = 0;
        HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY);
        SetLastError(0xdeadbeef);
        CHECK(!pGetDpiForMonitorInternal(mon, 0, &dx, NULL) && GetLastError() == ERROR_INVALID_ADDRESS);
        SetLastError(0xdeadbeef);
        CHECK(!pGetDpiForMonitorInternal(mon, 3, &dx, &dy) && GetLastError() == ERROR_BAD_ARGUMENTS);
        SetLastError(0xdeadbeef);
        CHECK(!pGetDpiForMonitorInternal(mon, 3, &dx, NULL) && GetLastError() == ERROR_BAD_ARGUMENTS);   /* the type is checked first */
        CHECK(pGetDpiForMonitorInternal(mon, 0, &dx, &dy) && dx == (i == DPI_AWARENESS_UNAWARE ? 96 : real_dpi) && dy == dx);
        CHECK(pGetDpiForMonitorInternal(mon, 2, &dx, &dy) && dx == (i == DPI_AWARENESS_UNAWARE ? 96 : real_dpi));
        MSG msg = { hwnd, WM_USER + 1, 0, 0 };
        for (ULONG_PTR j = DPI_AWARENESS_UNAWARE; j <= DPI_AWARENESS_PER_MONITOR_AWARE; j++) {
            SetThreadDpiAwarenessContext(CTX(~j));
            DPI_AWARENESS_CONTEXT before = GetThreadDpiAwarenessContext();
            proc_mismatch = proc_calls = 0;
            SendMessageW(hwnd, WM_USER, 0, 0);
            DispatchMessageW(&msg);
            CallWindowProcW(dpi_proc, hwnd, WM_USER + 2, 0, 0);
            SendMessageW(hwnd, WM_USER + 5, 0, 0);
            CHECK(proc_calls == 4 && proc_mismatch == 0);
            CHECK(GetThreadDpiAwarenessContext() == before);                    /* the caller's context is back */
            HWND child = CreateWindowW(L"DpiTest", L"c", WS_CHILD, 0, 0, 10, 10, hwnd, 0, GetModuleHandleW(NULL), NULL);
            CHECK(GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(child)) == (DPI_AWARENESS)i);   /* the parent's */
            CHECK(GetDpiForWindow(child) == (i == DPI_AWARENESS_UNAWARE ? 96 : real_dpi));
            CHECK(SetParent(child, NULL) == hwnd);
            CHECK(GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(child)) == (DPI_AWARENESS)i);   /* kept */
            DestroyWindow(child);
            HWND top = CreateWindowW(L"DpiTest", L"o", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, 0, 0, GetModuleHandleW(NULL), NULL);
            CHECK(GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(top)) == (DPI_AWARENESS)j);
            SetLastError(0xdeadbeef);
            HWND r = SetParent(top, hwnd);
            CHECK(i == j ? r == GetDesktopWindow() : (!r && GetLastError() == ERROR_INVALID_STATE));   /* no mixing by default */
            CHECK(GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(top)) == (DPI_AWARENESS)j);
            DestroyWindow(top);
            /* a thread that asked for mixed hosting may */
            SetThreadDpiHostingBehavior(DPI_HOSTING_BEHAVIOR_MIXED);
            top = CreateWindowW(L"DpiTest", L"m", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, 0, 0, GetModuleHandleW(NULL), NULL);
            SetThreadDpiHostingBehavior(DPI_HOSTING_BEHAVIOR_DEFAULT);
            CHECK(GetWindowDpiHostingBehavior(top) == DPI_HOSTING_BEHAVIOR_MIXED && GetWindowDpiHostingBehavior(hwnd) == DPI_HOSTING_BEHAVIOR_DEFAULT);
            CHECK(SetParent(top, hwnd) == GetDesktopWindow());   /* the old parent of a top-level window */
            CHECK(GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(top)) == (DPI_AWARENESS)i);   /* now the parent's */
            DestroyWindow(top);
        }
        DestroyWindow(hwnd);
    }
    SetLastError(0xdeadbeef);
    CHECK(!GetWindowDpiAwarenessContext((HWND)0xdeadbeef) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetDpiForWindow((HWND)0xdeadbeef) && (GetLastError() == ERROR_INVALID_WINDOW_HANDLE || GetLastError() == ERROR_INVALID_PARAMETER));
    SetLastError(0xdeadbeef);
    CHECK(!SetParent((HWND)0xdeadbeef, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!EnableNonClientDpiScaling((HWND)0xdeadbeef) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!EnableNonClientDpiScaling(NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(GetDesktopWindow())) == DPI_AWARENESS_PER_MONITOR_AWARE);
    CHECK(GetDpiForWindow(GetDesktopWindow()) == real_dpi);
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    CHECK(GetDpiForWindow(GetDesktopWindow()) == real_dpi);                    /* whatever the caller's context */
    SetThreadDpiAwarenessContext(orig);
}

static void test_dialog_dpi_and_inherit(void)
{
    HWND hwnd = CreateWindowW(L"DpiTest", L"dlg", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, 0, 0, GetModuleHandleW(NULL), NULL);
    HWND owned = CreateWindowW(L"DpiTest", L"own", WS_POPUP, 0, 0, 50, 50, hwnd, 0, GetModuleHandleW(NULL), NULL);
    HWND child = CreateWindowW(L"DpiTest", L"ctl", WS_CHILD, 0, 0, 40, 20, hwnd, 0, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd && owned && child);

    /* Dialog DPI change behavior */
    SetLastError(0xdeadbeef);
    CHECK(!pSetDialogDpiChangeBehavior((HWND)(ULONG_PTR)0xdeadbeef, 1, 1) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!pSetDialogDpiChangeBehavior(NULL, 1, 1) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(pGetDialogDpiChangeBehavior((HWND)(ULONG_PTR)0xdeadbeef) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(pGetDialogDpiChangeBehavior(hwnd) == 0 && GetLastError() == 0xdeadbeef);   /* DDC_DEFAULT without touching LastError */
    CHECK(pSetDialogDpiChangeBehavior(hwnd, DDC_DISABLE_RESIZE, DDC_DISABLE_RESIZE));
    CHECK(pGetDialogDpiChangeBehavior(hwnd) == DDC_DISABLE_RESIZE);
    CHECK(pSetDialogDpiChangeBehavior(hwnd, DDC_DISABLE_CONTROL_RELAYOUT, DDC_DISABLE_CONTROL_RELAYOUT));
    CHECK(pGetDialogDpiChangeBehavior(hwnd) == (DDC_DISABLE_RESIZE | DDC_DISABLE_CONTROL_RELAYOUT));
    /* clearing a subset leaves other bits intact */
    CHECK(pSetDialogDpiChangeBehavior(hwnd, DDC_DISABLE_RESIZE, DDC_DEFAULT));
    CHECK(pGetDialogDpiChangeBehavior(hwnd) == DDC_DISABLE_CONTROL_RELAYOUT);
    /* invalid mask / values bits fail with ERROR_INVALID_PARAMETER and leave state unchanged */
    SetLastError(0xdeadbeef);
    CHECK(!pSetDialogDpiChangeBehavior(hwnd, 0x8, 0x8) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!pSetDialogDpiChangeBehavior(hwnd, DDC_DISABLE_ALL, 0x10) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pGetDialogDpiChangeBehavior(hwnd) == DDC_DISABLE_CONTROL_RELAYOUT);
    CHECK(pSetDialogDpiChangeBehavior(hwnd, DDC_DISABLE_ALL | DDC_DISABLE_RESIZE | DDC_DISABLE_CONTROL_RELAYOUT, DDC_DISABLE_ALL));
    CHECK(pGetDialogDpiChangeBehavior(hwnd) == DDC_DISABLE_ALL);

    /* Dialog control DPI change behavior (independent per-window state) */
    SetLastError(0xdeadbeef);
    CHECK(!pSetDialogControlDpiChangeBehavior((HWND)(ULONG_PTR)0xdeadbeef, 1, 1) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(pGetDialogControlDpiChangeBehavior(NULL) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(pGetDialogControlDpiChangeBehavior(child) == DCDC_DEFAULT);
    CHECK(pGetDialogControlDpiChangeBehavior(hwnd) == DCDC_DEFAULT);   /* separate from dialog behavior */
    CHECK(pSetDialogControlDpiChangeBehavior(child, DCDC_DISABLE_FONT_UPDATE, DCDC_DISABLE_FONT_UPDATE));
    CHECK(pGetDialogControlDpiChangeBehavior(child) == DCDC_DISABLE_FONT_UPDATE);
    CHECK(pSetDialogControlDpiChangeBehavior(child, DCDC_DISABLE_RELAYOUT, DCDC_DISABLE_RELAYOUT));
    CHECK(pGetDialogControlDpiChangeBehavior(child) == (DCDC_DISABLE_FONT_UPDATE | DCDC_DISABLE_RELAYOUT));
    CHECK(pSetDialogControlDpiChangeBehavior(child, DCDC_DISABLE_FONT_UPDATE, DCDC_DEFAULT));
    CHECK(pGetDialogControlDpiChangeBehavior(child) == DCDC_DISABLE_RELAYOUT);
    SetLastError(0xdeadbeef);
    CHECK(!pSetDialogControlDpiChangeBehavior(child, 0x4, 0x4) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!pSetDialogControlDpiChangeBehavior(child, DCDC_DISABLE_FONT_UPDATE, 0x8) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pGetDialogControlDpiChangeBehavior(child) == DCDC_DISABLE_RELAYOUT);

    /* InheritWindowMonitor */
    SetLastError(0xdeadbeef);
    CHECK(!pInheritWindowMonitor((HWND)(ULONG_PTR)0xdeadbeef, hwnd) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!pInheritWindowMonitor(NULL, hwnd) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!pInheritWindowMonitor(owned, (HWND)(ULONG_PTR)0xdeadbeef) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(pInheritWindowMonitor(owned, hwnd));
    CHECK(MonitorFromWindow(owned, MONITOR_DEFAULTTOPRIMARY) == MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY));
    CHECK(pInheritWindowMonitor(owned, NULL));   /* inherits from owner */
    CHECK(MonitorFromWindow(owned, MONITOR_DEFAULTTOPRIMARY) == MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY));
    CHECK(pInheritWindowMonitor(child, NULL));   /* inherits from parent */
    CHECK(pInheritWindowMonitor(hwnd, NULL));    /* unowned top-level: succeeds */
    CHECK(pInheritWindowMonitor(hwnd, GetDesktopWindow()));
    CHECK(pInheritWindowMonitor(hwnd, hwnd));

    DestroyWindow(child);
    DestroyWindow(owned);
    DestroyWindow(hwnd);
    SetLastError(0xdeadbeef);
    CHECK(!pSetDialogDpiChangeBehavior(hwnd, DDC_DISABLE_ALL, DDC_DISABLE_ALL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!pInheritWindowMonitor(hwnd, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
}

static void test_monitor_dpi(void)
{
    UINT x = 1, y = 1;
    HMONITOR mon = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    CHECK(pGetDpiForMonitor(mon, 0, &x, &y) == S_OK && x >= 96 && x == y);
    CHECK(pGetDpiForMonitor(mon, 0, NULL, &y) == HRESULT_FROM_WIN32(ERROR_INVALID_ADDRESS));
    CHECK(pGetDpiForMonitor(mon, 3, &x, &y) == HRESULT_FROM_WIN32(ERROR_BAD_ARGUMENTS));
    x = 7;
    CHECK(FAILED(pGetDpiForMonitor((HMONITOR)0xdead0, 0, &x, &y)) && x == 7);   /* no monitor: an error, the outputs untouched */
}

/* ---- metrics and frames at another DPI */
static void test_metrics_for_dpi(void)
{
    DPI_AWARENESS_CONTEXT orig = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    static const int linear[] = { SM_CXVSCROLL, SM_CYHSCROLL, SM_CYVTHUMB, SM_CXHTHUMB, SM_CXICON, SM_CYICON, SM_CYVSCROLL, SM_CXHSCROLL };
    for (unsigned k = 0; k < sizeof linear / sizeof linear[0]; k++) {
        int v = GetSystemMetrics(linear[k]);
        CHECK(GetSystemMetricsForDpi(linear[k], 96) == v);
        CHECK(GetSystemMetricsForDpi(linear[k], 192) == 2 * v);
        CHECK(GetSystemMetricsForDpi(linear[k], 144) == MulDiv(v, 144, 96));
    }
    /* captions keep their line: (v - 1) scaled + 1 */
    int cap = GetSystemMetrics(SM_CYCAPTION), menu = GetSystemMetrics(SM_CYMENU);
    CHECK(GetSystemMetricsForDpi(SM_CYCAPTION, 192) == (cap - 1) * 2 + 1 && GetSystemMetricsForDpi(SM_CYMENU, 192) == (menu - 1) * 2 + 1);
    /* cursors come in 32, 48 and 64; small icons are even */
    CHECK(GetSystemMetricsForDpi(SM_CXCURSOR, 96) == 32 && GetSystemMetricsForDpi(SM_CXCURSOR, 120) == 32 && GetSystemMetricsForDpi(SM_CXCURSOR, 144) == 48);
    CHECK(GetSystemMetricsForDpi(SM_CYCURSOR, 192) == 64 && GetSystemMetricsForDpi(SM_CYCURSOR, 480) == 64);
    CHECK(GetSystemMetricsForDpi(SM_CXSMICON, 120) == 20 && GetSystemMetricsForDpi(SM_CXSMICON, 132) == 22 && GetSystemMetricsForDpi(SM_CYSMICON, 96) == 16);
    /* no DPI in screen sizes, counts, or 3D edges (Win11 10.0.26100 user32:sysparams:2880-2881) */
    CHECK(GetSystemMetricsForDpi(SM_CXSCREEN, 192) == GetSystemMetrics(SM_CXSCREEN) && GetSystemMetricsForDpi(SM_CMONITORS, 192) == GetSystemMetrics(SM_CMONITORS));
    CHECK(GetSystemMetricsForDpi(SM_CXEDGE, 192) == GetSystemMetrics(SM_CXEDGE) && GetSystemMetricsForDpi(SM_CYEDGE, 192) == GetSystemMetrics(SM_CYEDGE));
    CHECK(GetSystemMetricsForDpi(SM_CXEDGE, 144) == GetSystemMetrics(SM_CXEDGE) && GetSystemMetricsForDpi(SM_CYEDGE, 144) == GetSystemMetrics(SM_CYEDGE));

    NONCLIENTMETRICSW a = { sizeof a }, b = { sizeof b };
    CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof a, &a, 0));
    CHECK(SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof b, &b, 0, 192));
    CHECK(b.iCaptionHeight == 2 * a.iCaptionHeight && b.iScrollWidth == 2 * a.iScrollWidth && b.iMenuHeight == 2 * a.iMenuHeight);
    CHECK(b.lfMessageFont.lfHeight == 2 * a.lfMessageFont.lfHeight && b.lfCaptionFont.lfHeight == 2 * a.lfCaptionFont.lfHeight);
    CHECK(b.iPaddedBorderWidth == 2 * a.iPaddedBorderWidth && !wcscmp(b.lfMenuFont.lfFaceName, a.lfMenuFont.lfFaceName));
    CHECK(SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof b, &b, 0, 96) && b.iCaptionHeight == a.iCaptionHeight);
    LOGFONTW lf1, lf2;
    CHECK(SystemParametersInfoW(SPI_GETICONTITLELOGFONT, sizeof lf1, &lf1, 0) && SystemParametersInfoForDpi(SPI_GETICONTITLELOGFONT, sizeof lf2, &lf2, 0, 144));
    CHECK(lf2.lfHeight == MulDiv(lf1.lfHeight, 144, 96));
    ICONMETRICSW im1 = { sizeof im1 }, im2 = { sizeof im2 };
    CHECK(SystemParametersInfoW(SPI_GETICONMETRICS, sizeof im1, &im1, 0) && SystemParametersInfoForDpi(SPI_GETICONMETRICS, sizeof im2, &im2, 0, 192));
    CHECK(im2.iHorzSpacing == 2 * im1.iHorzSpacing && im2.iTitleWrap == im1.iTitleWrap && im2.lfFont.lfHeight == 2 * im1.lfFont.lfHeight);
    im2.cbSize = 0; SetLastError(0xdeadbeef);
    CHECK(!SystemParametersInfoForDpi(SPI_GETICONMETRICS, sizeof im2, &im2, 0, 192));
    UINT lines = 0; SetLastError(0xdeadbeef);
    CHECK(!SystemParametersInfoForDpi(SPI_GETWHEELSCROLLLINES, 0, &lines, 0, 96) && GetLastError() == ERROR_INVALID_PARAMETER);   /* not a DPI query */
    SetLastError(0xdeadbeef);
    CHECK(!SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, 0, NULL, 0, 96));

    RECT r1 = { 0, 0, 100, 100 }, r2 = r1, r3 = r1;
    CHECK(AdjustWindowRectEx(&r1, WS_OVERLAPPEDWINDOW, TRUE, 0) && AdjustWindowRectExForDpi(&r2, WS_OVERLAPPEDWINDOW, TRUE, 0, 96));
    CHECK(EqualRect(&r1, &r2));
    CHECK(AdjustWindowRectExForDpi(&r3, WS_OVERLAPPEDWINDOW, TRUE, 0, 192));
    CHECK(r3.left == -13 && r3.right == 113 && r3.bottom == 113);   /* Windows 26100: only the sizing border scales, not the padding */
    CHECK(r3.top == -(13 + 45 + 39));   /* caption and menu: one line each stays one pixel */
    SetLastError(0xdeadbeef);
    CHECK(!AdjustWindowRectExForDpi(&r3, WS_OVERLAPPEDWINDOW, TRUE, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    for (UINT dpi = 96; dpi <= 192; dpi += 24) {   /* a one-pixel border does not scale */
        RECT b = { 0, 0, 200, 100 };
        CHECK(AdjustWindowRectExForDpi(&b, WS_POPUP | WS_BORDER, FALSE, 0, dpi) && b.right - b.left == 202 && b.bottom - b.top == 102);
    }
    static const struct { UINT dpi; LONG w; } thick[] = { { 96, 214 }, { 120, 216 }, { 144, 220 }, { 192, 224 } };
    for (int i = 0; i < 4; i++) {
        RECT b = { 0, 0, 200, 100 };
        CHECK(AdjustWindowRectExForDpi(&b, WS_THICKFRAME, FALSE, 0, thick[i].dpi) && b.right - b.left == thick[i].w);
    }
    RECT r4 = { 0, 0, 100, 100 };
    CHECK(AdjustWindowRectExForDpi(&r4, WS_CHILD, FALSE, 0, 192) && r4.left == 0 && r4.top == 0 && r4.right == 100);   /* no frame */
    r4 = (RECT){ 0, 0, 100, 100 };
    /* the client edge stays SM_CXEDGE, unscaled (Windows: Wine user32:win test_AdjustWindowRect at 192 DPI) */
    CHECK(AdjustWindowRectExForDpi(&r4, WS_POPUP, FALSE, WS_EX_CLIENTEDGE, 192) && r4.left == -2 && r4.bottom == 102);
    CHECK(!AdjustWindowRectExForDpi(NULL, WS_OVERLAPPEDWINDOW, FALSE, 0, 96));
    SetThreadDpiAwarenessContext(orig);
}

/* ---- logical <-> physical points (the test displays have scale 1: identity inside the window) */
static void test_points(void)
{
    HWND h = CreateWindowW(L"DpiTest", L"p", WS_POPUP, 10, 20, 100, 50, 0, 0, GetModuleHandleW(NULL), NULL);
    RECT wr; GetWindowRect(h, &wr);
    POINT pt = { wr.left + 5, wr.top + 5 };
    CHECK(pLogicalToPhysicalPointForPerMonitorDPI(h, &pt) && pt.x == wr.left + 5 && pt.y == wr.top + 5);
    CHECK(pPhysicalToLogicalPointForPerMonitorDPI(h, &pt) && pt.x == wr.left + 5);
    CHECK(LogicalToPhysicalPoint(h, &pt) && PhysicalToLogicalPoint(h, &pt));
    pt = (POINT){ wr.right + 10, wr.top };
    CHECK(!pLogicalToPhysicalPointForPerMonitorDPI(h, &pt) && pt.x == wr.right + 10);   /* outside the window: untouched */
    CHECK(!pPhysicalToLogicalPointForPerMonitorDPI(h, &pt));
    pt = (POINT){ wr.right, wr.bottom };
    CHECK(pLogicalToPhysicalPointForPerMonitorDPI(h, &pt));                      /* the edges belong to it */
    CHECK(!pLogicalToPhysicalPointForPerMonitorDPI((HWND)0xdeadbeef, &pt));
    DestroyWindow(h);
}

/* ---- the process context: set once */
static void test_process_context(void)
{
    DPI_AWARENESS a;
    CHECK(pGetProcessDpiAwarenessInternal(NULL, &a) && a == DPI_AWARENESS_UNAWARE);
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x6010) && !IsProcessDPIAware() && GetDpiForSystem() == 96);
    SetLastError(0xdeadbeef);
    CHECK(!SetProcessDpiAwarenessContext(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!SetProcessDpiAwarenessContext(CTX(-6)) && GetLastError() == ERROR_INVALID_PARAMETER);
    static const ULONG_PTR invalid[] = { 0x21, 0x32, 0x6012, 0x6022, 0x40006011, 0x40000012, 0x7810 };
    for (unsigned k = 0; k < sizeof invalid / sizeof invalid[0]; k++) {
        SetLastError(0xdeadbeef);
        CHECK(!SetProcessDpiAwarenessContext(CTX(invalid[k])) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    SetLastError(0xdeadbeef);
    CHECK(!SetProcessDpiAwarenessContext(CTX(0x1ff11)) && GetLastError() == ERROR_INVALID_PARAMETER);   /* DPI 511 out of Win11 valid range */
    SetLastError(0xdeadbeef);
    CHECK(!pSetProcessDpiAwarenessInternal(DPI_AWARENESS_INVALID) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pSetProcessDpiAwareness(3) == E_INVALIDARG);
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x6010));                       /* still unset: setting works */
    SetLastError(0xdeadbeef);
    CHECK(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) && GetLastError() == 0xdeadbeef);
    real_dpi = GetDpiFromDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);   /* the output's now */
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x22) && IsProcessDPIAware() && GetDpiForSystem() == real_dpi);
    static const DPI_AWARENESS_CONTEXT again[] = { CTX(0x6010), CTX(0x40006010), DPI_AWARENESS_CONTEXT_SYSTEM_AWARE, CTX(0x12), CTX(0x22) };
    for (unsigned k = 0; k < 5; k++) {
        SetLastError(0xdeadbeef);
        CHECK(!SetProcessDpiAwarenessContext(again[k]) && GetLastError() == ERROR_ACCESS_DENIED);
    }
    SetLastError(0xdeadbeef);
    CHECK(!pSetProcessDpiAwarenessInternal(DPI_AWARENESS_UNAWARE) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(pSetProcessDpiAwareness(0) == E_ACCESSDENIED);
    CHECK(SetProcessDPIAware());                                                /* TRUE, but nothing changes */
    CHECK(GetThreadDpiAwarenessContext() == CTX(0x22));
    CHECK(pGetProcessDpiAwarenessInternal(GetCurrentProcess(), &a) && a == DPI_AWARENESS_PER_MONITOR_AWARE);
    int pa = -5;
    CHECK(pGetProcessDpiAwareness(NULL, &pa) == S_OK && pa == 2);
    CHECK(pGetProcessDpiAwareness(NULL, NULL) == E_INVALIDARG);
    SetLastError(0xdeadbeef);
    CHECK(!pGetProcessDpiAwarenessInternal((HANDLE)0xdeadbeef, &a) && GetLastError() == ERROR_INVALID_PARAMETER && a == DPI_AWARENESS_INVALID);
    CHECK(pGetDpiAwarenessContextForProcess(NULL) == CTX(0x22) && pGetDpiAwarenessContextForProcess(GetCurrentProcess()) == CTX(0x22));
    CHECK(pGetSystemDpiForProcess(NULL) == real_dpi);
    SetLastError(0xdeadbeef);
    CHECK(!pGetDpiAwarenessContextForProcess((HANDLE)0xdeadbeef) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* the thread overrides it; 0x80000000 | ... returns to it */
    CHECK(SetThreadDpiAwarenessContext(CTX(0x12)) == CTX(0x80000022));
    CHECK(SetThreadDpiAwarenessContext(CTX(0x80006010)) == CTX(0x12) && GetThreadDpiAwarenessContext() == CTX(0x22));
    test_thread_isolation(CTX(0x22));
}

/* ---- a manifest decided before the program ran */
static void test_manifest(const char *mode)
{
    WCHAR buf[64]; SIZE_T n;
    /* reported as declared; a system aware context carries 96: the process works in logical units
     * (bug: the manifest alone switched geometry and DPI values to physical pixels, which needs DPI
     * virtualisation Titania does not have yet) */
    DPI_AWARENESS_CONTEXT want = !strcmp(mode, "pm") ? CTX(0x22) : CTX(0x11 | (96 << 8));
    CHECK(GetThreadDpiAwarenessContext() == want && real_dpi == 96);
    CHECK(!IsProcessDPIAware() && GetDpiForSystem() == 96);
    DPI_AWARENESS a = DPI_AWARENESS_INVALID;
    CHECK(pGetProcessDpiAwarenessInternal(NULL, &a) && a == (!strcmp(mode, "pm") ? DPI_AWARENESS_PER_MONITOR_AWARE : DPI_AWARENESS_SYSTEM_AWARE));
    CHECK(pGetDpiAwarenessContextForProcess(NULL) == want && pGetSystemDpiForProcess(NULL) == 96);
    SetLastError(0xdeadbeef);
    CHECK(!SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(pSetProcessDpiAwareness(2) == E_ACCESSDENIED);
    CHECK(SetProcessDPIAware() && GetThreadDpiAwarenessContext() == want);
    /* the process default activation context answers the manifest's settings */
    CHECK(QueryActCtxSettingsW(0, NULL, NULL, L"dpiAware", buf, 64, &n));
    if (!strcmp(mode, "pm")) {
        CHECK(QueryActCtxSettingsW(0, NULL, L"http://schemas.microsoft.com/SMI/2016/WindowsSettings", L"dpiAwareness", buf, 64, &n));
        CHECK(!wcscmp(buf, L"bogus, PerMonitorV2") && n == 20);
    } else {
        CHECK(!wcscmp(buf, L"True") && n == 5);   /* the value as written; the awareness compares without case */
        SetLastError(0xdeadbeef);
        CHECK(!QueryActCtxSettingsW(0, NULL, L"http://schemas.microsoft.com/SMI/2016/WindowsSettings", L"dpiAwareness", buf, 64, &n) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    }
    test_thread_isolation(want);
}

/* ---- on a scaled Weston output: what the coordinate space and the DPI values follow */
static void test_wayland(UINT scale, const char *how)
{
    UINT out = 96 * scale;
    bool aware = !strcmp(how, "api");
    DPI_AWARENESS_CONTEXT early = NULL;
    if (aware) {
        /* a system aware context a thread took before the process became aware (it carries 96)
         * stays valid to restore (bug: refused once the system DPI changed) */
        DPI_AWARENESS_CONTEXT prev = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
        early = GetThreadDpiAwarenessContext();
        CHECK(early == CTX(0x6011));
        SetThreadDpiAwarenessContext(prev);
        CHECK(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
        prev = SetThreadDpiAwarenessContext(early);
        CHECK(prev == CTX(0x80000022) && GetThreadDpiAwarenessContext() == early);
        CHECK(GetDpiForSystem() == 96);   /* its own DPI (bug: the output's, while the context said 96) */
        SetThreadDpiAwarenessContext(prev);
        CHECK(GetThreadDpiAwarenessContext() == CTX(0x22));
    }
    if (!strcmp(how, "unawareapi")) {
        /* unaware by API: everything stays at 96, with or without a thread override (bug: "set by
         * API" counted as aware, the DPI values were the output's while the geometry stayed logical) */
        CHECK(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE));
        CHECK(GetDpiForWindow(GetDesktopWindow()) == 96 && GetDpiForSystem() == 96 && !IsProcessDPIAware());
        CHECK(pGetSystemDpiForProcess(NULL) == 96);
        CHECK(SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE) != NULL);
        CHECK(GetThreadDpiAwarenessContext() == CTX(0x6011) && GetDpiForSystem() == 96 && !IsProcessDPIAware());
        CHECK(GetDpiForWindow(GetDesktopWindow()) == 96);
    }
    if (!strcmp(how, "thread") || !strcmp(how, "unawareapi")) CHECK(SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) != NULL);
    if (!strcmp(how, "manifest")) CHECK(GetThreadDpiAwarenessContext() == CTX(0x22));   /* declared, and reported */
    UINT d = aware ? out : 96;   /* the DPI every query answers */
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    printf("dpi wl %s: screen %dx%d, system dpi %u\n", how, sw, sh, GetDpiForSystem());
    CHECK(sw == (aware ? 2560 : (int)(2560 / scale)) && sh == (aware ? 1440 : (int)(1440 / scale)));
    HMONITOR mon = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi = { sizeof mi };
    CHECK(GetMonitorInfoW(mon, &mi) && mi.rcMonitor.right == sw && mi.rcMonitor.bottom == sh);
    UINT x = 0, y = 0;
    CHECK(pGetDpiForMonitor(mon, 0, &x, &y) == S_OK && x == d && y == d);
    CHECK(GetDpiForSystem() == d && IsProcessDPIAware() == aware);
    CHECK(GetDpiFromDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE) == d);
    int sf = 0;
    HRESULT (WINAPI *pGetScaleFactorForMonitor)(HMONITOR, int *) = (void *)GetProcAddress(LoadLibraryA("shcore.dll"), "GetScaleFactorForMonitor");
    CHECK(pGetScaleFactorForMonitor && pGetScaleFactorForMonitor(mon, &sf) == S_OK && sf == (int)(d * 100 / 96));
    /* a window: the size asked for, its DPI the same as the monitor's */
    nc_nccreate_res = TRUE; nc_nccreate_gle = 0;
    HWND h = CreateWindowW(L"DpiTest", L"wl", WS_POPUP | WS_VISIBLE, 40, 30, 300, 200, 0, 0, GetModuleHandleW(NULL), NULL);
    /* Win11 26100 (p8s5): EnableNonClientDpiScaling succeeds only during WM_NCCREATE for PMv1 top-level;
     * h is unaware or PMv2, so both WM_NCCREATE and post-create fail without modifying LastError. */
    CHECK(!nc_nccreate_res && nc_nccreate_gle == 0xdeadbeef);
    MSG m; DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 300) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); }
    RECT wr; GetWindowRect(h, &wr);
    CHECK(wr.right - wr.left == 300 && wr.bottom - wr.top == 200);
    CHECK(GetDpiForWindow(h) == d);
    SetLastError(0xdeadbeef);
    CHECK(!EnableNonClientDpiScaling(h) && GetLastError() == 0xdeadbeef);
    if (GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(h)) == DPI_AWARENESS_PER_MONITOR_AWARE) {
        DPI_AWARENESS_CONTEXT prev = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE);
        CHECK(prev != NULL);
        nc_nccreate_res = FALSE; nc_nccreate_gle = 0;
        HWND h1 = CreateWindowW(L"DpiTest", L"wl-pmv1", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, 0, 0, GetModuleHandleW(NULL), NULL);
        CHECK(h1 != NULL && GetDpiForWindow(h1) == d);
        CHECK(nc_nccreate_res);
        SetLastError(0xdeadbeef);
        CHECK(!EnableNonClientDpiScaling(h1) && GetLastError() == 0xdeadbeef);
        if (h1) DestroyWindow(h1);
        if (prev) SetThreadDpiAwarenessContext(prev);
    }
    POINT pt = { wr.left + 10, wr.top + 10 };
    CHECK(pLogicalToPhysicalPointForPerMonitorDPI(h, &pt) && pt.x == (aware ? wr.left + 10 : (LONG)((wr.left + 10) * scale)));
    /* the pointer, as the compositor hands it to Titania (window coordinates): the cursor and the
     * message agree with the window rectangle */
    typedef BOOL (WINAPI *ptr_t)(HWND, int, int, UINT, BOOL, UINT);
    ptr_t inject = (ptr_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestPointer");
    if (inject && inject(h, 50, 40, 0, FALSE, 0)) {
        POINT c; GetCursorPos(&c);
        CHECK(c.x == wr.left + 50 && c.y == wr.top + 40);
        CHECK(PeekMessageW(&m, h, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE) && GET_X_LPARAM_(m.lParam) == 50 && GET_Y_LPARAM_(m.lParam) == 40);
    } else { CHECK(inject || !test_hooks_on()); printf("dpi wl: no pointer hook (TITANIA_TEST_HOOKS=1)\n"); }
    DestroyWindow(h);
}

int main(int argc, char **argv)
{
    load();
    WNDCLASSW wc = { 0, dpi_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"DpiTest" };
    RegisterClassW(&wc);
    if (argc > 3 && !strcmp(argv[1], "wl")) {
        test_wayland((UINT)atoi(argv[2]), argv[3]);
        printf(fails ? "DPI WAYLAND FAILED (%d)\n" : "DPI WAYLAND OK\n", fails);
        return fails != 0;
    }
    if (argc > 1) {
        test_manifest(argv[1]);
        printf(fails ? "DPI MANIFEST FAILED (%d)\n" : "DPI MANIFEST OK\n", fails);
        return fails != 0;
    }
    test_IsValidDpiAwarenessContext();
    test_GetDpiFromDpiAwarenessContext();
    test_AreDpiAwarenessContextsEqual();
    test_GetAwarenessFromDpiAwarenessContext();
    test_SetThreadDpiAwarenessContext();
    test_thread_isolation(CTX(0x6010));
    test_hosting_behavior();
    test_dpi_window();
    test_dialog_dpi_and_inherit();
    test_monitor_dpi();
    test_metrics_for_dpi();
    test_points();
    test_process_context();   /* last: the process context can be set only once */
    printf(fails ? "DPI FAILED (%d)\n" : "DPI OK\n", fails);
    return fails != 0;
}
