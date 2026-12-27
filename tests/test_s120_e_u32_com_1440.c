/* test_s120_e_u32_com_1440: Regression tests for Sweep-120 Wave E UI/COM & Sweep-121 COM Win11 26100 parity
 *  - S120-OPEN-1  (S120-GSA-05): DefWindowProcW/A(WM_SETCURSOR) returns FALSE on HTCLIENT/HTCAPTION/HTERROR/non-sizing
 *                                hits and TRUE on sizing borders (HTLEFT..HTBOTTOMRIGHT), never an HCURSOR handle
 *  - S120-OPEN-16 (S120-GSA-30): CoTaskMemAlloc(0) / CoTaskMemRealloc(NULL, 0) report IMalloc::GetSize == 0 (with & without IMallocSpy)
 *  - S121-OPEN-10 (S121-LU-45):  CoInitializeEx rejects unknown dwCoInit bits outside 0xE with E_INVALIDARG before spying/init
 *  - S121-OPEN-14 (S121-OSS-44): CoWaitForMultipleObjects rejects flags outside CWMO_DISPATCH_CALLS|CWMO_DISPATCH_WINDOW_MESSAGES
 *                                (0x3) with E_INVALIDARG (zeroing *index), preserving valid flags & CoWaitForMultipleHandles(0x10)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL [%s:%d]: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ---- S120-OPEN-1: DefWindowProcW/A(WM_SETCURSOR) ---- */
static int g_parent_sc_calls;
static int g_parent_eat_cursor;
static LRESULT CALLBACK parent_sc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETCURSOR && (HWND)wp != h) {
        g_parent_sc_calls++;
        if (g_parent_eat_cursor) {
            SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_WAIT));
            return TRUE;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_s120_open_1_wm_setcursor(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSEXW wc0, wc1, wcp;
    memset(&wc0, 0, sizeof wc0); wc0.cbSize = sizeof wc0;
    wc0.lpfnWndProc = DefWindowProcW; wc0.hInstance = hi; wc0.lpszClassName = L"S120E_NoCur";
    memset(&wc1, 0, sizeof wc1); wc1.cbSize = sizeof wc1;
    wc1.lpfnWndProc = DefWindowProcW; wc1.hInstance = hi; wc1.lpszClassName = L"S120E_WithCur";
    wc1.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_IBEAM);
    memset(&wcp, 0, sizeof wcp); wcp.cbSize = sizeof wcp;
    wcp.lpfnWndProc = parent_sc_proc; wcp.hInstance = hi; wcp.lpszClassName = L"S120E_Parent";
    wcp.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);

    CHECK(RegisterClassExW(&wc0) != 0, "RegisterClassExW NoCur");
    CHECK(RegisterClassExW(&wc1) != 0, "RegisterClassExW WithCur");
    CHECK(RegisterClassExW(&wcp) != 0, "RegisterClassExW Parent");

    HWND w0 = CreateWindowExW(0, L"S120E_NoCur", L"", WS_OVERLAPPED, 0, 0, 60, 60, NULL, NULL, hi, NULL);
    HWND w1 = CreateWindowExW(0, L"S120E_WithCur", L"", WS_OVERLAPPED, 0, 0, 60, 60, NULL, NULL, hi, NULL);
    HWND wp = CreateWindowExW(0, L"S120E_Parent", L"", WS_OVERLAPPED, 0, 0, 100, 100, NULL, NULL, hi, NULL);
    HWND wc = CreateWindowExW(0, L"S120E_WithCur", L"", WS_CHILD, 10, 10, 40, 40, wp, NULL, hi, NULL);
    CHECK(w0 && w1 && wp && wc, "CreateWindowExW");

    HCURSOR hArrow = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    HCURSOR hIbeam = LoadCursorW(NULL, (LPCWSTR)IDC_IBEAM);
    HCURSOR hWait  = LoadCursorW(NULL, (LPCWSTR)IDC_WAIT);

    /* HTCLIENT: no class cursor -> FALSE, cursor unchanged */
    SetCursor(hWait);
    LRESULT r = DefWindowProcW(w0, WM_SETCURSOR, (WPARAM)w0, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE));
    CHECK(r == FALSE, "HTCLIENT no cursor: got %ld want 0", (long)r);
    CHECK(GetCursor() == hWait, "HTCLIENT no cursor altered cursor");

    /* HTCLIENT: with class cursor -> sets class cursor AND returns FALSE (both W and A) */
    SetCursor(hWait);
    r = DefWindowProcW(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE));
    CHECK(r == FALSE, "HTCLIENT with cursor (W): got %ld want 0", (long)r);
    CHECK(GetCursor() == hIbeam, "HTCLIENT with cursor (W) did not set class cursor");

    SetCursor(hWait);
    r = DefWindowProcA(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE));
    CHECK(r == FALSE, "HTCLIENT with cursor (A): got %ld want 0", (long)r);
    CHECK(GetCursor() == hIbeam, "HTCLIENT with cursor (A) did not set class cursor");

    /* Non-sizing non-client hits -> set IDC_ARROW AND return FALSE (never an HCURSOR) */
    static const struct { short hit; WORD msg; const char *name; } nonsizing[] = {
        { HTCAPTION,  WM_MOUSEMOVE, "HTCAPTION" },
        { HTERROR,    0,            "HTERROR(0)" },
        { HTERROR,    WM_MOUSEMOVE, "HTERROR(move)" },
        { HTBORDER,   WM_MOUSEMOVE, "HTBORDER" },
        { HTSYSMENU,  WM_MOUSEMOVE, "HTSYSMENU" },
        { HTNOWHERE,  WM_MOUSEMOVE, "HTNOWHERE" },
    };
    for (unsigned i = 0; i < sizeof nonsizing / sizeof nonsizing[0]; i++) {
        SetCursor(hWait);
        r = DefWindowProcW(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(nonsizing[i].hit, nonsizing[i].msg));
        CHECK(r == FALSE, "%s (W): got %ld want 0", nonsizing[i].name, (long)r);
        CHECK(GetCursor() == hArrow, "%s (W): cursor not IDC_ARROW", nonsizing[i].name);
        SetCursor(hWait);
        r = DefWindowProcA(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(nonsizing[i].hit, nonsizing[i].msg));
        CHECK(r == FALSE, "%s (A): got %ld want 0", nonsizing[i].name, (long)r);
    }

    /* All 8 sizing borders (HTLEFT=10 .. HTBOTTOMRIGHT=17) -> set sizing cursor AND return TRUE (1) */
    static const struct { short hit; ULONG_PTR idc; const char *name; } sizing[] = {
        { HTLEFT,        (ULONG_PTR)IDC_SIZEWE,   "HTLEFT" },
        { HTRIGHT,       (ULONG_PTR)IDC_SIZEWE,   "HTRIGHT" },
        { HTTOP,         (ULONG_PTR)IDC_SIZENS,   "HTTOP" },
        { HTTOPLEFT,     (ULONG_PTR)IDC_SIZENWSE, "HTTOPLEFT" },
        { HTTOPRIGHT,    (ULONG_PTR)IDC_SIZENESW, "HTTOPRIGHT" },
        { HTBOTTOM,      (ULONG_PTR)IDC_SIZENS,   "HTBOTTOM" },
        { HTBOTTOMLEFT,  (ULONG_PTR)IDC_SIZENESW, "HTBOTTOMLEFT" },
        { HTBOTTOMRIGHT, (ULONG_PTR)IDC_SIZENWSE, "HTBOTTOMRIGHT" },
    };
    for (unsigned i = 0; i < sizeof sizing / sizeof sizing[0]; i++) {
        HCURSOR want = LoadCursorW(NULL, (LPCWSTR)sizing[i].idc);
        SetCursor(hWait);
        r = DefWindowProcW(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(sizing[i].hit, WM_MOUSEMOVE));
        CHECK(r == TRUE, "%s (W): got %ld want 1", sizing[i].name, (long)r);
        CHECK(GetCursor() == want, "%s (W): wrong sizing cursor", sizing[i].name);
        SetCursor(hWait);
        r = DefWindowProcA(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(sizing[i].hit, WM_MOUSEMOVE));
        CHECK(r == TRUE, "%s (A): got %ld want 1", sizing[i].name, (long)r);
    }

    /* Child window: parent returns FALSE via DefWindowProc -> child sets own cursor and returns FALSE */
    g_parent_sc_calls = 0; g_parent_eat_cursor = 0;
    SetCursor(hWait);
    r = DefWindowProcW(wc, WM_SETCURSOR, (WPARAM)wc, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE));
    CHECK(r == FALSE && g_parent_sc_calls == 1 && GetCursor() == hIbeam,
          "child HTCLIENT passthrough: r=%ld calls=%d cur_ok=%d", (long)r, g_parent_sc_calls, GetCursor() == hIbeam);

    /* Child window: parent eats WM_SETCURSOR (returns TRUE) -> child returns TRUE and keeps parent cursor */
    g_parent_sc_calls = 0; g_parent_eat_cursor = 1;
    SetCursor(hArrow);
    r = DefWindowProcW(wc, WM_SETCURSOR, (WPARAM)wc, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE));
    CHECK(r == TRUE && g_parent_sc_calls == 1 && GetCursor() == hWait,
          "child HTCLIENT parent eat: r=%ld calls=%d cur_ok=%d", (long)r, g_parent_sc_calls, GetCursor() == hWait);

    /* Child window over sizing border: parent NOT asked, returns TRUE */
    g_parent_sc_calls = 0; g_parent_eat_cursor = 1;
    r = DefWindowProcW(wc, WM_SETCURSOR, (WPARAM)wc, MAKELPARAM(HTLEFT, WM_MOUSEMOVE));
    CHECK(r == TRUE && g_parent_sc_calls == 0 && GetCursor() == LoadCursorW(NULL, (LPCWSTR)IDC_SIZEWE),
          "child HTLEFT: r=%ld calls=%d", (long)r, g_parent_sc_calls);

    DestroyWindow(wc); DestroyWindow(wp); DestroyWindow(w1); DestroyWindow(w0);
    UnregisterClassW(L"S120E_NoCur", hi);
    UnregisterClassW(L"S120E_WithCur", hi);
    UnregisterClassW(L"S120E_Parent", hi);
}

/* ---- S120-OPEN-16: CoTaskMemAlloc(0) IMalloc::GetSize == 0 (fast path + IMallocSpy slow path) ---- */
typedef struct {
    IMallocSpyVtbl *lpVtbl;
    LONG refs;
    int pre_alloc_calls;
    SIZE_T last_pre_req;
} ZeroSpy;

static HRESULT WINAPI zspy_qi(IMallocSpy *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMallocSpy)) {
        *ppv = This; IMallocSpy_AddRef(This); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI zspy_addref(IMallocSpy *This) { return InterlockedIncrement(&((ZeroSpy *)This)->refs); }
static ULONG WINAPI zspy_release(IMallocSpy *This) { return InterlockedDecrement(&((ZeroSpy *)This)->refs); }
static SIZE_T WINAPI zspy_pre_alloc(IMallocSpy *This, SIZE_T cb)
{
    ZeroSpy *s = (ZeroSpy *)This;
    s->pre_alloc_calls++;
    s->last_pre_req = cb;
    return cb;
}
static void *WINAPI zspy_post_alloc(IMallocSpy *This, void *p) { (void)This; return p; }
static void *WINAPI zspy_pre_free(IMallocSpy *This, void *p, BOOL sp) { (void)This; (void)sp; return p; }
static void WINAPI zspy_post_free(IMallocSpy *This, BOOL sp) { (void)This; (void)sp; }
static SIZE_T WINAPI zspy_pre_realloc(IMallocSpy *This, void *p, SIZE_T cb, void **pp, BOOL sp) { (void)This; (void)sp; *pp = p; return cb; }
static void *WINAPI zspy_post_realloc(IMallocSpy *This, void *p, BOOL sp) { (void)This; (void)sp; return p; }
static void *WINAPI zspy_pre_getsize(IMallocSpy *This, void *p, BOOL sp) { (void)This; (void)sp; return p; }
static SIZE_T WINAPI zspy_post_getsize(IMallocSpy *This, SIZE_T cb, BOOL sp) { (void)This; (void)sp; return cb; }
static void *WINAPI zspy_pre_didalloc(IMallocSpy *This, void *p, BOOL sp) { (void)This; (void)sp; return p; }
static int WINAPI zspy_post_didalloc(IMallocSpy *This, void *p, BOOL sp, int r) { (void)This; (void)p; (void)sp; return r; }
static void WINAPI zspy_pre_min(IMallocSpy *This) { (void)This; }
static void WINAPI zspy_post_min(IMallocSpy *This) { (void)This; }

static IMallocSpyVtbl g_zspy_vtbl = {
    zspy_qi, zspy_addref, zspy_release,
    zspy_pre_alloc, zspy_post_alloc, zspy_pre_free, zspy_post_free,
    zspy_pre_realloc, zspy_post_realloc, zspy_pre_getsize, zspy_post_getsize,
    zspy_pre_didalloc, zspy_post_didalloc, zspy_pre_min, zspy_post_min
};

static void test_s120_open_16_cotaskmem_zero(void)
{
    IMalloc *m = NULL;
    CHECK(CoGetMalloc(1, &m) == S_OK && m != NULL, "CoGetMalloc(1)");

    /* Fast path (no spy): CoTaskMemAlloc(0) -> non-NULL, DidAlloc == 1, GetSize == 0 */
    void *p0 = CoTaskMemAlloc(0);
    CHECK(p0 != NULL, "CoTaskMemAlloc(0) returned NULL");
    if (m && p0) {
        CHECK(IMalloc_DidAlloc(m, p0) == 1, "DidAlloc(p0) != 1");
        SIZE_T sz0 = IMalloc_GetSize(m, p0);
        CHECK(sz0 == 0, "GetSize(CoTaskMemAlloc(0)) = %llu want 0", (unsigned long long)sz0);
    }
    void *r0 = CoTaskMemRealloc(p0, 0);
    CHECK(r0 == NULL, "CoTaskMemRealloc(p0, 0) != NULL");

    /* CoTaskMemRealloc(NULL, 0) -> non-NULL, DidAlloc == 1, GetSize == 0 */
    void *p0r = CoTaskMemRealloc(NULL, 0);
    CHECK(p0r != NULL, "CoTaskMemRealloc(NULL, 0) returned NULL");
    if (m && p0r) {
        CHECK(IMalloc_DidAlloc(m, p0r) == 1, "DidAlloc(p0r) != 1");
        SIZE_T sz0r = IMalloc_GetSize(m, p0r);
        CHECK(sz0r == 0, "GetSize(CoTaskMemRealloc(NULL, 0)) = %llu want 0", (unsigned long long)sz0r);
    }
    CoTaskMemFree(p0r);

    /* Normal non-zero alloc still works */
    void *p16 = CoTaskMemRealloc(NULL, 16);
    CHECK(p16 != NULL, "CoTaskMemRealloc(NULL, 16) returned NULL");
    if (m && p16) CHECK(IMalloc_GetSize(m, p16) >= 16, "GetSize(16) < 16");
    CoTaskMemFree(p16);

    /* IMallocSpy slow path: CoTaskMemAlloc(0) -> PreAlloc(0) -> non-NULL, DidAlloc == 1, GetSize == 0 */
    ZeroSpy spy = { &g_zspy_vtbl, 1, 0, (SIZE_T)-1 };
    HRESULT hr = CoRegisterMallocSpy((LPMALLOCSPY)&spy);
    CHECK(hr == S_OK, "CoRegisterMallocSpy hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        void *ps0 = CoTaskMemAlloc(0);
        CHECK(ps0 != NULL, "spied CoTaskMemAlloc(0) returned NULL");
        CHECK(spy.pre_alloc_calls == 1 && spy.last_pre_req == 0,
              "spy PreAlloc calls=%d req=%llu", spy.pre_alloc_calls, (unsigned long long)spy.last_pre_req);
        if (m && ps0) {
            CHECK(IMalloc_DidAlloc(m, ps0) == 1, "spied DidAlloc(ps0) != 1");
            SIZE_T szs = IMalloc_GetSize(m, ps0);
            CHECK(szs == 0, "spied GetSize(CoTaskMemAlloc(0)) = %llu want 0", (unsigned long long)szs);
        }
        CoTaskMemFree(ps0);
        CHECK(CoRevokeMallocSpy() == S_OK, "CoRevokeMallocSpy");
    }

    if (m) IMalloc_Release(m);
}

/* ---- S121-OPEN-10: CoInitializeEx invalid dwCoInit flags -> E_INVALIDARG ---- */
typedef struct {
    IInitializeSpyVtbl *lpVtbl;
    LONG refs;
    int pre_calls;
    int post_calls;
} InitSpy;

static HRESULT WINAPI ispy_qi(IInitializeSpy *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInitializeSpy)) {
        *ppv = This; IInitializeSpy_AddRef(This); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ispy_addref(IInitializeSpy *This) { return InterlockedIncrement(&((InitSpy *)This)->refs); }
static ULONG WINAPI ispy_release(IInitializeSpy *This) { return InterlockedDecrement(&((InitSpy *)This)->refs); }
static HRESULT WINAPI ispy_pre_init(IInitializeSpy *This, DWORD ctx, DWORD refs) { (void)ctx; (void)refs; ((InitSpy *)This)->pre_calls++; return S_OK; }
static HRESULT WINAPI ispy_post_init(IInitializeSpy *This, HRESULT hr, DWORD ctx, DWORD refs) { (void)ctx; (void)refs; ((InitSpy *)This)->post_calls++; return hr; }
static HRESULT WINAPI ispy_pre_uninit(IInitializeSpy *This, DWORD refs) { (void)refs; return S_OK; }
static HRESULT WINAPI ispy_post_uninit(IInitializeSpy *This, DWORD refs) { (void)refs; return S_OK; }

static IInitializeSpyVtbl g_ispy_vtbl = {
    ispy_qi, ispy_addref, ispy_release,
    ispy_pre_init, ispy_post_init, ispy_pre_uninit, ispy_post_uninit
};

static DWORD WINAPI coinit_flags_thread(void *arg)
{
    (void)arg;
    InitSpy spy = { &g_ispy_vtbl, 1, 0, 0 };
    ULARGE_INTEGER cookie = { { 0, 0 } };
    CHECK(CoRegisterInitializeSpy((IInitializeSpy *)&spy, &cookie) == S_OK, "CoRegisterInitializeSpy");

    /* Non-NULL reserved pointer */
    CHECK(CoInitializeEx((void *)(ULONG_PTR)1, COINIT_MULTITHREADED) == E_INVALIDARG, "reserved != NULL");
    CHECK(CoInitialize((void *)(ULONG_PTR)1) == E_INVALIDARG, "CoInitialize reserved != NULL");

    /* Unknown dwCoInit bits outside 0xE -> E_INVALIDARG without calling spy or entering apartment */
    static const DWORD bad_flags[] = { 0x1u, 0x10u, 0x20u, 0xFFFF0000u, 0x80000000u, 0xFFFFFFFFu, 0xFu };
    for (unsigned i = 0; i < sizeof bad_flags / sizeof bad_flags[0]; i++) {
        HRESULT hr = CoInitializeEx(NULL, bad_flags[i]);
        CHECK(hr == E_INVALIDARG, "CoInitializeEx(0x%08lx) = 0x%08lx want E_INVALIDARG",
              (unsigned long)bad_flags[i], (unsigned long)hr);
    }
    CHECK(spy.pre_calls == 0 && spy.post_calls == 0,
          "spy called on invalid CoInitializeEx flags: pre=%d post=%d", spy.pre_calls, spy.post_calls);

    /* Thread must still be uninitialized (no MTA active in this process yet) */
    APTTYPE at = APTTYPE_CURRENT;
    APTTYPEQUALIFIER aq = APTTYPEQUALIFIER_NONE;
    CHECK(CoGetApartmentType(&at, &aq) == CO_E_NOTINITIALIZED, "thread became initialized after bad flags");

    /* All valid STA flags (0xE) succeed */
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE | COINIT_SPEED_OVER_MEMORY);
    CHECK(hr == S_OK, "CoInitializeEx(0xE) = 0x%08lx want S_OK", (unsigned long)hr);
    CHECK(spy.pre_calls == 1 && spy.post_calls == 1, "spy not called on valid STA init");

    /* Invalid flags while already initialized still return E_INVALIDARG (not S_FALSE / RPC_E_CHANGED_MODE) */
    CHECK(CoInitializeEx(NULL, 0x10u) == E_INVALIDARG, "CoInitializeEx(0x10) while initialized");
    CHECK(CoInitializeEx(NULL, 0xFFFF0000u) == E_INVALIDARG, "CoInitializeEx(0xFFFF0000) while initialized");
    CHECK(spy.pre_calls == 1 && spy.post_calls == 1, "spy called on invalid flags while initialized");

    CoUninitialize();

    /* Valid MTA flag combinations (0x0, 0x4, 0x8, 0xC) succeed */
    hr = CoInitializeEx(NULL, COINIT_MULTITHREADED | COINIT_DISABLE_OLE1DDE | COINIT_SPEED_OVER_MEMORY);
    CHECK(hr == S_OK, "CoInitializeEx(0xC) = 0x%08lx want S_OK", (unsigned long)hr);
    CoUninitialize();

    CHECK(CoRevokeInitializeSpy(cookie) == S_OK, "CoRevokeInitializeSpy");
    return 0;
}

static void test_s121_open_10_coinit_flags(void)
{
    HANDLE th = CreateThread(NULL, 0, coinit_flags_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread coinit_flags_thread");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "coinit_flags_thread timeout");
        CloseHandle(th);
    }
}

/* ---- S121-OPEN-14: CoWaitForMultipleObjects dwFlags validation ---- */
typedef HRESULT (WINAPI *p_cwmo_t)(DWORD, DWORD, ULONG, const HANDLE *, LPDWORD);

static p_cwmo_t get_cwmo(void)
{
    HMODULE m = GetModuleHandleW(L"ole32.dll");
    p_cwmo_t fn = m ? (p_cwmo_t)(void *)GetProcAddress(m, "CoWaitForMultipleObjects") : NULL;
    if (!fn) {
        HMODULE cb = LoadLibraryW(L"combase.dll");
        if (cb) fn = (p_cwmo_t)(void *)GetProcAddress(cb, "CoWaitForMultipleObjects");
    }
    return fn;
}

static DWORD WINAPI cwmo_sta_thread(void *arg)
{
    (void)arg;
    p_cwmo_t fn = get_cwmo();
    CHECK(fn != NULL, "CoWaitForMultipleObjects not found");
    if (!fn) return 0;

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "STA CoInitializeEx");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");

    /* Invalid dwFlags -> E_INVALIDARG and *index zeroed */
    static const DWORD bad_flags[] = { 0x4u, 0x8u, 0x10u, 0xFFu, 0x80000000u, 0xFFFFFFFFu };
    for (unsigned i = 0; i < sizeof bad_flags / sizeof bad_flags[0]; i++) {
        DWORD idx = 0x77;
        HRESULT hr = fn(bad_flags[i], 0, 1, &ev, &idx);
        CHECK(hr == E_INVALIDARG && idx == 0,
              "STA CWMO(0x%08lx): hr=0x%08lx idx=%lu want E_INVALIDARG/0",
              (unsigned long)bad_flags[i], (unsigned long)hr, (unsigned long)idx);
    }

    /* NULL / unwritable index with bad flags (safe error, no crash) */
    CHECK(fn(0xFF, 0, 1, &ev, NULL) == E_INVALIDARG, "CWMO(0xFF, NULL index)");
    CHECK(fn(0xFF, 0, 1, &ev, (DWORD *)(ULONG_PTR)1) == E_POINTER, "CWMO(0xFF, bad index)");

    /* Bad flags takes precedence over n == 0 */
    {
        DWORD idx = 0x77;
        HRESULT hr = fn(0xFF, 0, 0, &ev, &idx);
        CHECK(hr == E_INVALIDARG && idx == 0, "CWMO(0xFF, n=0): hr=0x%08lx idx=%lu", (unsigned long)hr, (unsigned long)idx);
    }

    /* Valid flags (0, 1, 2, 3): timeout -> RPC_S_CALLPENDING (idx kept in STA), signaled -> S_OK/0 */
    for (DWORD f = 0; f <= 3; f++) {
        DWORD idx = 0x77;
        HRESULT hr = fn(f, 5, 1, &ev, &idx);
        CHECK(hr == (HRESULT)0x80010115 && idx == 0x77,
              "STA CWMO(%lu) timeout: hr=0x%08lx idx=%lu", (unsigned long)f, (unsigned long)hr, (unsigned long)idx);
    }
    {
        DWORD idx = 0x77;
        HRESULT hr = fn(0, 0, 0, &ev, &idx);
        CHECK(hr == (HRESULT)0x80010120 && idx == 0, "STA CWMO(0, n=0): hr=0x%08lx idx=%lu", (unsigned long)hr, (unsigned long)idx);
    }
    SetEvent(ev);
    for (DWORD f = 0; f <= 3; f++) {
        DWORD idx = 0x77;
        HRESULT hr = fn(f, 0, 1, &ev, &idx);
        CHECK(hr == S_OK && idx == 0, "STA CWMO(%lu) signaled: hr=0x%08lx idx=%lu", (unsigned long)f, (unsigned long)hr, (unsigned long)idx);
    }

    /* CoWaitForMultipleHandles(0x10) still returns CO_E_NOT_SUPPORTED (0x80004021) on STA timeout */
    ResetEvent(ev);
    {
        DWORD idx = 0x77;
        HRESULT hr = CoWaitForMultipleHandles(0x10, 5, 1, &ev, &idx);
        CHECK(hr == (HRESULT)0x80004021 && idx == 0x77,
              "STA CWMH(0x10): hr=0x%08lx idx=%lu want 0x80004021/0x77", (unsigned long)hr, (unsigned long)idx);
    }

    CloseHandle(ev);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI cwmo_mta_thread(void *arg)
{
    (void)arg;
    p_cwmo_t fn = get_cwmo();
    if (!fn) return 0;

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "MTA CoInitializeEx");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD idx = 0x77;
    CHECK(fn(0xFF, 0, 1, &ev, &idx) == E_INVALIDARG && idx == 0, "MTA CWMO(0xFF)");
    idx = 0x77;
    CHECK(fn(0, 5, 1, &ev, &idx) == (HRESULT)0x80010115 && idx == WAIT_TIMEOUT, "MTA CWMO(0) timeout");
    SetEvent(ev);
    idx = 0x77;
    CHECK(fn(3, 0, 1, &ev, &idx) == S_OK && idx == 0, "MTA CWMO(3) signaled");
    CloseHandle(ev);
    CoUninitialize();
    return 0;
}

static void test_s121_open_14_cwmo_flags(void)
{
    HANDLE t1 = CreateThread(NULL, 0, cwmo_sta_thread, NULL, 0, NULL);
    CHECK(t1 != NULL, "CreateThread cwmo_sta_thread");
    if (t1) { CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "cwmo_sta_thread timeout"); CloseHandle(t1); }
    HANDLE t2 = CreateThread(NULL, 0, cwmo_mta_thread, NULL, 0, NULL);
    CHECK(t2 != NULL, "CreateThread cwmo_mta_thread");
    if (t2) { CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "cwmo_mta_thread timeout"); CloseHandle(t2); }
}

int main(void)
{
    /* Run S121-OPEN-10 first before any COM init creates a process MTA */
    test_s121_open_10_coinit_flags();
    test_s120_open_1_wm_setcursor();
    test_s120_open_16_cotaskmem_zero();
    test_s121_open_14_cwmo_flags();

    if (fails) {
        printf("TEST_S120_E_U32_COM_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_S120_E_U32_COM_1440 OK\n");
    return 0;
}
