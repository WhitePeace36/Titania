/*
 * PerfHunt 1 P3 (#2, #3 non-oleaut32, #4) ABI & scaling regression test:
 *   1. user32_input.cpp: O(1) hash map thread_cursors + clean thread-exit erase
 *      (SetCursor/GetCursor/ShowCursor/AttachThreadInput across many threads).
 *   2. user32_window.cpp: 0-spill TT_NOSP tt_GetLastActivePopup, tt_IsWinEventHookInstalled,
 *      tt_EnableWindow (behavioral parity + x86_64 XMM6-15 preservation).
 *   3. ole32_ole.cpp: 0-spill TT_NOSP tt_OleQueryCreateFromData, tt_OleQueryLinkFromData
 *      (NULL/bad iface/empty/static/embed/link + XMM6-15 preservation).
 *   4. rpcrt4.cpp: 0-spill TT_NOSP tt_UuidToStringA/W, tt_UuidFromStringA/W
 *      (round-trip, nil, invalid, page boundaries, PAGE_NOACCESS + XMM6-15 preservation).
 *   5. dcomp.cpp: O(N) resolve_transform_parents on deep visual chains, sibling/descendant/
 *      self/cross-target non-ancestor transform_parents, and multi-target Commit.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define SLOT(obj, idx) ((*(void ***)(obj))[(idx)])

#ifdef __x86_64__
static __attribute__((noinline, noipa)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---------------- 1. user32_input: thread_cursors hash map & exit erase ---------------- */

typedef struct {
    int idx;
    int ok;
} CursorThreadArg;

static DWORD WINAPI cursor_worker(void *param)
{
    CursorThreadArg *a = (CursorThreadArg *)param;
    HCURSOR arrow = LoadCursorA(NULL, IDC_ARROW);
    HCURSOR ibeam = LoadCursorA(NULL, IDC_IBEAM);
    HCURSOR wait_c = LoadCursorA(NULL, IDC_WAIT);
    HCURSOR cur = GetCursor();
    int ok = (cur == wait_c);
    SetCursor(arrow);
    ok &= (GetCursor() == arrow);
    HCURSOR prev = SetCursor(ibeam);
    ok &= (prev == arrow && GetCursor() == ibeam);
    int c1 = ShowCursor(FALSE);
    int c2 = ShowCursor(FALSE);
    int c3 = ShowCursor(TRUE);
    int c4 = ShowCursor(TRUE);
    ok &= (c1 == -1 && c2 == -2 && c3 == -1 && c4 == 0);
    a->ok = ok;
    return 0;
}

typedef struct {
    HANDLE ready_ev;
    HANDLE go_ev;
    DWORD tid;
    int ok;
} AttachPeerArg;

static DWORD WINAPI attach_peer_thread(void *param)
{
    AttachPeerArg *a = (AttachPeerArg *)param;
    MSG msg;
    PeekMessageA(&msg, NULL, 0, 0, PM_NOREMOVE);
    a->tid = GetCurrentThreadId();
    HCURSOR hand = LoadCursorA(NULL, IDC_HAND);
    SetCursor(hand);
    int s = ShowCursor(FALSE);
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->go_ev, 5000);
    int s2 = ShowCursor(TRUE);
    a->ok = (s == -1 && s2 == 0);
    return 0;
}

static void test_user32_cursor_map(void)
{
    /* Wave 1 + Wave 2 of 48 worker threads to exercise O(1) insert/lookup/erase */
    for (int wave = 0; wave < 2; wave++) {
        HANDLE hs[48];
        CursorThreadArg args[48];
        for (int i = 0; i < 48; i++) {
            args[i].idx = i;
            args[i].ok = 0;
            hs[i] = CreateThread(NULL, 0, cursor_worker, &args[i], 0, NULL);
            CHECK(hs[i] != NULL, "CreateThread cursor_worker wave=%d i=%d", wave, i);
        }
        WaitForMultipleObjects(48, hs, TRUE, 15000);
        for (int i = 0; i < 48; i++) {
            CHECK(args[i].ok, "cursor_worker wave=%d i=%d failed", wave, i);
            CloseHandle(hs[i]);
        }
    }

    /* Invalid cursor handle parity */
    SetLastError(0);
    HCURSOR bad = SetCursor((HCURSOR)(uintptr_t)0x123456);
    CHECK(bad == NULL && GetLastError() == 1402 /* ERROR_INVALID_CURSOR_HANDLE */,
          "SetCursor(invalid) bad=%p err=%lu", (void *)bad, (unsigned long)GetLastError());

    /* AttachThreadInput cursor & ShowCursor delta sharing */
    AttachPeerArg pa;
    memset(&pa, 0, sizeof(pa));
    pa.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    pa.go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ht = CreateThread(NULL, 0, attach_peer_thread, &pa, 0, NULL);
    CHECK(ht != NULL, "CreateThread attach_peer_thread");
    if (ht) {
        WaitForSingleObject(pa.ready_ev, 5000);
        HCURSOR cross = LoadCursorA(NULL, IDC_CROSS);
        SetCursor(cross);
        BOOL att = AttachThreadInput(GetCurrentThreadId(), pa.tid, TRUE);
        CHECK(att != FALSE, "AttachThreadInput(TRUE)");
        if (att) {
            /* Attached queue sums ShowCursor delta: peer did -1, main +1 -> 0, -1 -> -1 */
            int sc1 = ShowCursor(TRUE);
            int sc2 = ShowCursor(FALSE);
            CHECK(sc1 == 0 && sc2 == -1, "attached ShowCursor sc1=%d sc2=%d", sc1, sc2);
            AttachThreadInput(GetCurrentThreadId(), pa.tid, FALSE);
        }
        SetEvent(pa.go_ev);
        WaitForSingleObject(ht, 5000);
        CHECK(pa.ok, "attach_peer_thread ok");
        CloseHandle(ht);
    }
    CloseHandle(pa.ready_ev);
    CloseHandle(pa.go_ev);
}

/* ---------------- 2. user32_window: GetLastActivePopup, IsWinEventHookInstalled, EnableWindow ---------------- */

static int g_cancel_cnt, g_enable_cnt, g_last_enable_wp;

static LRESULT CALLBACK enable_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CANCELMODE) g_cancel_cnt++;
    if (m == WM_ENABLE) { g_enable_cnt++; g_last_enable_wp = (int)wp; }
    return DefWindowProcA(h, m, wp, lp);
}

static void CALLBACK dummy_winevent_proc(HWINEVENTHOOK hh, DWORD ev, HWND hw, LONG obj, LONG child, DWORD tid, DWORD tm)
{
    (void)hh; (void)ev; (void)hw; (void)obj; (void)child; (void)tid; (void)tm;
}

typedef struct { HWND h; HWND out; } PopupCtx;
static void call_get_last_active_popup(void *p) { PopupCtx *c = (PopupCtx *)p; c->out = GetLastActivePopup(c->h); }

typedef struct { DWORD ev; BOOL out; } WinEvCtx;
static void call_is_winev_installed(void *p) { WinEvCtx *c = (WinEvCtx *)p; c->out = IsWinEventHookInstalled(c->ev); }

typedef struct { HWND h; BOOL en; BOOL out; } EnableCtx;
static void call_enable_window(void *p) { EnableCtx *c = (EnableCtx *)p; c->out = EnableWindow(c->h, c->en); }

static void test_user32_window_abi(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = enable_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "Ph1AbiP3WinCls";
    RegisterClassA(&wc);

    HWND hMain = CreateWindowExA(0, wc.lpszClassName, "main", WS_OVERLAPPEDWINDOW, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND hPop1 = CreateWindowExA(0, wc.lpszClassName, "pop1", WS_POPUP, 20, 20, 80, 80, hMain, NULL, wc.hInstance, NULL);
    HWND hPop2 = CreateWindowExA(0, wc.lpszClassName, "pop2", WS_POPUP, 30, 30, 60, 60, hPop1, NULL, wc.hInstance, NULL);
    HWND hPop3 = CreateWindowExA(0, wc.lpszClassName, "pop3", WS_POPUP, 40, 40, 40, 40, hPop2, NULL, wc.hInstance, NULL);
    CHECK(hMain && hPop1 && hPop2 && hPop3, "windows created");

    /* GetLastActivePopup: invalid HWND */
    SetLastError(0);
    PopupCtx pctx = { (HWND)(uintptr_t)0xDEAD, NULL };
    CHECK(run_check_xmm(call_get_last_active_popup, &pctx, 0x1111222233334444ULL), "GetLastActivePopup(bad) XMM6-15");
    CHECK(pctx.out == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetLastActivePopup(bad) out=%p err=%lu", (void *)pctx.out, (unsigned long)GetLastError());

    /* None visible -> returns hMain */
    pctx.h = hMain;
    CHECK(run_check_xmm(call_get_last_active_popup, &pctx, 0x2222333344445555ULL), "GetLastActivePopup(none) XMM6-15");
    CHECK(pctx.out == hMain, "GetLastActivePopup(no visible popup) got=%p want=%p", (void *)pctx.out, (void *)hMain);

    /* Show pop1 and pop2 (leave pop3 hidden) -> returns pop2 */
    ShowWindow(hMain, SW_SHOWNA);
    ShowWindow(hPop1, SW_SHOWNA);
    ShowWindow(hPop2, SW_SHOWNA);
    pctx.h = hMain;
    CHECK(run_check_xmm(call_get_last_active_popup, &pctx, 0x3333444455556666ULL), "GetLastActivePopup(chain) XMM6-15");
    CHECK(pctx.out == hPop2, "GetLastActivePopup(chain) got=%p want=%p", (void *)pctx.out, (void *)hPop2);

    /* Hide pop2 -> returns pop1 */
    ShowWindow(hPop2, SW_HIDE);
    pctx.h = hMain;
    CHECK(run_check_xmm(call_get_last_active_popup, &pctx, 0x4444555566667777ULL), "GetLastActivePopup(pop1) XMM6-15");
    CHECK(pctx.out == hPop1, "GetLastActivePopup(pop1) got=%p want=%p", (void *)pctx.out, (void *)hPop1);

    /* IsWinEventHookInstalled: no hooks */
    WinEvCtx wctx = { 0x8005, TRUE };
    CHECK(run_check_xmm(call_is_winev_installed, &wctx, 0x5555666677778888ULL), "IsWinEventHookInstalled(none) XMM6-15");
    CHECK(wctx.out == FALSE, "IsWinEventHookInstalled(none) -> %d", wctx.out);

    /* Local hook covering [0x8000, 0x800A] */
    HWINEVENTHOOK hh = SetWinEventHook(0x8000, 0x800A, NULL, dummy_winevent_proc,
                                       GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_OUTOFCONTEXT);
    CHECK(hh != NULL, "SetWinEventHook");
    if (hh) {
        wctx.ev = 0x8005; wctx.out = FALSE;
        CHECK(run_check_xmm(call_is_winev_installed, &wctx, 0x6666777788889999ULL), "IsWinEventHookInstalled(hit) XMM6-15");
        CHECK(wctx.out == TRUE, "IsWinEventHookInstalled(0x8005) -> %d", wctx.out);

        wctx.ev = 0x8020; wctx.out = TRUE;
        CHECK(run_check_xmm(call_is_winev_installed, &wctx, 0x777788889999AAAAULL), "IsWinEventHookInstalled(miss) XMM6-15");
        CHECK(wctx.out == FALSE, "IsWinEventHookInstalled(0x8020) -> %d", wctx.out);

        CHECK(UnhookWinEvent(hh) != FALSE, "UnhookWinEvent");
    }
    /* Skip-own-process hook must not match own thread */
    HWINEVENTHOOK hh2 = SetWinEventHook(0x8000, 0x800A, NULL, dummy_winevent_proc,
                                        0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
    if (hh2) {
        wctx.ev = 0x8005; wctx.out = TRUE;
        CHECK(run_check_xmm(call_is_winev_installed, &wctx, 0x88889999AAAABBBBULL), "IsWinEventHookInstalled(skip) XMM6-15");
        CHECK(wctx.out == FALSE, "IsWinEventHookInstalled(SKIPOWNPROCESS) -> %d", wctx.out);
        UnhookWinEvent(hh2);
    }

    /* EnableWindow: invalid HWND */
    SetLastError(0);
    EnableCtx ectx = { (HWND)(uintptr_t)0xDEAD, TRUE, TRUE };
    CHECK(run_check_xmm(call_enable_window, &ectx, 0x9999AAAABBBBCCCCULL), "EnableWindow(bad) XMM6-15");
    CHECK(ectx.out == FALSE && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "EnableWindow(bad) out=%d err=%lu", ectx.out, (unsigned long)GetLastError());

    /* Already enabled -> no-op fast path */
    g_cancel_cnt = g_enable_cnt = 0;
    ectx.h = hMain; ectx.en = TRUE;
    CHECK(run_check_xmm(call_enable_window, &ectx, 0xAAAABBBBCCCCDDDDULL), "EnableWindow(noop TRUE) XMM6-15");
    CHECK(ectx.out == FALSE && g_cancel_cnt == 0 && g_enable_cnt == 0 && IsWindowEnabled(hMain),
          "EnableWindow(noop TRUE) out=%d cancel=%d en=%d", ectx.out, g_cancel_cnt, g_enable_cnt);

    /* Disable -> WM_CANCELMODE + WM_ENABLE(0) + WS_DISABLED */
    ectx.en = FALSE;
    CHECK(run_check_xmm(call_enable_window, &ectx, 0xBBBBCCCCDDDDEEEEULL), "EnableWindow(FALSE) XMM6-15");
    CHECK(ectx.out == FALSE && g_cancel_cnt == 1 && g_enable_cnt == 1 && g_last_enable_wp == 0 &&
          !IsWindowEnabled(hMain) && (GetWindowLongA(hMain, GWL_STYLE) & WS_DISABLED),
          "EnableWindow(FALSE) out=%d cancel=%d en=%d wp=%d", ectx.out, g_cancel_cnt, g_enable_cnt, g_last_enable_wp);

    /* Already disabled -> WM_CANCELMODE only, no WM_ENABLE, returns TRUE (was disabled) */
    g_cancel_cnt = g_enable_cnt = 0;
    ectx.en = FALSE;
    CHECK(run_check_xmm(call_enable_window, &ectx, 0xCCCCDDDDEEEEFFFFULL), "EnableWindow(noop FALSE) XMM6-15");
    CHECK(ectx.out == TRUE && g_cancel_cnt == 1 && g_enable_cnt == 0 && !IsWindowEnabled(hMain),
          "EnableWindow(noop FALSE) out=%d cancel=%d en=%d", ectx.out, g_cancel_cnt, g_enable_cnt);

    /* Re-enable -> WM_ENABLE(1), returns TRUE (was disabled) */
    g_cancel_cnt = g_enable_cnt = 0;
    ectx.en = TRUE;
    CHECK(run_check_xmm(call_enable_window, &ectx, 0xDDDDEEEEFFFF0000ULL), "EnableWindow(re-enable) XMM6-15");
    CHECK(ectx.out == TRUE && g_cancel_cnt == 0 && g_enable_cnt == 1 && g_last_enable_wp == 1 &&
          IsWindowEnabled(hMain) && !(GetWindowLongA(hMain, GWL_STYLE) & WS_DISABLED),
          "EnableWindow(re-enable) out=%d cancel=%d en=%d wp=%d", ectx.out, g_cancel_cnt, g_enable_cnt, g_last_enable_wp);

    DestroyWindow(hPop3);
    DestroyWindow(hPop2);
    DestroyWindow(hPop1);
    DestroyWindow(hMain);
}

/* ---------------- 3. ole32_ole: OleQueryCreateFromData / OleQueryLinkFromData ---------------- */

typedef struct {
    WORD cfFormat;
    void *ptd;
    DWORD dwAspect;
    LONG lindex;
    DWORD tymed;
} TEST_FORMATETC;

typedef struct TestEnum {
    void **vtbl;
    LONG refs;
    const WORD *cfs;
    int count;
    int pos;
} TestEnum;

typedef struct TestDataObj {
    void **vtbl;
    LONG refs;
    const WORD *cfs;
    int count;
} TestDataObj;

static HRESULT WINAPI te_qi(void *s, const GUID *riid, void **out) { (void)s; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI te_addref(void *s) { return (ULONG)InterlockedIncrement(&((TestEnum *)s)->refs); }
static ULONG WINAPI te_release(void *s) {
    TestEnum *e = (TestEnum *)s;
    LONG r = InterlockedDecrement(&e->refs);
    if (r == 0) free(e);
    return (ULONG)r;
}
static HRESULT WINAPI te_next(void *s, ULONG celt, TEST_FORMATETC *rg, ULONG *fetched)
{
    TestEnum *e = (TestEnum *)s;
    if (fetched) *fetched = 0;
    if (celt == 0 || e->pos >= e->count) return S_FALSE;
    memset(rg, 0, sizeof(*rg));
    rg->cfFormat = e->cfs[e->pos++];
    rg->dwAspect = 1;
    rg->lindex = -1;
    rg->tymed = 1;
    if (fetched) *fetched = 1;
    return S_OK;
}
static HRESULT WINAPI te_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_te_vtbl[7] = {
    (void *)te_qi, (void *)te_addref, (void *)te_release,
    (void *)te_next, (void *)te_stub, (void *)te_stub, (void *)te_stub
};

static HRESULT WINAPI td_qi(void *s, const GUID *riid, void **out) { (void)s; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI td_addref(void *s) { return (ULONG)InterlockedIncrement(&((TestDataObj *)s)->refs); }
static ULONG WINAPI td_release(void *s) { return (ULONG)InterlockedDecrement(&((TestDataObj *)s)->refs); }
static HRESULT WINAPI td_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI td_enum(void *s, DWORD dir, void **pp)
{
    TestDataObj *d = (TestDataObj *)s;
    if (dir != 1 || !pp) return E_INVALIDARG;
    TestEnum *e = (TestEnum *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->vtbl = g_te_vtbl;
    e->refs = 1;
    e->cfs = d->cfs;
    e->count = d->count;
    *pp = e;
    return S_OK;
}
static void *g_td_vtbl[12] = {
    (void *)td_qi, (void *)td_addref, (void *)td_release,
    (void *)td_stub, (void *)td_stub, (void *)td_stub, (void *)td_stub, (void *)td_stub,
    (void *)td_enum, (void *)td_stub, (void *)td_stub, (void *)td_stub
};

typedef HRESULT (WINAPI *pfn_OleQuery)(void *);
typedef struct { pfn_OleQuery fn; void *obj; HRESULT hr; } OleQueryCtx;
static void call_ole_query(void *p) { OleQueryCtx *c = (OleQueryCtx *)p; c->hr = c->fn(c->obj); }

static void test_ole32_query_from_data(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibrary(ole32.dll)");
    if (!hole) return;
    pfn_OleQuery pCreate = (pfn_OleQuery)(void *)GetProcAddress(hole, "OleQueryCreateFromData");
    pfn_OleQuery pLink = (pfn_OleQuery)(void *)GetProcAddress(hole, "OleQueryLinkFromData");
    CHECK(pCreate && pLink, "OleQueryCreateFromData/LinkFromData exports");
    if (!pCreate || !pLink) { FreeLibrary(hole); return; }

    /* NULL & invalid pointer */
    OleQueryCtx ctx = { pCreate, NULL, 0 };
    CHECK(run_check_xmm(call_ole_query, &ctx, 0x1010101020202020ULL), "OleQueryCreateFromData(NULL) XMM6-15");
    CHECK(ctx.hr == E_INVALIDARG, "OleQueryCreateFromData(NULL) hr=0x%lx", (unsigned long)ctx.hr);

    ctx.fn = pLink; ctx.obj = NULL;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0x2020202030303030ULL), "OleQueryLinkFromData(NULL) XMM6-15");
    CHECK(ctx.hr == E_INVALIDARG, "OleQueryLinkFromData(NULL) hr=0x%lx", (unsigned long)ctx.hr);

    ctx.fn = pCreate; ctx.obj = (void *)(uintptr_t)0x1000;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0x3030303040404040ULL), "OleQueryCreateFromData(bad) XMM6-15");
    CHECK(ctx.hr == E_INVALIDARG, "OleQueryCreateFromData(bad) hr=0x%lx", (unsigned long)ctx.hr);

    UINT cfEmbed = RegisterClipboardFormatA("Embedded Object");
    UINT cfLink = RegisterClipboardFormatA("Link Source");
    UINT cfEmbedSrc = RegisterClipboardFormatA("Embed Source");
    CHECK(cfEmbed >= 0xC000 && cfLink >= 0xC000 && cfEmbedSrc >= 0xC000, "RegisterClipboardFormatA");

    TestDataObj obj;
    obj.vtbl = g_td_vtbl;
    obj.refs = 1;

    /* Empty formats -> S_FALSE */
    obj.cfs = NULL; obj.count = 0;
    ctx.fn = pCreate; ctx.obj = &obj;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0x4040404050505050ULL), "OleQueryCreateFromData(empty) XMM6-15");
    CHECK(ctx.hr == S_FALSE, "Create(empty) hr=0x%lx", (unsigned long)ctx.hr);
    ctx.fn = pLink;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0x5050505060606060ULL), "OleQueryLinkFromData(empty) XMM6-15");
    CHECK(ctx.hr == S_FALSE, "Link(empty) hr=0x%lx", (unsigned long)ctx.hr);

    /* Static bitmap -> OLE_S_STATIC (0x00040003) / S_FALSE */
    WORD cf_bmp[1] = { CF_BITMAP };
    obj.cfs = cf_bmp; obj.count = 1;
    ctx.fn = pCreate;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0x6060606070707070ULL), "OleQueryCreateFromData(bmp) XMM6-15");
    CHECK(ctx.hr == (HRESULT)0x00040003, "Create(CF_BITMAP) hr=0x%lx", (unsigned long)ctx.hr);
    ctx.fn = pLink;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0x7070707080808080ULL), "OleQueryLinkFromData(bmp) XMM6-15");
    CHECK(ctx.hr == S_FALSE, "Link(CF_BITMAP) hr=0x%lx", (unsigned long)ctx.hr);

    /* DIB + Embed Source -> S_OK (upgrades from static) */
    WORD cf_mix[2] = { CF_DIB, (WORD)cfEmbedSrc };
    obj.cfs = cf_mix; obj.count = 2;
    ctx.fn = pCreate;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0x8080808090909090ULL), "OleQueryCreateFromData(mix) XMM6-15");
    CHECK(ctx.hr == S_OK, "Create(DIB+EmbedSrc) hr=0x%lx", (unsigned long)ctx.hr);

    /* Embedded Object -> S_OK / S_FALSE */
    WORD cf_em[1] = { (WORD)cfEmbed };
    obj.cfs = cf_em; obj.count = 1;
    ctx.fn = pCreate;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0x90909090A0A0A0A0ULL), "OleQueryCreateFromData(embed) XMM6-15");
    CHECK(ctx.hr == S_OK, "Create(Embedded Object) hr=0x%lx", (unsigned long)ctx.hr);
    ctx.fn = pLink;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0xA0A0A0A0B0B0B0B0ULL), "OleQueryLinkFromData(embed) XMM6-15");
    CHECK(ctx.hr == S_FALSE, "Link(Embedded Object) hr=0x%lx", (unsigned long)ctx.hr);

    /* Link Source -> S_FALSE / S_OK */
    WORD cf_lk[1] = { (WORD)cfLink };
    obj.cfs = cf_lk; obj.count = 1;
    ctx.fn = pCreate;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0xB0B0B0B0C0C0C0C0ULL), "OleQueryCreateFromData(link) XMM6-15");
    CHECK(ctx.hr == S_FALSE, "Create(Link Source) hr=0x%lx", (unsigned long)ctx.hr);
    ctx.fn = pLink;
    CHECK(run_check_xmm(call_ole_query, &ctx, 0xC0C0C0C0D0D0D0D0ULL), "OleQueryLinkFromData(link) XMM6-15");
    CHECK(ctx.hr == S_OK, "Link(Link Source) hr=0x%lx", (unsigned long)ctx.hr);

    FreeLibrary(hole);
}

/* ---------------- 4. rpcrt4: UuidToStringA/W & UuidFromStringA/W ---------------- */

typedef LONG (WINAPI *pfn_UuidToStringA)(const GUID *, char **);
typedef LONG (WINAPI *pfn_UuidToStringW)(const GUID *, WCHAR **);
typedef LONG (WINAPI *pfn_UuidFromStringA)(const char *, GUID *);
typedef LONG (WINAPI *pfn_UuidFromStringW)(const WCHAR *, GUID *);
typedef LONG (WINAPI *pfn_RpcStringFreeA)(char **);
typedef LONG (WINAPI *pfn_RpcStringFreeW)(WCHAR **);

typedef struct { pfn_UuidToStringA fn; const GUID *g; char **out; LONG r; } U2SACtx;
typedef struct { pfn_UuidToStringW fn; const GUID *g; WCHAR **out; LONG r; } U2SWCtx;
typedef struct { pfn_UuidFromStringA fn; const char *s; GUID *out; LONG r; } UFSACtx;
typedef struct { pfn_UuidFromStringW fn; const WCHAR *s; GUID *out; LONG r; } UFSWCtx;

static void call_u2sa(void *p) { U2SACtx *c = (U2SACtx *)p; c->r = c->fn(c->g, c->out); }
static void call_u2sw(void *p) { U2SWCtx *c = (U2SWCtx *)p; c->r = c->fn(c->g, c->out); }
static void call_ufsa(void *p) { UFSACtx *c = (UFSACtx *)p; c->r = c->fn(c->s, c->out); }
static void call_ufsw(void *p) { UFSWCtx *c = (UFSWCtx *)p; c->r = c->fn(c->s, c->out); }

static void test_rpcrt4_uuid_abi(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (!hrpc) return;
    pfn_UuidToStringA pToA = (pfn_UuidToStringA)(void *)GetProcAddress(hrpc, "UuidToStringA");
    pfn_UuidToStringW pToW = (pfn_UuidToStringW)(void *)GetProcAddress(hrpc, "UuidToStringW");
    pfn_UuidFromStringA pFromA = (pfn_UuidFromStringA)(void *)GetProcAddress(hrpc, "UuidFromStringA");
    pfn_UuidFromStringW pFromW = (pfn_UuidFromStringW)(void *)GetProcAddress(hrpc, "UuidFromStringW");
    pfn_RpcStringFreeA pFreeA = (pfn_RpcStringFreeA)(void *)GetProcAddress(hrpc, "RpcStringFreeA");
    pfn_RpcStringFreeW pFreeW = (pfn_RpcStringFreeW)(void *)GetProcAddress(hrpc, "RpcStringFreeW");
    CHECK(pToA && pToW && pFromA && pFromW && pFreeA && pFreeW, "rpcrt4 UUID exports");
    if (!pToA || !pToW || !pFromA || !pFromW || !pFreeA || !pFreeW) { FreeLibrary(hrpc); return; }

    static const GUID kRef = { 0x01234567u, 0x89ABu, 0xCDEFu, { 0x10,0x32,0x54,0x76,0x98,0xBA,0xDC,0xFE } };
    static const char *kRefA = "01234567-89ab-cdef-1032-547698badcfe";
    static const WCHAR kRefW[37] = {
        '0','1','2','3','4','5','6','7','-','8','9','a','b','-','c','d','e','f','-',
        '1','0','3','2','-','5','4','7','6','9','8','b','a','d','c','f','e', 0
    };

    /* Round-trip A */
    char *sa = NULL;
    U2SACtx c2a = { pToA, &kRef, &sa, -1 };
    CHECK(run_check_xmm(call_u2sa, &c2a, 0x123456789ABCDEF0ULL), "UuidToStringA XMM6-15");
    CHECK(c2a.r == 0 && sa != NULL && strcmp(sa, kRefA) == 0, "UuidToStringA r=%ld s=%s", (long)c2a.r, sa ? sa : "(null)");

    GUID parsed;
    memset(&parsed, 0xCC, sizeof(parsed));
    UFSACtx cfa = { pFromA, sa, &parsed, -1 };
    CHECK(run_check_xmm(call_ufsa, &cfa, 0x23456789ABCDEF01ULL), "UuidFromStringA XMM6-15");
    CHECK(cfa.r == 0 && memcmp(&parsed, &kRef, sizeof(GUID)) == 0, "UuidFromStringA roundtrip r=%ld", (long)cfa.r);
    CHECK(pFreeA(&sa) == 0 && sa == NULL, "RpcStringFreeA");

    /* Round-trip W */
    WCHAR *sw = NULL;
    U2SWCtx c2w = { pToW, &kRef, &sw, -1 };
    CHECK(run_check_xmm(call_u2sw, &c2w, 0x3456789ABCDEF012ULL), "UuidToStringW XMM6-15");
    CHECK(c2w.r == 0 && sw != NULL && memcmp(sw, kRefW, sizeof(kRefW)) == 0, "UuidToStringW r=%ld", (long)c2w.r);

    memset(&parsed, 0xCC, sizeof(parsed));
    UFSWCtx cfw = { pFromW, sw, &parsed, -1 };
    CHECK(run_check_xmm(call_ufsw, &cfw, 0x456789ABCDEF0123ULL), "UuidFromStringW XMM6-15");
    CHECK(cfw.r == 0 && memcmp(&parsed, &kRef, sizeof(GUID)) == 0, "UuidFromStringW roundtrip r=%ld", (long)cfw.r);
    CHECK(pFreeW(&sw) == 0 && sw == NULL, "RpcStringFreeW");

    /* NULL string -> nil GUID */
    memset(&parsed, 0xAA, sizeof(parsed));
    cfa.s = NULL;
    CHECK(run_check_xmm(call_ufsa, &cfa, 0x56789ABCDEF01234ULL) && cfa.r == 0, "UuidFromStringA(NULL)");
    GUID nil_g; memset(&nil_g, 0, sizeof(nil_g));
    CHECK(memcmp(&parsed, &nil_g, sizeof(GUID)) == 0, "UuidFromStringA(NULL) nil");

    memset(&parsed, 0xAA, sizeof(parsed));
    cfw.s = NULL;
    CHECK(run_check_xmm(call_ufsw, &cfw, 0x6789ABCDEF012345ULL) && cfw.r == 0, "UuidFromStringW(NULL)");
    CHECK(memcmp(&parsed, &nil_g, sizeof(GUID)) == 0, "UuidFromStringW(NULL) nil");

    /* Invalid strings -> 1705 (RPC_S_INVALID_STRING_UUID) */
    CHECK(pFromA("", &parsed) == 1705, "UuidFromStringA(empty)");
    CHECK(pFromA("01234567-89ab-cdef-1032-547698badcf", &parsed) == 1705, "UuidFromStringA(35)");
    CHECK(pFromA("01234567-89ab-cdef-1032-547698badcfe0", &parsed) == 1705, "UuidFromStringA(37)");
    CHECK(pFromA("01234567x89ab-cdef-1032-547698badcfe", &parsed) == 1705, "UuidFromStringA(bad dash)");
    CHECK(pFromA("01234567-89ab-cdef-1032-547698badcfg", &parsed) == 1705, "UuidFromStringA(bad hex)");
    CHECK(pFromA(kRefA, NULL) == 87, "UuidFromStringA(NULL out)");
    CHECK(pToA(&kRef, NULL) == 87 && pToW(&kRef, NULL) == 87, "UuidToString(NULL out)");

    /* Page-boundary & PAGE_NOACCESS fault safety */
    char *mem = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc(8192)");
    if (mem) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp) != FALSE, "VirtualProtect(NOACCESS)");

        /* Exact 36+NUL right before guard page (A & W) */
        char *edge_a = mem + 4096 - 37;
        memcpy(edge_a, kRefA, 37);
        memset(&parsed, 0, sizeof(parsed));
        CHECK(pFromA(edge_a, &parsed) == 0 && memcmp(&parsed, &kRef, sizeof(GUID)) == 0, "UuidFromStringA page edge");

        WCHAR *edge_w = (WCHAR *)(mem + 4096 - 37 * sizeof(WCHAR));
        memcpy(edge_w, kRefW, 37 * sizeof(WCHAR));
        memset(&parsed, 0, sizeof(parsed));
        CHECK(pFromW(edge_w, &parsed) == 0 && memcmp(&parsed, &kRef, sizeof(GUID)) == 0, "UuidFromStringW page edge");

        /* Short NUL-terminated string right before guard page -> 1705 (not 87) */
        char *short_a = mem + 4096 - 4;
        memcpy(short_a, "abc", 4);
        CHECK(pFromA(short_a, &parsed) == 1705, "UuidFromStringA short page edge");

        /* Unterminated string hitting guard page -> 87 */
        char *unterm_a = mem + 4096 - 10;
        memset(unterm_a, '0', 10);
        CHECK(pFromA(unterm_a, &parsed) == 87, "UuidFromStringA unterminated -> 87");

        WCHAR *unterm_w = (WCHAR *)(mem + 4096 - 10 * sizeof(WCHAR));
        for (int i = 0; i < 10; i++) unterm_w[i] = '0';
        CHECK(pFromW(unterm_w, &parsed) == 87, "UuidFromStringW unterminated -> 87");

        /* Unreadable GUID -> 87 (no crash) */
        CHECK(pToA((const GUID *)(mem + 4096), &sa) == 87, "UuidToStringA(NOACCESS guid) -> 87");
        CHECK(pToW((const GUID *)(mem + 4096), &sw) == 87, "UuidToStringW(NOACCESS guid) -> 87");
        CHECK(pToA((const GUID *)(mem + 4096 - 8), &sa) == 87, "UuidToStringA(straddling NOACCESS) -> 87");

        VirtualFree(mem, 0, MEM_RELEASE);
    }

    FreeLibrary(hrpc);
}

/* ---------------- 5. dcomp: O(N) resolve_transform_parents ---------------- */

static void test_dcomp_transform_parents(void)
{
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    CHECK(hdc != NULL, "LoadLibrary(dcomp.dll)");
    if (!hdc) return;

    static const GUID kIID_DCompDev1 = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };
    typedef HRESULT (WINAPI *dcc_t)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *cv_t)(void *, void **);
    typedef HRESULT (WINAPI *stp_t)(void *, void *);
    typedef HRESULT (WINAPI *av_t)(void *, void *, BOOL, void *);
    typedef HRESULT (WINAPI *cth_t)(void *, HWND, BOOL, void **);
    typedef HRESULT (WINAPI *sr_t)(void *, void *);
    typedef HRESULT (WINAPI *commit_t)(void *);
    typedef ULONG (WINAPI *rel_t)(void *);

    dcc_t pCreate = (dcc_t)(void *)GetProcAddress(hdc, "DCompositionCreateDevice");
    void *dev = NULL;
    CHECK(pCreate && SUCCEEDED(pCreate(NULL, &kIID_DCompDev1, &dev)) && dev, "DCompositionCreateDevice");
    if (!dev) { FreeLibrary(hdc); return; }

    HWND hw1 = CreateWindowExA(0, "STATIC", "dc1", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    HWND hw2 = CreateWindowExA(0, "STATIC", "dc2", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    void *tgt1 = NULL, *tgt2 = NULL;
    CHECK(SUCCEEDED(((cth_t)SLOT(dev, 6))(dev, hw1, TRUE, &tgt1)) && tgt1, "CreateTargetForHwnd 1");
    CHECK(SUCCEEDED(((cth_t)SLOT(dev, 6))(dev, hw2, TRUE, &tgt2)) && tgt2, "CreateTargetForHwnd 2");

    /* Build deep chain (512 visuals) + sibling branches + second target tree */
    enum { DEPTH = 512 };
    void **chain = (void **)calloc(DEPTH, sizeof(void *));
    void *sib_left = NULL, *sib_right = NULL, *orphan = NULL, *t2_root = NULL, *t2_child = NULL;
    for (int i = 0; i < DEPTH; i++)
        ((cv_t)SLOT(dev, 7))(dev, &chain[i]);
    ((cv_t)SLOT(dev, 7))(dev, &sib_left);
    ((cv_t)SLOT(dev, 7))(dev, &sib_right);
    ((cv_t)SLOT(dev, 7))(dev, &orphan);
    ((cv_t)SLOT(dev, 7))(dev, &t2_root);
    ((cv_t)SLOT(dev, 7))(dev, &t2_child);

    int ok_alloc = (sib_left && sib_right && orphan && t2_root && t2_child);
    for (int i = 0; i < DEPTH; i++) if (!chain[i]) ok_alloc = 0;
    CHECK(ok_alloc, "DComp visuals allocated");

    if (ok_alloc && tgt1 && tgt2) {
        /* Target 1: root -> [sib_left, chain[1]->chain[2]->...->chain[DEPTH-1], sib_right] */
        CHECK(((av_t)SLOT(chain[0], 16))(chain[0], sib_left, FALSE, NULL) == S_OK, "add sib_left");
        CHECK(((av_t)SLOT(chain[0], 16))(chain[0], chain[1], FALSE, NULL) == S_OK, "add chain[1]");
        CHECK(((av_t)SLOT(chain[0], 16))(chain[0], sib_right, FALSE, NULL) == S_OK, "add sib_right");
        for (int i = 1; i + 1 < DEPTH; i++) {
            HRESULT hr = ((av_t)SLOT(chain[i], 16))(chain[i], chain[i + 1], FALSE, NULL);
            if (hr != S_OK) { CHECK(0, "AddVisual chain[%d] hr=0x%lx", i, (unsigned long)hr); break; }
        }
        /* Every node in deep chain sets transform_parent to root or midpoint ancestor */
        for (int i = 2; i < DEPTH; i++) {
            void *anc = (i & 1) ? chain[0] : chain[i / 2];
            HRESULT hr = ((stp_t)SLOT(chain[i], 9))(chain[i], anc);
            if (hr != S_OK) { CHECK(0, "SetTransformParent anc %d hr=0x%lx", i, (unsigned long)hr); break; }
        }
        /* Edge cases: self, descendant, earlier sibling, later sibling, unattached, other target */
        CHECK(((stp_t)SLOT(chain[0], 9))(chain[0], chain[DEPTH - 1]) == S_OK, "tp=descendant");
        CHECK(((stp_t)SLOT(chain[1], 9))(chain[1], chain[1]) == S_OK, "tp=self");
        CHECK(((stp_t)SLOT(sib_right, 9))(sib_right, sib_left) == S_OK, "tp=earlier sibling");
        CHECK(((stp_t)SLOT(sib_left, 9))(sib_left, sib_right) == S_OK, "tp=later sibling");
        CHECK(((stp_t)SLOT(chain[10], 9))(chain[10], orphan) == S_OK, "tp=orphan");
        CHECK(((stp_t)SLOT(chain[20], 9))(chain[20], t2_root) == S_OK, "tp=other target");

        /* Target 2: t2_root -> t2_child with transform_parent pointing to t1's chain[0] and t2_root */
        CHECK(((av_t)SLOT(t2_root, 16))(t2_root, t2_child, FALSE, NULL) == S_OK, "t2 add child");
        CHECK(((stp_t)SLOT(t2_child, 9))(t2_child, chain[0]) == S_OK, "t2_child tp=t1 root");
        CHECK(((stp_t)SLOT(t2_root, 9))(t2_root, t2_child) == S_OK, "t2_root tp=t2_child cycle");

        CHECK(((sr_t)SLOT(tgt1, 3))(tgt1, chain[0]) == S_OK, "tgt1->SetRoot");
        CHECK(((sr_t)SLOT(tgt2, 3))(tgt2, t2_root) == S_OK, "tgt2->SetRoot");

        /* Commit both targets together */
        CHECK(((commit_t)SLOT(dev, 3))(dev) == S_OK, "Commit 1 (deep + non-ancestors + 2 targets)");

        /* Now point t2_child to its valid ancestor t2_root and re-commit */
        CHECK(((stp_t)SLOT(t2_child, 9))(t2_child, t2_root) == S_OK, "t2_child tp=t2_root");
        CHECK(((commit_t)SLOT(dev, 3))(dev) == S_OK, "Commit 2 (valid ancestor on tgt2)");

        /* Fast-exit path: clear all transform_parents on tgt2 and re-commit */
        CHECK(((stp_t)SLOT(t2_child, 9))(t2_child, NULL) == S_OK, "t2_child tp=NULL");
        CHECK(((stp_t)SLOT(t2_root, 9))(t2_root, NULL) == S_OK, "t2_root tp=NULL");
        CHECK(((commit_t)SLOT(dev, 3))(dev) == S_OK, "Commit 3 (no transform_parents on tgt2)");
    }

    for (int i = 0; i < DEPTH; i++) if (chain[i]) ((rel_t)SLOT(chain[i], 2))(chain[i]);
    free(chain);
    if (sib_left) ((rel_t)SLOT(sib_left, 2))(sib_left);
    if (sib_right) ((rel_t)SLOT(sib_right, 2))(sib_right);
    if (orphan) ((rel_t)SLOT(orphan, 2))(orphan);
    if (t2_child) ((rel_t)SLOT(t2_child, 2))(t2_child);
    if (t2_root) ((rel_t)SLOT(t2_root, 2))(t2_root);
    if (tgt1) ((rel_t)SLOT(tgt1, 2))(tgt1);
    if (tgt2) ((rel_t)SLOT(tgt2, 2))(tgt2);
    ((rel_t)SLOT(dev, 2))(dev);
    if (hw1) DestroyWindow(hw1);
    if (hw2) DestroyWindow(hw2);
    FreeLibrary(hdc);
}

int main(void)
{
    test_user32_cursor_map();
    test_user32_window_abi();
    test_ole32_query_from_data();
    test_rpcrt4_uuid_abi();
    test_dcomp_transform_parents();
    if (g_fails) {
        printf("TEST_PH1_ABI_P3_OLE_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_PH1_ABI_P3_OLE_1440 OK\n");
    return 0;
}
