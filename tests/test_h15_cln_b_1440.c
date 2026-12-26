/*
 * Regression tests for Hunt-15 Sibling Cleanup Worker B (w1440-h15-cln-b):
 *   - H15K-23 (src/usp10.cpp): itemize() input/output probing + ScriptString* live-handle & out-ptr probing
 *   - SIB-H15P4-10 (src/user32_ui_ext.cpp): BroadcastSystemMessage{,Ex}{W,A} GuestScratch on non-LAA i386
 *   - SIB-H15P4-12 (src/shell_ext.cpp): AccessibleObjectFromWindow WM_GETOBJECT GuestScratch on non-LAA i386
 *   - SIB-H15P6-12 (src/shell_ext.cpp): Post-AppCall tt_poke_copy & zero COM leak in AccessibleObjectFromEvent/WindowFromAccessibleObject/AccessibleChildren
 *   - SIB-H15P4-18 (src/comctl32.cpp): TaskDialogIndirect heap-refcounted td_state across SEH unwind
 *   - SIB-H15P5-13 (src/gdiplus_draw.cpp, src/wic_codecs.cpp, src/dsound_fx.cpp): NaN/Inf/pre-clamp float-to-int UB
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <oleacc.h>
#include <usp10.h>
#include <wincodec.h>
#include <math.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

/* Shared SEH catch helper via VEH + setjmp/longjmp */
static jmp_buf g_seh_jb;
static volatile DWORD g_seh_want = 0;
static volatile DWORD g_seh_got = 0;

static LONG WINAPI cln_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && g_seh_want &&
        ep->ExceptionRecord->ExceptionCode == g_seh_want) {
        g_seh_got = ep->ExceptionRecord->ExceptionCode;
        g_seh_want = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

__attribute__((noinline))
static void clobber_stack(void)
{
    volatile unsigned char buf[8192];
    memset((void *)buf, 0xCC, sizeof(buf));
    (void)buf[0];
}

/* ================================================================== H15K-23: usp10.cpp */
static void test_h15k23_usp10(void)
{
    HMODULE usp = LoadLibraryA("usp10.dll");
    CHECK(usp != NULL, "LoadLibrary usp10");
    if (!usp) return;

    typedef HRESULT (WINAPI *si_t)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *, int *);
    typedef HRESULT (WINAPI *siot_t)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *, OPENTYPE_TAG *, int *);
    typedef HRESULT (WINAPI *ssa_t)(HDC, const void *, int, int, int, DWORD, int, SCRIPT_CONTROL *, SCRIPT_STATE *, const int *, SCRIPT_TABDEF *, const BYTE *, SCRIPT_STRING_ANALYSIS *);
    typedef HRESULT (WINAPI *ssf_t)(SCRIPT_STRING_ANALYSIS *);
    typedef HRESULT (WINAPI *ssc2x_t)(SCRIPT_STRING_ANALYSIS, int, BOOL, int *);
    typedef HRESULT (WINAPI *ssx2c_t)(SCRIPT_STRING_ANALYSIS, int, int *, int *);
    typedef HRESULT (WINAPI *ssglw_t)(SCRIPT_STRING_ANALYSIS, int *);
    typedef HRESULT (WINAPI *ssgo_t)(SCRIPT_STRING_ANALYSIS, UINT *);
    typedef HRESULT (WINAPI *ssval_t)(SCRIPT_STRING_ANALYSIS);
    typedef HRESULT (WINAPI *ssout_t)(SCRIPT_STRING_ANALYSIS, int, int, UINT, const RECT *, int, int, BOOL);

    si_t pSI = (si_t)(void *)GetProcAddress(usp, "ScriptItemize");
    siot_t pSIOT = (siot_t)(void *)GetProcAddress(usp, "ScriptItemizeOpenType");
    ssa_t pSSA = (ssa_t)(void *)GetProcAddress(usp, "ScriptStringAnalyse");
    ssf_t pSSF = (ssf_t)(void *)GetProcAddress(usp, "ScriptStringFree");
    ssc2x_t pSSC2X = (ssc2x_t)(void *)GetProcAddress(usp, "ScriptStringCPtoX");
    ssx2c_t pSSX2C = (ssx2c_t)(void *)GetProcAddress(usp, "ScriptStringXtoCP");
    ssglw_t pSSGLW = (ssglw_t)(void *)GetProcAddress(usp, "ScriptStringGetLogicalWidths");
    ssgo_t pSSGO = (ssgo_t)(void *)GetProcAddress(usp, "ScriptStringGetOrder");
    ssval_t pSSVal = (ssval_t)(void *)GetProcAddress(usp, "ScriptStringValidate");
    ssout_t pSSOut = (ssout_t)(void *)GetProcAddress(usp, "ScriptStringOut");
    CHECK(pSI && pSIOT && pSSA && pSSF && pSSC2X && pSSX2C && pSSGLW && pSSGO && pSSVal && pSSOut, "usp10 procs");

    /* Allocate 2-page region: page 0 RW, page 1 NOACCESS; plus 1 RO page */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    SIZE_T ps = si.dwPageSize;
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, ps, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(guard != NULL && ro != NULL, "VirtualAlloc pages");
    if (!guard || !ro) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(guard + ps, ps, PAGE_NOACCESS, &oldp), "protect guard page");
    BYTE *noacc = guard + ps;

    /* 1. itemize() probes ctl, st, items, tags, count */
    const WCHAR mixed[] = { 'a', 'b', ' ', 0x05D0, 0x05D1, ' ', 'c', 'd', 0 }; /* 3 items + sentinel = 4 SCRIPT_ITEMs */
    SCRIPT_ITEM items[16];
    OPENTYPE_TAG tags[16];
    int cnt = -1;
    SCRIPT_CONTROL ctl = { 0 };
    SCRIPT_STATE st = { 0 };

    CHECK(pSI(mixed, 8, 16, (const SCRIPT_CONTROL *)noacc, &st, items, &cnt) == E_INVALIDARG, "ScriptItemize bad ctl");
    CHECK(pSI(mixed, 8, 16, &ctl, (const SCRIPT_STATE *)noacc, items, &cnt) == E_INVALIDARG, "ScriptItemize bad st");
    CHECK(pSI(mixed, 8, 16, NULL, NULL, (SCRIPT_ITEM *)ro, &cnt) == E_INVALIDARG, "ScriptItemize ro items");
    CHECK(pSI(mixed, 8, 16, NULL, NULL, items, (int *)ro) == E_INVALIDARG, "ScriptItemize ro count");
    CHECK(pSIOT(mixed, 8, 16, NULL, NULL, items, (OPENTYPE_TAG *)ro, &cnt) == E_INVALIDARG, "ScriptItemizeOpenType ro tags");

    /* Partially writable items buffer: room for 2 SCRIPT_ITEMs before NOACCESS page, string needs 4 */
    SCRIPT_ITEM *part_items = (SCRIPT_ITEM *)(noacc - 2 * sizeof(SCRIPT_ITEM));
    CHECK(pSI(mixed, 8, 16, NULL, NULL, part_items, &cnt) == E_INVALIDARG, "ScriptItemize partial items");
    OPENTYPE_TAG *part_tags = (OPENTYPE_TAG *)(noacc - 1 * sizeof(OPENTYPE_TAG));
    CHECK(pSIOT(mixed, 8, 16, NULL, NULL, items, part_tags, &cnt) == E_INVALIDARG, "ScriptItemizeOpenType partial tags");

    /* Valid call with large max > buffer size should still succeed */
    cnt = 0;
    CHECK(pSIOT(mixed, 8, 10000, &ctl, &st, items, tags, &cnt) == S_OK && cnt == 3, "ScriptItemizeOpenType valid large max");

    /* 2. ScriptString* bogus / freed ssa and unwritable out-pointers */
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 64, 32);
    HGDIOBJ obm = SelectObject(dc, bm);
    SCRIPT_STRING_ANALYSIS ssa = NULL;
    const WCHAR s_txt[] = L"Hello world";
    CHECK(pSSA(dc, s_txt, 11, 32, -1, SSA_GLYPHS | SSA_BREAK, 0, NULL, NULL, NULL, NULL, NULL, &ssa) == S_OK && ssa != NULL, "ScriptStringAnalyse ok");

    int x = 0, cp = 0, trail = 0;
    int dx[16];
    UINT order[16];
    RECT rc = { 0, 0, 64, 32 };

    /* Invalid / bogus ssa handle */
    SCRIPT_STRING_ANALYSIS bogus = (SCRIPT_STRING_ANALYSIS)(uintptr_t)0x12345678u;
    CHECK(pSSC2X(bogus, 0, FALSE, &x) == E_INVALIDARG, "CPtoX bogus ssa");
    CHECK(pSSX2C(bogus, 5, &cp, &trail) == E_INVALIDARG, "XtoCP bogus ssa");
    CHECK(pSSGLW(bogus, dx) == E_INVALIDARG, "GetLogicalWidths bogus ssa");
    CHECK(pSSGO(bogus, order) == E_INVALIDARG, "GetOrder bogus ssa");
    CHECK(pSSVal(bogus) == E_INVALIDARG, "Validate bogus ssa");
    CHECK(pSSOut(bogus, 0, 0, 0, &rc, 0, 0, FALSE) == E_INVALIDARG, "Out bogus ssa");

    /* Live ssa with unwritable / partially-writable out-pointers */
    CHECK(pSSC2X(ssa, 0, FALSE, (int *)ro) == E_INVALIDARG, "CPtoX ro x");
    CHECK(pSSX2C(ssa, 5, (int *)ro, &trail) == E_INVALIDARG, "XtoCP ro cp");
    CHECK(pSSX2C(ssa, 5, &cp, (int *)ro) == E_INVALIDARG, "XtoCP ro trail");
    CHECK(pSSGLW(ssa, (int *)(noacc - 2 * sizeof(int))) == E_INVALIDARG, "GetLogicalWidths partial dx");
    CHECK(pSSGO(ssa, (UINT *)(noacc - 2 * sizeof(UINT))) == E_INVALIDARG, "GetOrder partial order");
    CHECK(pSSOut(ssa, 0, 0, ETO_CLIPPED, (const RECT *)noacc, 0, 0, FALSE) == E_INVALIDARG, "Out bad rc");

    /* Valid calls succeed */
    CHECK(pSSC2X(ssa, 3, FALSE, &x) == S_OK, "CPtoX valid");
    CHECK(pSSX2C(ssa, x, &cp, &trail) == S_OK, "XtoCP valid");
    CHECK(pSSGLW(ssa, dx) == S_OK, "GetLogicalWidths valid");
    CHECK(pSSGO(ssa, order) == S_OK, "GetOrder valid");
    CHECK(pSSVal(ssa) == S_OK, "Validate valid");
    CHECK(pSSOut(ssa, 0, 0, ETO_CLIPPED, &rc, 1, 4, FALSE) == S_OK, "Out valid");

    /* Freed ssa rejected on all 6 consumers */
    SCRIPT_STRING_ANALYSIS stale = ssa;
    CHECK(pSSF(&ssa) == S_OK && ssa == NULL, "ScriptStringFree ok");
    CHECK(pSSC2X(stale, 0, FALSE, &x) == E_INVALIDARG, "CPtoX stale ssa");
    CHECK(pSSX2C(stale, 5, &cp, &trail) == E_INVALIDARG, "XtoCP stale ssa");
    CHECK(pSSGLW(stale, dx) == E_INVALIDARG, "GetLogicalWidths stale ssa");
    CHECK(pSSGO(stale, order) == E_INVALIDARG, "GetOrder stale ssa");
    CHECK(pSSVal(stale) == E_INVALIDARG, "Validate stale ssa");
    CHECK(pSSOut(stale, 0, 0, 0, &rc, 0, 0, FALSE) == E_INVALIDARG, "Out stale ssa");

    SelectObject(dc, obm);
    DeleteObject(bm);
    DeleteDC(dc);
    VirtualFree(guard, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ================================================================== SIB-H15P4-10: BroadcastSystemMessage */
static const UINT WM_BSM_TEST = WM_APP + 0x51;
static volatile int g_bsm_hits = 0;

static LRESULT CALLBACK bsm_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_BSM_TEST) {
        g_bsm_hits++;
        if (wp == 1) return BROADCAST_QUERY_DENY;
        return 1;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void test_sib_h15p4_10_bsm(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = bsm_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_ClnB_BsmWnd";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"bsm", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindow bsm");
    if (!hw) return;

    DWORD recips = BSM_APPLICATIONS;
    BSMINFO bsm = { 0 };
    bsm.cbSize = sizeof(bsm);
    g_bsm_hits = 0;
    LONG r = BroadcastSystemMessageExW(BSF_NOHANG | BSF_QUERY, &recips, WM_BSM_TEST, 1, 0, &bsm);
    CHECK(g_bsm_hits >= 1, "BSMExW BSF_NOHANG|BSF_QUERY delivered message");
    CHECK(r == 0, "BSMExW BSF_NOHANG|BSF_QUERY returned 0 on BROADCAST_QUERY_DENY");
    CHECK(bsm.hwnd == hw, "BSMExW BSF_NOHANG|BSF_QUERY recorded denying hwnd");

    recips = BSM_APPLICATIONS;
    g_bsm_hits = 0;
    r = BroadcastSystemMessageA(BSF_NOHANG | BSF_QUERY, &recips, WM_BSM_TEST, 1, 0);
    CHECK(g_bsm_hits >= 1 && r == 0, "BSMA BSF_NOHANG|BSF_QUERY delivered and denied");

    recips = BSM_APPLICATIONS;
    g_bsm_hits = 0;
    r = BroadcastSystemMessageW(BSF_NOHANG | BSF_QUERY, &recips, WM_BSM_TEST, 0, 0);
    CHECK(g_bsm_hits >= 1 && r == 1, "BSMW BSF_NOHANG|BSF_QUERY allowed returns 1");

    DestroyWindow(hw);
}

/* ================================================================== SIB-H15P4-12 & SIB-H15P6-12: oleacc */
typedef struct FakeAcc FakeAcc;
struct FakeAcc {
    const IAccessibleVtbl *lpVtbl;
    const IOleWindowVtbl *owVtbl;
    volatile LONG refs;
    FakeAcc *child;
    HRESULT child_hr;
    void *protect_page;
    SIZE_T protect_size;
    HWND win;
    LONG child_count;
    int no_olewin;
};

static FakeAcc *acc_from_ow(IOleWindow *ow)
{
    return (FakeAcc *)((BYTE *)ow - offsetof(FakeAcc, owVtbl));
}

static void maybe_protect(FakeAcc *a)
{
    if (a->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(a->protect_page, a->protect_size, PAGE_READONLY, &oldp);
    }
}

static HRESULT WINAPI fa_qi(IAccessible *self, REFIID riid, void **out)
{
    FakeAcc *a = (FakeAcc *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IAccessible)) {
        InterlockedIncrement(&a->refs);
        *out = self;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IOleWindow) && !a->no_olewin) {
        InterlockedIncrement(&a->refs);
        *out = (void *)&a->owVtbl;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fa_addref(IAccessible *self) { return (ULONG)InterlockedIncrement(&((FakeAcc *)self)->refs); }
static ULONG WINAPI fa_release(IAccessible *self) { return (ULONG)InterlockedDecrement(&((FakeAcc *)self)->refs); }
static HRESULT WINAPI fa_gti_cnt(IAccessible *s, UINT *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fa_gti(IAccessible *s, UINT i, LCID l, ITypeInfo **p) { (void)s; (void)i; (void)l; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fa_gids(IAccessible *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI fa_inv(IAccessible *s, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)s; (void)d; (void)r; (void)l; (void)w; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI fa_get_parent(IAccessible *s, IDispatch **p) { (void)s; if (p) *p = NULL; return S_FALSE; }
static HRESULT WINAPI fa_get_child_cnt(IAccessible *s, LONG *p)
{
    FakeAcc *a = (FakeAcc *)s;
    if (p) *p = a->child_count > 0 ? a->child_count : 1;
    return S_OK;
}
static HRESULT WINAPI fa_get_child(IAccessible *self, VARIANT vc, IDispatch **ppd)
{
    (void)vc;
    FakeAcc *a = (FakeAcc *)self;
    maybe_protect(a);
    if (a->child && ppd) {
        InterlockedIncrement(&a->child->refs);
        *ppd = (IDispatch *)a->child;
        return a->child_hr;
    }
    if (ppd) *ppd = NULL;
    return S_FALSE;
}
static HRESULT WINAPI fa_str_stub(IAccessible *s, VARIANT v, BSTR *p) { (void)s; (void)v; if (p) *p = NULL; return S_FALSE; }
static HRESULT WINAPI fa_var_stub(IAccessible *s, VARIANT v, VARIANT *p) { (void)s; (void)v; if (p) VariantInit(p); return S_FALSE; }
static HRESULT WINAPI fa_help_topic(IAccessible *s, BSTR *f, VARIANT v, LONG *id) { (void)s; (void)f; (void)v; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI fa_get_var(IAccessible *s, VARIANT *p) { (void)s; if (p) VariantInit(p); return S_FALSE; }
static HRESULT WINAPI fa_select(IAccessible *s, LONG f, VARIANT v) { (void)s; (void)f; (void)v; return S_OK; }
static HRESULT WINAPI fa_loc(IAccessible *s, LONG *x, LONG *y, LONG *w, LONG *h, VARIANT v) { (void)s; (void)x; (void)y; (void)w; (void)h; (void)v; return S_FALSE; }
static HRESULT WINAPI fa_nav(IAccessible *s, LONG d, VARIANT st, VARIANT *en)
{
    (void)st;
    FakeAcc *a = (FakeAcc *)s;
    if (d == 10 /* NAVDIR_INTERNAL_HWND */) {
        maybe_protect(a);
        if (en && a->win) {
            en->vt = VT_I4;
            en->lVal = (LONG)(intptr_t)a->win;
            return S_OK;
        }
    }
    if (en) VariantInit(en);
    return S_FALSE;
}
static HRESULT WINAPI fa_hit(IAccessible *s, LONG x, LONG y, VARIANT *p) { (void)s; (void)x; (void)y; if (p) { p->vt = VT_I4; p->lVal = CHILDID_SELF; } return S_OK; }
static HRESULT WINAPI fa_do_def(IAccessible *s, VARIANT v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI fa_put_str(IAccessible *s, VARIANT v, BSTR b) { (void)s; (void)v; (void)b; return E_NOTIMPL; }

static const IAccessibleVtbl g_fa_vtbl = {
    .QueryInterface = fa_qi,
    .AddRef = fa_addref,
    .Release = fa_release,
    .GetTypeInfoCount = fa_gti_cnt,
    .GetTypeInfo = fa_gti,
    .GetIDsOfNames = fa_gids,
    .Invoke = fa_inv,
    .get_accParent = fa_get_parent,
    .get_accChildCount = fa_get_child_cnt,
    .get_accChild = fa_get_child,
    .get_accName = fa_str_stub,
    .get_accValue = fa_str_stub,
    .get_accDescription = fa_str_stub,
    .get_accRole = fa_var_stub,
    .get_accState = fa_var_stub,
    .get_accHelp = fa_str_stub,
    .get_accHelpTopic = fa_help_topic,
    .get_accKeyboardShortcut = fa_str_stub,
    .get_accFocus = fa_get_var,
    .get_accSelection = fa_get_var,
    .get_accDefaultAction = fa_str_stub,
    .accSelect = fa_select,
    .accLocation = fa_loc,
    .accNavigate = fa_nav,
    .accHitTest = fa_hit,
    .accDoDefaultAction = fa_do_def,
    .put_accName = fa_put_str,
    .put_accValue = fa_put_str
};

static HRESULT WINAPI fa_ow_qi(IOleWindow *self, REFIID riid, void **out) { return fa_qi((IAccessible *)acc_from_ow(self), riid, out); }
static ULONG WINAPI fa_ow_addref(IOleWindow *self) { return fa_addref((IAccessible *)acc_from_ow(self)); }
static ULONG WINAPI fa_ow_release(IOleWindow *self) { return fa_release((IAccessible *)acc_from_ow(self)); }
static HRESULT WINAPI fa_ow_get_win(IOleWindow *self, HWND *phwnd)
{
    FakeAcc *a = acc_from_ow(self);
    maybe_protect(a);
    if (phwnd) *phwnd = a->win;
    return S_OK;
}
static HRESULT WINAPI fa_ow_ctx_help(IOleWindow *s, BOOL f) { (void)s; (void)f; return E_NOTIMPL; }
static const IOleWindowVtbl g_fa_ow_vtbl = { fa_ow_qi, fa_ow_addref, fa_ow_release, fa_ow_get_win, fa_ow_ctx_help };

typedef LRESULT (WINAPI *lfo_t)(REFIID, WPARAM, IUnknown *);
static lfo_t g_pLfo = NULL;
static volatile int g_wm_getobj_mode = 0; /* 1 = E_ABORT, 2 = return g_wm_acc, 3 = protect page & return g_wm_acc */
static FakeAcc *g_wm_acc = NULL;
static void *g_wm_prot_page = NULL;
static SIZE_T g_wm_prot_size = 0;
static volatile int g_wm_getobj_hits = 0;

static LRESULT CALLBACK acc_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && (LONG)lp == OBJID_CLIENT) {
        g_wm_getobj_hits++;
        if (g_wm_getobj_mode == 1) return (LRESULT)E_ABORT;
        if (g_wm_getobj_mode == 3 && g_wm_prot_page) {
            DWORD oldp = 0;
            VirtualProtect(g_wm_prot_page, g_wm_prot_size, PAGE_READONLY, &oldp);
        }
        if ((g_wm_getobj_mode == 2 || g_wm_getobj_mode == 3) && g_pLfo && g_wm_acc) {
            return g_pLfo(&IID_IAccessible, wp, (IUnknown *)g_wm_acc);
        }
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void test_sib_h15p4_12_and_p6_12_oleacc(void)
{
    HMODULE oa = LoadLibraryA("oleacc.dll");
    CHECK(oa != NULL, "LoadLibrary oleacc");
    if (!oa) return;

    typedef HRESULT (WINAPI *aofw_t)(HWND, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *aofe_t)(HWND, DWORD, DWORD, IAccessible **, VARIANT *);
    typedef HRESULT (WINAPI *wfao_t)(IAccessible *, HWND *);
    typedef HRESULT (WINAPI *ac_t)(IAccessible *, LONG, LONG, VARIANT *, LONG *);

    aofw_t pAofw = (aofw_t)(void *)GetProcAddress(oa, "AccessibleObjectFromWindow");
    aofe_t pAofe = (aofe_t)(void *)GetProcAddress(oa, "AccessibleObjectFromEvent");
    wfao_t pWfao = (wfao_t)(void *)GetProcAddress(oa, "WindowFromAccessibleObject");
    ac_t pAc = (ac_t)(void *)GetProcAddress(oa, "AccessibleChildren");
    g_pLfo = (lfo_t)(void *)GetProcAddress(oa, "LresultFromObject");
    CHECK(pAofw && pAofe && pWfao && pAc && g_pLfo, "oleacc procs");
    if (!pAofw || !pAofe || !pWfao || !pAc || !g_pLfo) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = acc_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_ClnB_AccWnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"acc", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindow acc");
    if (!hw) return;

    /* SIB-H15P4-12: WM_GETOBJECT must be delivered on non-LAA i386 (GuestScratch for &lres) */
    g_wm_getobj_hits = 0;
    g_wm_getobj_mode = 1;
    void *pv = (void *)1;
    HRESULT hr = pAofw(hw, (DWORD)OBJID_CLIENT, &IID_IAccessible, &pv);
    CHECK(g_wm_getobj_hits == 1, "AccessibleObjectFromWindow delivered WM_GETOBJECT");
    CHECK(hr == E_ABORT && pv == NULL, "AccessibleObjectFromWindow propagated negative WM_GETOBJECT HRESULT");

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    SIZE_T ps = si.dwPageSize;
    BYTE *out_page = (BYTE *)VirtualAlloc(NULL, ps, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(out_page != NULL, "VirtualAlloc out_page");
    if (!out_page) { DestroyWindow(hw); return; }

    FakeAcc child = { &g_fa_vtbl, &g_fa_ow_vtbl, 1, NULL, S_OK, NULL, 0, hw, 0, 0 };
    FakeAcc root = { &g_fa_vtbl, &g_fa_ow_vtbl, 1, &child, S_OK, out_page, ps, hw, 1, 0 };
    g_wm_acc = &root;
    DWORD oldp = 0;

    /* SIB-H15P6-12 (1): AccessibleObjectFromEvent CHILDID_SELF where WM_GETOBJECT protects out_page */
    g_wm_getobj_mode = 3;
    g_wm_prot_page = out_page;
    g_wm_prot_size = ps;
    IAccessible **ppacc = (IAccessible **)out_page;
    VARIANT *pvar = (VARIANT *)(out_page + 64);
    hr = pAofe(hw, (DWORD)OBJID_CLIENT, CHILDID_SELF, ppacc, pvar);
    CHECK(hr == E_POINTER, "AccessibleObjectFromEvent CHILDID_SELF post-WM_GETOBJECT RO -> E_POINTER");
    CHECK(root.refs == 1, "AccessibleObjectFromEvent CHILDID_SELF zero ref leak");
    VirtualProtect(out_page, ps, PAGE_READWRITE, &oldp);

    /* SIB-H15P6-12 (2): AccessibleObjectFromEvent child_id=1 (S_OK -> AccDAWrapper) where get_accChild protects out_page */
    g_wm_getobj_mode = 2;
    root.child_hr = S_OK;
    root.protect_page = out_page;
    hr = pAofe(hw, (DWORD)OBJID_CLIENT, 1, ppacc, pvar);
    CHECK(hr == E_POINTER, "AccessibleObjectFromEvent child S_OK post-AppCall RO -> E_POINTER");
    CHECK(child.refs == 1, "AccessibleObjectFromEvent child S_OK zero ref leak");
    CHECK(root.refs == 1, "AccessibleObjectFromEvent root S_OK zero ref leak");
    VirtualProtect(out_page, ps, PAGE_READWRITE, &oldp);

    /* SIB-H15P6-12 (3): AccessibleObjectFromEvent child_id=1 (S_FALSE -> direct child) where get_accChild protects out_page */
    root.child_hr = S_FALSE;
    hr = pAofe(hw, (DWORD)OBJID_CLIENT, 1, ppacc, pvar);
    CHECK(hr == E_POINTER, "AccessibleObjectFromEvent child S_FALSE post-AppCall RO -> E_POINTER");
    CHECK(child.refs == 1, "AccessibleObjectFromEvent child S_FALSE zero ref leak");
    VirtualProtect(out_page, ps, PAGE_READWRITE, &oldp);

    /* SIB-H15P6-12 (4): WindowFromAccessibleObject where IOleWindow::GetWindow protects phwnd */
    HWND *phwnd = (HWND *)out_page;
    hr = pWfao((IAccessible *)&root, phwnd);
    CHECK(hr == E_POINTER, "WindowFromAccessibleObject post-AppCall RO -> E_POINTER");
    CHECK(root.refs == 1, "WindowFromAccessibleObject zero ref leak");
    VirtualProtect(out_page, ps, PAGE_READWRITE, &oldp);

    /* SIB-H15P6-12 (4b): WindowFromAccessibleObject accNavigate(NAVDIR_INTERNAL_HWND) protects phwnd RO */
    root.no_olewin = 1;
    hr = pWfao((IAccessible *)&root, phwnd);
    CHECK(hr == E_POINTER, "WindowFromAccessibleObject accNavigate post-AppCall RO -> E_POINTER");
    CHECK(root.refs == 1, "WindowFromAccessibleObject accNavigate zero ref leak");
    root.no_olewin = 0;
    VirtualProtect(out_page, ps, PAGE_READWRITE, &oldp);

    /* SIB-H15P6-12 (5): AccessibleChildren cChildren=2 with pcObtained on separate page protected RO -> zero leak of both refs */
    BYTE *cnt_page = (BYTE *)VirtualAlloc(NULL, ps, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(cnt_page != NULL, "VirtualAlloc cnt_page");
    if (cnt_page) {
        root.child_count = 2;
        root.child_hr = S_OK;
        root.protect_page = cnt_page;
        VARIANT *vars = (VARIANT *)out_page;
        LONG *obtained = (LONG *)cnt_page;
        hr = pAc((IAccessible *)&root, 0, 2, vars, obtained);
        CHECK(hr == E_POINTER, "AccessibleChildren multi-child separate RO pcObtained -> E_POINTER");
        CHECK(child.refs == 1, "AccessibleChildren multi-child zero ref leak");
        VirtualFree(cnt_page, 0, MEM_RELEASE);
    }
    root.child_count = 1;
    root.protect_page = out_page;
    VirtualProtect(out_page, ps, PAGE_READWRITE, &oldp);

    /* Valid baseline AccessibleObjectFromEvent still works */
    root.protect_page = NULL;
    root.child_hr = S_FALSE;
    IAccessible *got = NULL;
    VARIANT gotv;
    VariantInit(&gotv);
    hr = pAofe(hw, (DWORD)OBJID_CLIENT, 1, &got, &gotv);
    CHECK(hr == S_OK && got == (IAccessible *)&child && gotv.vt == VT_I4 && gotv.lVal == CHILDID_SELF, "AccessibleObjectFromEvent valid baseline");
    if (got) IAccessible_Release(got);
    CHECK(child.refs == 1 && root.refs == 1, "AccessibleObjectFromEvent baseline refs balanced");

    g_wm_getobj_mode = 0;
    g_wm_acc = NULL;
    VirtualFree(out_page, 0, MEM_RELEASE);
    DestroyWindow(hw);
}

/* ================================================================== SIB-H15P4-18: TaskDialogIndirect SEH stack UAF */
#pragma pack(push, 1)
typedef struct {
    int nButtonID;
    LPCWSTR pszButtonText;
} TD_BTN_;

typedef HRESULT (CALLBACK *TD_CB_)(HWND, UINT, WPARAM, LPARAM, LONG_PTR);

typedef struct {
    UINT cbSize;
    HWND hwndParent;
    HINSTANCE hInstance;
    DWORD dwFlags;
    DWORD dwCommonButtons;
    LPCWSTR pszWindowTitle;
    const void *hMainIcon;
    LPCWSTR pszMainInstruction;
    LPCWSTR pszContent;
    UINT cButtons;
    const TD_BTN_ *pButtons;
    int nDefaultButton;
    UINT cRadioButtons;
    const TD_BTN_ *pRadioButtons;
    int nDefaultRadioButton;
    LPCWSTR pszVerificationText;
    LPCWSTR pszExpandedInformation;
    LPCWSTR pszExpandedControlText;
    LPCWSTR pszCollapsedControlText;
    const void *hFooterIcon;
    LPCWSTR pszFooter;
    TD_CB_ pfCallback;
    LONG_PTR lpCallbackData;
    UINT cxWidth;
} TD_CFG_;
#pragma pack(pop)

static volatile HWND g_td_hwnd = NULL;
static volatile int g_td_destroyed_hits = 0;
static volatile int g_td_mode = 0; /* 1 = raise SEH on TDN_CREATED, 2 = click OK on TDN_CREATED, 3 = protect out & click OK */
static void *g_td_prot_page = NULL;
static SIZE_T g_td_prot_size = 0;

static HRESULT CALLBACK td_test_cb(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, LONG_PTR data)
{
    (void)wp; (void)lp; (void)data;
    if (msg == 0 /* TDN_CREATED */) {
        g_td_hwnd = hwnd;
        if (g_td_mode == 1) {
            RaiseException(0xE0001440u, 0, 0, NULL);
        } else if (g_td_mode == 2) {
            SendMessageW(hwnd, WM_USER + 102 /* TDM_CLICK_BUTTON */, IDOK, 0);
        } else if (g_td_mode == 3) {
            if (g_td_prot_page) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(g_td_prot_page, g_td_prot_size, PAGE_READONLY, &oldp), "TD protect ro_btn");
            }
            SendMessageW(hwnd, WM_USER + 102 /* TDM_CLICK_BUTTON */, IDOK, 0);
        }
    } else if (msg == 5 /* TDN_DESTROYED */) {
        g_td_destroyed_hits++;
    }
    return S_OK;
}

static void test_sib_h15p4_18_taskdialog(void)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.ClnB.TD\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char td[MAX_PATH], mp[MAX_PATH];
    GetTempPathA(sizeof td, td);
    snprintf(mp, sizeof mp, "%sclnb_td_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof xml - 1), &wr, NULL); CloseHandle(hf); }
    ACTCTXA act = { sizeof act };
    act.lpSource = mp;
    HANDLE hctx = CreateActCtxA(&act);
    ULONG_PTR cookie = 0;
    CHECK(hctx != INVALID_HANDLE_VALUE && ActivateActCtx(hctx, &cookie), "ActivateActCtx comctl32 v6");

    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary comctl32 v6");
    if (!cc) {
        if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
        DeleteFileA(mp);
        return;
    }
    typedef HRESULT (WINAPI *tdi_t)(const TD_CFG_ *, int *, int *, BOOL *);
    tdi_t pTdi = (tdi_t)(void *)GetProcAddress(cc, "TaskDialogIndirect");
    CHECK(pTdi != NULL, "GetProcAddress TaskDialogIndirect");
    if (!pTdi) {
        FreeLibrary(cc);
        if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
        DeleteFileA(mp);
        return;
    }

    PVOID veh = AddVectoredExceptionHandler(1, cln_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    TD_CFG_ cfg = { 0 };
    cfg.cbSize = sizeof(cfg);
    cfg.dwCommonButtons = 1 /* TDCBF_OK_BUTTON */;
    cfg.pszWindowTitle = L"SEH Test";
    cfg.pszMainInstruction = L"Main";
    cfg.pszContent = L"Content";
    cfg.pfCallback = td_test_cb;

    /* 1. SEH unwind out of TDN_CREATED leaves live dialog HWND; clobber stack, then message & destroy it */
    g_td_hwnd = NULL;
    g_td_destroyed_hits = 0;
    g_td_mode = 1;
    g_seh_got = 0;
    g_seh_want = 0xE0001440u;
    if (setjmp(g_seh_jb) == 0) {
        int btn = 0;
        pTdi(&cfg, &btn, NULL, NULL);
    }
    g_seh_want = 0;
    CHECK(g_seh_got == 0xE0001440u, "TaskDialogIndirect SEH caught");
    CHECK(g_td_hwnd != NULL && IsWindow(g_td_hwnd), "TaskDialog HWND still live after SEH unwind");

    clobber_stack();

    if (g_td_hwnd && IsWindow(g_td_hwnd)) {
        /* These read td_state from TD_PROP -> stack UAF before fix! */
        SendMessageW(g_td_hwnd, WM_USER + 106 /* TDM_SET_PROGRESS_BAR_POS */, 42, 0);
        SendMessageW(g_td_hwnd, WM_USER + 114 /* TDM_UPDATE_ELEMENT_TEXT */, 0 /* TDE_CONTENT */, (LPARAM)L"After SEH");
        CHECK(DestroyWindow(g_td_hwnd), "DestroyWindow live TaskDialog after SEH unwind");
        CHECK(g_td_destroyed_hits == 1, "TDN_DESTROYED fired cleanly on post-SEH DestroyWindow");
    }

    /* 2. Normal TaskDialogIndirect baseline */
    g_td_hwnd = NULL;
    g_td_destroyed_hits = 0;
    g_td_mode = 2;
    int btn = 0, radio = 0;
    BOOL ver = FALSE;
    HRESULT hr = pTdi(&cfg, &btn, &radio, &ver);
    CHECK(hr == S_OK && btn == IDOK && g_td_destroyed_hits == 1, "TaskDialogIndirect normal OK");

    /* 3. Post-callback RO writeback on *button */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    int *ro_btn = (int *)VirtualAlloc(NULL, si.dwPageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (ro_btn) {
        g_td_mode = 3;
        g_td_prot_page = ro_btn;
        g_td_prot_size = si.dwPageSize;
        hr = pTdi(&cfg, ro_btn, NULL, NULL);
        CHECK(hr == E_POINTER, "TaskDialogIndirect post-callback RO button returns E_POINTER");
        VirtualFree(ro_btn, 0, MEM_RELEASE);
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    FreeLibrary(cc);
    if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
    DeleteFileA(mp);
}

/* ================================================================== SIB-H15P5-13: WIC JPEG / GDI+ / DSound FX */
static void test_sib_h15p5_13_wic_jpeg(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory");
    if (hr != S_OK || !fac) return;

    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    if (hr != S_OK || !stm) { IWICImagingFactory_Release(fac); return; }

    IWICBitmapEncoder *enc = NULL;
    hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatJpeg, NULL, &enc);
    CHECK(hr == S_OK && enc != NULL, "CreateEncoder JPEG");
    if (hr == S_OK && enc) {
        hr = IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache);
        CHECK(hr == S_OK, "Encoder::Initialize");
        IWICBitmapFrameEncode *fe = NULL;
        IPropertyBag2 *bag = NULL;
        hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe, &bag);
        CHECK(hr == S_OK && fe != NULL, "CreateNewFrame");
        if (hr == S_OK && fe) {
            CHECK(IWICBitmapFrameEncode_Initialize(fe, bag) == S_OK, "Frame::Initialize");
            if (bag) {
                /* Mutate ImageQuality to huge finite value after Initialize -> jpeg_write clamp safety */
                PROPBAG2 pb = { 0 };
                VARIANT val;
                pb.pstrName = (LPOLESTR)L"ImageQuality";
                VariantInit(&val);
                val.vt = VT_R4;
                val.fltVal = 1e20f;
                IPropertyBag2_Write(bag, 1, &pb, &val);
            }
            CHECK(IWICBitmapFrameEncode_SetSize(fe, 4, 4) == S_OK, "Frame::SetSize");
            WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
            CHECK(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf) == S_OK, "Frame::SetPixelFormat");
            double nan_v = strtod("NAN", NULL);
            CHECK(IWICBitmapFrameEncode_SetResolution(fe, nan_v, nan_v) == E_INVALIDARG, "SetResolution NaN rejected");
            CHECK(IWICBitmapFrameEncode_SetResolution(fe, 1e20, 1e20) == S_OK, "SetResolution huge finite accepted");
            BYTE px[4 * 4 * 3];
            memset(px, 0x80, sizeof(px));
            CHECK(IWICBitmapFrameEncode_WritePixels(fe, 4, 12, sizeof(px), px) == S_OK, "Frame::WritePixels");
            CHECK(IWICBitmapFrameEncode_Commit(fe) == S_OK, "Frame::Commit");
            CHECK(IWICBitmapEncoder_Commit(enc) == S_OK, "Encoder::Commit");

            /* Inspect JFIF APP0 header density fields: huge finite 1e20 must clamp cleanly to 65535x65535 */
            HGLOBAL hg = NULL;
            if (GetHGlobalFromStream(stm, &hg) == S_OK && hg) {
                SIZE_T sz = GlobalSize(hg);
                const BYTE *b = (const BYTE *)GlobalLock(hg);
                if (b && sz > 20 && b[2] == 0xFF && b[3] == 0xE0 && memcmp(b + 6, "JFIF\0", 5) == 0) {
                    UINT xdpi = ((UINT)b[14] << 8) | b[15];
                    UINT ydpi = ((UINT)b[16] << 8) | b[17];
                    CHECK(xdpi == 65535 && ydpi == 65535, "JPEG JFIF huge resolution clamped to 65535x65535");
                } else {
                    CHECK(0, "JPEG JFIF APP0 header present");
                }
                if (b) GlobalUnlock(hg);
            }
            if (bag) IPropertyBag2_Release(bag);
            IWICBitmapFrameEncode_Release(fe);
        }
        IWICBitmapEncoder_Release(enc);
    }
    /* Verify FrameEncode::Initialize rejects NaN ImageQuality */
    {
        IStream *stm2 = NULL;
        IWICBitmapEncoder *enc2 = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &stm2) == S_OK && stm2) {
            if (IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatJpeg, NULL, &enc2) == S_OK && enc2) {
                if (IWICBitmapEncoder_Initialize(enc2, stm2, WICBitmapEncoderNoCache) == S_OK) {
                    IWICBitmapFrameEncode *fe2 = NULL;
                    IPropertyBag2 *bag2 = NULL;
                    if (IWICBitmapEncoder_CreateNewFrame(enc2, &fe2, &bag2) == S_OK && fe2 && bag2) {
                        PROPBAG2 pb = { 0 };
                        VARIANT val;
                        pb.pstrName = (LPOLESTR)L"ImageQuality";
                        VariantInit(&val);
                        val.vt = VT_R4;
                        val.fltVal = strtof("NAN", NULL);
                        IPropertyBag2_Write(bag2, 1, &pb, &val);
                        CHECK(IWICBitmapFrameEncode_Initialize(fe2, bag2) == E_INVALIDARG, "Frame::Initialize rejects NaN ImageQuality");
                    }
                    if (bag2) IPropertyBag2_Release(bag2);
                    if (fe2) IWICBitmapFrameEncode_Release(fe2);
                }
                IWICBitmapEncoder_Release(enc2);
            }
            IStream_Release(stm2);
        }
    }
    IStream_Release(stm);
    IWICImagingFactory_Release(fac);
}

static void test_sib_h15p5_13_gdiplus(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary gdiplus");
    if (!gp) return;

    typedef struct { UINT32 ver; void *cb; BOOL no_thread; BOOL no_codecs; } GpIn;
    typedef struct { float X, Y; } GpPtF;
    typedef struct { float X, Y, W, H; } GpRectF;
    typedef int (WINAPI *start_t)(ULONG_PTR *, const GpIn *, void *);
    typedef void (WINAPI *shut_t)(ULONG_PTR);
    typedef int (WINAPI *cbmp_t)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *cgfx_t)(void *, void **);
    typedef int (WINAPI *clb_t)(const GpRectF *, DWORD, DWORD, float, BOOL, int, void **);
    typedef int (WINAPI *slb_t)(void *, const float *, const float *, INT);
    typedef int (WINAPI *slg_t)(void *, BOOL);
    typedef int (WINAPI *frect_t)(void *, void *, float, float, float, float);
    typedef int (WINAPI *cpen_t)(DWORD, float, int, void **);
    typedef int (WINAPI *spj_t)(void *, int);
    typedef int (WINAPI *spds_t)(void *, int);
    typedef int (WINAPI *spdc_t)(void *, int);
    typedef int (WINAPI *dlines_t)(void *, void *, const GpPtF *, INT);
    typedef int (WINAPI *dell_t)(void *, void *, float, float, float, float);
    typedef int (WINAPI *del_t)(void *);

    start_t pStart = (start_t)(void *)GetProcAddress(gp, "GdiplusStartup");
    shut_t pShut = (shut_t)(void *)GetProcAddress(gp, "GdiplusShutdown");
    cbmp_t pCbmp = (cbmp_t)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    cgfx_t pCgfx = (cgfx_t)(void *)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    clb_t pClb = (clb_t)(void *)GetProcAddress(gp, "GdipCreateLineBrushFromRectWithAngle");
    slb_t pSlb = (slb_t)(void *)GetProcAddress(gp, "GdipSetLineBlend");
    slg_t pSlg = (slg_t)(void *)GetProcAddress(gp, "GdipSetLineGammaCorrection");
    frect_t pFrect = (frect_t)(void *)GetProcAddress(gp, "GdipFillRectangle");
    cpen_t pCpen = (cpen_t)(void *)GetProcAddress(gp, "GdipCreatePen1");
    spj_t pSpj = (spj_t)(void *)GetProcAddress(gp, "GdipSetPenLineJoin");
    spds_t pSpds = (spds_t)(void *)GetProcAddress(gp, "GdipSetPenDashStyle");
    spdc_t pSpdc = (spdc_t)(void *)GetProcAddress(gp, "GdipSetPenDashCap197819");
    dlines_t pDlines = (dlines_t)(void *)GetProcAddress(gp, "GdipDrawLines");
    dell_t pDell = (dell_t)(void *)GetProcAddress(gp, "GdipDrawEllipse");
    del_t pDelGfx = (del_t)(void *)GetProcAddress(gp, "GdipDeleteGraphics");
    del_t pDelImg = (del_t)(void *)GetProcAddress(gp, "GdipDisposeImage");
    del_t pDelBr = (del_t)(void *)GetProcAddress(gp, "GdipDeleteBrush");
    del_t pDelPen = (del_t)(void *)GetProcAddress(gp, "GdipDeletePen");

    ULONG_PTR tok = 0;
    GpIn in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart && pStart(&tok, &in, NULL) == 0, "GdiplusStartup");
    if (!tok) return;

    void *bmp = NULL, *gfx = NULL;
    CHECK(pCbmp(16, 16, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp, "CreateBitmap");
    CHECK(pCgfx(bmp, &gfx) == 0 && gfx, "GetImageGraphicsContext");
    if (gfx) {
        /* 1. Gradient LUT with NaN & huge blend factor + gamma correction */
        GpRectF rf = { 0.f, 0.f, 16.f, 16.f };
        void *br = NULL;
        if (pClb && pClb(&rf, 0xFFFF0000u, 0xFF00FF00u, 0.f, TRUE, 0, &br) == 0 && br) {
            float nan_f = strtof("NAN", NULL);
            float factors[3] = { nan_f, 1e20f, 1.f };
            float pos[3] = { 0.f, 0.5f, 1.f };
            if (pSlb) pSlb(br, factors, pos, 3);
            if (pSlg) pSlg(br, TRUE);
            CHECK(pFrect(gfx, br, 0.f, 0.f, 16.f, 16.f) == 0, "GdipFillRectangle NaN/huge gradient blend");
            pDelBr(br);
        }
        /* 2. Huge pen width + LineJoinRound + DashCapRound + huge ellipse radius */
        void *pen = NULL;
        if (pCpen && pCpen(0xFFFFFFFFu, 1e12f, 2 /* UnitPixel */, &pen) == 0 && pen) {
            if (pSpj) pSpj(pen, 2 /* LineJoinRound */);
            if (pSpds) pSpds(pen, 2 /* DashStyleDot */);
            if (pSpdc) pSpdc(pen, 2 /* DashCapRound */);
            GpPtF pts[3] = { { 0.f, 0.f }, { 8.f, 8.f }, { 15.f, 0.f } };
            int st1 = pDlines(gfx, pen, pts, 3);
            int st2 = pDell(gfx, pen, -1e12f, -1e12f, 2e12f, 2e12f);
            CHECK(st1 == 0 && st2 == 0, "GdipDrawLines/DrawEllipse huge pen/radius no UB");
            pDelPen(pen);
        }
        pDelGfx(gfx);
    }
    if (bmp) pDelImg(bmp);
    pShut(tok);
}

/* Minimal DMO COM vtables for dsound_fx.cpp test */
static const GUID CLSID_DSFX_GARGLE_ = { 0xDAFD8210, 0x5711, 0x4B91, { 0x9F, 0xE3, 0xF7, 0x5B, 0x7A, 0xE2, 0x79, 0xBF } };
static const GUID IID_IMO_ = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID IID_IMO_IP_ = { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID MEDIATYPE_AUD_ = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MEDIASUBTYPE_PCM_ = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID FORMAT_WFX_ = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_;

typedef struct IMO_Vtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *pad[5];
    HRESULT (WINAPI *SetInputType)(void *, DWORD, const DMO_MT_ *, DWORD);
    HRESULT (WINAPI *SetOutputType)(void *, DWORD, const DMO_MT_ *, DWORD);
} IMO_Vtbl_;
typedef struct { const IMO_Vtbl_ *lpVtbl; } IMO_;

typedef struct IMO_IP_Vtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Process)(void *, ULONG, BYTE *, LONGLONG, DWORD);
} IMO_IP_Vtbl_;
typedef struct { const IMO_IP_Vtbl_ *lpVtbl; } IMO_IP_;

static void test_sib_h15p5_13_dsound_fx(void)
{
    IMO_ *mo = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DSFX_GARGLE_, NULL, CLSCTX_INPROC_SERVER, &IID_IMO_, (void **)&mo);
    CHECK(hr == S_OK && mo != NULL, "CoCreateInstance DSFX_Gargle");
    if (hr != S_OK || !mo) return;

    IMO_IP_ *ip = NULL;
    hr = mo->lpVtbl->QI(mo, &IID_IMO_IP_, (void **)&ip);
    CHECK(hr == S_OK && ip != NULL, "QI IMediaObjectInPlace");
    if (hr == S_OK && ip) {
        /* Test both 8-bit and 16-bit PCM in-place processing */
        WORD bpps[2] = { 8, 16 };
        for (int bi = 0; bi < 2; bi++) {
            WAVEFORMATEX wf = { 0 };
            wf.wFormatTag = WAVE_FORMAT_PCM;
            wf.nChannels = 1;
            wf.nSamplesPerSec = 44100;
            wf.wBitsPerSample = bpps[bi];
            wf.nBlockAlign = (WORD)(wf.nChannels * (wf.wBitsPerSample / 8));
            wf.nAvgBytesPerSec = wf.nSamplesPerSec * wf.nBlockAlign;
            DMO_MT_ mt = { 0 };
            mt.majortype = MEDIATYPE_AUD_;
            mt.subtype = MEDIASUBTYPE_PCM_;
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = wf.nBlockAlign;
            mt.formattype = FORMAT_WFX_;
            mt.cbFormat = sizeof(wf);
            mt.pbFormat = (BYTE *)&wf;
            CHECK(mo->lpVtbl->SetInputType(mo, 0, &mt, 0) == S_OK, "DMO SetInputType");
            CHECK(mo->lpVtbl->SetOutputType(mo, 0, &mt, 0) == S_OK, "DMO SetOutputType");
            BYTE buf[128];
            memset(buf, bi == 0 ? 255 : 0x7F, sizeof(buf));
            CHECK(ip->lpVtbl->Process(ip, sizeof(buf), buf, 0, 0) == S_OK, "DMO Process PCM");
        }
        ip->lpVtbl->Release(ip);
    }
    mo->lpVtbl->Release(mo);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_h15k23_usp10();
    test_sib_h15p4_10_bsm();
    test_sib_h15p4_12_and_p6_12_oleacc();
    test_sib_h15p4_18_taskdialog();
    test_sib_h15p5_13_wic_jpeg();
    test_sib_h15p5_13_gdiplus();
    test_sib_h15p5_13_dsound_fx();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H15_CLN_B_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H15_CLN_B_1440 OK\n");
    return 0;
}
