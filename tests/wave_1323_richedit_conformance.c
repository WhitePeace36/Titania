#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <richedit.h>
#include <richole.h>
#include <tom.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef RICHEDIT_CLASS20A
#define RICHEDIT_CLASS20A "RichEdit20A"
#endif
#ifndef FR_DOWN
#define FR_DOWN 0x00000001
#endif
#ifndef FR_MATCHCASE
#define FR_MATCHCASE 0x00000004
#endif
#ifndef tomUsePoints
#define tomUsePoints 10
#endif
#ifndef tomUseTwips
#define tomUseTwips 11
#endif

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const GUID kIID_ITextDocument = { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d } };

static ULONG get_refcount(IUnknown *unk)
{
    IUnknown_AddRef(unk);
    return IUnknown_Release(unk);
}

/* ---------- minimal mock IOleObject + IViewObject for InsertObject/Draw ---------- */
typedef struct {
    IOleObject IOleObject_iface;
    IViewObject IViewObject_iface;
    LONG ref;
    SIZEL extent;
    int draw_count;
    int extent_calls;
    LONG last_w, last_h;
} MockOleObj;

static MockOleObj *mock_from_ole(IOleObject *iface)
{
    return (MockOleObj *)((char *)iface - offsetof(MockOleObj, IOleObject_iface));
}
static MockOleObj *mock_from_view(IViewObject *iface)
{
    return (MockOleObj *)((char *)iface - offsetof(MockOleObj, IViewObject_iface));
}

static HRESULT STDMETHODCALLTYPE mock_ole_qi(IOleObject *iface, REFIID riid, void **out)
{
    MockOleObj *m = mock_from_ole(iface);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IOleObject)) {
        *out = &m->IOleObject_iface;
        InterlockedIncrement(&m->ref);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IViewObject)) {
        *out = &m->IViewObject_iface;
        InterlockedIncrement(&m->ref);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mock_ole_addref(IOleObject *iface)
{
    return (ULONG)InterlockedIncrement(&mock_from_ole(iface)->ref);
}
static ULONG STDMETHODCALLTYPE mock_ole_release(IOleObject *iface)
{
    MockOleObj *m = mock_from_ole(iface);
    ULONG r = (ULONG)InterlockedDecrement(&m->ref);
    if (!r) free(m);
    return r;
}
static HRESULT STDMETHODCALLTYPE mock_ole_setclientsite(IOleObject *i, IOleClientSite *cs) { (void)i; (void)cs; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_getclientsite(IOleObject *i, IOleClientSite **cs) { (void)i; if (cs) *cs = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ole_sethostnames(IOleObject *i, LPCOLESTR a, LPCOLESTR b) { (void)i; (void)a; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_close(IOleObject *i, DWORD o) { (void)i; (void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_setmoniker(IOleObject *i, DWORD w, IMoniker *m) { (void)i; (void)w; (void)m; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ole_getmoniker(IOleObject *i, DWORD a, DWORD w, IMoniker **m) { (void)i; (void)a; (void)w; if (m) *m = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ole_initfromdata(IOleObject *i, IDataObject *d, BOOL c, DWORD r) { (void)i; (void)d; (void)c; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ole_getclipdata(IOleObject *i, DWORD r, IDataObject **d) { (void)i; (void)r; if (d) *d = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ole_doverb(IOleObject *i, LONG v, LPMSG m, IOleClientSite *s, LONG l, HWND h, LPCRECT r) { (void)i; (void)v; (void)m; (void)s; (void)l; (void)h; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ole_enumverbs(IOleObject *i, IEnumOLEVERB **e) { (void)i; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ole_update(IOleObject *i) { (void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_isuptodate(IOleObject *i) { (void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_getuserclsid(IOleObject *i, CLSID *c) { (void)i; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_getusertype(IOleObject *i, DWORD f, LPOLESTR *s) { (void)i; (void)f; if (s) *s = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ole_setextent(IOleObject *i, DWORD a, SIZEL *s) { (void)i; (void)a; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_getextent(IOleObject *i, DWORD a, SIZEL *s)
{
    MockOleObj *m = mock_from_ole(i);
    (void)a;
    m->extent_calls++;
    if (s) *s = m->extent;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mock_ole_advise(IOleObject *i, IAdviseSink *s, DWORD *c) { (void)i; (void)s; if (c) *c = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_unadvise(IOleObject *i, DWORD c) { (void)i; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_enumadvise(IOleObject *i, IEnumSTATDATA **e) { (void)i; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ole_getmiscstatus(IOleObject *i, DWORD a, DWORD *s) { (void)i; (void)a; if (s) *s = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ole_setcolorscheme(IOleObject *i, LOGPALETTE *p) { (void)i; (void)p; return E_NOTIMPL; }

static IOleObjectVtbl g_mock_ole_vtbl = {
    mock_ole_qi, mock_ole_addref, mock_ole_release,
    mock_ole_setclientsite, mock_ole_getclientsite, mock_ole_sethostnames, mock_ole_close,
    mock_ole_setmoniker, mock_ole_getmoniker, mock_ole_initfromdata, mock_ole_getclipdata,
    mock_ole_doverb, mock_ole_enumverbs, mock_ole_update, mock_ole_isuptodate,
    mock_ole_getuserclsid, mock_ole_getusertype, mock_ole_setextent, mock_ole_getextent,
    mock_ole_advise, mock_ole_unadvise, mock_ole_enumadvise, mock_ole_getmiscstatus, mock_ole_setcolorscheme
};

static HRESULT STDMETHODCALLTYPE mock_view_qi(IViewObject *i, REFIID r, void **o) { return mock_ole_qi(&mock_from_view(i)->IOleObject_iface, r, o); }
static ULONG STDMETHODCALLTYPE mock_view_addref(IViewObject *i) { return mock_ole_addref(&mock_from_view(i)->IOleObject_iface); }
static ULONG STDMETHODCALLTYPE mock_view_release(IViewObject *i) { return mock_ole_release(&mock_from_view(i)->IOleObject_iface); }
static HRESULT STDMETHODCALLTYPE mock_view_draw(IViewObject *i, DWORD aspect, LONG idx, void *pv, DVTARGETDEVICE *td,
                                                HDC htd, HDC hd, LPCRECTL bounds, LPCRECTL wbounds,
                                                BOOL (CALLBACK *fn)(ULONG_PTR), ULONG_PTR arg)
{
    MockOleObj *m = mock_from_view(i);
    (void)aspect; (void)idx; (void)pv; (void)td; (void)htd; (void)hd; (void)wbounds; (void)fn; (void)arg;
    m->draw_count++;
    if (bounds) {
        m->last_w = bounds->right - bounds->left;
        m->last_h = bounds->bottom - bounds->top;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mock_view_getcolorset(IViewObject *i, DWORD a, LONG x, void *p, DVTARGETDEVICE *t, HDC h, LOGPALETTE **c) { (void)i; (void)a; (void)x; (void)p; (void)t; (void)h; if (c) *c = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_view_freeze(IViewObject *i, DWORD a, LONG x, void *p, DWORD *f) { (void)i; (void)a; (void)x; (void)p; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_view_unfreeze(IViewObject *i, DWORD f) { (void)i; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_view_setadvise(IViewObject *i, DWORD a, DWORD f, IAdviseSink *s) { (void)i; (void)a; (void)f; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_view_getadvise(IViewObject *i, DWORD *a, DWORD *f, IAdviseSink **s) { (void)i; (void)a; (void)f; if (s) *s = NULL; return E_NOTIMPL; }

static IViewObjectVtbl g_mock_view_vtbl = {
    mock_view_qi, mock_view_addref, mock_view_release,
    mock_view_draw, mock_view_getcolorset, mock_view_freeze, mock_view_unfreeze,
    mock_view_setadvise, mock_view_getadvise
};

static MockOleObj *create_mock_ole(LONG cx, LONG cy)
{
    MockOleObj *m = (MockOleObj *)calloc(1, sizeof(*m));
    m->IOleObject_iface.lpVtbl = &g_mock_ole_vtbl;
    m->IViewObject_iface.lpVtbl = &g_mock_view_vtbl;
    m->ref = 1;
    m->extent.cx = cx;
    m->extent.cy = cy;
    return m;
}

/* ---------- Stream callbacks ---------- */
typedef struct { const char *p; size_t left; } StrIn;
static DWORD CALLBACK stream_in_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    StrIn *s = (StrIn *)cookie;
    LONG n = (LONG)(s->left < (size_t)cb ? s->left : (size_t)cb);
    if (n > 0) { memcpy(buf, s->p, (size_t)n); s->p += n; s->left -= (size_t)n; }
    *pcb = n;
    return 0;
}

typedef struct { char buf[1024]; size_t len; } StrOut;
static DWORD CALLBACK stream_out_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    StrOut *o = (StrOut *)cookie;
    size_t room = sizeof(o->buf) - 1 - o->len;
    size_t n = (size_t)cb < room ? (size_t)cb : room;
    if (n) { memcpy(o->buf + o->len, buf, n); o->len += n; }
    *pcb = cb;
    return 0;
}

/* ---------- Custom wordbreak callback ---------- */
static int g_wb_calls = 0;
static int g_wb_last_cb = 0;
static LONG g_wb_ret = 0;
static LONG CALLBACK custom_wb_proc(LPWSTR text, INT ichCurrent, INT cchBytes, INT code)
{
    (void)text; (void)ichCurrent; (void)code;
    g_wb_calls++;
    g_wb_last_cb = cchBytes;
    return g_wb_ret;
}

static void test_riched20_editor(HMODULE hmod)
{
    HWND h = CreateWindowExA(WS_EX_CLIENTEDGE, RICHEDIT_CLASS20A, NULL,
                             WS_POPUP | WS_VISIBLE | ES_MULTILINE | WS_VSCROLL,
                             0, 0, 200, 80, NULL, NULL, hmod, NULL);
    CHECK(h != NULL, "CreateWindow RichEdit20A failed");
    if (!h) return;

    /* 1. WM_SETREDRAW + IsWindowVisible + v2 wraps on MoveWindow when redraw=FALSE */
    CHECK(IsWindowVisible(h), "visible initially");
    SendMessageA(h, WM_SETREDRAW, FALSE, 0);
    CHECK(!IsWindowVisible(h), "WM_SETREDRAW(FALSE) must hide IsWindowVisible");
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"Must be long enough to wrap nicely when narrowed");
    MoveWindow(h, 0, 0, 400, 80, FALSE);
    LRESULT l1 = SendMessageA(h, EM_GETLINECOUNT, 0, 0);
    MoveWindow(h, 0, 0, 80, 80, FALSE);
    LRESULT l2 = SendMessageA(h, EM_GETLINECOUNT, 0, 0);
    CHECK(l2 > l1, "v2 MoveWindow while redraw=FALSE should still wrap (%ld vs %ld)", (long)l1, (long)l2);
    SendMessageA(h, WM_SETREDRAW, TRUE, 0);
    CHECK(IsWindowVisible(h), "WM_SETREDRAW(TRUE) must restore IsWindowVisible");
    MoveWindow(h, 0, 0, 200, 80, TRUE);

    /* 2. EM_SETPASSWORDCHAR preserves (WCHAR)1234 on ANSI RichEdit20A */
    SendMessageA(h, EM_SETPASSWORDCHAR, 1234, 0);
    CHECK(SendMessageA(h, EM_GETPASSWORDCHAR, 0, 0) == 1234, "EM_GETPASSWORDCHAR expected 1234, got %ld",
          (long)SendMessageA(h, EM_GETPASSWORDCHAR, 0, 0));
    SendMessageA(h, EM_SETPASSWORDCHAR, 0, 0);

    /* 3. EM_SETZOOM strict < 64 bounds + WM_MOUSEWHEEL MK_CONTROL */
    CHECK(SendMessageA(h, EM_SETZOOM, 64, 1) == 0, "EM_SETZOOM(64,1) must fail");
    CHECK(SendMessageA(h, EM_SETZOOM, 1, 64) == 0, "EM_SETZOOM(1,64) must fail");
    CHECK(SendMessageA(h, EM_SETZOOM, 63, 1) != 0, "EM_SETZOOM(63,1) must succeed");
    CHECK(SendMessageA(h, EM_SETZOOM, 0, 0) != 0, "EM_SETZOOM(0,0) reset");
    SendMessageA(h, WM_MOUSEWHEEL, MAKEWPARAM(MK_CONTROL, WHEEL_DELTA), 0);
    {
        int num = 0, den = 0;
        SendMessageA(h, EM_GETZOOM, (WPARAM)&num, (LPARAM)&den);
        CHECK(num == 110 && den == 100, "Ctrl+Wheel up zoom expected 110/100, got %d/%d", num, den);
    }
    SendMessageA(h, EM_SETZOOM, 0, 0);

    /* 4. EM_REPLACESEL returns original input char count */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"");
    LRESULT rep = SendMessageA(h, EM_REPLACESEL, TRUE, (LPARAM)"a\r\nb");
    CHECK(rep == 4, "EM_REPLACESEL expected 4, got %ld", (long)rep);

    /* 5. EM_SETRECT clamping + raw wp=1 + ECO_SELECTIONBAR shift */
    {
        RECT r = { -10, -10, 500, 500 }, got = { 0 };
        SendMessageA(h, EM_SETRECT, 0, (LPARAM)&r);
        SendMessageA(h, EM_GETRECT, 0, (LPARAM)&got);
        CHECK(got.left == -1 && got.top == -1, "WS_EX_CLIENTEDGE clamp expected -1,-1, got %ld,%ld", (long)got.left, (long)got.top);
        RECT raw = { 10, 12, 90, 60 };
        SendMessageA(h, EM_SETRECT, 1, (LPARAM)&raw);
        SendMessageA(h, EM_GETRECT, 0, (LPARAM)&got);
        CHECK(got.left == 10 && got.top == 12 && got.right == 90 && got.bottom == 60, "EM_SETRECT(1) raw rect mismatch");
        SendMessageA(h, EM_SETOPTIONS, ECOOP_OR, ECO_SELECTIONBAR);
        SendMessageA(h, EM_GETRECT, 0, (LPARAM)&got);
        CHECK(got.left == 18, "ECO_SELECTIONBAR should shift left by +8, got %ld", (long)got.left);
        SendMessageA(h, EM_SETOPTIONS, ECOOP_AND, ~ECO_SELECTIONBAR);
        SendMessageA(h, EM_SETRECT, 0, 0);
    }

    /* 6. CHARFORMAT2 CFM_SPACING & CFM_KERNING + PARAFORMAT2 numstart default 0 */
    {
        CHARFORMAT2A cf = { 0 };
        cf.cbSize = sizeof(cf);
        cf.dwMask = CFM_SPACING | CFM_KERNING;
        /* Windows C++ CHARFORMAT2A places wWeight at 60 and sSpacing at 62 (2 bytes past MinGW's C struct) */
        SHORT sp_in = 40, sp_out = 0;
        memcpy((BYTE *)&cf + 62, &sp_in, sizeof(sp_in));
        cf.wKerning = 200;
        SendMessageA(h, EM_SETSEL, 0, -1);
        SendMessageA(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
        memset(&cf, 0, sizeof(cf));
        cf.cbSize = sizeof(cf);
        SendMessageA(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
        memcpy(&sp_out, (BYTE *)&cf + 62, sizeof(sp_out));
        CHECK(sp_out == 40 && cf.wKerning == 200, "CF2 spacing=%d kerning=%u", sp_out, cf.wKerning);

        PARAFORMAT2 pf = { 0 };
        pf.cbSize = sizeof(pf);
        SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
        CHECK(pf.wNumberingStart == 0, "PF2 default wNumberingStart expected 0, got %u", pf.wNumberingStart);
    }

    /* 7. RTF \emspace/\enspace -> ' ' + EM_STREAMOUT(SF_RTF) trailing NUL */
    {
        const char *rtf = "{\\rtf1 a\\emspace b\\enspace c}";
        StrIn si = { rtf, strlen(rtf) };
        EDITSTREAM es = { (DWORD_PTR)&si, 0, stream_in_cb };
        SendMessageA(h, EM_STREAMIN, SF_RTF, (LPARAM)&es);
        char txt[64] = { 0 };
        SendMessageA(h, WM_GETTEXT, sizeof(txt), (LPARAM)txt);
        CHECK(strcmp(txt, "a b c") == 0, "RTF emspace/enspace expected 'a b c', got '%s'", txt);

        StrOut so;
        memset(&so, 0, sizeof(so));
        EDITSTREAM eso = { (DWORD_PTR)&so, 0, stream_out_cb };
        LRESULT nout = SendMessageA(h, EM_STREAMOUT, SF_RTF, (LPARAM)&eso);
        CHECK(nout > 0 && so.len > 0 && so.buf[so.len - 1] == '\0', "EM_STREAMOUT(SF_RTF) must include trailing NUL");
    }

    /* 8. EM_FORMATRANGE twip measurement + EOF n+1 + bad pointer safety */
    {
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"Hello world");
        HDC dc = GetDC(h);
        FORMATRANGE fr = { 0 };
        fr.hdc = dc; fr.hdcTarget = dc;
        fr.rc.left = 0; fr.rc.top = 0; fr.rc.right = 1440 * 5; fr.rc.bottom = 1440 * 5;
        fr.rcPage = fr.rc;
        fr.chrg.cpMin = 0; fr.chrg.cpMax = -1;
        LRESULT endcp = SendMessageA(h, EM_FORMATRANGE, FALSE, (LPARAM)&fr);
        CHECK(endcp == 12, "EM_FORMATRANGE at EOF expected 12 (n+1), got %ld", (long)endcp);
        CHECK(fr.rc.bottom > 0, "EM_FORMATRANGE rc.bottom expected > 0, got %ld", (long)fr.rc.bottom);
        CHECK(SendMessageA(h, EM_FORMATRANGE, FALSE, (LPARAM)1) == 0, "EM_FORMATRANGE invalid ptr must return 0");
        ReleaseDC(h, dc);
    }

    /* 9. Custom EM_SETWORDBREAKPROC callback byte count, bad ptr, extreme return */
    {
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"abc def");
        g_wb_calls = 0; g_wb_last_cb = 0; g_wb_ret = 0;
        SendMessageA(h, EM_SETWORDBREAKPROC, 0, (LPARAM)custom_wb_proc);
        SendMessageA(h, EM_SETSEL, 4, 4);
        BYTE ks[256] = { 0 };
        ks[VK_CONTROL] = 0x80;
        SetKeyboardState(ks);
        SendMessageA(h, WM_KEYDOWN, VK_LEFT, 0);
        CHECK(g_wb_calls > 0 && g_wb_last_cb == (int)(7 * sizeof(WCHAR)), "custom wordbreak calls=%d cb=%d", g_wb_calls, g_wb_last_cb);
        /* Extreme return value must clamp cleanly without overflow */
        g_wb_ret = 0x7FFFFFFF;
        SendMessageA(h, EM_SETSEL, 2, 2);
        SendMessageA(h, WM_KEYDOWN, VK_RIGHT, 0);
        DWORD s = 0, e = 0;
        SendMessageA(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
        CHECK(s == 7 && e == 7, "extreme wordbreak return clamp expected (7,7), got (%lu,%lu)", s, e);
        /* Bad callback pointer must not crash */
        SendMessageA(h, EM_SETWORDBREAKPROC, 0, (LPARAM)1);
        SendMessageA(h, EM_SETSEL, 4, 4);
        SendMessageA(h, WM_KEYDOWN, VK_LEFT, 0);
        ks[VK_CONTROL] = 0;
        SetKeyboardState(ks);
        SendMessageA(h, EM_SETWORDBREAKPROC, 0, 0);

        /* Bad EDITSTREAM* and bad callback pointer must return 0 safely */
        CHECK(SendMessageA(h, EM_STREAMIN, SF_TEXT, (LPARAM)1) == 0, "bad EDITSTREAM* STREAMIN");
        CHECK(SendMessageA(h, EM_STREAMOUT, SF_TEXT, (LPARAM)1) == 0, "bad EDITSTREAM* STREAMOUT");
        EDITSTREAM bad_es = { 0, 0, (EDITSTREAMCALLBACK)(UINT_PTR)1 };
        CHECK(SendMessageA(h, EM_STREAMIN, SF_TEXT, (LPARAM)&bad_es) == 0, "bad callback STREAMIN");
        CHECK(SendMessageA(h, EM_STREAMOUT, SF_TEXT, (LPARAM)&bad_es) == 0, "bad callback STREAMOUT");
    }

    DestroyWindow(h);
}

static void test_riched20_richole(HMODULE hmod)
{
    HWND h = CreateWindowA(RICHEDIT_CLASS20A, NULL,
                           WS_POPUP | WS_VISIBLE | ES_MULTILINE | WS_HSCROLL | WS_VSCROLL,
                           0, 0, 200, 60, NULL, NULL, hmod, NULL);
    CHECK(h != NULL, "CreateWindow RichEdit20A for richole failed");
    if (!h) return;

    IRichEditOle *reole = NULL;
    ITextDocument *doc = NULL;
    ITextSelection *sel = NULL;
    CHECK(SendMessageA(h, EM_GETOLEINTERFACE, 0, (LPARAM)&reole) != 0 && reole != NULL, "EM_GETOLEINTERFACE");
    CHECK(reole->lpVtbl->QueryInterface(reole, &kIID_ITextDocument, (void **)&doc) == S_OK && doc != NULL, "QI ITextDocument");
    CHECK(ITextDocument_GetSelection(doc, &sel) == S_OK && sel != NULL, "GetSelection");

    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"TestSomeText");

    /* 1. ITextRange refcounts, S_FALSE on no-op, GetStoryType == 0, MoveEnd(tomStory), InRange/IsEqual */
    ITextRange *r1 = NULL, *r2 = NULL;
    CHECK(ITextDocument_Range(doc, 0, 4, &r1) == S_OK, "Range r1");
    CHECK(ITextDocument_Range(doc, 1, 2, &r2) == S_OK, "Range r2");
    CHECK(ITextRange_SetStart(r1, 0) == S_FALSE, "SetStart no-op -> S_FALSE");
    CHECK(ITextRange_SetEnd(r1, 4) == S_FALSE, "SetEnd no-op -> S_FALSE");
    CHECK(ITextRange_Collapse(r1, tomStart) == S_OK, "Collapse non-empty -> S_OK");
    CHECK(ITextRange_Collapse(r1, tomStart) == S_FALSE, "Collapse empty -> S_FALSE");
    ITextRange_SetRange(r1, 0, 4);

    LONG val = 99;
    CHECK(ITextRange_GetStoryType(r1, &val) == S_OK && val == tomUnknownStory, "GetStoryType expected 0, got %ld", val);

    /* Live range tracking across Delete / SetText */
    LONG del_cnt = 0;
    CHECK(ITextRange_Delete(r2, tomCharacter, 0, &del_cnt) == S_OK && del_cnt == 1, "Delete r2");
    ITextRange_GetEnd(r1, &val);
    CHECK(val == 3, "r1 end after deleting inside should be 3, got %ld", val);

    /* MoveEnd(tomStory) */
    LONG delta = 99;
    CHECK(ITextRange_MoveEnd(r1, tomStory, 0, &delta) == S_FALSE && delta == 0, "MoveEnd(0) -> S_FALSE, 0");
    CHECK(ITextRange_MoveEnd(r1, tomStory, -1, &delta) == S_OK && delta == -1, "MoveEnd(-1) -> S_OK, -1");
    CHECK(ITextRange_MoveEnd(r1, tomStory, 3, &delta) == S_OK && delta == 1, "MoveEnd(3) -> S_OK, 1");

    /* ITextSelection::InRange / IsEqual reject plain ITextRange */
    SendMessageA(h, EM_SETSEL, 0, 4);
    ITextRange_SetRange(r1, 0, 4);
    val = tomTrue;
    CHECK(ITextSelection_InRange(sel, r1, &val) == S_FALSE && val == tomFalse, "Selection::InRange(range) must be S_FALSE");
    val = tomTrue;
    CHECK(ITextSelection_IsEqual(sel, r1, &val) == S_FALSE && val == tomFalse, "Selection::IsEqual(range) must be S_FALSE");
    val = tomFalse;
    CHECK(ITextSelection_InRange(sel, (ITextRange *)sel, &val) == S_OK && val == tomTrue, "Selection::InRange(sel) -> S_OK");

    /* 2. ITextFont parent refcount, default "System", live writeback, mixed tomUndefined, Reset modes, SetFont */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"TestSomeText");
    ITextRange_SetRange(r1, 0, 10);
    ITextRange_SetRange(r2, 2, 5);
    CHECK(get_refcount((IUnknown *)r1) == 1, "r1 ref before GetFont");
    ITextFont *f1 = NULL, *f2 = NULL, *fdup = NULL;
    ITextPara *p1 = NULL;
    CHECK(ITextRange_GetFont(r1, &f1) == S_OK, "GetFont f1");
    CHECK(get_refcount((IUnknown *)r1) == 2, "r1 ref after GetFont expected 2, got %lu", get_refcount((IUnknown *)r1));
    CHECK(ITextRange_GetPara(r1, &p1) == S_OK, "GetPara p1");
    CHECK(get_refcount((IUnknown *)r1) == 3, "r1 ref after GetPara expected 3, got %lu", get_refcount((IUnknown *)r1));
    ITextPara_Release(p1);
    CHECK(get_refcount((IUnknown *)r1) == 2, "r1 ref after Para release");

    CHECK(ITextFont_GetDuplicate(f1, &fdup) == S_OK, "GetDuplicate fdup");
    CHECK(get_refcount((IUnknown *)r1) == 2, "GetDuplicate must NOT increment range refcount");

    BSTR face = NULL;
    CHECK(ITextFont_GetName(f1, &face) == S_OK && face && lstrcmpW(face, L"System") == 0, "default font face must be System");
    if (face) SysFreeString(face);

    /* Mixed-font range: Win11 ITextFont::GetName returns first-position face (richole.c:2967-3004) */
    {
        CHARFORMAT2A cff = { 0 };
        cff.cbSize = sizeof(cff);
        cff.dwMask = CFM_FACE;
        lstrcpyA(cff.szFaceName, "Arial");
        SendMessageA(h, EM_SETSEL, 3, 4);
        SendMessageA(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cff);
        face = NULL;
        CHECK(ITextFont_GetName(f1, &face) == S_OK && face && lstrcmpW(face, L"System") == 0, "mixed-font GetName must keep first-pos System");
        if (face) SysFreeString(face);
        SendMessageA(h, EM_SETSEL, 0, 1);
        SendMessageA(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cff);
        face = NULL;
        CHECK(ITextFont_GetName(f1, &face) == S_OK && face && lstrcmpW(face, L"Arial") == 0, "mixed-font GetName must return first-pos Arial");
        if (face) SysFreeString(face);
    }

    CHECK(ITextFont_Reset(f1, tomUseTwips) == E_INVALIDARG, "Reset(tomUseTwips) -> E_INVALIDARG");
    CHECK(ITextFont_Reset(f1, tomUsePoints) == E_INVALIDARG, "Reset(tomUsePoints) -> E_INVALIDARG");
    CHECK(ITextFont_Reset(f1, tomUndefined) == E_INVALIDARG, "attached Reset(tomUndefined) -> E_INVALIDARG");

    CHECK(ITextFont_SetPosition(f1, 20.0f) == S_OK, "SetPosition 20pt");
    CHECK(ITextFont_SetKerning(f1, 10.0f) == S_OK, "SetKerning 10pt");
    {
        CHARFORMAT2A cf = { 0 };
        cf.cbSize = sizeof(cf);
        SendMessageA(h, EM_SETSEL, 0, 10);
        SendMessageA(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
        CHECK(cf.yOffset == 400 && cf.wKerning == 200, "live TOM writeback expected offset=400 kern=200, got %ld %u", cf.yOffset, cf.wKerning);
    }

    /* Mixed-range tomUndefined */
    CHECK(ITextRange_GetFont(r2, &f2) == S_OK, "GetFont f2");
    CHECK(ITextFont_SetItalic(f2, tomTrue) == S_OK, "SetItalic f2");
    CHECK(ITextFont_GetItalic(f1, &val) == S_OK && val == tomUndefined, "mixed italic expected tomUndefined, got %ld", val);

    /* Reset(tomCacheParms / tomTrackParms / tomApplyLater / tomApplyNow) */
    CHECK(ITextFont_SetItalic(f1, tomFalse) == S_OK, "clear italic");
    CHECK(ITextFont_Reset(f1, tomCacheParms) == S_OK, "tomCacheParms");
    CHECK(ITextFont_SetItalic(f2, tomTrue) == S_OK, "italic subrange while f1 cached");
    CHECK(ITextFont_GetItalic(f1, &val) == S_OK && val == tomFalse, "cached f1 keeps tomFalse, got %ld", val);
    CHECK(ITextFont_Reset(f1, tomTrackParms) == S_OK, "tomTrackParms");
    CHECK(ITextFont_GetItalic(f1, &val) == S_OK && val == tomUndefined, "tracking f1 sees tomUndefined, got %ld", val);

    CHECK(ITextFont_Reset(f1, tomApplyLater) == S_OK, "tomApplyLater");
    CHECK(ITextFont_SetItalic(f1, tomTrue) == S_OK, "deferred SetItalic");
    CHECK(ITextFont_GetItalic(f1, &val) == S_OK && val == tomTrue, "deferred getter returns tomTrue");
    CHECK(ITextFont_Reset(f1, tomApplyNow) == S_OK, "tomApplyNow");
    CHECK(ITextFont_GetItalic(f1, &val) == S_OK && val == tomTrue, "applied italic");

    /* Detached Reset(tomUndefined) -> tomUndefined; Reset(tomDefault) -> defaults */
    CHECK(ITextFont_Reset(fdup, tomUndefined) == S_OK, "detached Reset(tomUndefined)");
    CHECK(ITextFont_GetBold(fdup, &val) == S_OK && val == tomUndefined, "detached undefined bold");
    CHECK(ITextFont_Reset(fdup, tomDefault) == S_OK, "detached Reset(tomDefault)");
    CHECK(ITextFont_GetLanguageID(fdup, &val) == S_OK && (DWORD)val == GetSystemDefaultLCID(), "detached default LCID");

    /* ITextRange::SetFont propagates formatting */
    CHECK(ITextFont_SetItalic(f2, tomFalse) == S_OK, "f2 non-italic");
    CHECK(ITextRange_SetFont(r1, f2) == S_OK, "r1 SetFont(f2)");
    CHECK(ITextFont_GetItalic(f1, &val) == S_OK && val == tomFalse, "r1 italic after SetFont(f2)");

    /* 3. ITextRange::Select & ScrollIntoView scroll overflowed document */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"text\nwith\nbreak\nlines\ntest\ntest\n");
    ITextRange_SetRange(r1, 10, 16);
    {
        POINT p0 = { -1, -1 }, p1pt = { -1, -1 };
        SendMessageA(h, EM_GETSCROLLPOS, 0, (LPARAM)&p0);
        CHECK(ITextRange_Select(r1) == S_OK, "ITextRange::Select");
        SendMessageA(h, EM_GETSCROLLPOS, 0, (LPARAM)&p1pt);
        CHECK(p1pt.y != p0.y, "ITextRange::Select must scroll (got %ld == %ld)", p0.y, p1pt.y);
    }

    /* 4. ITextDocument::Open share-deny holds handle until New() */
    {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"re13", 0, tmpfile);
        HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "hello", 5, &wr, NULL);
            CloseHandle(hf);
        }
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(tmpfile);
        CHECK(ITextDocument_Open(doc, &v, tomOpenExisting | tomShareDenyRead | tomShareDenyWrite, 0) == S_OK, "ITextDocument::Open");
        HANDLE probe = CreateFileW(tmpfile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(probe == INVALID_HANDLE_VALUE, "share-denied Open must keep file locked");
        if (probe != INVALID_HANDLE_VALUE) CloseHandle(probe);
        CHECK(ITextDocument_New(doc) == S_OK, "ITextDocument::New releases file");
        probe = CreateFileW(tmpfile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(probe != INVALID_HANDLE_VALUE, "file unlocked after New()");
        if (probe != INVALID_HANDLE_VALUE) CloseHandle(probe);
        VariantClear(&v);
        DeleteFileW(tmpfile);
    }

    /* 5. IRichEditOle: 0xFFFC handling, InsertObject GetExtent, IViewObject::Draw */
    {
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"ab");
        MockOleObj *mo = create_mock_ole(800, 400);
        IOleClientSite *cs = NULL;
        CHECK(reole->lpVtbl->GetClientSite(reole, &cs) == S_OK && cs != NULL, "GetClientSite");
        REOBJECT reo = { 0 };
        reo.cbStruct = sizeof(reo);
        reo.cp = 1;
        reo.poleobj = &mo->IOleObject_iface;
        reo.polesite = cs;
        reo.dvaspect = DVASPECT_CONTENT;
        /* sizel = {0, 0} -> must call IOleObject::GetExtent */
        CHECK(reole->lpVtbl->InsertObject(reole, &reo) == S_OK, "InsertObject");
        CHECK(mo->extent_calls > 0, "InsertObject must call GetExtent when sizel==0");
        REOBJECT got = { 0 };
        got.cbStruct = sizeof(got);
        CHECK(reole->lpVtbl->GetObject(reole, 0, &got, REO_GETOBJ_NO_INTERFACES) == S_OK, "GetObject");
        CHECK(got.sizel.cx == 800 && got.sizel.cy == 400, "GetObject sizel expected 800x400, got %ldx%ld", got.sizel.cx, got.sizel.cy);

        /* EM_GETTEXTEX GT_DEFAULT keeps 0xFFFC, GT_USECRLF & EM_GETSELTEXT replace with ' ' */
        WCHAR wbuf[32] = { 0 };
        GETTEXTEX gt = { sizeof(wbuf), GT_DEFAULT, 1200, NULL, NULL };
        SendMessageW(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wbuf);
        CHECK(wbuf[0] == L'a' && wbuf[1] == 0xFFFC && wbuf[2] == L'b', "GT_DEFAULT must preserve 0xFFFC");
        gt.flags = GT_USECRLF;
        memset(wbuf, 0, sizeof(wbuf));
        SendMessageW(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wbuf);
        CHECK(wbuf[0] == L'a' && wbuf[1] == L' ' && wbuf[2] == L'b', "GT_USECRLF must replace 0xFFFC with space");

        char abuf[32] = { 0 };
        SendMessageA(h, EM_SETSEL, 0, -1);
        SendMessageA(h, EM_GETSELTEXT, 0, (LPARAM)abuf);
        CHECK(strcmp(abuf, "a b") == 0, "EM_GETSELTEXT expected 'a b', got '%s'", abuf);

        /* UpdateWindow invokes IViewObject::Draw with MulDiv(extent, dpi, 2540) */
        InvalidateRect(h, NULL, TRUE);
        UpdateWindow(h);
        HDC dc = GetDC(h);
        int exp_w = MulDiv(800, GetDeviceCaps(dc, LOGPIXELSX), 2540);
        int exp_h = MulDiv(400, GetDeviceCaps(dc, LOGPIXELSY), 2540);
        ReleaseDC(h, dc);
        CHECK(mo->draw_count > 0 && mo->last_w == exp_w && mo->last_h == exp_h,
              "IViewObject::Draw count=%d size=%ldx%ld expected=%dx%d", mo->draw_count, mo->last_w, mo->last_h, exp_w, exp_h);

        /* TM_PLAINTEXT ITextRange::GetText omits trailing \r */
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"");
        CHECK(SendMessageW(h, EM_SETTEXTMODE, TM_PLAINTEXT, 0) == 0, "EM_SETTEXTMODE(TM_PLAINTEXT)");
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"xyz");
        ITextRange_SetRange(r1, 0, 10);
        BSTR pt = NULL;
        CHECK(ITextRange_GetText(r1, &pt) == S_OK && pt && lstrcmpW(pt, L"xyz") == 0, "TM_PLAINTEXT GetText must omit trailing CR");
        if (pt) SysFreeString(pt);

        IOleClientSite_Release(cs);
        IOleObject_Release(&mo->IOleObject_iface);
    }

    /* 6. CO_E_RELEASED vs E_INVALIDARG precedence after DestroyWindow */
    ITextFont_Release(f1);
    ITextFont_Release(f2);
    ITextFont_Release(fdup);
    ITextSelection_Release(sel);
    ITextDocument_Release(doc);
    reole->lpVtbl->Release(reole);
    DestroyWindow(h);

    CHECK(ITextRange_GetStart(r1, NULL) == CO_E_RELEASED, "detached GetStart(NULL) -> CO_E_RELEASED");
    CHECK(ITextRange_GetEnd(r1, NULL) == CO_E_RELEASED, "detached GetEnd(NULL) -> CO_E_RELEASED");
    CHECK(ITextRange_GetChar(r1, NULL) == CO_E_RELEASED, "detached GetChar(NULL) -> CO_E_RELEASED");
    CHECK(ITextRange_GetFont(r1, NULL) == CO_E_RELEASED, "detached GetFont(NULL) -> CO_E_RELEASED");
    CHECK(ITextRange_GetPara(r1, NULL) == CO_E_RELEASED, "detached GetPara(NULL) -> CO_E_RELEASED");
    CHECK(ITextRange_GetStoryType(r1, NULL) == CO_E_RELEASED, "detached GetStoryType(NULL) -> CO_E_RELEASED");
    CHECK(ITextRange_SetFont(r1, NULL) == E_INVALIDARG, "detached SetFont(NULL) -> E_INVALIDARG");

    ITextRange_Release(r1);
    ITextRange_Release(r2);
}

static void test_riched32_editor(HMODULE hmod)
{
    HWND h = CreateWindowA(RICHEDIT_CLASS10A, NULL,
                           WS_POPUP | WS_VISIBLE | ES_MULTILINE | WS_HSCROLL | WS_VSCROLL,
                           0, 0, 500, 60, NULL, NULL, hmod, NULL);
    CHECK(h != NULL, "CreateWindow RichEdit10A failed");
    if (!h) return;

    /* 1. ES_AUTOVSCROLL implicitly set in GWL_STYLE, ES_AUTOHSCROLL not set */
    LONG st = GetWindowLongA(h, GWL_STYLE);
    CHECK((st & ES_AUTOVSCROLL) != 0 && (st & ES_AUTOHSCROLL) == 0, "v1 style expected ES_AUTOVSCROLL only, got 0x%lx", st);

    /* 2. Verbatim EOL round-trip and exact Win11 RichEdit 1.0 line breaking */
    static const struct { const char *s; int lines; } cases[] = {
        { "Test\r", 1 },
        { "Test\rMore\r", 2 },
        { "Test\r\r\nMore", 2 },
        { "Test\r\r\n\rMore", 3 },
        { "Test\r\r\r", 3 },
        { "Test\r\r\rMore", 4 },
        { "Test\n", 2 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char buf[128] = { 0 };
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)cases[i].s);
        SendMessageA(h, WM_GETTEXT, sizeof(buf), (LPARAM)buf);
        CHECK(strcmp(buf, cases[i].s) == 0, "v1 verbatim round-trip[%u]", (unsigned)i);
        LRESULT lc = SendMessageA(h, EM_GETLINECOUNT, 0, 0);
        CHECK(lc == cases[i].lines, "v1 linecount[%u] expected %d, got %ld", (unsigned)i, cases[i].lines, (long)lc);
    }

    /* 3. EM_GETTEXTRANGE / EM_GETSELTEXT / EM_FINDTEXTEX verbatim CRLF offsets */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"foo bar\r\nfoo bar");
    {
        char buf[64] = { 0 };
        TEXTRANGEA tr = { { 4, 12 }, buf };
        LRESULT n = SendMessageA(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr);
        CHECK(n == 8 && strcmp(buf, "bar\r\nfoo") == 0, "v1 EM_GETTEXTRANGE got '%s' (%ld)", buf, (long)n);
        SendMessageA(h, EM_SETSEL, 4, 12);
        memset(buf, 0, sizeof(buf));
        n = SendMessageA(h, EM_GETSELTEXT, 0, (LPARAM)buf);
        CHECK(n == 8 && strcmp(buf, "bar\r\nfoo") == 0, "v1 EM_GETSELTEXT got '%s' (%ld)", buf, (long)n);
    }
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"first\r\r\nsecond");
    {
        FINDTEXTEXA ft = { { 0, -1 }, "t\r\r\ns", { 0, 0 } };
        LRESULT pos = SendMessageA(h, EM_FINDTEXTEX, FR_DOWN | FR_MATCHCASE, (LPARAM)&ft);
        CHECK(pos == 4 && ft.chrgText.cpMin == 4 && ft.chrgText.cpMax == 9, "v1 FINDTEXTEX got %ld (%ld,%ld)", (long)pos, ft.chrgText.cpMin, ft.chrgText.cpMax);
    }

    /* 4. EM_STREAMIN indented bare '{' RTF + EM_STREAMOUT(SF_TEXT) verbatim '\r' */
    {
        const char *rtf = "   \t{{\\colortbl;\\red0\\green0\\blue0;}\\cf1 RichEdit1\\line }";
        StrIn si = { rtf, strlen(rtf) };
        EDITSTREAM es = { (DWORD_PTR)&si, 0, stream_in_cb };
        SendMessageA(h, EM_STREAMIN, SF_RTF, (LPARAM)&es);
        char buf[64] = { 0 };
        SendMessageA(h, WM_GETTEXT, sizeof(buf), (LPARAM)buf);
        CHECK(es.dwError == 0 && strcmp(buf, "RichEdit1") == 0, "v1 indented bare-brace RTF got '%s' err=%ld", buf, (long)es.dwError);

        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"TestSomeText\r");
        StrOut so;
        memset(&so, 0, sizeof(so));
        EDITSTREAM eso = { (DWORD_PTR)&so, 0, stream_out_cb };
        SendMessageA(h, EM_STREAMOUT, SF_TEXT, (LPARAM)&eso);
        CHECK(so.len == 13 && memcmp(so.buf, "TestSomeText\r", 13) == 0, "v1 EM_STREAMOUT len=%u", (unsigned)so.len);
    }

    /* 5. EM_GETLINE final line "\r\n" + Win11 cap==1 -> 0 on x64, 1 on x86 */
    {
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"foo bar\r\n\r\r\r\nbar\n");
        char buf[32];
        memset(buf, 0xBB, sizeof(buf));
        *(WORD *)buf = 10;
        LRESULT n = SendMessageA(h, EM_GETLINE, 4, (LPARAM)buf);
        CHECK(n == 2 && memcmp(buf, "\r\n\0", 3) == 0, "v1 EM_GETLINE final line got %ld", (long)n);
        memset(buf, 0xBB, sizeof(buf));
        *(WORD *)buf = 1;
        n = SendMessageA(h, EM_GETLINE, 0, (LPARAM)buf);
        CHECK(n == (sizeof(void *) == 8 ? 0 : 1), "v1 EM_GETLINE cap=1 expected 0 (Win11 x64) or 1 (x86), got %ld", (long)n);   /* riched32:editor, editor.c:437 444: fails on x64 only */
    }

    /* 6. WM_CHAR('\r') inserts CRLF + EM_GETTEXTEX GT_DEFAULT == GT_USECRLF */
    {
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"");
        SendMessageW(h, WM_CHAR, 'T', 0);
        SendMessageW(h, WM_CHAR, '\r', 0);
        char buf[32] = { 0 };
        GETTEXTEX gt = { sizeof(buf), GT_DEFAULT, CP_ACP, NULL, NULL };
        LRESULT n = SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)buf);
        CHECK(n == 3 && strcmp(buf, "T\r\n") == 0, "v1 WM_CHAR CR expected 'T\\r\\n', got len=%ld", (long)n);
    }

    /* 7. EM_EXSETSEL / EM_SETSEL implicit 2-char final CRLF (n+2) */
    {
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"testing selection");
        CHARRANGE cr = { 0, 100 };
        LRESULT r = SendMessageA(h, EM_EXSETSEL, 0, (LPARAM)&cr);
        DWORD s = 0, e = 0;
        SendMessageA(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
        CHECK(r == 19 && s == 0 && e == 19, "v1 EXSETSEL(0,100) expected 19 (0,19), got %ld (%lu,%lu)", (long)r, s, e);
        r = SendMessageA(h, EM_SETSEL, 17, 18);
        SendMessageA(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
        CHECK(r == 17 && s == 17 && e == 17, "v1 SETSEL(17,18) expected 17 (17,17), got %ld (%lu,%lu)", (long)r, s, e);
    }

    /* 8. WM_SETREDRAW(FALSE) + MoveWindow does NOT re-wrap in RichEdit 1.0 */
    {
        HWND hw = CreateWindowA(RICHEDIT_CLASS10A, NULL,
                                WS_POPUP | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE,
                                0, 0, 200, 80, NULL, NULL, hmod, NULL);
        SendMessageA(hw, WM_SETREDRAW, FALSE, 0);
        SendMessageA(hw, EM_REPLACESEL, FALSE, (LPARAM)"Must be long enough to test line wrapping in v1");
        LRESULT before = SendMessageA(hw, EM_GETLINECOUNT, 0, 0);
        MoveWindow(hw, 0, 0, 600, 80, TRUE);
        LRESULT after = SendMessageA(hw, EM_GETLINECOUNT, 0, 0);
        CHECK(before > 1 && after == before, "v1 MoveWindow while redraw=FALSE must not re-wrap (%ld vs %ld)", (long)before, (long)after);
        DestroyWindow(hw);
    }

    /* 9. EM_POSFROMCHAR + WM_HSCROLL(SB_LINERIGHT) */
    {
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"aa\nthis is a long line of text that should be longer than the control's width\ncc\n");
        POINTL p0 = { 0, 0 }, p1 = { 0, 0 };
        SendMessageA(h, EM_POSFROMCHAR, (WPARAM)&p0, 0);
        SendMessageA(h, WM_HSCROLL, SB_LINERIGHT, 0);
        SendMessageA(h, EM_POSFROMCHAR, (WPARAM)&p1, 0);
        CHECK(p1.x < p0.x, "v1 WM_HSCROLL(SB_LINERIGHT) expected x < %ld, got %ld", p0.x, p1.x);
    }

    DestroyWindow(h);
}

int main(void)
{
    OleInitialize(NULL);
    HMODULE h20 = LoadLibraryA("riched20.dll");
    HMODULE h32 = LoadLibraryA("riched32.dll");
    CHECK(h20 != NULL, "LoadLibrary riched20.dll");
    CHECK(h32 != NULL, "LoadLibrary riched32.dll");
    if (h20) {
        test_riched20_editor(h20);
        test_riched20_richole(h20);
    }
    if (h32) {
        test_riched32_editor(h32);
    }
    OleUninitialize();
    if (g_fails) {
        fprintf(stderr, "WAVE_1323_RICHEDIT_CONFORMANCE FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1323_RICHEDIT_CONFORMANCE OK\n");
    return 0;
}
