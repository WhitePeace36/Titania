/* ole32 drag and drop (src/oledrag.cpp): RegisterDragDrop / RevokeDragDrop, DoDragDrop's own mouse
 * tracking (a scripted IDropSource moves the cursor), and drags from Wayland clients delivered to an
 * IDropTarget with an IDataObject over the offer. Those are injected through Titania's test hook
 * (TITANIA_TEST_HOOKS=1), which feeds the same path as the wl_data_device listener. */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlguid.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- an IDropTarget that records what it gets ---- */
typedef struct {
    IDropTarget iface; LONG refs;
    int enters, overs, leaves, drops;
    DWORD answer;            /* the effect it answers */
    DWORD last_allowed, last_keys;
    POINTL last_pt;
    WCHAR text[64]; WCHAR file[MAX_PATH]; int nfiles;
    HRESULT qi_dib, qi_gdi;
    int nformats;
    char html[128], rtf[64]; DWORD pde;   /* HTML Format's fragment, Rich Text Format, Preferred DropEffect */
} target;
static HRESULT WINAPI t_qi(IDropTarget *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDropTarget)) { *out = This; IDropTarget_AddRef(This); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI t_addref(IDropTarget *This) { return InterlockedIncrement(&((target *)This)->refs); }
static ULONG WINAPI t_release(IDropTarget *This) { return InterlockedDecrement(&((target *)This)->refs); }
static void read_data(target *t, IDataObject *d)
{
    FORMATETC f = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    STGMEDIUM m;
    if (IDataObject_GetData(d, &f, &m) == S_OK) {
        lstrcpynW(t->text, (WCHAR *)GlobalLock(m.hGlobal), 64); GlobalUnlock(m.hGlobal); ReleaseStgMedium(&m);
    }
    f.cfFormat = CF_HDROP;
    if (IDataObject_GetData(d, &f, &m) == S_OK) {
        t->nfiles = DragQueryFileW((HDROP)m.hGlobal, 0xFFFFFFFF, NULL, 0);
        DragQueryFileW((HDROP)m.hGlobal, 0, t->file, MAX_PATH);
        ReleaseStgMedium(&m);
    }
    f.cfFormat = (CLIPFORMAT)RegisterClipboardFormatW(L"HTML Format"); t->html[0] = 0;
    if (IDataObject_GetData(d, &f, &m) == S_OK) {   /* the fragment by the header's offsets */
        const char *h = (const char *)GlobalLock(m.hGlobal), *a = strstr(h, "StartFragment:"), *e = strstr(h, "EndFragment:");
        long fa = a ? atol(a + 14) : 0, fe = e ? atol(e + 12) : 0;
        if (fa > 0 && fe > fa && fe - fa < (long)sizeof t->html && fe <= (long)strlen(h)) { memcpy(t->html, h + fa, (size_t)(fe - fa)); t->html[fe - fa] = 0; }
        GlobalUnlock(m.hGlobal); ReleaseStgMedium(&m);
    }
    f.cfFormat = (CLIPFORMAT)RegisterClipboardFormatW(L"Rich Text Format"); t->rtf[0] = 0;
    if (IDataObject_GetData(d, &f, &m) == S_OK) { lstrcpynA(t->rtf, (char *)GlobalLock(m.hGlobal), sizeof t->rtf); GlobalUnlock(m.hGlobal); ReleaseStgMedium(&m); }
    f.cfFormat = (CLIPFORMAT)RegisterClipboardFormatW(L"Preferred DropEffect"); t->pde = 0;
    if (IDataObject_GetData(d, &f, &m) == S_OK) { t->pde = *(DWORD *)GlobalLock(m.hGlobal); GlobalUnlock(m.hGlobal); ReleaseStgMedium(&m); }
    f.cfFormat = CF_DIB; t->qi_dib = IDataObject_QueryGetData(d, &f);
    f.cfFormat = CF_UNICODETEXT; f.tymed = TYMED_GDI; t->qi_gdi = IDataObject_QueryGetData(d, &f);
    IEnumFORMATETC *en = NULL;
    t->nformats = 0;
    if (IDataObject_EnumFormatEtc(d, DATADIR_GET, &en) == S_OK) {
        FORMATETC x; ULONG n;
        while (IEnumFORMATETC_Next(en, 1, &x, &n) == S_OK) t->nformats++;
        IEnumFORMATETC_Release(en);
    }
}
static HRESULT WINAPI t_enter(IDropTarget *This, IDataObject *d, DWORD keys, POINTL pt, DWORD *eff)
{
    target *t = (target *)This;
    t->enters++; t->last_allowed = *eff; t->last_keys = keys; t->last_pt = pt;
    read_data(t, d);
    *eff &= t->answer;
    return S_OK;
}
static HRESULT WINAPI t_over(IDropTarget *This, DWORD keys, POINTL pt, DWORD *eff)
{
    target *t = (target *)This;
    t->overs++; t->last_pt = pt; t->last_keys = keys;
    *eff &= t->answer;
    return S_OK;
}
static HRESULT WINAPI t_leave(IDropTarget *This) { ((target *)This)->leaves++; return S_OK; }
static HRESULT WINAPI t_drop(IDropTarget *This, IDataObject *d, DWORD keys, POINTL pt, DWORD *eff)
{
    target *t = (target *)This;
    t->drops++; t->last_pt = pt; t->last_keys = keys;
    read_data(t, d);
    *eff &= t->answer;
    return S_OK;
}
static IDropTargetVtbl target_vtbl = { t_qi, t_addref, t_release, t_enter, t_over, t_leave, t_drop };
static void target_init(target *t, DWORD answer) { memset(t, 0, sizeof *t); t->iface.lpVtbl = &target_vtbl; t->refs = 1; t->answer = answer; }

/* ---- a scripted IDropSource: each QueryContinueDrag moves the cursor to the next point ---- */
typedef struct { IDropSource iface; LONG refs; POINT path[8]; int n, step; HRESULT last; int feedbacks; DWORD last_feedback; } source;
static HRESULT WINAPI s_qi(IDropSource *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDropSource)) { *out = This; IDropSource_AddRef(This); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI s_addref(IDropSource *This) { return InterlockedIncrement(&((source *)This)->refs); }
static ULONG WINAPI s_release(IDropSource *This) { return InterlockedDecrement(&((source *)This)->refs); }
static HRESULT WINAPI s_query(IDropSource *This, BOOL escape, DWORD keys)
{
    source *s = (source *)This;
    (void)escape; (void)keys;
    if (s->step < s->n) { SetCursorPos(s->path[s->step].x, s->path[s->step].y); s->step++; return S_OK; }
    return s->last;
}
static HRESULT WINAPI s_feedback(IDropSource *This, DWORD eff) { source *s = (source *)This; s->feedbacks++; s->last_feedback = eff; return DRAGDROP_S_USEDEFAULTCURSORS; }
static IDropSourceVtbl source_vtbl = { s_qi, s_addref, s_release, s_query, s_feedback };

/* ---- a data object with CF_UNICODETEXT ---- */
typedef struct { IDataObject iface; LONG refs; } dataobj;
static HRESULT WINAPI d_qi(IDataObject *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) { *out = This; IDataObject_AddRef(This); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI d_addref(IDataObject *This) { return InterlockedIncrement(&((dataobj *)This)->refs); }
/* release_probe 1: the next Release waits for another thread's RevokeDragDrop (2: it returned, 3: it hung) */
static volatile LONG release_probe;
static DWORD WINAPI revoke_thread(void *p) { (void)p; RevokeDragDrop((HWND)0x1234); return 0; }
static ULONG WINAPI d_release(IDataObject *This)
{
    if (release_probe == 1) {
        HANDLE t = CreateThread(NULL, 0, revoke_thread, NULL, 0, NULL);
        release_probe = WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 ? 2 : 3;
        CloseHandle(t);
    }
    return InterlockedDecrement(&((dataobj *)This)->refs);
}
static HRESULT WINAPI d_query(IDataObject *This, FORMATETC *f) { (void)This; return f->cfFormat == CF_UNICODETEXT && (f->tymed & TYMED_HGLOBAL) ? S_OK : DV_E_FORMATETC; }
static HRESULT WINAPI d_get(IDataObject *This, FORMATETC *f, STGMEDIUM *m)
{
    if (d_query(This, f) != S_OK) return DV_E_FORMATETC;
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 16);
    memcpy(GlobalLock(g), L"dragged", 16); GlobalUnlock(g);
    m->tymed = TYMED_HGLOBAL; m->hGlobal = g; m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI d_gethere(IDataObject *This, FORMATETC *f, STGMEDIUM *m) { (void)This; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI d_canon(IDataObject *This, FORMATETC *a, FORMATETC *b) { (void)This; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI d_set(IDataObject *This, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)This; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI d_enum(IDataObject *This, DWORD dir, IEnumFORMATETC **out) { (void)This; (void)dir; *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI d_adv(IDataObject *This, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)This; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI d_unadv(IDataObject *This, DWORD c) { (void)This; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI d_enumadv(IDataObject *This, IEnumSTATDATA **out) { (void)This; *out = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl data_vtbl = { d_qi, d_addref, d_release, d_get, d_gethere, d_query, d_canon, d_set, d_enum, d_adv, d_unadv, d_enumadv };

/* a source as applications write it: drop when the button is up; releases the injected press on its third call */
typedef BOOL (WINAPI *wltp_t)(HWND, int, int, UINT, BOOL, UINT);
typedef struct { IDropSource iface; LONG refs; int calls; HWND w; wltp_t wltp; } rsource;
static HRESULT WINAPI r_query(IDropSource *This, BOOL escape, DWORD keys)
{
    rsource *s = (rsource *)This;
    if (++s->calls == 3) s->wltp(s->w, 50, 50, 0x110 /* BTN_LEFT */, FALSE, 4243);
    if (escape || s->calls > 300) return DRAGDROP_S_CANCEL;   /* about 6 s: the drag never ended */
    return keys & MK_LBUTTON ? S_OK : DRAGDROP_S_DROP;
}
static IDropSourceVtbl rsource_vtbl = { s_qi, s_addref, s_release, r_query, s_feedback };

/* CLSID_DragDropHelper: the drag image (IDragSourceHelper), the target side (IDropTargetHelper) */
static HBITMAP make_bitmap(int w, int h)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB } };
    void *bits = NULL;
    HBITMAP b = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bits) for (int i = 0; i < w * h; i++) ((DWORD *)bits)[i] = i % 2 ? 0x00FF00FF /* the colour key */ : 0x000000FF;
    return b;
}
static UINT shell_drag_msg;
static LRESULT CALLBACK image_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == shell_drag_msg && m) {   /* DI_GETDRAGIMAGE: the window draws its drag image */
        SHDRAGIMAGE *img = (SHDRAGIMAGE *)l;
        img->sizeDragImage.cx = 4; img->sizeDragImage.cy = 2; img->ptOffset.x = 1; img->ptOffset.y = 1;
        img->hbmpDragImage = make_bitmap(4, 2); img->crColorKey = CLR_NONE;
        return TRUE;
    }
    return DefWindowProcW(h, m, w, l);
}
static void test_drag_helper(IDataObject *d)
{
    IDragSourceHelper *sh = NULL;
    IDropTargetHelper *th = NULL;
    CHECK(CoCreateInstance(&CLSID_DragDropHelper, NULL, CLSCTX_INPROC_SERVER, &IID_IDragSourceHelper, (void **)&sh) == S_OK && sh);
    if (!sh) return;
    CHECK(IDragSourceHelper_QueryInterface(sh, &IID_IDropTargetHelper, (void **)&th) == S_OK && th);
    if (th) {   /* the compositor draws the image over the target: nothing to do, but the calls succeed */
        POINT pt = { 1, 1 };
        CHECK(IDropTargetHelper_DragEnter(th, NULL, d, &pt, DROPEFFECT_COPY) == S_OK);
        CHECK(IDropTargetHelper_DragOver(th, &pt, DROPEFFECT_COPY) == S_OK);
        CHECK(IDropTargetHelper_DragOver(th, NULL, DROPEFFECT_COPY) == E_INVALIDARG);
        CHECK(IDropTargetHelper_Show(th, FALSE) == S_OK && IDropTargetHelper_DragLeave(th) == S_OK);
        CHECK(IDropTargetHelper_Drop(th, d, &pt, DROPEFFECT_COPY) == S_OK);
        IUnknown *u = NULL;   /* the tear-off answers for the object */
        CHECK(IDropTargetHelper_QueryInterface(th, &IID_IDragSourceHelper, (void **)&u) == S_OK && u == (IUnknown *)sh);
        if (u) IUnknown_Release(u);
        IDropTargetHelper_Release(th);
    }
    SHDRAGIMAGE img = { { 16, 8 }, { 3, 2 }, NULL, RGB(255, 0, 255) };
    CHECK(IDragSourceHelper_InitializeFromBitmap(sh, NULL, d) == E_INVALIDARG);
    CHECK(IDragSourceHelper_InitializeFromBitmap(sh, &img, NULL) == E_INVALIDARG);
    CHECK(FAILED(IDragSourceHelper_InitializeFromBitmap(sh, &img, d)));   /* no bitmap */
    img.hbmpDragImage = make_bitmap(16, 8);
    CHECK(IDragSourceHelper_InitializeFromBitmap(sh, &img, d) == S_OK);
    CHECK(GetObjectType(img.hbmpDragImage) == 0);   /* the helper owns (deleted) the bitmap */
    /* the replaced image's data object is released after the helper's lock (bug: under it; a Release that
     * waits for a thread registering a drop target hung) */
    release_probe = 1;
    img.hbmpDragImage = make_bitmap(16, 8);
    CHECK(IDragSourceHelper_InitializeFromBitmap(sh, &img, d) == S_OK);
    CHECK(release_probe == 2);
    release_probe = 0;
    /* from a window: DI_GETDRAGIMAGE; a window that does not answer fails */
    shell_drag_msg = RegisterWindowMessageW(L"ShellGetDragImage");
    CHECK(shell_drag_msg != 0);
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = image_proc; wc.lpszClassName = L"DragImage";
    RegisterClassW(&wc);
    HWND iw = CreateWindowExW(0, L"DragImage", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HWND plain = CreateWindowExW(0, L"DragTest", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    POINT pt = { 1, 1 };
    CHECK(FAILED(IDragSourceHelper_InitializeFromWindow(sh, plain, &pt, d)));
    CHECK(IDragSourceHelper_InitializeFromWindow(sh, iw, &pt, NULL) == E_INVALIDARG);
    CHECK(IDragSourceHelper_InitializeFromWindow(sh, iw, &pt, d) == S_OK);   /* replaces the 16x8 image */
    DestroyWindow(iw); DestroyWindow(plain);
    IDragSourceHelper_Release(sh);
}

static void pump(void) { MSG m; for (int i = 0; i < 5; i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); } }
typedef LONG (WINAPI *inject_t)(int, HWND, int, int, const char *, DWORD, char *);

int main(void)
{
    /* DoDragDrop before OleInitialize returns CO_E_NOTINITIALIZED even with NULL args */
    {
        DWORD dummy_eff = 0;
        CHECK(DoDragDrop(NULL, NULL, 0, NULL) == CO_E_NOTINITIALIZED);
        CHECK(DoDragDrop(NULL, NULL, 0, &dummy_eff) == CO_E_NOTINITIALIZED);
    }
    CHECK(OleInitialize(NULL) == S_OK);
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"DragTest";
    RegisterClassW(&wc);
    HWND top = CreateWindowExW(0, L"DragTest", L"drag", WS_POPUP | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, NULL, NULL);
    HWND child = CreateWindowExW(0, L"DragTest", L"", WS_CHILD | WS_VISIBLE, 150, 0, 150, 200, top, NULL, NULL, NULL);
    HWND inner = CreateWindowExW(0, L"DragTest", L"", WS_CHILD | WS_VISIBLE, 10, 10, 50, 50, child, NULL, NULL, NULL);
    target t; target_init(&t, DROPEFFECT_COPY);

    /* RegisterDragDrop / RevokeDragDrop */
    CHECK(RegisterDragDrop(child, &t.iface) == S_OK && t.refs == 2);
    CHECK(GetPropA(child, "OleDropTargetInterface") == (HANDLE)&t.iface);
    CHECK(RegisterDragDrop(child, &t.iface) == DRAGDROP_E_ALREADYREGISTERED);
    CHECK(RegisterDragDrop(top, NULL) == E_INVALIDARG);
    /* bug: an invalid window gave DRAGDROP_E_NOTREGISTERED (0x80040100) instead of DRAGDROP_E_INVALIDHWND */
    CHECK(RegisterDragDrop((HWND)0x1234, &t.iface) == DRAGDROP_E_INVALIDHWND);
    CHECK(RevokeDragDrop(top) == DRAGDROP_E_NOTREGISTERED);
    CHECK(RevokeDragDrop((HWND)0x1234) == DRAGDROP_E_INVALIDHWND);
    CHECK(RevokeDragDrop(child) == S_OK && t.refs == 1);
    CHECK(GetPropA(child, "OleDropTargetInterface") == NULL);
    CHECK(RevokeDragDrop(child) == DRAGDROP_E_NOTREGISTERED);
    /* RevokeDragDrop on a destroyed registered window returns DRAGDROP_E_INVALIDHWND */
    {
        HWND doomed = CreateWindowExW(0, L"DragTest", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(RegisterDragDrop(doomed, &t.iface) == S_OK && t.refs == 2);
        DestroyWindow(doomed);
        CHECK(RevokeDragDrop(doomed) == DRAGDROP_E_INVALIDHWND && t.refs == 1);
    }
    CHECK(RegisterDragDrop(child, &t.iface) == S_OK);

    /* DoDragDrop: arguments */
    dataobj d = { { &data_vtbl }, 1 };
    test_drag_helper(&d.iface);   /* without a compositor's drag the image is dropped with the next DoDragDrop */
    source s; memset(&s, 0, sizeof s); s.iface.lpVtbl = &source_vtbl; s.refs = 1;
    DWORD eff = 0xdead;
    CHECK(DoDragDrop(NULL, &s.iface, DROPEFFECT_COPY, &eff) == E_INVALIDARG);
    CHECK(DoDragDrop(&d.iface, NULL, DROPEFFECT_COPY, &eff) == E_INVALIDARG);
    CHECK(DoDragDrop(&d.iface, &s.iface, DROPEFFECT_COPY, NULL) == E_INVALIDARG);
    /* tracked by DoDragDrop: outside, over the left half (no target), into the child's descendant, drop */
    s.n = 3; s.path[0] = (POINT){ 10, 10 }; s.path[1] = (POINT){ 120, 150 }; s.path[2] = (POINT){ 265, 115 }; s.last = DRAGDROP_S_DROP;
    eff = 0xdead;
    CHECK(DoDragDrop(&d.iface, &s.iface, DROPEFFECT_COPY | DROPEFFECT_MOVE, &eff) == DRAGDROP_S_DROP && eff == DROPEFFECT_COPY);
    CHECK(t.enters == 1 && t.drops == 1 && t.leaves == 0 && t.last_allowed == (DROPEFFECT_COPY | DROPEFFECT_MOVE));
    CHECK(!lstrcmpW(t.text, L"dragged") && t.last_pt.x == 265 && t.last_pt.y == 115);
    CHECK(s.feedbacks >= 3 && s.last_feedback == DROPEFFECT_COPY);
    /* the source cancels over the target: DragLeave, DRAGDROP_S_CANCEL, no effect */
    target_init(&t, DROPEFFECT_COPY); t.refs = 2;
    s.step = 0; s.n = 2; s.path[0] = (POINT){ 265, 115 }; s.path[1] = (POINT){ 270, 120 }; s.last = DRAGDROP_S_CANCEL;
    CHECK(DoDragDrop(&d.iface, &s.iface, DROPEFFECT_COPY, &eff) == DRAGDROP_S_CANCEL && eff == DROPEFFECT_NONE);
    CHECK(t.enters == 1 && t.overs >= 1 && t.leaves == 1 && t.drops == 0);
    /* a target that takes nothing: DragLeave is called, effect is NONE, DoDragDrop returns DRAGDROP_S_DROP (Windows) */
    target_init(&t, DROPEFFECT_NONE); t.refs = 2;
    s.step = 0; s.n = 1; s.path[0] = (POINT){ 265, 115 }; s.last = DRAGDROP_S_DROP;
    {
        HCURSOR cur_before = GetCursor();
        CHECK(DoDragDrop(&d.iface, &s.iface, DROPEFFECT_COPY, &eff) == DRAGDROP_S_DROP && eff == DROPEFFECT_NONE);
        CHECK(GetCursor() == cur_before);
    }
    CHECK(t.enters == 1 && t.leaves == 1 && t.drops == 0 && s.last_feedback == DROPEFFECT_NONE);
    /* immediate DRAGDROP_S_DROP on first QueryContinueDrag still calls DragEnter + GiveFeedback + Drop */
    target_init(&t, DROPEFFECT_COPY); t.refs = 2;
    SetCursorPos(265, 115);
    s.step = 0; s.n = 0; s.last = DRAGDROP_S_DROP;
    CHECK(DoDragDrop(&d.iface, &s.iface, DROPEFFECT_COPY, &eff) == DRAGDROP_S_DROP && eff == DROPEFFECT_COPY);
    CHECK(t.enters == 1 && t.drops == 1 && t.leaves == 0);
    /* dropped where no target is: DRAGDROP_S_DROP with DROPEFFECT_NONE */
    target_init(&t, DROPEFFECT_COPY); t.refs = 2;
    s.step = 0; s.n = 1; s.path[0] = (POINT){ 120, 150 }; s.last = DRAGDROP_S_DROP;
    CHECK(DoDragDrop(&d.iface, &s.iface, DROPEFFECT_COPY, &eff) == DRAGDROP_S_DROP && eff == DROPEFFECT_NONE && t.enters == 0);

    /* drags from Wayland clients (the test hook's fake offer) */
    inject_t inject = (inject_t)GetProcAddress(GetModuleHandleW(L"ole32.dll"), "TitaniaInjectDrag");
    CHECK(inject != NULL);
    if (inject && inject(4, top, 0, 0, NULL, 0, NULL) != -2) {
        static const char items[] = "text/plain;charset=utf-8\0hello\0text/uri-list\0file:///tmp/titania-dnd-a.txt\r\n\0";
        char mime[128] = "";
        target_init(&t, DROPEFFECT_COPY); t.refs = 2;
        CHECK(inject(0, top, 20, 20, items, DROPEFFECT_COPY | DROPEFFECT_MOVE, NULL) == 0);   /* over the left half: no target */
        pump();
        CHECK(t.enters == 0 && inject(4, top, 0, 0, NULL, 0, mime) == 0);
        CHECK(inject(1, top, 175, 25, NULL, 0, NULL) == 1);   /* into the child's descendant: DragEnter on the child */
        pump();
        CHECK(t.enters == 1 && t.last_allowed == (DROPEFFECT_COPY | DROPEFFECT_MOVE) && (t.last_keys & MK_LBUTTON));
        CHECK(t.last_pt.x == 275 && t.last_pt.y == 125);
        CHECK(!lstrcmpW(t.text, L"hello") && t.nfiles == 1 && wcsstr(t.file, L"titania-dnd-a.txt") != NULL);
        CHECK(t.qi_dib == DV_E_FORMATETC && t.qi_gdi == DV_E_TYMED && t.nformats >= 3);
        CHECK(inject(4, top, 0, 0, NULL, 0, mime) == DROPEFFECT_COPY && !strcmp(mime, "text/uri-list"));   /* accepted */
        inject(1, top, 200, 30, NULL, 0, NULL);
        pump();
        CHECK(t.overs == 1 && t.enters == 1);
        inject(3, top, 200, 30, NULL, 0, NULL);
        pump();
        CHECK(t.drops == 1 && !(t.last_keys & MK_LBUTTON) && inject(5, top, 0, 0, NULL, 0, NULL) == DROPEFFECT_COPY);
        /* leave: DragLeave, nothing dropped */
        target_init(&t, DROPEFFECT_MOVE); t.refs = 2;
        inject(0, top, 175, 25, items, DROPEFFECT_COPY | DROPEFFECT_MOVE, NULL);
        pump();
        CHECK(t.enters == 1 && inject(4, top, 0, 0, NULL, 0, mime) == DROPEFFECT_MOVE);
        inject(2, top, 0, 0, NULL, 0, NULL);
        pump();
        CHECK(t.leaves == 1 && t.drops == 0 && inject(5, top, 0, 0, NULL, 0, NULL) == -1);
        /* the target refuses: the drop finishes with no effect and Drop is not called */
        target_init(&t, DROPEFFECT_NONE); t.refs = 2;
        inject(0, top, 175, 25, items, DROPEFFECT_COPY, NULL);
        inject(3, top, 175, 25, NULL, 0, NULL);
        pump();
        CHECK(t.enters == 1 && t.drops == 0 && t.leaves == 1 && inject(5, top, 0, 0, NULL, 0, NULL) == 0);
        /* text/html, text/rtf and a cut from a file manager (gnome-copied-files without text/uri-list) */
        static const char items2[] = "text/html\0<i>x</i>\0x-special/gnome-copied-files\0cut\nfile:///tmp/titania-dnd-b.txt\0text/rtf\0{\\rtf1 d}\0";
        target_init(&t, DROPEFFECT_MOVE); t.refs = 2;
        CHECK(inject(0, top, 175, 25, items2, DROPEFFECT_COPY | DROPEFFECT_MOVE, NULL) == 1);
        pump();
        CHECK(t.enters == 1 && t.nfiles == 1 && wcsstr(t.file, L"titania-dnd-b.txt") != NULL);
        CHECK(!strcmp(t.html, "<i>x</i>") && !strcmp(t.rtf, "{\\rtf1 d}") && t.pde == DROPEFFECT_MOVE);
        inject(2, top, 0, 0, NULL, 0, NULL);
        pump();
        /* the same with a copy (kde-cutselection "0"): Preferred DropEffect is a copy */
        static const char items3[] = "text/uri-list\0file:///tmp/titania-dnd-c.txt\0application/x-kde-cutselection\0" "0\0";
        target_init(&t, DROPEFFECT_COPY); t.refs = 2;
        inject(0, top, 175, 25, items3, DROPEFFECT_COPY, NULL);
        pump();
        CHECK(t.nfiles == 1 && (t.pde & DROPEFFECT_COPY) && !t.html[0]);
        inject(2, top, 0, 0, NULL, 0, NULL);
        pump();
        /* revoked: no target any more */
        RevokeDragDrop(child);
        CHECK(inject(0, top, 175, 25, items, DROPEFFECT_COPY, NULL) == 0);
    } else { CHECK(!test_hooks_on()); printf("oledrag: no test hook (TITANIA_TEST_HOOKS=1)\n"); }
    /* a press the compositor does not turn into a drag (here a serial it never gave): the release comes back
     * to us; bug: DoDragDrop kept reporting the button held and never returned */
    wltp_t wltp = (wltp_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestPointer");
    CHECK(wltp || !test_hooks_on());
    /* (Weston cancels the source of a drag it refuses; button 7: a compositor that ignores the request) */
    if (wltp && wltp(top, 1, 0, 7, FALSE, 0) && wltp(top, 50, 50, 0x110, TRUE, 4242)) {
        rsource r = { { &rsource_vtbl }, 1, 0, top, wltp };
        eff = 0xdead;
        test_drag_helper(&d.iface);   /* the image the window drew goes under the pointer (an icon surface) */
        CHECK(DoDragDrop(&d.iface, &r.iface, DROPEFFECT_COPY, &eff) == DRAGDROP_S_CANCEL && eff == DROPEFFECT_NONE);
        if (getenv("OLEDRAG_SEAT")) CHECK(wltp(top, 0, 0, 8, FALSE, 0) == (4 << 16 | 2));   /* a Wayland drag needs a seat */
        CHECK(r.calls >= 3 && r.calls < 300);
        if (r.calls < 3 || r.calls >= 300) printf("refused drag: %d calls\n", r.calls);
        wltp(top, 0, 0, 7, FALSE, 0);
        /* start_drag sent (the compositor refuses the serial): images over 1024x1024 keep their full
         * dimensions without an artificial downscale cap; the icon gets its commit after start_drag (tests/dragicon.awk) */
        IDragSourceHelper *sh = NULL;
        if (getenv("OLEDRAG_SEAT") && CoCreateInstance(&CLSID_DragDropHelper, NULL, CLSCTX_INPROC_SERVER, &IID_IDragSourceHelper, (void **)&sh) == S_OK) {
            SHDRAGIMAGE big = { { 2048, 1024 }, { 1000, 10 }, make_bitmap(2048, 1024), CLR_NONE };
            CHECK(IDragSourceHelper_InitializeFromBitmap(sh, &big, &d.iface) == S_OK);
            IDragSourceHelper_Release(sh);
            rsource r2 = { { &rsource_vtbl }, 1, 0, top, wltp };
            CHECK(wltp(top, 50, 50, 0x110, TRUE, 4244));
            CHECK(DoDragDrop(&d.iface, &r2.iface, DROPEFFECT_COPY, &eff) == DRAGDROP_S_CANCEL);
            CHECK(wltp(top, 0, 0, 8, FALSE, 0) == (2048 << 16 | 1024));
        }
    }
    DestroyWindow(inner);
    DestroyWindow(top);
    OleUninitialize();
    if (!fails) printf("OLEDRAG OK\n");
    return fails;
}
