/* ole32 drag and drop (src/oledrag.cpp): RegisterDragDrop / RevokeDragDrop, DoDragDrop's own mouse
 * tracking (a scripted IDropSource moves the cursor), and drags from Wayland clients delivered to an
 * IDropTarget with an IDataObject over the offer. Those are injected through Titania's test hook
 * (TITANIA_TEST_HOOKS=1), which feeds the same path as the wl_data_device listener. */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <shellapi.h>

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
static ULONG WINAPI d_release(IDataObject *This) { return InterlockedDecrement(&((dataobj *)This)->refs); }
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

static void pump(void) { MSG m; for (int i = 0; i < 5; i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); } }
typedef LONG (WINAPI *inject_t)(int, HWND, int, int, const char *, DWORD, char *);

int main(void)
{
    CHECK(OleInitialize(NULL) == S_OK);
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"DragTest";
    RegisterClassW(&wc);
    HWND top = CreateWindowExW(0, L"DragTest", L"drag", WS_POPUP | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, NULL, NULL);
    HWND child = CreateWindowExW(0, L"DragTest", L"", WS_CHILD | WS_VISIBLE, 150, 0, 150, 200, top, NULL, NULL, NULL);
    HWND inner = CreateWindowExW(0, L"DragTest", L"", WS_CHILD | WS_VISIBLE, 10, 10, 50, 50, child, NULL, NULL, NULL);
    target t; target_init(&t, DROPEFFECT_COPY);

    /* RegisterDragDrop / RevokeDragDrop */
    CHECK(RegisterDragDrop(child, &t.iface) == S_OK && t.refs == 2);
    CHECK(RegisterDragDrop(child, &t.iface) == DRAGDROP_E_ALREADYREGISTERED);
    CHECK(RegisterDragDrop(top, NULL) == E_INVALIDARG);
    /* bug: an invalid window gave DRAGDROP_E_NOTREGISTERED (0x80040100) instead of DRAGDROP_E_INVALIDHWND */
    CHECK(RegisterDragDrop((HWND)0x1234, &t.iface) == DRAGDROP_E_INVALIDHWND);
    CHECK(RevokeDragDrop(top) == DRAGDROP_E_NOTREGISTERED);
    CHECK(RevokeDragDrop((HWND)0x1234) == DRAGDROP_E_INVALIDHWND);
    CHECK(RevokeDragDrop(child) == S_OK && t.refs == 1);
    CHECK(RevokeDragDrop(child) == DRAGDROP_E_NOTREGISTERED);
    CHECK(RegisterDragDrop(child, &t.iface) == S_OK);

    /* DoDragDrop: arguments */
    dataobj d = { { &data_vtbl }, 1 };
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
    /* a target that takes nothing: dropping there is a cancel */
    target_init(&t, DROPEFFECT_NONE); t.refs = 2;
    s.step = 0; s.n = 1; s.path[0] = (POINT){ 265, 115 }; s.last = DRAGDROP_S_DROP;
    CHECK(DoDragDrop(&d.iface, &s.iface, DROPEFFECT_COPY, &eff) == DRAGDROP_S_CANCEL && eff == DROPEFFECT_NONE);
    CHECK(t.enters == 1 && t.leaves == 1 && t.drops == 0 && s.last_feedback == DROPEFFECT_NONE);
    /* dropped where no target is */
    target_init(&t, DROPEFFECT_COPY); t.refs = 2;
    s.step = 0; s.n = 1; s.path[0] = (POINT){ 120, 150 }; s.last = DRAGDROP_S_DROP;
    CHECK(DoDragDrop(&d.iface, &s.iface, DROPEFFECT_COPY, &eff) == DRAGDROP_S_CANCEL && eff == DROPEFFECT_NONE && t.enters == 0);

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
        /* revoked: no target any more */
        RevokeDragDrop(child);
        CHECK(inject(0, top, 175, 25, items, DROPEFFECT_COPY, NULL) == 0);
    } else printf("oledrag: no test hook (TITANIA_TEST_HOOKS=1)\n");
    DestroyWindow(inner);
    DestroyWindow(top);
    OleUninitialize();
    if (!fails) printf("OLEDRAG OK\n");
    return fails;
}
