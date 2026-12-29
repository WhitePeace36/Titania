/*
 * Hunt-12 Wave 5B (Part 1 — 5 P1s):
 *   H12T-1 (src/oleclip.cpp):   tt_probe_com_slots + AppCall + UnwindUndo (CloseClipboard / e->Release / ClipRef)
 *   H12T-2 (src/qedit.cpp):     off-lock fallible sample staging + tt_peek_copy, off-lock GetCurrentBuffer /
 *                               GetConnectedMediaType, tt_probe_com_slots + AppCall + UnwindUndo on cbb / nb
 *   H12T-6 (src/ktm.cpp):       cap buf_size, off-lock fallible staging via tt_peek_copy, swap under reg.mu
 *   H12T-7 (src/netprofm.cpp):  tt_probe_com_slots + AppCall on Advise QI, off-lock *cookie write + rollback
 *   H12T-9 (src/shelllink.cpp): ResolveShellLink probe + AppCall + UnwindUndo, PersistFile::Load off-lock name
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <ocidl.h>
#include <shlobj.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (err=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ------------------------------------------------------------------ SEH unwind helper */
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile DWORD g_seh_code = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK veh_unwind(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() == g_seh_tid &&
        g_seh_code != 0 &&
        ep->ExceptionRecord->ExceptionCode == g_seh_code) {
        g_seh_code = 0;
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *g_noaccess_page = NULL;

/* ================================================================== H12T-1: oleclip.cpp */

typedef struct {
    IEnumFORMATETC iface;
    LONG refs;
    int throw_on_next;
    int emitted;
    UINT cf;
} MockEnumFE;

static HRESULT WINAPI mefe_qi(IEnumFORMATETC *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumFORMATETC)) {
        *out = s;
        IEnumFORMATETC_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mefe_addref(IEnumFORMATETC *s) { return (ULONG)InterlockedIncrement(&((MockEnumFE *)s)->refs); }
static ULONG WINAPI mefe_release(IEnumFORMATETC *s) { return (ULONG)InterlockedDecrement(&((MockEnumFE *)s)->refs); }
static HRESULT WINAPI mefe_next(IEnumFORMATETC *s, ULONG n, FORMATETC *out, ULONG *fetched)
{
    MockEnumFE *m = (MockEnumFE *)s;
    if (m->throw_on_next) RaiseException(0xE1200002u, 0, 0, NULL);
    if (!n || m->emitted) {
        if (fetched) *fetched = 0;
        return S_FALSE;
    }
    m->emitted = 1;
    out[0].cfFormat = (CLIPFORMAT)m->cf;
    out[0].ptd = NULL;
    out[0].dwAspect = DVASPECT_CONTENT;
    out[0].lindex = -1;
    out[0].tymed = TYMED_HGLOBAL;
    if (fetched) *fetched = 1;
    return S_OK;
}
static HRESULT WINAPI mefe_skip(IEnumFORMATETC *s, ULONG n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI mefe_reset(IEnumFORMATETC *s) { ((MockEnumFE *)s)->emitted = 0; return S_OK; }
static HRESULT WINAPI mefe_clone(IEnumFORMATETC *s, IEnumFORMATETC **out) { (void)s; *out = NULL; return E_NOTIMPL; }
static IEnumFORMATETCVtbl g_mefe_vtbl = { mefe_qi, mefe_addref, mefe_release, mefe_next, mefe_skip, mefe_reset, mefe_clone };

typedef struct {
    void **vtbl;
    LONG refs;
    DWORD throw_copyto;
} MockStg;
static HRESULT WINAPI mstg_qi(MockStg *s, REFIID i, void **o) { (void)s; (void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mstg_ar(MockStg *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mstg_rl(MockStg *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mstg_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI mstg_copyto(MockStg *s, DWORD a, const IID *b, void *c, void *d)
{
    (void)a; (void)b; (void)c; (void)d;
    if (s->throw_copyto) RaiseException(s->throw_copyto, 0, 0, NULL);
    return S_OK;
}

typedef struct {
    IUnknown iface;
    LONG refs;
    HGLOBAL h_to_free;
} MockUnkRel;
static HRESULT WINAPI murel_qi(IUnknown *s, REFIID i, void **o) { (void)s; (void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI murel_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockUnkRel *)s)->refs); }
static ULONG WINAPI murel_rl(IUnknown *s)
{
    MockUnkRel *m = (MockUnkRel *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0 && m->h_to_free) { GlobalFree(m->h_to_free); m->h_to_free = NULL; }
    return (ULONG)r;
}
static IUnknownVtbl g_murel_vtbl = { murel_qi, murel_ar, murel_rl };

typedef struct {
    IStream iface;
    LONG refs;
    DWORD throw_write;
} MockThrowStream;
static HRESULT WINAPI mts_qi(IStream *s, REFIID i, void **o) { (void)s; (void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mts_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((MockThrowStream *)s)->refs); }
static ULONG WINAPI mts_rl(IStream *s) { return (ULONG)InterlockedDecrement(&((MockThrowStream *)s)->refs); }
static HRESULT WINAPI mts_read(IStream *s, void *p, ULONG n, ULONG *r) { (void)s; (void)p; (void)n; if (r) *r = 0; return E_NOTIMPL; }
static HRESULT WINAPI mts_write(IStream *s, const void *p, ULONG n, ULONG *w)
{
    MockThrowStream *m = (MockThrowStream *)s;
    (void)p; (void)n; (void)w;
    if (m->throw_write) RaiseException(m->throw_write, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mts_seek(IStream *s, LARGE_INTEGER a, DWORD b, ULARGE_INTEGER *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mts_setsize(IStream *s, ULARGE_INTEGER a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mts_copyto(IStream *s, IStream *a, ULARGE_INTEGER b, ULARGE_INTEGER *c, ULARGE_INTEGER *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mts_commit(IStream *s, DWORD a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mts_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mts_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mts_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mts_stat(IStream *s, STATSTG *a, DWORD b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mts_clone(IStream *s, IStream **a) { (void)s; (void)a; return E_NOTIMPL; }
static IStreamVtbl g_mts_vtbl = {
    mts_qi, mts_ar, mts_rl, mts_read, mts_write, mts_seek, mts_setsize,
    mts_copyto, mts_commit, mts_revert, mts_lock, mts_unlock, mts_stat, mts_clone
};

static LRESULT CALLBACK render_throw_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_RENDERFORMAT) RaiseException(0xE1200005u, 0, 0, NULL);
    return DefWindowProcW(h, msg, wp, lp);
}

typedef struct {
    IDataObject iface;
    LONG refs;
    int throw_on_enum;
    DWORD throw_on_getdata_code;
    MockEnumFE *en;
    MockStg *ret_stg;
    MockUnkRel *ret_hglob_rel;
} MockDataObj;

static HRESULT WINAPI mdo_qi(IDataObject *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) {
        *out = s;
        IDataObject_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdo_addref(IDataObject *s) { return (ULONG)InterlockedIncrement(&((MockDataObj *)s)->refs); }
static ULONG WINAPI mdo_release(IDataObject *s) { return (ULONG)InterlockedDecrement(&((MockDataObj *)s)->refs); }
static HRESULT WINAPI mdo_getdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m)
{
    MockDataObj *d = (MockDataObj *)s;
    if (d->throw_on_getdata_code) RaiseException(d->throw_on_getdata_code, 0, 0, NULL);
    if (d->ret_stg && (f->tymed & TYMED_ISTORAGE)) {
        InterlockedIncrement(&d->ret_stg->refs);
        m->tymed = TYMED_ISTORAGE;
        m->pstg = (IStorage *)d->ret_stg;
        m->pUnkForRelease = NULL;
        return S_OK;
    }
    if (d->ret_hglob_rel && (f->tymed & TYMED_HGLOBAL)) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        if (!hg) return E_OUTOFMEMORY;
        void *p = GlobalLock(hg);
        if (p) { memcpy(p, "H12T1_STREAM_OK", 16); GlobalUnlock(hg); }
        d->ret_hglob_rel->h_to_free = hg;
        InterlockedIncrement(&d->ret_hglob_rel->refs);
        m->tymed = TYMED_HGLOBAL;
        m->hGlobal = hg;
        m->pUnkForRelease = &d->ret_hglob_rel->iface;
        return S_OK;
    }
    return DV_E_FORMATETC;
}
static HRESULT WINAPI mdo_getdatahere(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdo_querygetdata(IDataObject *s, FORMATETC *f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mdo_canon(IDataObject *s, FORMATETC *i, FORMATETC *o) { (void)s; (void)i; (void)o; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI mdo_setdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)s; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enum(IDataObject *s, DWORD dir, IEnumFORMATETC **out)
{
    MockDataObj *d = (MockDataObj *)s;
    (void)dir;
    if (d->throw_on_enum) RaiseException(0xE1200001u, 0, 0, NULL);
    d->en->emitted = 0;
    InterlockedIncrement(&d->en->refs);
    *out = &d->en->iface;
    return S_OK;
}
static HRESULT WINAPI mdo_dadvise(IDataObject *s, FORMATETC *f, DWORD a, IAdviseSink *k, DWORD *c) { (void)s; (void)f; (void)a; (void)k; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mdo_dunadvise(IDataObject *s, DWORD c) { (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mdo_enumdadvise(IDataObject *s, IEnumSTATDATA **o) { (void)s; (void)o; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_mdo_vtbl = {
    mdo_qi, mdo_addref, mdo_release, mdo_getdata, mdo_getdatahere, mdo_querygetdata,
    mdo_canon, mdo_setdata, mdo_enum, mdo_dadvise, mdo_dunadvise, mdo_enumdadvise
};

static void test_h12t1_oleclip(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize");

    /* 1a: corrupt guest IDataObject vtable -> clean error, no crash, clipboard not locked */
    IDataObjectVtbl bad_vtbl = g_mdo_vtbl;
    bad_vtbl.EnumFormatEtc = NULL;
    MockDataObj bad_do = { { &bad_vtbl }, 1, 0, 0, NULL, NULL, NULL };
    HRESULT hr = OleSetClipboard(&bad_do.iface);
    CHECK(FAILED(hr), "H12T-1a: corrupt IDataObject NULL EnumFormatEtc should fail, got 0x%08lx", (unsigned long)hr);

    struct { void *vtbl; } unmapped_do = { g_noaccess_page };
    hr = OleSetClipboard((IDataObject *)&unmapped_do);
    CHECK(FAILED(hr), "H12T-1a: unmapped vtable IDataObject should fail, got 0x%08lx", (unsigned long)hr);

    /* 1b: SEH unwind from data->EnumFormatEtc -> CloseClipboard must have run */
    MockDataObj do_enum_throw = { { &g_mdo_vtbl }, 1, 1, 0, NULL, NULL, NULL };
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = 0xE1200001u;
    if (setjmp(g_seh_jmp) == 0) {
        OleSetClipboard(&do_enum_throw.iface);
    }
    g_seh_code = 0;
    CHECK(g_seh_caught == 1, "H12T-1b: expected SEH unwind from EnumFormatEtc");
    /* If clipboard was left open, OpenClipboard(NULL) from another window or GetOpenClipboardWindow() detects it! */
    HWND open_w = GetOpenClipboardWindow();
    CHECK(open_w == NULL, "H12T-1b: clipboard stayed open after EnumFormatEtc SEH unwind (owner=%p)", (void *)open_w);
    if (open_w) CloseClipboard();

    /* 1c: SEH unwind from e->Next -> CloseClipboard AND e->Release must have run */
    MockEnumFE en_throw = { { &g_mefe_vtbl }, 0, 1, 0, CF_UNICODETEXT };
    MockDataObj do_next_throw = { { &g_mdo_vtbl }, 1, 0, 0, &en_throw, NULL, NULL };
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = 0xE1200002u;
    if (setjmp(g_seh_jmp) == 0) {
        OleSetClipboard(&do_next_throw.iface);
    }
    g_seh_code = 0;
    CHECK(g_seh_caught == 1, "H12T-1c: expected SEH unwind from IEnumFORMATETC::Next");
    open_w = GetOpenClipboardWindow();
    CHECK(open_w == NULL, "H12T-1c: clipboard stayed open after e->Next SEH unwind (owner=%p)", (void *)open_w);
    if (open_w) CloseClipboard();
    CHECK(en_throw.refs == 0, "H12T-1c: IEnumFORMATETC leaked on Next SEH unwind (refs=%ld)", (long)en_throw.refs);

    /* 1d: ClipData::GetData SEH unwind -> ClipRef must unpin ClipBox so data_obj is released */
    MockEnumFE en_ok = { { &g_mefe_vtbl }, 0, 0, 0, CF_UNICODETEXT };
    MockDataObj do_gd_throw = { { &g_mdo_vtbl }, 0, 0, 0xE1200003u, &en_ok, NULL, NULL };
    hr = OleSetClipboard(&do_gd_throw.iface);
    CHECK(hr == S_OK && do_gd_throw.refs == 1, "H12T-1d: OleSetClipboard hr=0x%08lx refs=%ld", (unsigned long)hr, (long)do_gd_throw.refs);
    IDataObject *clip_do = NULL;
    hr = OleGetClipboard(&clip_do);
    CHECK(hr == S_OK && clip_do != NULL, "H12T-1d: OleGetClipboard hr=0x%08lx", (unsigned long)hr);
    if (clip_do) {
        FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM med = { 0 };
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_code = 0xE1200003u;
        if (setjmp(g_seh_jmp) == 0) {
            IDataObject_GetData(clip_do, &fe, &med);
        }
        g_seh_code = 0;
        CHECK(g_seh_caught == 1, "H12T-1d: expected SEH unwind from ClipData::GetData");
        IDataObject_Release(clip_do);
    }
    CHECK(OleSetClipboard(NULL) == S_OK, "H12T-1d: OleSetClipboard(NULL)");
    CHECK(do_gd_throw.refs == 0, "H12T-1d: ClipRef leaked ClipBox/IDataObject on GetData SEH unwind (refs=%ld)", (long)do_gd_throw.refs);

    /* 1e: OleFlushClipboard SEH unwind -> CloseClipboard AND ClipRef unpin must run */
    MockDataObj do_flush_throw = { { &g_mdo_vtbl }, 0, 0, 0xE1200004u, &en_ok, NULL, NULL };
    hr = OleSetClipboard(&do_flush_throw.iface);
    CHECK(hr == S_OK && do_flush_throw.refs == 1, "H12T-1e: OleSetClipboard hr=0x%08lx", (unsigned long)hr);
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = 0xE1200004u;
    if (setjmp(g_seh_jmp) == 0) {
        OleFlushClipboard();
    }
    g_seh_code = 0;
    CHECK(g_seh_caught == 1, "H12T-1e: expected SEH unwind from OleFlushClipboard");
    open_w = GetOpenClipboardWindow();
    CHECK(open_w == NULL, "H12T-1e: clipboard stayed open after OleFlushClipboard SEH unwind");
    if (open_w) CloseClipboard();
    CHECK(OleSetClipboard(NULL) == S_OK, "H12T-1e: OleSetClipboard(NULL)");
    CHECK(do_flush_throw.refs == 0, "H12T-1e: ClipBox leaked after OleFlushClipboard SEH unwind (refs=%ld)", (long)do_flush_throw.refs);

    /* 1f (Review #2): ClipData::GetData WM_RENDERFORMAT SEH unwind -> CloseClipboard must run */
    {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = render_throw_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"H12T1RenderThrowCls";
        RegisterClassW(&wc);
        HWND rw = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
        CHECK(rw != NULL, "H12T-1f: CreateWindowExW");
        if (rw) {
            CHECK(OpenClipboard(rw) && EmptyClipboard(), "H12T-1f: Open/EmptyClipboard");
            SetClipboardData(CF_UNICODETEXT, NULL);
            CHECK(CloseClipboard(), "H12T-1f: CloseClipboard");
            IDataObject *cdo = NULL;
            CHECK(OleGetClipboard(&cdo) == S_OK && cdo != NULL, "H12T-1f: OleGetClipboard");
            if (cdo) {
                FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                STGMEDIUM med = { 0 };
                g_seh_caught = 0;
                g_seh_tid = GetCurrentThreadId();
                g_seh_code = 0xE1200005u;
                if (setjmp(g_seh_jmp) == 0) {
                    IDataObject_GetData(cdo, &fe, &med);
                }
                g_seh_code = 0;
                CHECK(g_seh_caught == 1, "H12T-1f: expected SEH unwind from WM_RENDERFORMAT");
                open_w = GetOpenClipboardWindow();
                CHECK(open_w == NULL, "H12T-1f: clipboard stayed open after WM_RENDERFORMAT unwind (owner=%p)", (void *)open_w);
                if (open_w) CloseClipboard();
                IDataObject_Release(cdo);
            }
            if (OpenClipboard(NULL)) { EmptyClipboard(); CloseClipboard(); }
            DestroyWindow(rw);
        }
    }

    /* 1g (Review #3): ClipData::GetDataHere TYMED_ISTORAGE corrupt m->h & CopyTo SEH unwind + TYMED_ISTREAM Write unwind */
    {
        void *stg_vtbl[10];
        for (int i = 0; i < 10; i++) stg_vtbl[i] = (void *)mstg_stub;
        stg_vtbl[0] = (void *)mstg_qi;
        stg_vtbl[1] = (void *)mstg_ar;
        stg_vtbl[2] = (void *)mstg_rl;
        stg_vtbl[7] = (void *)mstg_copyto;
        MockStg src_stg = { stg_vtbl, 0, 0xE1200006u };
        MockStg dst_stg = { stg_vtbl, 1, 0 };
        MockUnkRel hrel = { { &g_murel_vtbl }, 0, NULL };
        MockDataObj do_gdh = { { &g_mdo_vtbl }, 0, 0, 0, &en_ok, &src_stg, &hrel };
        CHECK(OleSetClipboard(&do_gdh.iface) == S_OK, "H12T-1g: OleSetClipboard");
        IDataObject *cdo = NULL;
        CHECK(OleGetClipboard(&cdo) == S_OK && cdo != NULL, "H12T-1g: OleGetClipboard");
        if (cdo) {
            FORMATETC fe_stg = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_ISTORAGE };
            struct { void *vtbl; } bad_stg = { g_noaccess_page };
            STGMEDIUM m_bad = { 0 };
            m_bad.tymed = TYMED_ISTORAGE;
            m_bad.pstg = (IStorage *)&bad_stg;
            hr = IDataObject_GetDataHere(cdo, &fe_stg, &m_bad);
            CHECK(hr == E_INVALIDARG && src_stg.refs == 0,
                  "H12T-1g: GetDataHere(ISTORAGE corrupt dst) expected E_INVALIDARG refs=0, got 0x%08lx refs=%ld",
                  (unsigned long)hr, (long)src_stg.refs);

            STGMEDIUM m_good = { 0 };
            m_good.tymed = TYMED_ISTORAGE;
            m_good.pstg = (IStorage *)&dst_stg;
            g_seh_caught = 0;
            g_seh_tid = GetCurrentThreadId();
            g_seh_code = 0xE1200006u;
            if (setjmp(g_seh_jmp) == 0) {
                IDataObject_GetDataHere(cdo, &fe_stg, &m_good);
            }
            g_seh_code = 0;
            CHECK(g_seh_caught == 1 && src_stg.refs == 0,
                  "H12T-1g: GetDataHere(ISTORAGE CopyTo unwind) caught=%ld src_stg.refs=%ld",
                  (long)g_seh_caught, (long)src_stg.refs);

            FORMATETC fe_stm = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
            MockThrowStream tstm = { { &g_mts_vtbl }, 1, 0xE1200007u };
            STGMEDIUM m_stm = { 0 };
            m_stm.tymed = TYMED_ISTREAM;
            m_stm.pstm = &tstm.iface;
            g_seh_caught = 0;
            g_seh_tid = GetCurrentThreadId();
            g_seh_code = 0xE1200007u;
            if (setjmp(g_seh_jmp) == 0) {
                IDataObject_GetDataHere(cdo, &fe_stm, &m_stm);
            }
            g_seh_code = 0;
            CHECK(g_seh_caught == 1 && hrel.refs == 0 && hrel.h_to_free == NULL,
                  "H12T-1g: GetDataHere(ISTREAM Write unwind) caught=%ld hrel.refs=%ld",
                  (long)g_seh_caught, (long)hrel.refs);

            IDataObject_Release(cdo);
        }
        CHECK(OleSetClipboard(NULL) == S_OK && do_gdh.refs == 0, "H12T-1g: cleanup refs=%ld", (long)do_gdh.refs);
    }

    OleUninitialize();
}

/* ================================================================== H12T-2: qedit.cpp */

static const CLSID CLSID_SampleGrabber_t = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const IID IID_ISampleGrabber_t    = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92, 0xad, 0x02, 0x66, 0xb5, 0xd7, 0xc7, 0x8f } };
static const IID IID_IBaseFilter_t       = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const IID IID_IMemInputPin_t      = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const IID IID_IPin_t              = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MEDIATYPE_Video_t      = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MEDIASUBTYPE_RGB24_t   = { 0xe436eb7d, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_t;

typedef struct ISampleGrabberCB_t ISampleGrabberCB_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISampleGrabberCB_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISampleGrabberCB_t *);
    ULONG (WINAPI *Release)(ISampleGrabberCB_t *);
    HRESULT (WINAPI *SampleCB)(ISampleGrabberCB_t *, double, void *);
    HRESULT (WINAPI *BufferCB)(ISampleGrabberCB_t *, double, BYTE *, LONG);
} ISampleGrabberCB_Vtbl_t;
struct ISampleGrabberCB_t { ISampleGrabberCB_Vtbl_t *lpVtbl; };

typedef struct ISampleGrabber_t ISampleGrabber_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISampleGrabber_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISampleGrabber_t *);
    ULONG (WINAPI *Release)(ISampleGrabber_t *);
    HRESULT (WINAPI *SetOneShot)(ISampleGrabber_t *, BOOL);
    HRESULT (WINAPI *SetMediaType)(ISampleGrabber_t *, const AM_MEDIA_TYPE_t *);
    HRESULT (WINAPI *GetConnectedMediaType)(ISampleGrabber_t *, AM_MEDIA_TYPE_t *);
    HRESULT (WINAPI *SetBufferSamples)(ISampleGrabber_t *, BOOL);
    HRESULT (WINAPI *GetCurrentBuffer)(ISampleGrabber_t *, LONG *, LONG *);
    HRESULT (WINAPI *GetCurrentSample)(ISampleGrabber_t *, void **);
    HRESULT (WINAPI *SetCallback)(ISampleGrabber_t *, ISampleGrabberCB_t *, LONG);
} ISampleGrabber_Vtbl_t;
struct ISampleGrabber_t { ISampleGrabber_Vtbl_t *lpVtbl; };

typedef struct IPin_t IPin_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPin_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IPin_t *);
    ULONG (WINAPI *Release)(IPin_t *);
    HRESULT (WINAPI *Connect)(IPin_t *, IPin_t *, const AM_MEDIA_TYPE_t *);
    HRESULT (WINAPI *ReceiveConnection)(IPin_t *, IPin_t *, const AM_MEDIA_TYPE_t *);
    HRESULT (WINAPI *Disconnect)(IPin_t *);
    HRESULT (WINAPI *ConnectedTo)(IPin_t *, IPin_t **);
    HRESULT (WINAPI *ConnectionMediaType)(IPin_t *, AM_MEDIA_TYPE_t *);
    HRESULT (WINAPI *QueryPinInfo)(IPin_t *, void *);
    HRESULT (WINAPI *QueryDirection)(IPin_t *, int *);
    HRESULT (WINAPI *QueryId)(IPin_t *, LPWSTR *);
    HRESULT (WINAPI *QueryAccept)(IPin_t *, const AM_MEDIA_TYPE_t *);
    HRESULT (WINAPI *EnumMediaTypes)(IPin_t *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(IPin_t *, IPin_t **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(IPin_t *);
    HRESULT (WINAPI *BeginFlush)(IPin_t *);
    HRESULT (WINAPI *EndFlush)(IPin_t *);
    HRESULT (WINAPI *NewSegment)(IPin_t *, LONGLONG, LONGLONG, double);
} IPin_Vtbl_t;
struct IPin_t { IPin_Vtbl_t *lpVtbl; };

typedef struct IBaseFilter_t IBaseFilter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBaseFilter_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IBaseFilter_t *);
    ULONG (WINAPI *Release)(IBaseFilter_t *);
    HRESULT (WINAPI *GetClassID)(IBaseFilter_t *, CLSID *);
    HRESULT (WINAPI *Stop)(IBaseFilter_t *);
    HRESULT (WINAPI *Pause)(IBaseFilter_t *);
    HRESULT (WINAPI *Run)(IBaseFilter_t *, LONGLONG);
    HRESULT (WINAPI *GetState)(IBaseFilter_t *, DWORD, int *);
    HRESULT (WINAPI *SetSyncSource)(IBaseFilter_t *, void *);
    HRESULT (WINAPI *GetSyncSource)(IBaseFilter_t *, void **);
    HRESULT (WINAPI *EnumPins)(IBaseFilter_t *, void **);
    HRESULT (WINAPI *FindPin)(IBaseFilter_t *, LPCWSTR, IPin_t **);
} IBaseFilter_Vtbl_t;
struct IBaseFilter_t { IBaseFilter_Vtbl_t *lpVtbl; };

typedef struct IMemInputPin_t IMemInputPin_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMemInputPin_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMemInputPin_t *);
    ULONG (WINAPI *Release)(IMemInputPin_t *);
    HRESULT (WINAPI *GetAllocator)(IMemInputPin_t *, void **);
    HRESULT (WINAPI *NotifyAllocator)(IMemInputPin_t *, void *, BOOL);
    HRESULT (WINAPI *GetAllocatorRequirements)(IMemInputPin_t *, void *);
    HRESULT (WINAPI *Receive)(IMemInputPin_t *, void *);
    HRESULT (WINAPI *ReceiveMultiple)(IMemInputPin_t *, void **, LONG, LONG *);
    HRESULT (WINAPI *ReceiveCanBlock)(IMemInputPin_t *);
} IMemInputPin_Vtbl_t;
struct IMemInputPin_t { IMemInputPin_Vtbl_t *lpVtbl; };

typedef struct IMediaSample_t IMediaSample_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaSample_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMediaSample_t *);
    ULONG (WINAPI *Release)(IMediaSample_t *);
    HRESULT (WINAPI *GetPointer)(IMediaSample_t *, BYTE **);
    LONG (WINAPI *GetSize)(IMediaSample_t *);
    HRESULT (WINAPI *GetTime)(IMediaSample_t *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *SetTime)(IMediaSample_t *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *IsSyncPoint)(IMediaSample_t *);
    HRESULT (WINAPI *SetSyncPoint)(IMediaSample_t *, BOOL);
    HRESULT (WINAPI *IsPreroll)(IMediaSample_t *);
    HRESULT (WINAPI *SetPreroll)(IMediaSample_t *, BOOL);
    LONG (WINAPI *GetActualDataLength)(IMediaSample_t *);
    HRESULT (WINAPI *SetActualDataLength)(IMediaSample_t *, LONG);
} IMediaSample_Vtbl_t;
struct IMediaSample_t { IMediaSample_Vtbl_t *lpVtbl; BYTE *ptr; LONG len; };

static HRESULT WINAPI ms_qi(IMediaSample_t *s, REFIID i, void **o) { (void)s; (void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_ar(IMediaSample_t *s) { (void)s; return 1; }
static ULONG WINAPI ms_rl(IMediaSample_t *s) { (void)s; return 1; }
static HRESULT WINAPI ms_getptr(IMediaSample_t *s, BYTE **p) { *p = s->ptr; return S_OK; }
static LONG WINAPI ms_getsize(IMediaSample_t *s) { return s->len; }
static HRESULT WINAPI ms_gettime(IMediaSample_t *s, LONGLONG *a, LONGLONG *b) { (void)s; *a = 0; *b = 10000; return S_OK; }
static HRESULT WINAPI ms_settime(IMediaSample_t *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI ms_ret0(IMediaSample_t *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms_setb(IMediaSample_t *s, BOOL v) { (void)s; (void)v; return S_OK; }
static LONG WINAPI ms_getlen(IMediaSample_t *s) { return s->len; }
static HRESULT WINAPI ms_setlen(IMediaSample_t *s, LONG n) { s->len = n; return S_OK; }
static IMediaSample_Vtbl_t g_ms_vtbl = {
    ms_qi, ms_ar, ms_rl, ms_getptr, ms_getsize, ms_gettime, ms_settime,
    ms_ret0, ms_setb, ms_ret0, ms_setb, ms_getlen, ms_setlen
};

typedef struct {
    ISampleGrabberCB_t iface;
    LONG refs;
    DWORD throw_addref;
    DWORD throw_cb;
} MockGrabCB;

static HRESULT WINAPI mgcb_qi(ISampleGrabberCB_t *s, REFIID i, void **o) { (void)s; (void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mgcb_ar(ISampleGrabberCB_t *s)
{
    MockGrabCB *m = (MockGrabCB *)s;
    if (m->throw_addref) RaiseException(m->throw_addref, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mgcb_rl(ISampleGrabberCB_t *s) { return (ULONG)InterlockedDecrement(&((MockGrabCB *)s)->refs); }
static HRESULT WINAPI mgcb_sample(ISampleGrabberCB_t *s, double t, void *smp)
{
    MockGrabCB *m = (MockGrabCB *)s;
    (void)t; (void)smp;
    if (m->throw_cb) RaiseException(m->throw_cb, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mgcb_buffer(ISampleGrabberCB_t *s, double t, BYTE *b, LONG n)
{
    MockGrabCB *m = (MockGrabCB *)s;
    (void)t; (void)b; (void)n;
    if (m->throw_cb) RaiseException(m->throw_cb, 0, 0, NULL);
    return S_OK;
}
static ISampleGrabberCB_Vtbl_t g_mgcb_vtbl = { mgcb_qi, mgcb_ar, mgcb_rl, mgcb_sample, mgcb_buffer };

/* Minimal mock output IPin so we can connect to SampleGrabber's Input pin */
typedef struct { IPin_t iface; LONG refs; } MockOutPin;
static HRESULT WINAPI mop_qi(IPin_t *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IPin_t)) { *o = s; InterlockedIncrement(&((MockOutPin *)s)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mop_ar(IPin_t *s) { return (ULONG)InterlockedIncrement(&((MockOutPin *)s)->refs); }
static ULONG WINAPI mop_rl(IPin_t *s) { return (ULONG)InterlockedDecrement(&((MockOutPin *)s)->refs); }
static HRESULT WINAPI mop_dir(IPin_t *s, int *d) { (void)s; *d = 1 /* PINDIR_OUTPUT */; return S_OK; }
static HRESULT WINAPI mop_stub1(IPin_t *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mop_stub2(IPin_t *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mop_stub0(IPin_t *s) { (void)s; return S_OK; }
static HRESULT WINAPI mop_seg(IPin_t *s, LONGLONG a, LONGLONG b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }
static IPin_Vtbl_t g_mop_vtbl = {
    mop_qi, mop_ar, mop_rl,
    (HRESULT (WINAPI *)(IPin_t *, IPin_t *, const AM_MEDIA_TYPE_t *))mop_stub2,
    (HRESULT (WINAPI *)(IPin_t *, IPin_t *, const AM_MEDIA_TYPE_t *))mop_stub2,
    mop_stub0,
    (HRESULT (WINAPI *)(IPin_t *, IPin_t **))mop_stub1,
    (HRESULT (WINAPI *)(IPin_t *, AM_MEDIA_TYPE_t *))mop_stub1,
    mop_stub1, mop_dir,
    (HRESULT (WINAPI *)(IPin_t *, LPWSTR *))mop_stub1,
    (HRESULT (WINAPI *)(IPin_t *, const AM_MEDIA_TYPE_t *))mop_stub1,
    (HRESULT (WINAPI *)(IPin_t *, void **))mop_stub1,
    (HRESULT (WINAPI *)(IPin_t *, IPin_t **, ULONG *))mop_stub2,
    mop_stub0, mop_stub0, mop_stub0, mop_seg
};

static void test_h12t2_qedit(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx(qedit)");
    ISampleGrabber_t *sg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SampleGrabber_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISampleGrabber_t, (void **)&sg);
    CHECK(hr == S_OK && sg != NULL, "H12T-2: CoCreateInstance(SampleGrabber) hr=0x%08lx", (unsigned long)hr);
    if (!sg) { CoUninitialize(); return; }

    IBaseFilter_t *flt = NULL;
    IPin_t *in_pin = NULL;
    IMemInputPin_t *mip = NULL;
    CHECK(sg->lpVtbl->QueryInterface(sg, &IID_IBaseFilter_t, (void **)&flt) == S_OK && flt, "H12T-2: QI IBaseFilter");
    CHECK(flt && flt->lpVtbl->FindPin(flt, L"In", &in_pin) == S_OK && in_pin, "H12T-2: FindPin In");
    CHECK(in_pin && in_pin->lpVtbl->QueryInterface(in_pin, &IID_IMemInputPin_t, (void **)&mip) == S_OK && mip, "H12T-2: QI IMemInputPin");

    /* 2a: SetCallback corrupt vtable & AddRef SEH unwind */
    ISampleGrabberCB_Vtbl_t bad_cb_vtbl = g_mgcb_vtbl;
    bad_cb_vtbl.SampleCB = NULL;
    MockGrabCB bad_cb = { { &bad_cb_vtbl }, 1, 0, 0 };
    hr = sg->lpVtbl->SetCallback(sg, &bad_cb.iface, 0);
    CHECK(FAILED(hr), "H12T-2a: SetCallback with NULL SampleCB slot must fail, got 0x%08lx", (unsigned long)hr);

    struct { void *vtbl; } unmapped_cb = { g_noaccess_page };
    hr = sg->lpVtbl->SetCallback(sg, (ISampleGrabberCB_t *)&unmapped_cb, 0);
    CHECK(FAILED(hr), "H12T-2a: SetCallback with unmapped vtable must fail, got 0x%08lx", (unsigned long)hr);

    MockGrabCB throw_ar_cb = { { &g_mgcb_vtbl }, 1, 0xE1200010u, 0 };
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = 0xE1200010u;
    if (setjmp(g_seh_jmp) == 0) {
        sg->lpVtbl->SetCallback(sg, &throw_ar_cb.iface, 0);
    }
    g_seh_code = 0;
    CHECK(g_seh_caught == 1, "H12T-2a: expected SEH unwind from SetCallback AddRef");

    /* 2b: Receive SampleCB & BufferCB SEH unwind -> cbb->unpin() must run (no ref leak!) */
    BYTE payload[16] = "H12T2_SAMPLE_OK";
    IMediaSample_t good_smp = { &g_ms_vtbl, payload, 16 };
    for (LONG which = 0; which <= 1; which++) {
        MockGrabCB cb = { { &g_mgcb_vtbl }, 1, 0, (DWORD)(0xE1200011u + which) };
        CHECK(sg->lpVtbl->SetCallback(sg, &cb.iface, which) == S_OK && cb.refs == 2,
              "H12T-2b: SetCallback(%ld) refs=%ld", (long)which, (long)cb.refs);
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_code = (DWORD)(0xE1200011u + which);
        if (setjmp(g_seh_jmp) == 0 && mip) {
            mip->lpVtbl->Receive(mip, &good_smp);
        }
        g_seh_code = 0;
        CHECK(g_seh_caught == 1, "H12T-2b: expected SEH unwind from cb(%ld)", (long)which);
        CHECK(sg->lpVtbl->SetCallback(sg, NULL, which) == S_OK, "H12T-2b: clear cb(%ld)", (long)which);
        CHECK(cb.refs == 1, "H12T-2b: GrabCbBox leaked cb ref on which=%ld SEH unwind (refs=%ld)", (long)which, (long)cb.refs);
    }

    /* 2c: SetBufferSamples(TRUE) + Receive with PAGE_NOACCESS buffer (raises AV off-lock) & huge length */
    CHECK(sg->lpVtbl->SetBufferSamples(sg, TRUE) == S_OK, "H12T-2c: SetBufferSamples(TRUE)");
    IMediaSample_t bad_ptr_smp = { &g_ms_vtbl, (BYTE *)g_noaccess_page, 64 };
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = STATUS_ACCESS_VIOLATION;
    if (setjmp(g_seh_jmp) == 0 && mip) {
        mip->lpVtbl->Receive(mip, &bad_ptr_smp);
    }
    g_seh_code = 0;
    CHECK(g_seh_caught == 1, "H12T-2c: Receive(PAGE_NOACCESS) expected AV off-lock, caught=%ld", (long)g_seh_caught);

    IMediaSample_t huge_smp = { &g_ms_vtbl, payload, 0x40000000 };
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = STATUS_ACCESS_VIOLATION;
    hr = E_FAIL;
    if (setjmp(g_seh_jmp) == 0 && mip) {
        hr = mip->lpVtbl->Receive(mip, &huge_smp);
    }
    g_seh_code = 0;
    CHECK(g_seh_caught == 1 || hr == E_OUTOFMEMORY,
          "H12T-2c: Receive(1 GiB off 16B stack) expected AV or E_OUTOFMEMORY, caught=%ld hr=0x%08lx",
          (long)g_seh_caught, (unsigned long)hr);

    /* Valid sample buffered */
    hr = mip ? mip->lpVtbl->Receive(mip, &good_smp) : E_FAIL;
    CHECK(hr == S_OK, "H12T-2c: Receive(valid) hr=0x%08lx", (unsigned long)hr);

    /* 2d: GetCurrentBuffer with PAGE_NOACCESS buf/size -> raises AV off-lock without leaking/wedging lock */
    BYTE out_buf[32] = { 0 };
    LONG sz = 64;
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = STATUS_ACCESS_VIOLATION;
    if (setjmp(g_seh_jmp) == 0) {
        sg->lpVtbl->GetCurrentBuffer(sg, &sz, (LONG *)g_noaccess_page);
    }
    g_seh_code = 0;
    CHECK(g_seh_caught == 1, "H12T-2d: GetCurrentBuffer(bad buf) expected AV off-lock, caught=%ld", (long)g_seh_caught);

    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = STATUS_ACCESS_VIOLATION;
    if (setjmp(g_seh_jmp) == 0) {
        sg->lpVtbl->GetCurrentBuffer(sg, (LONG *)g_noaccess_page, NULL);
    }
    g_seh_code = 0;
    CHECK(g_seh_caught == 1, "H12T-2d: GetCurrentBuffer(bad size, NULL) expected AV off-lock, caught=%ld", (long)g_seh_caught);

    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = STATUS_ACCESS_VIOLATION;
    if (setjmp(g_seh_jmp) == 0) {
        sg->lpVtbl->GetCurrentBuffer(sg, (LONG *)g_noaccess_page, (LONG *)out_buf);
    }
    g_seh_code = 0;
    CHECK(g_seh_caught == 1, "H12T-2d: GetCurrentBuffer(bad size, buf) expected AV off-lock, caught=%ld", (long)g_seh_caught);

    sz = sizeof(out_buf);
    hr = sg->lpVtbl->GetCurrentBuffer(sg, &sz, (LONG *)out_buf);
    CHECK(hr == S_OK && sz == 16 && memcmp(out_buf, payload, 16) == 0,
          "H12T-2d: GetCurrentBuffer(valid) hr=0x%08lx sz=%ld", (unsigned long)hr, (long)sz);

    /* 2e: GetConnectedMediaType with PAGE_NOACCESS mt & pUnk ordering/unwind (Review #4) */
    MockOutPin out_pin = { { &g_mop_vtbl }, 1 };
    MockGrabCB mt_unk = { { &g_mgcb_vtbl }, 1, 0, 0 };
    BYTE fmt_bytes[16] = "H12T2_FMT_BYTES";
    AM_MEDIA_TYPE_t conn_mt;
    memset(&conn_mt, 0, sizeof(conn_mt));
    conn_mt.majortype = MEDIATYPE_Video_t;
    conn_mt.subtype = MEDIASUBTYPE_RGB24_t;
    conn_mt.bFixedSizeSamples = TRUE;
    conn_mt.lSampleSize = 16;
    conn_mt.pUnk = (IUnknown *)&mt_unk.iface;
    conn_mt.cbFormat = sizeof(fmt_bytes);
    conn_mt.pbFormat = fmt_bytes;
    if (in_pin) {
        hr = in_pin->lpVtbl->ReceiveConnection(in_pin, &out_pin.iface, &conn_mt);
        CHECK(hr == S_OK, "H12T-2e: ReceiveConnection hr=0x%08lx", (unsigned long)hr);
        LONG refs_before = mt_unk.refs;
        hr = sg->lpVtbl->GetConnectedMediaType(sg, (AM_MEDIA_TYPE_t *)g_noaccess_page);
        CHECK(hr == E_POINTER && mt_unk.refs == refs_before,
              "H12T-2e: GetConnectedMediaType(PAGE_NOACCESS) expected E_POINTER refs=%ld, got 0x%08lx refs=%ld",
              (long)refs_before, (unsigned long)hr, (long)mt_unk.refs);

        /* Review #4: pUnk->AddRef() SEH unwind must happen BEFORE writing *mt and must not leak pbFormat */
        AM_MEDIA_TYPE_t got_mt;
        memset(&got_mt, 0, sizeof(got_mt));
        mt_unk.throw_addref = 0xE1200015u;
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_code = 0xE1200015u;
        if (setjmp(g_seh_jmp) == 0) {
            sg->lpVtbl->GetConnectedMediaType(sg, &got_mt);
        }
        g_seh_code = 0;
        mt_unk.throw_addref = 0;
        CHECK(g_seh_caught == 1 && got_mt.pUnk == NULL && got_mt.pbFormat == NULL && mt_unk.refs == refs_before,
              "H12T-2e: GetConnectedMediaType pUnk unwind caught=%ld pUnk=%p pbFormat=%p refs=%ld/%ld",
              (long)g_seh_caught, (void *)got_mt.pUnk, (void *)got_mt.pbFormat, (long)mt_unk.refs, (long)refs_before);

        memset(&got_mt, 0, sizeof(got_mt));
        hr = sg->lpVtbl->GetConnectedMediaType(sg, &got_mt);
        CHECK(hr == S_OK && IsEqualGUID(&got_mt.majortype, &MEDIATYPE_Video_t) &&
              IsEqualGUID(&got_mt.subtype, &MEDIASUBTYPE_RGB24_t) &&
              got_mt.pUnk == (IUnknown *)&mt_unk.iface && got_mt.pbFormat != NULL &&
              got_mt.cbFormat == sizeof(fmt_bytes) && memcmp(got_mt.pbFormat, fmt_bytes, sizeof(fmt_bytes)) == 0,
              "H12T-2e: GetConnectedMediaType(valid) hr=0x%08lx", (unsigned long)hr);
        if (got_mt.pUnk) IUnknown_Release(got_mt.pUnk);
        if (got_mt.pbFormat) CoTaskMemFree(got_mt.pbFormat);
        in_pin->lpVtbl->Disconnect(in_pin);
    }

    if (mip) mip->lpVtbl->Release(mip);
    if (in_pin) in_pin->lpVtbl->Release(in_pin);
    if (flt) flt->lpVtbl->Release(flt);
    sg->lpVtbl->Release(sg);
    CoUninitialize();
}

/* ================================================================== H12T-6: ktm.cpp */

typedef HANDLE (WINAPI *fn_CreateTM)(LPSECURITY_ATTRIBUTES, LPWSTR, ULONG, ULONG);
typedef HANDLE (WINAPI *fn_CreateRM)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, HANDLE, LPWSTR);
typedef HANDLE (WINAPI *fn_CreateTX)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
typedef HANDLE (WINAPI *fn_CreateEn)(LPSECURITY_ATTRIBUTES, HANDLE, HANDLE, NOTIFICATION_MASK, DWORD, PVOID);
typedef BOOL   (WINAPI *fn_SetEnRec)(HANDLE, ULONG, PVOID);
typedef BOOL   (WINAPI *fn_GetEnRec)(HANDLE, ULONG, PVOID, PULONG);

typedef struct {
    void *page;
    volatile LONG stop;
} ProtectRaceCtx;

static DWORD WINAPI protect_race_thread(void *arg)
{
    ProtectRaceCtx *ctx = (ProtectRaceCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_h12t6_ktm(void)
{
    HMODULE ktm = LoadLibraryW(L"ktmw32.dll");
    CHECK(ktm != NULL, "H12T-6: LoadLibrary(ktmw32.dll)");
    if (!ktm) return;

    fn_CreateTM pCreateTM = (fn_CreateTM)GetProcAddress(ktm, "CreateTransactionManager");
    fn_CreateRM pCreateRM = (fn_CreateRM)GetProcAddress(ktm, "CreateResourceManager");
    fn_CreateTX pCreateTX = (fn_CreateTX)GetProcAddress(ktm, "CreateTransaction");
    fn_CreateEn pCreateEn = (fn_CreateEn)GetProcAddress(ktm, "CreateEnlistment");
    fn_SetEnRec pSetEnRec = (fn_SetEnRec)GetProcAddress(ktm, "SetEnlistmentRecoveryInformation");
    fn_GetEnRec pGetEnRec = (fn_GetEnRec)GetProcAddress(ktm, "GetEnlistmentRecoveryInformation");
    CHECK(pCreateTM && pCreateRM && pCreateTX && pCreateEn && pSetEnRec && pGetEnRec, "H12T-6: ktmw32 exports");
    if (!pCreateTM || !pCreateRM || !pCreateTX || !pCreateEn || !pSetEnRec || !pGetEnRec) { FreeLibrary(ktm); return; }

    HANDLE hTM = pCreateTM(NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
    GUID rm_guid = { 0x14401206, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE hRM = pCreateRM(NULL, &rm_guid, 1 /* RESOURCE_MANAGER_VOLATILE */, hTM, (LPWSTR)L"h12t6_rm");
    HANDLE hTX = pCreateTX(NULL, NULL, 0, 0, 0, 0, L"h12t6_tx");
    HANDLE hEn = pCreateEn(NULL, hRM, hTX, 0x0000000Fu, 0, (void *)(uintptr_t)0x1234);
    CHECK(hTM != INVALID_HANDLE_VALUE && hRM != INVALID_HANDLE_VALUE && hTX != INVALID_HANDLE_VALUE && hEn != INVALID_HANDLE_VALUE,
          "H12T-6: KTM handle creation");

    if (hEn != INVALID_HANDLE_VALUE) {
        /* 3a: valid round-trip + size query without copy + PAGE_NOACCESS output */
        const char rec[] = "H12T6_REC_INFO";
        CHECK(pSetEnRec(hEn, sizeof(rec), (void *)rec), "H12T-6a: SetEnlistmentRecoveryInformation(valid)");
        ULONG used = 0;
        SetLastError(0);
        CHECK(!pGetEnRec(hEn, 0, NULL, &used) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == sizeof(rec),
              "H12T-6a: size-only query used=%lu err=%lu", (unsigned long)used, (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pGetEnRec(hEn, 32, g_noaccess_page, &used) && GetLastError() == ERROR_NOACCESS,
              "H12T-6a: PAGE_NOACCESS out buf err=%lu", (unsigned long)GetLastError());
        char out[32] = { 0 };
        used = 0;
        CHECK(pGetEnRec(hEn, sizeof(out), out, &used) && used == sizeof(rec) && memcmp(out, rec, sizeof(rec)) == 0,
              "H12T-6a: GetEnlistmentRecoveryInformation round-trip (used=%lu)", (unsigned long)used);

        /* 3b: >16 MiB recovery info (H34-SC-08: artificial 16 MiB cap removed) round-trips cleanly; NULL buf still fails */
        CHECK(!pSetEnRec(hEn, 64, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "H12T-6b: NULL buf with nonzero size must fail ERROR_INVALID_PARAMETER");
        ULONG big_sz = (16u << 20) + 4096u;
        BYTE *big_in = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        BYTE *big_out = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big_in != NULL && big_out != NULL, "H12T-6b: VirtualAlloc(>16 MiB)");
        if (big_in && big_out) {
            big_in[0] = 0xA5;
            big_in[big_sz - 1] = 0x5A;
            BOOL ok = pSetEnRec(hEn, big_sz, big_in);
            CHECK(ok, "H12T-6b: >16 MiB SetEnlistmentRecoveryInformation must succeed (err=%lu)", (unsigned long)GetLastError());
            used = 0;
            CHECK(pGetEnRec(hEn, big_sz, big_out, &used) && used == big_sz &&
                  big_out[0] == 0xA5 && big_out[big_sz - 1] == 0x5A,
                  "H12T-6b: >16 MiB GetEnlistmentRecoveryInformation round-trip (used=%lu)", (unsigned long)used);
            CHECK(pSetEnRec(hEn, sizeof(rec), (void *)rec), "H12T-6b: restore prior recovery info");
        }
        if (big_in) VirtualFree(big_in, 0, MEM_RELEASE);
        if (big_out) VirtualFree(big_out, 0, MEM_RELEASE);

        /* 3c: PAGE_NOACCESS buffer -> must fail cleanly */
        CHECK(!pSetEnRec(hEn, 64, g_noaccess_page), "H12T-6c: PAGE_NOACCESS buf must fail");

        /* Prior data must still be intact */
        memset(out, 0, sizeof(out));
        used = 0;
        CHECK(pGetEnRec(hEn, sizeof(out), out, &used) && used == sizeof(rec) && memcmp(out, rec, sizeof(rec)) == 0,
              "H12T-6c: prior recovery info corrupted");

        /* 3d: concurrent VirtualProtect TOCTOU stress -> must never tt_host_fault_fatal */
        void *race_pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (race_pg) {
            memset(race_pg, 0x5A, 4096);
            ProtectRaceCtx ctx = { race_pg, 0 };
            HANDLE th = CreateThread(NULL, 0, protect_race_thread, &ctx, 0, NULL);
            for (int i = 0; i < 200; i++) {
                pSetEnRec(hEn, 4096, race_pg);
            }
            InterlockedExchange(&ctx.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            VirtualFree(race_pg, 0, MEM_RELEASE);
        }
    }

    if (hEn != INVALID_HANDLE_VALUE) CloseHandle(hEn);
    if (hTX != INVALID_HANDLE_VALUE) CloseHandle(hTX);
    if (hRM != INVALID_HANDLE_VALUE) CloseHandle(hRM);
    if (hTM != INVALID_HANDLE_VALUE) CloseHandle(hTM);
    FreeLibrary(ktm);
}

/* ================================================================== H12T-7: netprofm.cpp */

#ifndef CONNECT_E_CANNOTCONNECT
#define CONNECT_E_CANNOTCONNECT ((HRESULT)0x80040202L)
#endif
static const CLSID CLSID_NetworkListManager_t       = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const IID   IID_INetworkListManager_t        = { 0xdcb00000, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const IID   IID_INetworkListManagerEvents_t  = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };

typedef struct MockNlmSink MockNlmSink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockNlmSink *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MockNlmSink *);
    ULONG (WINAPI *Release)(MockNlmSink *);
    HRESULT (WINAPI *ConnectivityChanged)(MockNlmSink *, int);
} MockNlmSinkVtbl;

struct MockNlmSink {
    MockNlmSinkVtbl *lpVtbl;
    LONG refs;
    DWORD throw_qi;
    void *unmap_cookie_page;
};

static HRESULT WINAPI nlm_qi(MockNlmSink *s, REFIID iid, void **out)
{
    if (s->throw_qi) RaiseException(s->throw_qi, 0, 0, NULL);
    if (s->unmap_cookie_page) {
        DWORD old = 0;
        VirtualProtect(s->unmap_cookie_page, 4096, PAGE_NOACCESS, &old);
    }
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_INetworkListManagerEvents_t)) {
        *out = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nlm_ar(MockNlmSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI nlm_rl(MockNlmSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI nlm_cc(MockNlmSink *s, int c) { (void)s; (void)c; return S_OK; }
static MockNlmSinkVtbl g_nlm_vtbl = { nlm_qi, nlm_ar, nlm_rl, nlm_cc };

static void test_h12t7_netprofm(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx(netprofm)");
    IUnknown *nlm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetworkListManager_t, NULL, CLSCTX_INPROC_SERVER, &IID_INetworkListManager_t, (void **)&nlm);
    CHECK(hr == S_OK && nlm != NULL, "H12T-7: CoCreateInstance(NLM) hr=0x%08lx", (unsigned long)hr);
    if (!nlm) { CoUninitialize(); return; }

    IConnectionPointContainer *cpc = NULL;
    IConnectionPoint *cp = NULL;
    CHECK(IUnknown_QueryInterface(nlm, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "H12T-7: QI CPC");
    CHECK(cpc && IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INetworkListManagerEvents_t, &cp) == S_OK && cp, "H12T-7: FindCP");

    if (cp) {
        /* 4a: corrupt sink vtable -> CONNECT_E_CANNOTCONNECT without crash */
        DWORD cookie = 99;
        struct { void *vtbl; } bad_sink = { g_noaccess_page };
        hr = IConnectionPoint_Advise(cp, (IUnknown *)&bad_sink, &cookie);
        CHECK(hr == CONNECT_E_CANNOTCONNECT && cookie == 0,
              "H12T-7a: corrupt sink Advise expected CONNECT_E_CANNOTCONNECT, got 0x%08lx cookie=%lu",
              (unsigned long)hr, (unsigned long)cookie);

        /* 4b: SEH unwind from sink->QueryInterface -> caught cleanly */
        MockNlmSink throw_sink = { &g_nlm_vtbl, 1, 0xE1200030u, NULL };
        cookie = 77;
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_code = 0xE1200030u;
        if (setjmp(g_seh_jmp) == 0) {
            IConnectionPoint_Advise(cp, (IUnknown *)&throw_sink, &cookie);
        }
        g_seh_code = 0;
        CHECK(g_seh_caught == 1 && cookie == 0, "H12T-7b: Advise QI unwind caught=%ld cookie=%lu", (long)g_seh_caught, (unsigned long)cookie);

        /* 4c: PAGE_NOACCESS cookie pointer -> E_POINTER cleanly */
        MockNlmSink ok_sink = { &g_nlm_vtbl, 1, 0, NULL };
        hr = IConnectionPoint_Advise(cp, (IUnknown *)&ok_sink, (DWORD *)g_noaccess_page);
        CHECK(hr == E_POINTER && ok_sink.refs == 1,
              "H12T-7c: Advise(PAGE_NOACCESS cookie) expected E_POINTER refs=1, got 0x%08lx refs=%ld",
              (unsigned long)hr, (long)ok_sink.refs);

        /* 4d: cookie page becomes PAGE_NOACCESS during QI (TOCTOU -> on golden tt_host_fault_fatal under ev_lock!) */
        DWORD *toctou_cookie = (DWORD *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (toctou_cookie) {
            *toctou_cookie = 55;
            MockNlmSink toctou_sink = { &g_nlm_vtbl, 1, 0, toctou_cookie };
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&toctou_sink, toctou_cookie);
            CHECK(hr == E_POINTER && toctou_sink.refs == 1,
                  "H12T-7d: Advise(TOCTOU cookie) expected E_POINTER refs=1, got 0x%08lx refs=%ld",
                  (unsigned long)hr, (long)toctou_sink.refs);
            VirtualFree(toctou_cookie, 0, MEM_RELEASE);
        }

        /* 4e: normal Advise + Unadvise still works */
        cookie = 0;
        hr = IConnectionPoint_Advise(cp, (IUnknown *)&ok_sink, &cookie);
        CHECK(hr == S_OK && cookie != 0 && ok_sink.refs == 2,
              "H12T-7e: valid Advise hr=0x%08lx cookie=%lu refs=%ld", (unsigned long)hr, (unsigned long)cookie, (long)ok_sink.refs);
        if (hr == S_OK) {
            CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK && ok_sink.refs == 1,
                  "H12T-7e: Unadvise refs=%ld", (long)ok_sink.refs);
        }
        IConnectionPoint_Release(cp);
    }
    if (cpc) IConnectionPointContainer_Release(cpc);
    IUnknown_Release(nlm);
    CoUninitialize();
}

/* ================================================================== H12T-9: shelllink.cpp */

static const IID IID_IResolveShellLink_t = { 0x5cd52983, 0x9449, 0x11d2, { 0x96, 0x3a, 0x00, 0xc0, 0x4f, 0x79, 0xad, 0xf0 } };

typedef struct IResolveShellLink_t IResolveShellLink_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IResolveShellLink_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IResolveShellLink_t *);
    ULONG (WINAPI *Release)(IResolveShellLink_t *);
    HRESULT (WINAPI *ResolveShellLink)(IResolveShellLink_t *, IUnknown *, HWND, DWORD);
} IResolveShellLink_Vtbl_t;
struct IResolveShellLink_t { IResolveShellLink_Vtbl_t *lpVtbl; };

typedef struct {
    void **vtbl;
    LONG refs;
    int null_resolve;
    DWORD throw_resolve;
} MockSL;

static HRESULT WINAPI msl_qi(MockSL *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IShellLinkW)) {
        *out = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msl_ar(MockSL *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI msl_rl(MockSL *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI msl_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI msl_resolve(MockSL *s, HWND h, DWORD f)
{
    (void)h; (void)f;
    if (s->throw_resolve) RaiseException(s->throw_resolve, 0, 0, NULL);
    return S_OK;
}

static void test_h12t9_shelllink(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx(shelllink)");
    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(hr == S_OK && sl != NULL, "H12T-9: CoCreateInstance(ShellLink) hr=0x%08lx", (unsigned long)hr);
    if (!sl) { CoUninitialize(); return; }

    IResolveShellLink_t *rsl = NULL;
    IPersistFile *pf = NULL;
    CHECK(IShellLinkW_QueryInterface(sl, &IID_IResolveShellLink_t, (void **)&rsl) == S_OK && rsl, "H12T-9: QI IResolveShellLink");
    CHECK(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf) == S_OK && pf, "H12T-9: QI IPersistFile");

    if (rsl) {
        /* 5a: corrupt punk vtable -> clean failure */
        struct { void *vtbl; } bad_punk = { g_noaccess_page };
        hr = rsl->lpVtbl->ResolveShellLink(rsl, (IUnknown *)&bad_punk, NULL, 0);
        CHECK(FAILED(hr), "H12T-9a: ResolveShellLink(bad punk) must fail cleanly, got 0x%08lx", (unsigned long)hr);

        /* 5b: returned IShellLinkW with NULL Resolve slot (slot 19) -> E_NOINTERFACE and released */
        void *bad_sl_vtbl[21];
        for (int i = 0; i < 21; i++) bad_sl_vtbl[i] = (void *)msl_stub;
        bad_sl_vtbl[0] = (void *)msl_qi;
        bad_sl_vtbl[1] = (void *)msl_ar;
        bad_sl_vtbl[2] = (void *)msl_rl;
        bad_sl_vtbl[19] = NULL; /* Resolve */
        MockSL bad_sl = { bad_sl_vtbl, 0, 1, 0 };
        hr = rsl->lpVtbl->ResolveShellLink(rsl, (IUnknown *)&bad_sl, NULL, 0);
        CHECK(hr == E_NOINTERFACE && bad_sl.refs == 0,
              "H12T-9b: ResolveShellLink(NULL Resolve slot) expected E_NOINTERFACE refs=0, got 0x%08lx refs=%ld",
              (unsigned long)hr, (long)bad_sl.refs);

        /* 5c: sl->Resolve raises SEH -> sl->Release must run on unwind (refs == 0) */
        void *good_sl_vtbl[21];
        for (int i = 0; i < 21; i++) good_sl_vtbl[i] = (void *)msl_stub;
        good_sl_vtbl[0] = (void *)msl_qi;
        good_sl_vtbl[1] = (void *)msl_ar;
        good_sl_vtbl[2] = (void *)msl_rl;
        good_sl_vtbl[19] = (void *)msl_resolve;
        MockSL throw_sl = { good_sl_vtbl, 0, 0, 0xE1200040u };
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_code = 0xE1200040u;
        if (setjmp(g_seh_jmp) == 0) {
            rsl->lpVtbl->ResolveShellLink(rsl, (IUnknown *)&throw_sl, NULL, 0);
        }
        g_seh_code = 0;
        CHECK(g_seh_caught == 1 && throw_sl.refs == 0,
              "H12T-9c: ResolveShellLink unwind caught=%ld refs=%ld (leaked sl if != 0)",
              (long)g_seh_caught, (long)throw_sl.refs);
        rsl->lpVtbl->Release(rsl);
    }

    if (pf) {
        /* 5d: PersistFile::Load with PAGE_NOACCESS name & concurrent VirtualProtect TOCTOU */
        hr = IPersistFile_Load(pf, (LPCOLESTR)g_noaccess_page, 0);
        CHECK(FAILED(hr), "H12T-9d: PersistFile::Load(PAGE_NOACCESS) must fail cleanly, got 0x%08lx", (unsigned long)hr);

        WCHAR tmp_dir[MAX_PATH] = { 0 }, lnk_path[MAX_PATH] = { 0 };
        GetTempPathW(MAX_PATH, tmp_dir);
        wsprintfW(lnk_path, L"%sh12t9_%lu.lnk", tmp_dir, (unsigned long)GetCurrentProcessId());
        CHECK(IShellLinkW_SetPath(sl, L"C:\\Windows\\System32\\notepad.exe") == S_OK, "H12T-9d: SetPath");
        CHECK(IPersistFile_Save(pf, lnk_path, TRUE) == S_OK, "H12T-9d: Save .lnk");

        WCHAR *race_name = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (race_name) {
            lstrcpyW(race_name, lnk_path);
            ProtectRaceCtx ctx = { race_name, 0 };
            HANDLE th = CreateThread(NULL, 0, protect_race_thread, &ctx, 0, NULL);
            for (int i = 0; i < 100; i++) {
                IPersistFile_Load(pf, race_name, 0);
            }
            InterlockedExchange(&ctx.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            VirtualFree(race_name, 0, MEM_RELEASE);
        }

        /* Clean Load + GetCurFile sanity */
        CHECK(IPersistFile_Load(pf, lnk_path, 0) == S_OK, "H12T-9d: valid Load");
        LPOLESTR cur = NULL;
        CHECK(IPersistFile_GetCurFile(pf, &cur) == S_OK && cur && lstrcmpiW(cur, lnk_path) == 0, "H12T-9d: GetCurFile");
        if (cur) CoTaskMemFree(cur);
        DeleteFileW(lnk_path);
        IPersistFile_Release(pf);
    }

    IShellLinkW_Release(sl);
    CoUninitialize();
}

int main(int argc, char **argv)
{
    int only = argc > 1 ? atoi(argv[1]) : 0;
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_noaccess_page != NULL, "VirtualAlloc(PAGE_NOACCESS)");
    PVOID vh = AddVectoredExceptionHandler(1, veh_unwind);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    if (!only || only == 1) test_h12t1_oleclip();
    if (!only || only == 2) test_h12t2_qedit();
    if (!only || only == 3) test_h12t6_ktm();
    if (!only || only == 4) test_h12t7_netprofm();
    if (!only || only == 5) test_h12t9_shelllink();

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_noaccess_page) VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H12_W5B_TAIL_P1_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H12_W5B_TAIL_P1_1440 OK\n");
    return 0;
}
