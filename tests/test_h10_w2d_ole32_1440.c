/*
 * test_h10_w2d_ole32_1440.c — Regression test for Hunt-10 Wave 2D:
 *   - H10S-4 (ole32 half): COM vtable/pointer probes + AppCall in ole32_propset, ole32_ole1, ole32_oleobj
 *   - H10S-8 (propset half): PropStg::save rollback on shrinking/same-size partial write & SetSize failures
 *   - H10S-10: PropStg named-property O(1) index + WriteMultiple cursor & cfb::Overlay::commit_dir scaling
 *   - H10S-12: StdGlobalInterfaceTable pointer probes (cookie, out, iid, unk)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <propidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IStorage = { 0x0000000b, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IStream  = { 0x0000000c, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IGIT     = { 0x00000146, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kCLSID_StdGIT = { 0x00000323, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kCLSID_Null   = { 0, 0, 0, { 0 } };
static const GUID kCLSID_NonZero = { 0x12345678, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
static const GUID kFMTID_Summary = { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };

static void *g_noaccess;

typedef struct { void **vtbl; LONG refs; LONG calls; } FakeCom;

static HRESULT STDMETHODCALLTYPE fake_qi(void *self, const GUID *iid, void **out)
{
    (void)self; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE fake_qi_self(void *self, const GUID *iid, void **out)
{
    FakeCom *f = (FakeCom *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (!iid || memcmp(iid, &kIID_IUnknown, 16) != 0) return E_NOINTERFACE;
    InterlockedIncrement(&f->refs);
    *out = self;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE fake_addref(void *self)
{
    FakeCom *f = (FakeCom *)self;
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG STDMETHODCALLTYPE fake_release(void *self)
{
    FakeCom *f = (FakeCom *)self;
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT STDMETHODCALLTYPE fake_method(void *self)
{
    FakeCom *f = (FakeCom *)self;
    InterlockedIncrement(&f->calls);
    return E_FAIL;
}

typedef struct {
    BYTE *base;
    FakeCom obj;
} GuardedIface;

static void init_guarded(GuardedIface *g, size_t nslots, int null_slot)
{
    g->base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g->base) { fprintf(stderr, "VirtualAlloc failed\n"); exit(2); }
    DWORD old = 0;
    if (!VirtualProtect(g->base + 4096, 4096, PAGE_NOACCESS, &old)) {
        fprintf(stderr, "VirtualProtect failed\n"); exit(2);
    }
    void **vtbl = (void **)(g->base + 4096) - nslots;
    for (size_t i = 0; i < nslots; i++) {
        if (i == 0) vtbl[i] = (void *)fake_qi;
        else if (i == 1) vtbl[i] = (void *)fake_addref;
        else if (i == 2) vtbl[i] = (void *)fake_release;
        else vtbl[i] = (void *)fake_method;
    }
    if (null_slot >= 0 && (size_t)null_slot < nslots) vtbl[null_slot] = NULL;
    g->obj.vtbl = vtbl;
    g->obj.refs = 1;
    g->obj.calls = 0;
}

static void free_guarded(GuardedIface *g)
{
    if (g->base) { VirtualFree(g->base, 0, MEM_RELEASE); g->base = NULL; }
}

/* ================================================================== H10S-8 custom stream */

typedef struct {
    IStream iface;
    LONG ref;
    BYTE p[65536];
    ULONG size;
    ULONG at;
    ULONG fail_write_once_after; /* if non-zero, next Write writes this many bytes then STG_E_MEDIUMFULL */
    int fail_setsize_once;
} FaultStream;

static FaultStream *FS(IStream *i) { return (FaultStream *)i; }
static HRESULT WINAPI fs_qi(IStream *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (!memcmp(r, &kIID_IUnknown, 16) || !memcmp(r, &kIID_IStream, 16)) {
        InterlockedIncrement(&FS(i)->ref);
        *o = i;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fs_add(IStream *i) { return (ULONG)InterlockedIncrement(&FS(i)->ref); }
static ULONG WINAPI fs_rel(IStream *i) { return (ULONG)InterlockedDecrement(&FS(i)->ref); }
static HRESULT WINAPI fs_read(IStream *i, void *p, ULONG n, ULONG *got)
{
    FaultStream *m = FS(i);
    ULONG k = m->at < m->size ? m->size - m->at : 0;
    if (k > n) k = n;
    if (k) memcpy(p, m->p + m->at, k);
    m->at += k;
    if (got) *got = k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI fs_write(IStream *i, const void *p, ULONG n, ULONG *put)
{
    FaultStream *m = FS(i);
    if (m->fail_write_once_after) {
        ULONG k = m->fail_write_once_after;
        m->fail_write_once_after = 0;
        if (k > n) k = n;
        if (m->at + k > sizeof(m->p)) k = (ULONG)(sizeof(m->p) - m->at);
        memcpy(m->p + m->at, p, k);
        m->at += k;
        if (m->at > m->size) m->size = m->at;
        if (put) *put = k;
        return STG_E_MEDIUMFULL;
    }
    if (m->at + n > sizeof(m->p)) {
        if (put) *put = 0;
        return STG_E_MEDIUMFULL;
    }
    memcpy(m->p + m->at, p, n);
    m->at += n;
    if (m->at > m->size) m->size = m->at;
    if (put) *put = n;
    return S_OK;
}
static HRESULT WINAPI fs_seek(IStream *i, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *at)
{
    FaultStream *m = FS(i);
    int64_t base = (o == 2 ? (int64_t)m->size : o == 1 ? (int64_t)m->at : 0);
    int64_t next = base + d.QuadPart;
    if (next < 0 || (uint64_t)next > sizeof(m->p)) return STG_E_SEEKERROR;
    m->at = (ULONG)next;
    if (at) at->QuadPart = m->at;
    return S_OK;
}
static HRESULT WINAPI fs_setsize(IStream *i, ULARGE_INTEGER n)
{
    FaultStream *m = FS(i);
    if (m->fail_setsize_once) {
        m->fail_setsize_once = 0;
        return STG_E_MEDIUMFULL;
    }
    if (n.QuadPart > sizeof(m->p)) return STG_E_MEDIUMFULL;
    if (n.LowPart > m->size) memset(m->p + m->size, 0, n.LowPart - m->size);
    m->size = n.LowPart;
    return S_OK;
}
static HRESULT WINAPI fs_copyto(IStream *i, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)i; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fs_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI fs_revert(IStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI fs_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t)
{ (void)i; (void)o; (void)n; (void)t; return STG_E_INVALIDFUNCTION; }
static HRESULT WINAPI fs_stat(IStream *i, STATSTG *st, DWORD f)
{
    (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = FS(i)->size;
    return S_OK;
}
static HRESULT WINAPI fs_clone(IStream *i, IStream **o) { (void)i; if (o) *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_fs_vtbl = {
    fs_qi, fs_add, fs_rel, fs_read, fs_write, fs_seek, fs_setsize,
    fs_copyto, fs_commit, fs_revert, fs_lock, fs_lock, fs_stat, fs_clone
};

/* Non-simple holder IStorage whose CreateStream returns a valid FaultStream,
 * and whose Commit slot can be nulled to test PropStg::Commit probe. */
typedef struct {
    void **vtbl;
    LONG ref;
    FaultStream *child;
} MockHolderStg;

static HRESULT WINAPI mh_qi(void *self, const GUID *iid, void **out)
{
    MockHolderStg *m = (MockHolderStg *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (!memcmp(iid, &kIID_IUnknown, 16) || !memcmp(iid, &kIID_IStorage, 16)) {
        InterlockedIncrement(&m->ref);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mh_add(void *self) { return (ULONG)InterlockedIncrement(&((MockHolderStg *)self)->ref); }
static ULONG WINAPI mh_rel(void *self) { return (ULONG)InterlockedDecrement(&((MockHolderStg *)self)->ref); }
static HRESULT WINAPI mh_create_stm(void *self, const WCHAR *nm, DWORD mode, DWORD r1, DWORD r2, IStream **out)
{
    MockHolderStg *m = (MockHolderStg *)self;
    (void)nm; (void)mode; (void)r1; (void)r2;
    InterlockedIncrement(&m->child->ref);
    *out = &m->child->iface;
    return S_OK;
}

/* ================================================================== Function pointers */

typedef HRESULT (WINAPI *pfn_PropVariantCopy)(PROPVARIANT *, const PROPVARIANT *);
typedef HRESULT (WINAPI *pfn_PropVariantClear)(PROPVARIANT *);
typedef HRESULT (WINAPI *pfn_StgCreatePropSetStg)(IStorage *, DWORD, void **);
typedef HRESULT (WINAPI *pfn_StgCreatePropStg)(IUnknown *, const GUID *, const GUID *, DWORD, DWORD, void **);
typedef HRESULT (WINAPI *pfn_StgOpenPropStg)(IUnknown *, const GUID *, DWORD, DWORD, void **);
typedef HRESULT (WINAPI *pfn_MonikerRelativePathTo)(IMoniker *, IMoniker *, IMoniker **, BOOL);
typedef HRESULT (WINAPI *pfn_OpenOrCreateStream)(IStorage *, const WCHAR *, IStream **);
typedef HRESULT (WINAPI *pfn_GetDocumentBitStg)(IStorage *);
typedef HRESULT (WINAPI *pfn_SetDocumentBitStg)(IStorage *, BOOL);
typedef HRESULT (WINAPI *pfn_ReadOleStg)(IStorage *, DWORD *, DWORD *, DWORD *, IMoniker **, IStream **);
typedef HRESULT (WINAPI *pfn_WriteOleStg)(IStorage *, void *, DWORD, IStream **);
typedef HRESULT (WINAPI *pfn_OleCreateEx)(const GUID *, const GUID *, DWORD, DWORD, ULONG, DWORD *, void *, IUnknown *, DWORD *, IUnknown *, IStorage *, void **);
typedef HRESULT (WINAPI *pfn_OleSave)(void *, IStorage *, BOOL);
typedef HRESULT (WINAPI *pfn_OleLoad)(IStorage *, const GUID *, IUnknown *, void **);
typedef HRESULT (WINAPI *pfn_OleCreate)(const GUID *, const GUID *, DWORD, void *, IUnknown *, IStorage *, void **);
typedef HRESULT (WINAPI *pfn_OleCreateFromFile)(const GUID *, const WCHAR *, const GUID *, DWORD, void *, IUnknown *, IStorage *, void **);
typedef HRESULT (WINAPI *pfn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
typedef HRESULT (WINAPI *pfn_CreateILockBytesOnHGlobal)(HGLOBAL, BOOL, ILockBytes **);
typedef HRESULT (WINAPI *pfn_StgCreateDocfileOnILockBytes)(ILockBytes *, DWORD, DWORD, IStorage **);
typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(const GUID *, IUnknown *, DWORD, const GUID *, void **);

static pfn_PropVariantCopy f_PropVariantCopy;
static pfn_PropVariantClear f_PropVariantClear;
static pfn_StgCreatePropSetStg f_StgCreatePropSetStg;
static pfn_StgCreatePropStg f_StgCreatePropStg;
static pfn_StgOpenPropStg f_StgOpenPropStg;
static pfn_MonikerRelativePathTo f_MonikerRelativePathTo;
static pfn_OpenOrCreateStream f_OpenOrCreateStream;
static pfn_GetDocumentBitStg f_GetDocumentBitStg;
static pfn_SetDocumentBitStg f_SetDocumentBitStg;
static pfn_ReadOleStg f_ReadOleStg;
static pfn_WriteOleStg f_WriteOleStg;
static pfn_OleCreateEx f_OleCreateEx;
static pfn_OleSave f_OleSave;
static pfn_OleLoad f_OleLoad;
static pfn_OleCreate f_OleCreate;
static pfn_OleCreateFromFile f_OleCreateFromFile;
static pfn_CreateStreamOnHGlobal f_CreateStreamOnHGlobal;
static pfn_CreateILockBytesOnHGlobal f_CreateILockBytesOnHGlobal;
static pfn_StgCreateDocfileOnILockBytes f_StgCreateDocfileOnILockBytes;
static pfn_CoInitializeEx f_CoInitializeEx;
static pfn_CoUninitialize f_CoUninitialize;
static pfn_CoCreateInstance f_CoCreateInstance;

/* ================================================================== Test 1: H10S-4 propset */

static void test_h10s4_propset(void)
{
    void *out = NULL;
    FakeCom bad_vtbl = { NULL, 1, 0 };
    GuardedIface g;

    /* PropVariantCopy / PropVariantClear on corrupt VT_UNKNOWN */
    PROPVARIANT src, dst;
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.vt = VT_UNKNOWN;
    src.punkVal = (IUnknown *)g_noaccess;
    CHECK(f_PropVariantCopy(&dst, &src) == E_POINTER, "PropVariantCopy noaccess punk");
    CHECK(f_PropVariantClear(&src) == S_OK && src.vt == VT_EMPTY, "PropVariantClear noaccess punk");

    src.vt = VT_UNKNOWN;
    src.punkVal = (IUnknown *)&bad_vtbl;
    CHECK(f_PropVariantCopy(&dst, &src) == E_POINTER, "PropVariantCopy null vtbl punk");
    CHECK(f_PropVariantClear(&src) == S_OK && src.vt == VT_EMPTY, "PropVariantClear null vtbl punk");

    init_guarded(&g, 3, 1); /* NULL AddRef */
    src.vt = VT_UNKNOWN;
    src.punkVal = (IUnknown *)&g.obj;
    CHECK(f_PropVariantCopy(&dst, &src) == E_POINTER, "PropVariantCopy null AddRef slot");
    free_guarded(&g);

    init_guarded(&g, 3, 2); /* NULL Release */
    src.vt = VT_UNKNOWN;
    src.punkVal = (IUnknown *)&g.obj;
    CHECK(f_PropVariantClear(&src) == S_OK && src.vt == VT_EMPTY, "PropVariantClear null Release slot");
    free_guarded(&g);

    /* StgCreatePropSetStg */
    CHECK(f_StgCreatePropSetStg((IStorage *)g_noaccess, 0, (void **)g_noaccess) == E_POINTER,
          "StgCreatePropSetStg bad out");
    CHECK(f_StgCreatePropSetStg((IStorage *)g_noaccess, 2, &out) == STG_E_INVALIDPARAMETER,
          "StgCreatePropSetStg state-before-probe reserved=2");
    CHECK(f_StgCreatePropSetStg((IStorage *)g_noaccess, 0, &out) == E_POINTER,
          "StgCreatePropSetStg bad stg");
    init_guarded(&g, 3, 0); /* NULL QI */
    CHECK(f_StgCreatePropSetStg((IStorage *)&g.obj, 0, &out) == E_POINTER,
          "StgCreatePropSetStg null QI slot");
    free_guarded(&g);

    /* StgCreatePropStg & StgOpenPropStg */
    CHECK(f_StgCreatePropStg((IUnknown *)g_noaccess, &kFMTID_Summary, NULL, 0, 0, (void **)g_noaccess) == E_POINTER,
          "StgCreatePropStg bad out");
    CHECK(f_StgCreatePropStg((IUnknown *)g_noaccess, &kFMTID_Summary, NULL, 0, 1, &out) == STG_E_INVALIDPARAMETER,
          "StgCreatePropStg state-before-probe reserved=1");
    CHECK(f_StgCreatePropStg((IUnknown *)g_noaccess, &kFMTID_Summary, NULL, 0x100, 0, &out) == STG_E_INVALIDFLAG,
          "StgCreatePropStg state-before-probe bad flags");
    CHECK(f_StgCreatePropStg((IUnknown *)g_noaccess, (const GUID *)g_noaccess, NULL, 0, 0, &out) == E_POINTER,
          "StgCreatePropStg bad fmtid");
    CHECK(f_StgCreatePropStg((IUnknown *)g_noaccess, &kFMTID_Summary, (const GUID *)g_noaccess, 0, 0, &out) == E_POINTER,
          "StgCreatePropStg bad clsid");
    CHECK(f_StgCreatePropStg((IUnknown *)g_noaccess, &kFMTID_Summary, NULL, 0, 0, &out) == E_POINTER,
          "StgCreatePropStg bad unk");

    CHECK(f_StgOpenPropStg((IUnknown *)g_noaccess, &kFMTID_Summary, 0, 0, (void **)g_noaccess) == E_POINTER,
          "StgOpenPropStg bad out");
    CHECK(f_StgOpenPropStg((IUnknown *)g_noaccess, &kFMTID_Summary, 0, 1, &out) == STG_E_INVALIDPARAMETER,
          "StgOpenPropStg state-before-probe reserved=1");
    CHECK(f_StgOpenPropStg((IUnknown *)g_noaccess, (const GUID *)g_noaccess, 0, 0, &out) == E_POINTER,
          "StgOpenPropStg bad fmtid");
    CHECK(f_StgOpenPropStg((IUnknown *)g_noaccess, &kFMTID_Summary, 0, 0, &out) == E_POINTER,
          "StgOpenPropStg bad unk");

    /* PropStg non-simple holder probes: NULL AddRef / NULL Release rejected in set_stream,
     * and NULL Commit (slot 9) rejected in PropStg::Commit */
    static FaultStream fs_holder;
    memset(&fs_holder, 0, sizeof(fs_holder));
    fs_holder.iface.lpVtbl = &g_fs_vtbl;
    fs_holder.ref = 1;
    void *mh_vtbl[18];
    memset(mh_vtbl, 0, sizeof(mh_vtbl));
    mh_vtbl[0] = (void *)mh_qi;
    mh_vtbl[1] = NULL; /* NULL AddRef: must fail E_POINTER, never downgrade holder to NULL */
    mh_vtbl[2] = (void *)mh_rel;
    mh_vtbl[3] = (void *)mh_create_stm;
    MockHolderStg mh = { mh_vtbl, 1, &fs_holder };
    IPropertyStorage *ps = NULL;
    CHECK(f_StgCreatePropStg((IUnknown *)&mh, &kFMTID_Summary, NULL, PROPSETFLAG_NONSIMPLE, 0, (void **)&ps) == E_POINTER && ps == NULL,
          "StgCreatePropStg nonsimple null holder AddRef");
    mh_vtbl[1] = (void *)mh_add;
    mh_vtbl[2] = NULL; /* NULL Release */
    CHECK(f_StgCreatePropStg((IUnknown *)&mh, &kFMTID_Summary, NULL, PROPSETFLAG_NONSIMPLE, 0, (void **)&ps) == E_POINTER && ps == NULL,
          "StgCreatePropStg nonsimple null holder Release");
    mh_vtbl[2] = (void *)mh_rel;
    /* slot 9 (IStorage::Commit) intentionally NULL */
    HRESULT hr = f_StgCreatePropStg((IUnknown *)&mh, &kFMTID_Summary, NULL, PROPSETFLAG_NONSIMPLE, 0, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "StgCreatePropStg nonsimple hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        CHECK(IPropertyStorage_Commit(ps, 0) == E_POINTER, "PropStg::Commit null holder->Commit slot");
        IPropertyStorage_Release(ps);
    }
}

/* ================================================================== Test 2: H10S-4 ole1 */

static void test_h10s4_ole1(void)
{
    IMoniker *mk_out = NULL;
    IStream *stm_out = NULL;
    void *out = NULL;
    GuardedIface g;

    /* MonikerRelativePathTo */
    CHECK(f_MonikerRelativePathTo((IMoniker *)g_noaccess, (IMoniker *)g_noaccess, (IMoniker **)g_noaccess, TRUE) == E_POINTER,
          "MonikerRelativePathTo bad out");
    CHECK(f_MonikerRelativePathTo((IMoniker *)g_noaccess, (IMoniker *)g_noaccess, &mk_out, FALSE) == E_INVALIDARG,
          "MonikerRelativePathTo state-before-probe reserved=0");
    CHECK(f_MonikerRelativePathTo((IMoniker *)g_noaccess, (IMoniker *)g_noaccess, &mk_out, TRUE) == E_POINTER,
          "MonikerRelativePathTo bad src/dst");
    init_guarded(&g, 23, 22); /* NULL IsSystemMoniker */
    CHECK(f_MonikerRelativePathTo((IMoniker *)&g.obj, (IMoniker *)&g.obj, &mk_out, TRUE) == E_POINTER,
          "MonikerRelativePathTo null IsSystemMoniker slot");
    free_guarded(&g);

    /* OpenOrCreateStream */
    CHECK(f_OpenOrCreateStream((IStorage *)g_noaccess, L"x", (IStream **)g_noaccess) == E_POINTER,
          "OpenOrCreateStream bad out");
    CHECK(f_OpenOrCreateStream((IStorage *)g_noaccess, (const WCHAR *)g_noaccess, &stm_out) == E_POINTER,
          "OpenOrCreateStream bad name");
    CHECK(f_OpenOrCreateStream((IStorage *)g_noaccess, L"x", &stm_out) == E_POINTER,
          "OpenOrCreateStream bad stg");
    init_guarded(&g, 5, 3); /* NULL CreateStream */
    CHECK(f_OpenOrCreateStream((IStorage *)&g.obj, L"x", &stm_out) == E_POINTER,
          "OpenOrCreateStream null CreateStream slot");
    free_guarded(&g);

    /* GetDocumentBitStg / SetDocumentBitStg */
    CHECK(f_GetDocumentBitStg((IStorage *)g_noaccess) == E_POINTER, "GetDocumentBitStg bad stg");
    init_guarded(&g, 5, 4); /* NULL OpenStream */
    CHECK(f_GetDocumentBitStg((IStorage *)&g.obj) == E_POINTER, "GetDocumentBitStg null OpenStream slot");
    free_guarded(&g);

    CHECK(f_SetDocumentBitStg((IStorage *)g_noaccess, TRUE) == E_POINTER, "SetDocumentBitStg bad stg");
    init_guarded(&g, 5, 3);
    CHECK(f_SetDocumentBitStg((IStorage *)&g.obj, TRUE) == E_POINTER, "SetDocumentBitStg null CreateStream slot");
    free_guarded(&g);

    /* ReadOleStg / WriteOleStg */
    CHECK(f_ReadOleStg((IStorage *)g_noaccess, (DWORD *)g_noaccess, NULL, NULL, NULL, NULL) == E_POINTER,
          "ReadOleStg bad flags out");
    CHECK(f_ReadOleStg((IStorage *)g_noaccess, NULL, NULL, NULL, &mk_out, &stm_out) == E_POINTER,
          "ReadOleStg bad stg");
    init_guarded(&g, 5, 4);
    CHECK(f_ReadOleStg((IStorage *)&g.obj, NULL, NULL, NULL, &mk_out, &stm_out) == E_POINTER,
          "ReadOleStg null OpenStream slot");
    free_guarded(&g);

    CHECK(f_WriteOleStg((IStorage *)g_noaccess, NULL, 0, (IStream **)g_noaccess) == E_POINTER,
          "WriteOleStg bad stm_out");
    CHECK(f_WriteOleStg((IStorage *)g_noaccess, NULL, 0, &stm_out) == E_POINTER,
          "WriteOleStg bad stg");
    init_guarded(&g, 5, 3);
    CHECK(f_WriteOleStg((IStorage *)&g.obj, NULL, 0, &stm_out) == E_POINTER,
          "WriteOleStg null CreateStream slot");
    free_guarded(&g);

    /* WriteOleStg with valid storage + bad obj */
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    if (f_CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK &&
        f_StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK) {
        CHECK(f_WriteOleStg(stg, g_noaccess, 0, &stm_out) == E_POINTER, "WriteOleStg bad obj");
        init_guarded(&g, 9, 8); /* NULL GetMoniker */
        CHECK(f_WriteOleStg(stg, &g.obj, 0, &stm_out) == E_POINTER, "WriteOleStg null GetMoniker slot");
        free_guarded(&g);
        IStorage_Release(stg);
    }
    if (lb) ILockBytes_Release(lb);

    /* OleCreateEx */
    CHECK(f_OleCreateEx(&kCLSID_NonZero, &kIID_IUnknown, 0, 0, 0, NULL, NULL, NULL, NULL, NULL, (IStorage *)g_noaccess, (void **)g_noaccess) == E_POINTER,
          "OleCreateEx bad out");
    CHECK(f_OleCreateEx(&kCLSID_NonZero, &kIID_IUnknown, 0x10, 0, 0, NULL, NULL, NULL, NULL, NULL, (IStorage *)g_noaccess, &out) == E_INVALIDARG,
          "OleCreateEx state-before-probe bad flags");
    CHECK(f_OleCreateEx(&kCLSID_NonZero, (const GUID *)g_noaccess, 0, 0, 0, NULL, NULL, NULL, NULL, NULL, (IStorage *)g_noaccess, &out) == E_POINTER,
          "OleCreateEx bad iid");
    CHECK(f_OleCreateEx(&kCLSID_NonZero, &kIID_IUnknown, 0, 0, 0, NULL, NULL, NULL, NULL, NULL, (IStorage *)g_noaccess, &out) == E_POINTER,
          "OleCreateEx bad stg");
}

/* ================================================================== Test 3: H10S-4 oleobj */

static void test_h10s4_oleobj(void)
{
    void *out = NULL;
    GuardedIface g1, g2;

    /* OleSave */
    CHECK(f_OleSave(g_noaccess, (IStorage *)g_noaccess, TRUE) == E_POINTER, "OleSave bad ps/stg");
    init_guarded(&g1, 8, 7); /* IPersistStorage NULL Save (slot 7) */
    init_guarded(&g2, 16, -1); /* IStorage valid through slot 15 */
    CHECK(f_OleSave(&g1.obj, (IStorage *)&g2.obj, TRUE) == E_POINTER, "OleSave null Save slot");
    free_guarded(&g1);
    free_guarded(&g2);

    init_guarded(&g1, 8, -1);
    init_guarded(&g2, 16, 15); /* IStorage NULL SetClass (slot 15) */
    CHECK(f_OleSave(&g1.obj, (IStorage *)&g2.obj, TRUE) == E_POINTER, "OleSave null SetClass slot");
    free_guarded(&g1);
    free_guarded(&g2);

    /* OleLoad */
    CHECK(f_OleLoad((IStorage *)g_noaccess, &kIID_IUnknown, NULL, (void **)g_noaccess) == E_POINTER,
          "OleLoad bad out");
    CHECK(f_OleLoad((IStorage *)g_noaccess, (const GUID *)g_noaccess, NULL, &out) == E_POINTER,
          "OleLoad bad iid");
    CHECK(f_OleLoad((IStorage *)g_noaccess, &kIID_IUnknown, NULL, &out) == E_POINTER,
          "OleLoad bad stg");
    init_guarded(&g1, 18, 17); /* IStorage NULL Stat (slot 17) */
    CHECK(f_OleLoad((IStorage *)&g1.obj, &kIID_IUnknown, NULL, &out) == E_POINTER,
          "OleLoad null Stat slot");
    free_guarded(&g1);

    /* OleCreate */
    CHECK(f_OleCreate(&kCLSID_NonZero, &kIID_IUnknown, 0, NULL, NULL, (IStorage *)g_noaccess, (void **)g_noaccess) == E_POINTER,
          "OleCreate bad out");
    CHECK(f_OleCreate(&kCLSID_NonZero, &kIID_IUnknown, 99, NULL, NULL, (IStorage *)g_noaccess, &out) == E_INVALIDARG,
          "OleCreate state-before-probe bad render");
    CHECK(f_OleCreate((const GUID *)g_noaccess, &kIID_IUnknown, 0, NULL, NULL, (IStorage *)g_noaccess, &out) == E_POINTER,
          "OleCreate bad clsid");
    CHECK(f_OleCreate(&kCLSID_NonZero, (const GUID *)g_noaccess, 0, NULL, NULL, (IStorage *)g_noaccess, &out) == E_POINTER,
          "OleCreate bad iid");
    CHECK(f_OleCreate(&kCLSID_NonZero, &kIID_IUnknown, 0, NULL, NULL, (IStorage *)g_noaccess, &out) == E_POINTER,
          "OleCreate bad stg");
    init_guarded(&g1, 16, 15);
    CHECK(f_OleCreate(&kCLSID_NonZero, &kIID_IUnknown, 0, NULL, NULL, (IStorage *)&g1.obj, &out) == E_POINTER,
          "OleCreate null SetClass slot");
    free_guarded(&g1);

    /* OleCreateFromFile */
    CHECK(f_OleCreateFromFile(&kCLSID_Null, L"x.bin", &kIID_IUnknown, 0, NULL, NULL, (IStorage *)g_noaccess, (void **)g_noaccess) == E_POINTER,
          "OleCreateFromFile bad out");
    CHECK(f_OleCreateFromFile(&kCLSID_NonZero, L"x.bin", &kIID_IUnknown, 0, NULL, NULL, (IStorage *)g_noaccess, &out) == E_INVALIDARG,
          "OleCreateFromFile state-before-probe nonzero clsid");
    CHECK(f_OleCreateFromFile(&kCLSID_Null, L"x.bin", &kIID_IUnknown, 99, NULL, NULL, (IStorage *)g_noaccess, &out) == E_INVALIDARG,
          "OleCreateFromFile state-before-probe bad render");
    CHECK(f_OleCreateFromFile((const GUID *)g_noaccess, L"x.bin", &kIID_IUnknown, 0, NULL, NULL, (IStorage *)g_noaccess, &out) == E_POINTER,
          "OleCreateFromFile bad clsid");
    CHECK(f_OleCreateFromFile(&kCLSID_Null, (const WCHAR *)g_noaccess, &kIID_IUnknown, 0, NULL, NULL, (IStorage *)g_noaccess, &out) == E_POINTER,
          "OleCreateFromFile bad file");
    CHECK(f_OleCreateFromFile(&kCLSID_Null, L"x.bin", (const GUID *)g_noaccess, 0, NULL, NULL, (IStorage *)g_noaccess, &out) == E_POINTER,
          "OleCreateFromFile bad iid");
    CHECK(f_OleCreateFromFile(&kCLSID_Null, L"x.bin", &kIID_IUnknown, 0, NULL, NULL, (IStorage *)g_noaccess, &out) == E_POINTER,
          "OleCreateFromFile bad stg");
}

/* ================================================================== Test 4: H10S-8 propset rollback */

static void test_h10s8_propset_shrink_rollback(void)
{
    static FaultStream m;
    static BYTE orig[sizeof(m.p)];
    static WCHAR big[3001];
    memset(&m, 0, sizeof(m));
    m.iface.lpVtbl = &g_fs_vtbl;
    m.ref = 1;

    for (int i = 0; i < 3000; i++) big[i] = (WCHAR)(L'A' + (i % 26));
    big[3000] = 0;

    IPropertyStorage *ps = NULL;
    HRESULT hr = f_StgCreatePropStg((IUnknown *)&m.iface, &kFMTID_Summary, NULL, PROPSETFLAG_UNBUFFERED, 0, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "H10S-8 create hr=0x%08lx", (unsigned long)hr);
    if (!ps) return;

    PROPSPEC sp;
    sp.ulKind = PRSPEC_PROPID;
    sp.propid = 2;
    PROPVARIANT v;
    memset(&v, 0, sizeof(v));
    v.vt = VT_LPWSTR;
    v.pwszVal = big;
    hr = IPropertyStorage_WriteMultiple(ps, 1, &sp, &v, 2);
    CHECK(hr == S_OK, "H10S-8 write big hr=0x%08lx", (unsigned long)hr);

    ULONG orig_size = m.size;
    CHECK(orig_size > 4000, "H10S-8 orig_size=%lu", (unsigned long)orig_size);
    memcpy(orig, m.p, orig_size);

    /* Case A: shrinking overwrite (!grow) with partial write failure */
    m.fail_write_once_after = 32;
    v.pwszVal = (WCHAR *)L"tiny";
    hr = IPropertyStorage_WriteMultiple(ps, 1, &sp, &v, 2);
    CHECK(hr == STG_E_MEDIUMFULL, "H10S-8 shrink partial write hr=0x%08lx", (unsigned long)hr);
    CHECK(m.size == orig_size && memcmp(m.p, orig, orig_size) == 0,
          "H10S-8 shrink partial write corrupted stream (size=%lu orig=%lu)", (unsigned long)m.size, (unsigned long)orig_size);

    /* Case B: shrinking overwrite (!grow) where Write succeeds and SetSize fails */
    m.fail_setsize_once = 1;
    hr = IPropertyStorage_Commit(ps, 0);
    CHECK(hr == STG_E_MEDIUMFULL, "H10S-8 shrink SetSize fail hr=0x%08lx", (unsigned long)hr);
    CHECK(m.size == orig_size && memcmp(m.p, orig, orig_size) == 0,
          "H10S-8 shrink SetSize fail corrupted stream (size=%lu orig=%lu)", (unsigned long)m.size, (unsigned long)orig_size);

    IPropertyStorage_Revert(ps);
    IPropertyStorage_Release(ps);

    /* Reopen and verify the original large property survived intact */
    ps = NULL;
    hr = f_StgOpenPropStg((IUnknown *)&m.iface, &kFMTID_Summary, PROPSETFLAG_DEFAULT, 0, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "H10S-8 reopen hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        PROPVARIANT r;
        memset(&r, 0, sizeof(r));
        hr = IPropertyStorage_ReadMultiple(ps, 1, &sp, &r);
        CHECK(hr == S_OK && r.vt == VT_LPWSTR && r.pwszVal && wcscmp(r.pwszVal, big) == 0,
              "H10S-8 reopened value intact");
        f_PropVariantClear(&r);
        IPropertyStorage_Release(ps);
    }
}

/* ================================================================== Test 5: H10S-10 scaling + correctness */

static void test_h10s10_propset_and_cfb(void)
{
    /* Part A: PropStg named-property index & WriteMultiple cursor */
    enum { NPROPS = 2500 };
    IStream *stm = NULL;
    CHECK(f_CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "H10S-10 CreateStreamOnHGlobal");
    if (!stm) return;

    IPropertyStorage *ps = NULL;
    CHECK(f_StgCreatePropStg((IUnknown *)stm, &kFMTID_Summary, NULL, PROPSETFLAG_DEFAULT, 0, (void **)&ps) == S_OK && ps,
          "H10S-10 StgCreatePropStg");
    if (ps) {
        PROPSPEC *specs = (PROPSPEC *)calloc(NPROPS, sizeof(PROPSPEC));
        PROPVARIANT *vals = (PROPVARIANT *)calloc(NPROPS, sizeof(PROPVARIANT));
        PROPVARIANT *outv = (PROPVARIANT *)calloc(NPROPS, sizeof(PROPVARIANT));
        WCHAR (*nbuf)[24] = (WCHAR (*)[24])calloc(NPROPS, sizeof(*nbuf));
        WCHAR (*lbuf)[24] = (WCHAR (*)[24])calloc(NPROPS, sizeof(*lbuf));
        for (int i = 0; i < NPROPS; i++) {
            swprintf(nbuf[i], 24, L"PropName_%04d", i);
            swprintf(lbuf[i], 24, L"propname_%04d", i);
            specs[i].ulKind = PRSPEC_LPWSTR;
            specs[i].lpwstr = nbuf[i];
            vals[i].vt = VT_I4;
            vals[i].lVal = 10000 + i;
        }
        ULONGLONG t0 = GetTickCount64();
        HRESULT hr = IPropertyStorage_WriteMultiple(ps, NPROPS, specs, vals, 2);
        CHECK(hr == S_OK, "H10S-10 WriteMultiple(%d) hr=0x%08lx", NPROPS, (unsigned long)hr);

        /* Mixed-case lookup */
        for (int i = 0; i < NPROPS; i++) specs[i].lpwstr = lbuf[i];
        hr = IPropertyStorage_ReadMultiple(ps, NPROPS, specs, outv);
        ULONGLONG elapsed = GetTickCount64() - t0;
        CHECK(hr == S_OK, "H10S-10 ReadMultiple hr=0x%08lx", (unsigned long)hr);
        CHECK(elapsed < 1500, "H10S-10 PropStg 2500 named write+read too slow: %llu ms", (unsigned long long)elapsed);
        int ok = 1;
        for (int i = 0; i < NPROPS; i++) {
            if (outv[i].vt != VT_I4 || outv[i].lVal != 10000 + i) { ok = 0; break; }
        }
        CHECK(ok, "H10S-10 all 2500 named properties read back correctly");

        /* Rename via WritePropertyNames: old name must disappear, new name must work, dup rejected */
        PROPID pid0 = 2;
        WCHAR *ren = (WCHAR *)L"RenamedZero";
        CHECK(IPropertyStorage_WritePropertyNames(ps, 1, &pid0, &ren) == S_OK, "H10S-10 rename propid 2");
        PROPSPEC qold = { PRSPEC_LPWSTR, { 0 } }; qold.lpwstr = (WCHAR *)L"PropName_0000";
        PROPSPEC qnew = { PRSPEC_LPWSTR, { 0 } }; qnew.lpwstr = (WCHAR *)L"renamedzero";
        PROPVARIANT rv;
        memset(&rv, 0, sizeof(rv));
        CHECK(IPropertyStorage_ReadMultiple(ps, 1, &qold, &rv) == S_FALSE && rv.vt == VT_EMPTY,
              "H10S-10 old name gone after rename");
        CHECK(IPropertyStorage_ReadMultiple(ps, 1, &qnew, &rv) == S_OK && rv.vt == VT_I4 && rv.lVal == 10000,
              "H10S-10 new name resolves after rename");
        PROPID dup_id = 3;
        WCHAR *dup_nm = (WCHAR *)L"RENAMEDZERO";
        CHECK(IPropertyStorage_WritePropertyNames(ps, 1, &dup_id, &dup_nm) == STG_E_INVALIDPARAMETER,
              "H10S-10 duplicate name rejected case-insensitively");

        /* DeletePropertyNames removes from index */
        CHECK(IPropertyStorage_DeletePropertyNames(ps, 1, &pid0) == S_OK, "H10S-10 DeletePropertyNames");
        CHECK(IPropertyStorage_ReadMultiple(ps, 1, &qnew, &rv) == S_FALSE, "H10S-10 deleted name gone");

        free(specs); free(vals); free(outv); free(nbuf); free(lbuf);
        IPropertyStorage_Release(ps);
    }
    IStream_Release(stm);

    /* Case-sensitive property set survives Commit + StgOpenPropStg reload (PID_BEHAVIOR order) */
    stm = NULL;
    CHECK(f_CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "H10S-10 cs stream");
    if (stm) {
        ps = NULL;
        HRESULT hr = f_StgCreatePropStg((IUnknown *)stm, &kFMTID_Summary, NULL, PROPSETFLAG_CASE_SENSITIVE, 0, (void **)&ps);
        CHECK(hr == S_OK && ps, "H10S-10 cs create");
        if (ps) {
            PROPSPEC cs_sp[2];
            cs_sp[0].ulKind = PRSPEC_LPWSTR; cs_sp[0].lpwstr = (WCHAR *)L"Key";
            cs_sp[1].ulKind = PRSPEC_LPWSTR; cs_sp[1].lpwstr = (WCHAR *)L"key";
            PROPVARIANT cs_v[2];
            memset(cs_v, 0, sizeof(cs_v));
            cs_v[0].vt = VT_I4; cs_v[0].lVal = 11;
            cs_v[1].vt = VT_I4; cs_v[1].lVal = 22;
            CHECK(IPropertyStorage_WriteMultiple(ps, 2, cs_sp, cs_v, 2) == S_OK, "H10S-10 cs write");
            CHECK(IPropertyStorage_Commit(ps, 0) == S_OK, "H10S-10 cs commit");
            IPropertyStorage_Release(ps);

            ps = NULL;
            hr = f_StgOpenPropStg((IUnknown *)stm, &kFMTID_Summary, PROPSETFLAG_DEFAULT, 0, (void **)&ps);
            CHECK(hr == S_OK && ps, "H10S-10 cs reopen");
            if (ps) {
                PROPVARIANT cs_r[2];
                memset(cs_r, 0, sizeof(cs_r));
                CHECK(IPropertyStorage_ReadMultiple(ps, 2, cs_sp, cs_r) == S_OK &&
                      cs_r[0].vt == VT_I4 && cs_r[0].lVal == 11 &&
                      cs_r[1].vt == VT_I4 && cs_r[1].lVal == 22,
                      "H10S-10 cs reload preserves case-sensitive index");
                IPropertyStorage_Release(ps);
            }
        }
        IStream_Release(stm);
    }

    /* Part B: cfb::Overlay::commit_dir scaling & correctness */
    enum { NKIDS = 1500 };
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    CHECK(f_CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb, "H10S-10 lb");
    if (lb) {
        HRESULT hr = f_StgCreateDocfileOnILockBytes(
            lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &stg);
        CHECK(hr == S_OK && stg, "H10S-10 transacted docfile hr=0x%08lx", (unsigned long)hr);
        if (stg) {
            WCHAR sn[16];
            for (int i = 0; i < NKIDS; i++) {
                IStream *cs = NULL;
                swprintf(sn, 16, L"S%04d", i);
                hr = IStorage_CreateStream(stg, sn, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &cs);
                if (hr != S_OK || !cs) { CHECK(0, "create stream %d failed 0x%08lx", i, (unsigned long)hr); break; }
                IStream_Release(cs);
            }
            CHECK(IStorage_Commit(stg, 0) == S_OK, "H10S-10 commit 1");
            for (int i = 0; i < NKIDS; i += 3) {
                swprintf(sn, 16, L"S%04d", i);
                CHECK(IStorage_DestroyElement(stg, sn) == S_OK, "destroy %d", i);
            }
            ULONGLONG t0 = GetTickCount64();
            CHECK(IStorage_Commit(stg, 0) == S_OK, "H10S-10 commit 2 (after 500 deletes)");
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(dt < 1500, "H10S-10 commit_dir too slow: %llu ms", (unsigned long long)dt);

            IStream *chk = NULL;
            CHECK(IStorage_OpenStream(stg, L"S0000", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &chk) == STG_E_FILENOTFOUND,
                  "H10S-10 deleted child gone");
            CHECK(IStorage_OpenStream(stg, L"S0001", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &chk) == S_OK && chk,
                  "H10S-10 kept child intact");
            if (chk) IStream_Release(chk);
            IStorage_Release(stg);
        }
        ILockBytes_Release(lb);
    }
}

/* ================================================================== Test 6: H10S-12 GIT probes */

static void test_h10s12_git_probes(void)
{
    IGlobalInterfaceTable *git = NULL;
    HRESULT hr = f_CoCreateInstance(&kCLSID_StdGIT, NULL, CLSCTX_INPROC_SERVER, &kIID_IGIT, (void **)&git);
    CHECK(hr == S_OK && git != NULL, "H10S-12 CoCreateInstance GIT hr=0x%08lx", (unsigned long)hr);
    if (!git) return;

    void *obj_vtbl[3] = { (void *)fake_qi_self, (void *)fake_addref, (void *)fake_release };
    FakeCom obj = { obj_vtbl, 1, 0 };
    DWORD cookie = 0;
    void *out = NULL;

    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, NULL, &kIID_IUnknown, &cookie) == E_INVALIDARG,
          "H10S-12 Register NULL unk");
    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)&obj, &kIID_IUnknown, NULL) == E_INVALIDARG,
          "H10S-12 Register NULL cookie");
    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)&obj, &kIID_IUnknown, (DWORD *)g_noaccess) == E_POINTER,
          "H10S-12 Register noaccess cookie");
    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)&obj, (const GUID *)g_noaccess, &cookie) == E_POINTER,
          "H10S-12 Register noaccess iid");
    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)g_noaccess, &kIID_IUnknown, &cookie) == E_POINTER,
          "H10S-12 Register noaccess unk");

    hr = IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)&obj, &kIID_IUnknown, &cookie);
    CHECK(hr == S_OK && cookie != 0, "H10S-12 Register valid hr=0x%08lx cookie=%lu", (unsigned long)hr, (unsigned long)cookie);

    CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &kIID_IUnknown, NULL) == E_INVALIDARG,
          "H10S-12 Get NULL out");
    CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &kIID_IUnknown, (void **)g_noaccess) == E_POINTER,
          "H10S-12 Get noaccess out");
    CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, (const GUID *)g_noaccess, &out) == E_POINTER,
          "H10S-12 Get noaccess iid");

    hr = IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &kIID_IUnknown, &out);
    CHECK(hr == S_OK && out != NULL, "H10S-12 Get valid hr=0x%08lx", (unsigned long)hr);
    if (out) IUnknown_Release((IUnknown *)out);

    CHECK(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, cookie) == S_OK, "H10S-12 Revoke valid");
    CHECK(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, cookie) == E_INVALIDARG, "H10S-12 Revoke twice");
    CHECK(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, 0) == E_INVALIDARG, "H10S-12 Revoke cookie 0");

    IGlobalInterfaceTable_Release(git);
}

int main(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (!ole) { fprintf(stderr, "LoadLibrary ole32 failed\n"); return 2; }
#define LOAD(name) do { f_##name = (pfn_##name)GetProcAddress(ole, #name); \
    if (!f_##name) { fprintf(stderr, "missing export %s\n", #name); return 2; } } while (0)
    LOAD(PropVariantCopy);
    LOAD(PropVariantClear);
    LOAD(StgCreatePropSetStg);
    LOAD(StgCreatePropStg);
    LOAD(StgOpenPropStg);
    LOAD(MonikerRelativePathTo);
    LOAD(OpenOrCreateStream);
    LOAD(GetDocumentBitStg);
    LOAD(SetDocumentBitStg);
    LOAD(ReadOleStg);
    LOAD(WriteOleStg);
    LOAD(OleCreateEx);
    LOAD(OleSave);
    LOAD(OleLoad);
    LOAD(OleCreate);
    LOAD(OleCreateFromFile);
    LOAD(CreateStreamOnHGlobal);
    LOAD(CreateILockBytesOnHGlobal);
    LOAD(StgCreateDocfileOnILockBytes);
    LOAD(CoInitializeEx);
    LOAD(CoUninitialize);
    LOAD(CoCreateInstance);
#undef LOAD

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_noaccess) { fprintf(stderr, "VirtualAlloc g_noaccess failed\n"); return 2; }

    f_CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h10s4_propset();
    test_h10s4_ole1();
    test_h10s4_oleobj();
    test_h10s8_propset_shrink_rollback();
    test_h10s10_propset_and_cfb();
    test_h10s12_git_probes();

    f_CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H10_W2D_OLE32_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H10_W2D_OLE32_1440 OK\n");
    return 0;
}
