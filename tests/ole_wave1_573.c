/*
 * Topic 573 - COM wave OLE-1: the ole32 and oleaut32 exports added by src/ole32_ole1.cpp, src/usrmarshal.cpp
 * (LPSAFEARRAY_Size/Marshal/Unmarshal) and src/oleaut32_ext.cpp (OleLoadPictureFileEx, OACreateTypeLib2).
 * Each export: success, failure (value), NULL/invalid arguments, buffer edges, and on i386 the stack pointer
 * after the call (the stdcall argument count).
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <ocidl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass, g_fail;
#define CHECK(cond, msg) do { if (cond) g_pass++; else { g_fail++; printf("FAIL [%d]: %s\n", __LINE__, (msg)); } } while (0)
#define CHECK_HR(hr, want, msg) do { HRESULT h_ = (hr); if (h_ == (HRESULT)(want)) g_pass++; \
    else { g_fail++; printf("FAIL [%d]: %s: got %08lx want %08lx\n", __LINE__, (msg), (unsigned long)h_, (unsigned long)(want)); } } while (0)

#ifdef __i386__
static uintptr_t g_esp;
static inline uintptr_t read_esp(void) { uintptr_t sp; __asm__ volatile("movl %%esp, %0" : "=r"(sp)); return sp; }
#define ESP_BEGIN() (g_esp = read_esp())
#define ESP_CHECK(msg) CHECK(g_esp == read_esp(), msg " keeps ESP")
#else
#define ESP_BEGIN() ((void)0)
#define ESP_CHECK(msg) ((void)0)
#endif

/* ---- the exports, by name ---- */
static BOOL (WINAPI *pIsValidPtrIn)(const void *, UINT);
static BOOL (WINAPI *pIsValidPtrOut)(void *, UINT);
static BOOL (WINAPI *pIsValidIid)(REFIID);
static HRESULT (WINAPI *pCoQueryReleaseObject)(IUnknown *);
static HRESULT (WINAPI *pMonikerRelativePathTo)(IMoniker *, IMoniker *, IMoniker **, BOOL);
static HRESULT (WINAPI *pOleCreateEx)(REFCLSID, REFIID, DWORD, DWORD, ULONG, DWORD *, FORMATETC *, IAdviseSink *, DWORD *, IOleClientSite *, IStorage *, void **);
static HRESULT (WINAPI *pOleCreateLinkEx)(IMoniker *, REFIID, DWORD, DWORD, ULONG, DWORD *, FORMATETC *, IAdviseSink *, DWORD *, IOleClientSite *, IStorage *, void **);
static HRESULT (WINAPI *pOleCreateLinkFromDataEx)(IDataObject *, REFIID, DWORD, DWORD, ULONG, DWORD *, FORMATETC *, IAdviseSink *, DWORD *, IOleClientSite *, IStorage *, void **);
static HRESULT (WINAPI *pOleCreateLinkToFileEx)(const WCHAR *, REFIID, DWORD, DWORD, ULONG, DWORD *, FORMATETC *, IAdviseSink *, DWORD *, IOleClientSite *, IStorage *, void **);
static HRESULT (WINAPI *pOleConvertOLESTREAMToIStorageEx)(OLESTREAM *, IStorage *, CLIPFORMAT *, LONG *, LONG *, DWORD *, STGMEDIUM *);
static HRESULT (WINAPI *pOleConvertOLESTREAMToIStorageEx2)(OLESTREAM *, IStorage *, CLIPFORMAT *, LONG *, LONG *, DWORD *, STGMEDIUM *, DWORD, void *, void *);
static HRESULT (WINAPI *pOpenOrCreateStream)(IStorage *, const WCHAR *, IStream **);
static HRESULT (WINAPI *pGetDocumentBitStg)(IStorage *);
static HRESULT (WINAPI *pSetDocumentBitStg)(IStorage *, BOOL);
static HRESULT (WINAPI *pReadOleStg)(IStorage *, DWORD *, DWORD *, DWORD *, IMoniker **, IStream **);
static HRESULT (WINAPI *pWriteOleStg)(IStorage *, IOleObject *, DWORD, IStream **);
static HRESULT (WINAPI *pStgGetIFillLockBytesOnFile)(const WCHAR *, IFillLockBytes **);
static HRESULT (WINAPI *pStgGetIFillLockBytesOnILockBytes)(ILockBytes *, IFillLockBytes **);
static HRESULT (WINAPI *pStgOpenAsyncDocfileOnIFillLockBytes)(IFillLockBytes *, DWORD, DWORD, IStorage **);
static ULONG (WINAPI *pLPSAFEARRAY_Size)(ULONG *, ULONG, SAFEARRAY **, const IID *);
static BYTE *(WINAPI *pLPSAFEARRAY_Marshal)(ULONG *, BYTE *, SAFEARRAY **, const IID *);
static BYTE *(WINAPI *pLPSAFEARRAY_Unmarshal)(ULONG *, BYTE *, SAFEARRAY **, const IID *);
static ULONG (WINAPI *pLPSAFEARRAY_UserSize)(ULONG *, ULONG, SAFEARRAY **);
static BYTE *(WINAPI *pLPSAFEARRAY_UserMarshal)(ULONG *, BYTE *, SAFEARRAY **);
static HRESULT (WINAPI *pOACreateTypeLib2)(SYSKIND, const WCHAR *, ICreateTypeLib2 **);
static HRESULT (WINAPI *pOleLoadPictureFileEx)(VARIANT, DWORD, DWORD, DWORD, IDispatch **);

#define GET(mod, name) do { p##name = (void *)GetProcAddress(mod, #name); CHECK(p##name != NULL, #name " is exported"); if (!p##name) missing = 1; } while (0)

static BYTE *g_guard;   /* two pages: the first read/write, the second PAGE_NOACCESS */
static BYTE *g_ro;      /* one read-only page */
#define PAGE 4096

static const WCHAR ole_stream[] = { 1, 'O', 'l', 'e', 0 };
#define STGM_NEW (STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE)
#define STGM_RWX (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)

static IStorage *mem_storage(ILockBytes **lb_out)
{
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    if (FAILED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb))) return NULL;
    StgCreateDocfileOnILockBytes(lb, STGM_NEW, 0, &stg);
    if (lb_out) *lb_out = lb; else ILockBytes_Release(lb);
    return stg;
}

/* ================================================================== a plain COM object and an IOleObject */

typedef struct { const void *vtbl; LONG refs; const IID *extra; IMoniker *mk; int advises; } Obj;
static HRESULT WINAPI obj_qi(IUnknown *iface, REFIID iid, void **out)
{
    Obj *o = (Obj *)iface;
    if (IsEqualIID(iid, &IID_IUnknown) || (o->extra && IsEqualIID(iid, o->extra))) { o->refs++; *out = iface; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI obj_addref(IUnknown *iface) { return (ULONG)++((Obj *)iface)->refs; }
static ULONG WINAPI obj_release(IUnknown *iface) { return (ULONG)--((Obj *)iface)->refs; }
static const IUnknownVtbl plain_vtbl = { obj_qi, obj_addref, obj_release };

static HRESULT WINAPI oo_notimpl(void) { return E_NOTIMPL; }
static HRESULT WINAPI oo_get_moniker(IOleObject *iface, DWORD assign, DWORD which, IMoniker **out)
{
    Obj *o = (Obj *)iface;
    *out = NULL;
    if (which != OLEWHICHMK_OBJREL || !o->mk) return E_FAIL;
    IMoniker_AddRef(o->mk);
    *out = o->mk;
    return S_OK;
}
/* only GetMoniker is ever called on it; the other slots are never reached */
static void *oleobj_vtbl[24];
static void init_oleobj_vtbl(void)
{
    for (int i = 0; i < 24; i++) oleobj_vtbl[i] = (void *)oo_notimpl;
    oleobj_vtbl[0] = (void *)obj_qi; oleobj_vtbl[1] = (void *)obj_addref; oleobj_vtbl[2] = (void *)obj_release;
    oleobj_vtbl[8] = (void *)oo_get_moniker;
}

static void WINAPI sink_void(void) {}
static void *sink_vtbl[8];
static void init_sink_vtbl(void)
{
    for (int i = 0; i < 8; i++) sink_vtbl[i] = (void *)sink_void;
    sink_vtbl[0] = (void *)obj_qi; sink_vtbl[1] = (void *)obj_addref; sink_vtbl[2] = (void *)obj_release;
}

/* a class whose objects are the default handler: what OleCreateEx makes in this test */
static const CLSID CLSID_Wave573 = { 0x5730573b, 0x3333, 0x4444, { 8, 7, 6, 5, 4, 3, 2, 1 } };
static HRESULT WINAPI cf_qi(IClassFactory *iface, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = iface; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *iface) { return 2; }
static ULONG WINAPI cf_release(IClassFactory *iface) { return 1; }
static HRESULT WINAPI cf_create(IClassFactory *iface, IUnknown *outer, REFIID iid, void **out)
{
    return OleCreateDefaultHandler(&CLSID_Wave573, outer, iid, out);
}
static HRESULT WINAPI cf_lock(IClassFactory *iface, BOOL lock) { return S_OK; }
static const IClassFactoryVtbl cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory g_cf = { (IClassFactoryVtbl *)&cf_vtbl };

/* ================================================================== validation helpers */

static void test_valid(void)
{
    BYTE buf[32];
    ESP_BEGIN();
    /* Windows 11 looks at none of its arguments (ole_wave1:147-172) */
    CHECK(pIsValidPtrIn(NULL, 16) == TRUE, "IsValidPtrIn: NULL is a valid in pointer");
    ESP_CHECK("IsValidPtrIn");
    CHECK(pIsValidPtrIn(buf, sizeof buf) == TRUE, "IsValidPtrIn: readable buffer");
    CHECK(pIsValidPtrIn(g_ro, PAGE) == TRUE, "IsValidPtrIn: read-only page");
    CHECK(pIsValidPtrIn(g_guard + PAGE, 1) == TRUE, "IsValidPtrIn: no-access page");
    CHECK(pIsValidPtrIn(g_guard + PAGE, 0) == TRUE, "IsValidPtrIn: zero bytes");
    CHECK(pIsValidPtrIn(g_guard + PAGE - 4, 4) == TRUE, "IsValidPtrIn: exactly to the page end");
    CHECK(pIsValidPtrIn(g_guard + PAGE - 4, 5) == TRUE, "IsValidPtrIn: one byte past the page end");

    ESP_BEGIN();
    CHECK(pIsValidPtrOut(NULL, 16) == TRUE, "IsValidPtrOut: NULL");
    CHECK(pIsValidPtrOut(NULL, 0) == TRUE, "IsValidPtrOut: zero bytes are writable anywhere, at NULL too");
    CHECK(pIsValidPtrOut(g_guard + PAGE, 0) == TRUE, "IsValidPtrOut: zero bytes at a no-access page");
    ESP_CHECK("IsValidPtrOut");
    CHECK(pIsValidPtrOut(buf, sizeof buf) == TRUE, "IsValidPtrOut: writable buffer");
    CHECK(pIsValidPtrOut(g_ro, 1) == TRUE, "IsValidPtrOut: read-only page");
    CHECK(pIsValidPtrOut(g_guard + PAGE, 1) == TRUE, "IsValidPtrOut: no-access page");
    CHECK(pIsValidPtrOut(g_guard + PAGE - 4, 4) == TRUE, "IsValidPtrOut: exactly to the page end");
    CHECK(pIsValidPtrOut(g_guard + PAGE - 4, 5) == TRUE, "IsValidPtrOut: one byte past the page end");
    memset(buf, 0x5A, sizeof buf);
    pIsValidPtrOut(buf, sizeof buf);
    CHECK(buf[0] == 0x5A && buf[31] == 0x5A, "IsValidPtrOut leaves the bytes alone");

    ESP_BEGIN();
    CHECK(pIsValidIid(&IID_IUnknown) == TRUE, "IsValidIid: a real IID");
    ESP_CHECK("IsValidIid");
    CHECK(pIsValidIid(NULL) == TRUE, "IsValidIid: NULL");
    CHECK(pIsValidIid((REFIID)(g_guard + PAGE)) == TRUE, "IsValidIid: no-access page");
    CHECK(pIsValidIid((REFIID)(g_guard + PAGE - 16)) == TRUE, "IsValidIid: 16 bytes to the page end");
    CHECK(pIsValidIid((REFIID)(g_guard + PAGE - 15)) == TRUE, "IsValidIid: 15 readable bytes");
}

static void test_query_release(void)
{
    Obj plain = { &plain_vtbl, 1, NULL, NULL, 0 };
    IMoniker *file = NULL, *item = NULL;
    IStorage *stg = mem_storage(NULL);
    CreateFileMoniker(L"c:\\dir\\doc.txt", &file);
    CreateItemMoniker(L"!", L"item", &item);
    ESP_BEGIN();
    CHECK_HR(pCoQueryReleaseObject(NULL), S_FALSE, "CoQueryReleaseObject(NULL)");   /* Windows 11, ole_wave1:183 */
    ESP_CHECK("CoQueryReleaseObject");
    CHECK_HR(pCoQueryReleaseObject((IUnknown *)(g_guard + PAGE)), S_FALSE, "CoQueryReleaseObject(no-access)");   /* Windows 11, ole_wave1:185 */
    void *bad_vtbl = g_guard + PAGE;
    CHECK_HR(pCoQueryReleaseObject((IUnknown *)&bad_vtbl), S_FALSE, "CoQueryReleaseObject(unreadable vtable)");   /* Windows 11, ole_wave1:187 */
    CHECK_HR(pCoQueryReleaseObject((IUnknown *)&plain), S_FALSE, "CoQueryReleaseObject(program object)");
    CHECK(plain.refs == 1, "CoQueryReleaseObject does not call the object");
    if (item) CHECK_HR(pCoQueryReleaseObject((IUnknown *)item), S_FALSE, "CoQueryReleaseObject(item moniker)");
    if (file) CHECK_HR(pCoQueryReleaseObject((IUnknown *)file), S_OK, "CoQueryReleaseObject(file moniker)");
    if (stg) CHECK_HR(pCoQueryReleaseObject((IUnknown *)stg), S_OK, "CoQueryReleaseObject(docfile storage)");
    CHECK(file && item && stg, "CoQueryReleaseObject test objects");
    if (file) IMoniker_Release(file);
    if (item) IMoniker_Release(item);
    if (stg) IStorage_Release(stg);
}

/* ================================================================== MonikerRelativePathTo */

static void test_relative_path(void)
{
    IMoniker *a = NULL, *b = NULL, *c = NULL, *ab = NULL, *out = (IMoniker *)1, *direct = NULL;
    CreateItemMoniker(L"!", L"a", &a);
    CreateItemMoniker(L"!", L"b", &b);
    CreateItemMoniker(L"!", L"c", &c);
    if (!a || !b || !c || FAILED(CreateGenericComposite(a, b, &ab)) || !ab) { CHECK(0, "moniker setup"); return; }

    ESP_BEGIN();
    CHECK_HR(pMonikerRelativePathTo(a, b, NULL, TRUE), E_INVALIDARG, "MonikerRelativePathTo: NULL out");
    ESP_CHECK("MonikerRelativePathTo");
    CHECK_HR(pMonikerRelativePathTo(NULL, b, &out, TRUE), E_INVALIDARG, "MonikerRelativePathTo: NULL source");
    CHECK(out == NULL, "MonikerRelativePathTo: out cleared on failure");
    out = (IMoniker *)1;
    CHECK_HR(pMonikerRelativePathTo(a, NULL, &out, TRUE), E_INVALIDARG, "MonikerRelativePathTo: NULL destination");
    CHECK(out == NULL, "MonikerRelativePathTo: out cleared on failure (2)");

    /* two simple monikers, called from a RelativePathTo method: the destination, MK_S_HIM */
    CHECK_HR(pMonikerRelativePathTo(a, b, &out, TRUE), MK_S_HIM, "MonikerRelativePathTo: simple/simple from a method");
    CHECK(out == b, "MonikerRelativePathTo: MK_S_HIM hands out the destination");
    if (out) IMoniker_Release(out);

    /* not from a method: refused */
    HRESULT want = IMoniker_RelativePathTo(a, b, &direct);
    CHECK(direct != NULL || FAILED(want), "IMoniker::RelativePathTo");
    out = NULL;
    CHECK_HR(pMonikerRelativePathTo(a, b, &out, FALSE), E_INVALIDARG, "MonikerRelativePathTo: only from a method");   /* Windows 11, ole_wave1:226 */
    CHECK(out == NULL, "MonikerRelativePathTo: no moniker");
    if (out) IMoniker_Release(out);
    if (direct) IMoniker_Release(direct);

    /* simple source that is the first piece of a composite destination: the rest */
    out = NULL;
    CHECK_HR(pMonikerRelativePathTo(a, ab, &out, TRUE), S_OK, "MonikerRelativePathTo: source is the composite's first piece");
    CHECK(out && IMoniker_IsEqual(out, b) == S_OK, "MonikerRelativePathTo: the rest of the composite");
    if (out) IMoniker_Release(out);

    /* unrelated simple source: the destination, MK_S_HIM */
    out = NULL;
    CHECK_HR(pMonikerRelativePathTo(c, ab, &out, TRUE), MK_S_HIM, "MonikerRelativePathTo: unrelated source");
    CHECK(out == ab, "MonikerRelativePathTo: unrelated source gets the destination");
    if (out) IMoniker_Release(out);

    /* composite source: the composite's own walk */
    direct = NULL; out = NULL;
    want = IMoniker_RelativePathTo(ab, c, &direct);
    CHECK_HR(pMonikerRelativePathTo(ab, c, &out, TRUE), want, "MonikerRelativePathTo: composite source");
    CHECK((out != NULL) == (direct != NULL), "MonikerRelativePathTo: composite source result");
    if (out) IMoniker_Release(out);
    if (direct) IMoniker_Release(direct);

    IMoniker_Release(a); IMoniker_Release(b); IMoniker_Release(c); IMoniker_Release(ab);
}

/* ================================================================== OleCreate*Ex */

static int cache_count(IUnknown *obj, CLIPFORMAT cf)
{
    IOleCache *cache = NULL;
    IEnumSTATDATA *e = NULL;
    STATDATA sd;
    int n = 0;
    if (FAILED(IUnknown_QueryInterface(obj, &IID_IOleCache, (void **)&cache))) return -1;
    if (SUCCEEDED(IOleCache_EnumCache(cache, &e)) && e) {
        while (IEnumSTATDATA_Next(e, 1, &sd, NULL) == S_OK) {
            if (sd.formatetc.cfFormat == cf) n++;
            if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
        }
        IEnumSTATDATA_Release(e);
    }
    IOleCache_Release(cache);
    return n;
}

static void test_create_ex(void)
{
    IStorage *stg = mem_storage(NULL);
    IMoniker *mk = NULL;
    void *obj = (void *)1;
    FORMATETC fmts[2] = { { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL }, { CF_ENHMETAFILE, NULL, DVASPECT_CONTENT, -1, TYMED_ENHMF } };
    DWORD advf[2] = { 0, 0 }, conns[2] = { 0, 0 };
    Obj sink = { sink_vtbl, 1, &IID_IAdviseSink, NULL, 0 };
    CreateFileMoniker(L"c:\\dir\\doc.txt", &mk);
    if (!stg || !mk) { CHECK(0, "OleCreate*Ex setup"); return; }

    /* the documented argument rules, the same for the four */
    ESP_BEGIN();
    CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, NULL), E_INVALIDARG, "OleCreateLinkEx: NULL out");
    ESP_CHECK("OleCreateLinkEx");
    CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, 2, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkEx: unknown flag");
    CHECK(obj == NULL, "OleCreateLinkEx: out cleared on failure");
    CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, 0, OLERENDER_FORMAT, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkEx: OLERENDER_FORMAT without formats");
    CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, 0, OLERENDER_FORMAT, 1, NULL, fmts, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkEx: formats without advf");
    CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, 0, OLERENDER_NONE, 1, advf, fmts, NULL, NULL, NULL, stg, &obj), S_OK, "OleCreateLinkEx: formats without OLERENDER_FORMAT");   /* Windows 11, ole_wave1:293 */
    CHECK(obj != NULL, "OleCreateLinkEx: formats without OLERENDER_FORMAT: the link");
    if (obj) { IUnknown_Release((IUnknown *)obj); obj = NULL; }
    CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, 0, OLERENDER_FORMAT, 1, advf, fmts, NULL, conns, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkEx: connections without a sink");
    CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, 0, 4, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkEx: bad render option");
    CHECK_HR(pOleCreateLinkEx(mk, NULL, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkEx: NULL iid");
    CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, NULL, &obj), E_INVALIDARG, "OleCreateLinkEx: NULL storage");
    CHECK_HR(pOleCreateLinkEx(NULL, &IID_IOleObject, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkEx: NULL moniker");
    CHECK(obj == NULL, "OleCreateLinkEx: out stays NULL");

    /* no sink: every format is cached */
    obj = NULL;
    CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, OLECREATE_LEAVERUNNING, OLERENDER_FORMAT, 2, advf, fmts, NULL, NULL, NULL, stg, &obj), S_OK, "OleCreateLinkEx: two cached formats");
    if (obj) {
        CHECK(cache_count(obj, CF_DIB) == 1 && cache_count(obj, CF_ENHMETAFILE) == 1, "OleCreateLinkEx: both formats are in the cache, once each");
        /* a sink: every format is a data advise, its connection handed back */
        IDataObject *data = NULL;
        void *obj2 = NULL;
        CHECK_HR(pOleCreateLinkEx(mk, &IID_IOleObject, 0, OLERENDER_FORMAT, 2, advf, fmts, (IAdviseSink *)&sink, conns, NULL, stg, &obj2), S_OK, "OleCreateLinkEx: two advised formats");
        if (obj2) {
            CHECK(conns[0] && conns[1] && conns[0] != conns[1], "OleCreateLinkEx: one connection per format");
            CHECK(sink.refs > 1, "OleCreateLinkEx: the object holds the sink");
            CHECK(cache_count(obj2, CF_DIB) == 0, "OleCreateLinkEx: a sink means no cache entries");
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)obj2, &IID_IDataObject, (void **)&data))) {
                CHECK_HR(IDataObject_DUnadvise(data, conns[0]), S_OK, "OleCreateLinkEx: the connection is a real one");
                CHECK_HR(IDataObject_DUnadvise(data, conns[1]), S_OK, "OleCreateLinkEx: the second connection too");
                /* the Ex creator from data, with the object's own data side as the source */
                void *obj3 = NULL;
                ESP_BEGIN();
                CHECK_HR(pOleCreateLinkFromDataEx(data, &IID_IOleObject, 0, OLERENDER_FORMAT, 1, advf, fmts, NULL, NULL, NULL, stg, &obj3), S_OK, "OleCreateLinkFromDataEx: one cached format");
                ESP_CHECK("OleCreateLinkFromDataEx");
                if (obj3) { CHECK(cache_count(obj3, CF_DIB) == 1, "OleCreateLinkFromDataEx: the format is cached"); IUnknown_Release((IUnknown *)obj3); }
                IDataObject_Release(data);
            }
            IUnknown_Release((IUnknown *)obj2);
        }
        IUnknown_Release((IUnknown *)obj);
    }
    obj = (void *)1;
    CHECK_HR(pOleCreateLinkFromDataEx(NULL, &IID_IOleObject, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkFromDataEx: NULL source");
    CHECK(obj == NULL, "OleCreateLinkFromDataEx: out cleared");
    CHECK_HR(pOleCreateLinkFromDataEx(NULL, &IID_IOleObject, 0, OLERENDER_DRAW, 1, advf, fmts, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkFromDataEx: formats with OLERENDER_DRAW");

    obj = NULL;
    ESP_BEGIN();
    CHECK_HR(pOleCreateLinkToFileEx(L"c:\\dir\\doc.txt", &IID_IOleObject, 0, OLERENDER_FORMAT, 1, advf, fmts, NULL, NULL, NULL, stg, &obj), S_OK, "OleCreateLinkToFileEx: one cached format");
    ESP_CHECK("OleCreateLinkToFileEx");
    if (obj) { CHECK(cache_count(obj, CF_DIB) == 1, "OleCreateLinkToFileEx: the format is cached"); IUnknown_Release((IUnknown *)obj); }
    obj = (void *)1;
    CHECK_HR(pOleCreateLinkToFileEx(NULL, &IID_IOleObject, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkToFileEx: NULL file");
    CHECK(obj == NULL, "OleCreateLinkToFileEx: out cleared");
    CHECK_HR(pOleCreateLinkToFileEx(L"c:\\x", &IID_IOleObject, 4, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateLinkToFileEx: unknown flag");

    /* OleCreateEx: the same rules; a class nobody registered fails as OleCreate does */
    static const CLSID nobody = { 0x5730573a, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    void *base_obj = NULL;
    HRESULT base = OleCreate(&nobody, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, stg, &base_obj);
    obj = (void *)1;
    ESP_BEGIN();
    HRESULT ex = pOleCreateEx(&nobody, &IID_IOleObject, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj);
    ESP_CHECK("OleCreateEx");
    CHECK(FAILED(base) ? (ex == base && obj == NULL) : (ex == S_OK && obj != NULL), "OleCreateEx: unregistered class answers as OleCreate");
    if (SUCCEEDED(base) && base_obj) IUnknown_Release((IUnknown *)base_obj);
    if (SUCCEEDED(ex) && obj) IUnknown_Release((IUnknown *)obj);
    obj = (void *)1;
    CHECK_HR(pOleCreateEx(NULL, &IID_IOleObject, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateEx: NULL clsid");
    CHECK(obj == NULL, "OleCreateEx: out cleared");
    CHECK_HR(pOleCreateEx(&nobody, &IID_IOleObject, 0, OLERENDER_FORMAT, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateEx: OLERENDER_FORMAT without formats");
    CHECK_HR(pOleCreateEx(&nobody, &IID_IOleObject, 0x80000000u, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), E_INVALIDARG, "OleCreateEx: unknown flag");
    /* a registered class */
    DWORD reg = 0;
    CHECK_HR(CoRegisterClassObject(&CLSID_Wave573, (IUnknown *)&g_cf, CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &reg), S_OK, "CoRegisterClassObject");
    obj = NULL;
    CHECK_HR(pOleCreateEx(&CLSID_Wave573, &IID_IOleObject, 0, OLERENDER_NONE, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), S_OK, "OleCreateEx: no formats");
    if (obj) { CHECK(cache_count(obj, CF_DIB) == 0, "OleCreateEx: nothing cached without formats"); IUnknown_Release((IUnknown *)obj); }
    obj = NULL;
    CHECK_HR(pOleCreateEx(&CLSID_Wave573, &IID_IOleObject, 0, OLERENDER_FORMAT, 2, advf, fmts, NULL, NULL, NULL, stg, &obj), S_OK, "OleCreateEx: two cached formats");
    if (obj) { CHECK(cache_count(obj, CF_DIB) == 1 && cache_count(obj, CF_ENHMETAFILE) == 1, "OleCreateEx: both formats cached, once each"); IUnknown_Release((IUnknown *)obj); }
    /* OLERENDER_DRAW with a sink: the sink becomes the view advise; there is no connection id for it */
    obj = NULL;
    conns[0] = 0x5a;
    CHECK_HR(pOleCreateEx(&CLSID_Wave573, &IID_IViewObject, 0, OLERENDER_DRAW, 0, NULL, NULL, (IAdviseSink *)&sink, conns, NULL, stg, &obj), S_OK, "OleCreateEx: OLERENDER_DRAW with a sink");
    if (obj) {
        IAdviseSink *got = NULL;
        DWORD asp = 0, af = 99;
        CHECK(IViewObject_GetAdvise((IViewObject *)obj, &asp, &af, &got) == S_OK && got == (IAdviseSink *)&sink && asp == DVASPECT_CONTENT && af == 0,
              "OleCreateEx: OLERENDER_DRAW connects the sink with IViewObject::SetAdvise");
        if (got) IAdviseSink_Release(got);
        CHECK(conns[0] == 0x5a, "OleCreateEx: a view advise leaves the connection array alone");
        IViewObject_SetAdvise((IViewObject *)obj, DVASPECT_CONTENT, 0, NULL);
        IUnknown_Release((IUnknown *)obj);
    }
    obj = NULL;
    CHECK_HR(pOleCreateEx(&CLSID_Wave573, &IID_IViewObject, 0, OLERENDER_DRAW, 0, NULL, NULL, NULL, NULL, NULL, stg, &obj), S_OK, "OleCreateEx: OLERENDER_DRAW without a sink");
    if (obj) {
        IAdviseSink *got = (IAdviseSink *)1;
        CHECK(IViewObject_GetAdvise((IViewObject *)obj, NULL, NULL, &got) == S_OK && got == NULL, "OleCreateEx: no view advise without a sink");
        IUnknown_Release((IUnknown *)obj);
    }
    obj = NULL;
    conns[0] = conns[1] = 0;
    CHECK_HR(pOleCreateEx(&CLSID_Wave573, &IID_IDataObject, 0, OLERENDER_FORMAT, 2, advf, fmts, (IAdviseSink *)&sink, conns, NULL, stg, &obj), S_OK, "OleCreateEx: two advised formats");
    if (obj) {
        CHECK(conns[0] && conns[1] && conns[0] != conns[1], "OleCreateEx: one connection per format");
        CHECK_HR(IDataObject_DUnadvise((IDataObject *)obj, conns[1]), S_OK, "OleCreateEx: the connection is a real one");
        CHECK_HR(IDataObject_DUnadvise((IDataObject *)obj, conns[1]), OLE_E_NOCONNECTION, "DUnadvise twice");
        IUnknown_Release((IUnknown *)obj);
    }
    /* a sink without a connection array is allowed */
    obj = NULL;
    CHECK_HR(pOleCreateEx(&CLSID_Wave573, &IID_IDataObject, 0, OLERENDER_FORMAT, 1, advf, fmts, (IAdviseSink *)&sink, NULL, NULL, stg, &obj), S_OK, "OleCreateEx: sink, no connection array");
    if (obj) {
        CHECK_HR(IDataObject_DUnadvise((IDataObject *)obj, 0x7fff), OLE_E_NOCONNECTION, "DUnadvise: unknown connection");
        IEnumSTATDATA *e = NULL;
        STATDATA sd;
        CHECK(IDataObject_EnumDAdvise((IDataObject *)obj, &e) == S_OK && e && IEnumSTATDATA_Next(e, 1, &sd, NULL) == S_OK && sd.formatetc.cfFormat == CF_DIB,
              "EnumDAdvise lists the advise the creator made");
        if (e) { if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink); IEnumSTATDATA_Release(e); }
        IUnknown_Release((IUnknown *)obj);
    }
    /* the data cache itself takes no data advises */
    IDataObject *cache_data = NULL;
    if (SUCCEEDED(CreateDataCache(NULL, &CLSID_Wave573, &IID_IDataObject, (void **)&cache_data)) && cache_data) {
        DWORD c = 0;
        CHECK_HR(IDataObject_DAdvise(cache_data, &fmts[0], 0, (IAdviseSink *)&sink, &c), OLE_E_ADVISENOTSUPPORTED, "data cache: DAdvise");
        CHECK(c == 0, "data cache: no connection from a refused DAdvise");
        CHECK_HR(IDataObject_DUnadvise(cache_data, 1), OLE_E_NOCONNECTION, "data cache: DUnadvise knows no connection");
        CHECK_HR(IDataObject_DUnadvise(cache_data, 0), OLE_E_NOCONNECTION, "data cache: DUnadvise(0)");
        IDataObject_Release(cache_data);
    }
    if (reg) CoRevokeClassObject(reg);

    IMoniker_Release(mk);
    IStorage_Release(stg);
}

/* ================================================================== the handler's data advises and a running server */

typedef struct { const void *vtbl; LONG refs; int advised, unadvised; IAdviseSink *sink; CLIPFORMAT cf; DWORD advf, gone, next; HRESULT hr; } Srv;
static HRESULT WINAPI srv_qi(IUnknown *iface, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) { ((Srv *)iface)->refs++; *out = iface; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI srv_addref(IUnknown *iface) { return (ULONG)++((Srv *)iface)->refs; }
static ULONG WINAPI srv_release(IUnknown *iface) { return (ULONG)--((Srv *)iface)->refs; }
static HRESULT WINAPI srv_dadvise(IDataObject *iface, FORMATETC *f, DWORD advf, IAdviseSink *sink, DWORD *conn)
{
    Srv *s = (Srv *)iface;
    s->advised++;
    if (FAILED(s->hr)) return s->hr;
    s->sink = sink; s->cf = f->cfFormat; s->advf = advf;
    *conn = ++s->next;
    return S_OK;
}
static HRESULT WINAPI srv_dunadvise(IDataObject *iface, DWORD conn)
{
    Srv *s = (Srv *)iface;
    s->unadvised++;
    s->gone = conn;
    return S_OK;
}
static void *srv_vtbl[12];
static Srv g_srv = { srv_vtbl, 1, 0, 0, NULL, 0, 0, 0, 100, S_OK };
static HRESULT WINAPI srvcf_create(IClassFactory *iface, IUnknown *outer, REFIID iid, void **out) { return srv_qi((IUnknown *)&g_srv, iid, out); }
static const IClassFactoryVtbl srvcf_vtbl = { cf_qi, cf_addref, cf_release, srvcf_create, cf_lock };
static IClassFactory g_srvcf = { (IClassFactoryVtbl *)&srvcf_vtbl };
static void WINAPI sink_changed(IAdviseSink *iface, FORMATETC *f, STGMEDIUM *m) { ((Obj *)iface)->advises++; }

static void test_handler_advise(void)
{
    static const CLSID CLSID_Srv573 = { 0x5730573c, 0x3333, 0x4444, { 8, 7, 6, 5, 4, 3, 2, 1 } };
    static void *live_sink_vtbl[8];
    FORMATETC fmt = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    STGMEDIUM med;
    IDataObject *h = NULL;
    IOleObject *oo = NULL;
    IEnumSTATDATA *e = NULL;
    STATDATA sd;
    DWORD reg = 0, c1 = 0, c2 = 0, c3 = 99, remote1, remote2;
    int held = 0;
    for (int i = 0; i < 12; i++) srv_vtbl[i] = (void *)oo_notimpl;
    srv_vtbl[0] = (void *)srv_qi; srv_vtbl[1] = (void *)srv_addref; srv_vtbl[2] = (void *)srv_release;
    srv_vtbl[9] = (void *)srv_dadvise; srv_vtbl[10] = (void *)srv_dunadvise;
    memcpy(live_sink_vtbl, sink_vtbl, sizeof live_sink_vtbl);
    live_sink_vtbl[3] = (void *)sink_changed;
    Obj sink = { live_sink_vtbl, 1, &IID_IAdviseSink, NULL, 0 };

    CHECK_HR(CoRegisterClassObject(&CLSID_Srv573, (IUnknown *)&g_srvcf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &reg), S_OK, "handler advise: CoRegisterClassObject");
    CHECK_HR(OleCreateDefaultHandler(&CLSID_Srv573, NULL, &IID_IDataObject, (void **)&h), S_OK, "handler advise: OleCreateDefaultHandler");
    if (!h) { if (reg) CoRevokeClassObject(reg); return; }
    IDataObject_QueryInterface(h, &IID_IOleObject, (void **)&oo);

    CHECK_HR(IDataObject_DAdvise(h, &fmt, 0, (IAdviseSink *)&sink, &c1), S_OK, "handler: DAdvise before the server runs");
    CHECK(c1 != 0 && g_srv.advised == 0, "handler: not running, the advise is held");
    CHECK_HR(OleRun((IUnknown *)h), S_OK, "handler: OleRun");
    CHECK(g_srv.advised == 1 && g_srv.sink == (IAdviseSink *)&sink && g_srv.cf == CF_DIB && g_srv.advf == 0, "handler: Run hands the held advise to the server");
    remote1 = g_srv.next;
    CHECK_HR(OleRun((IUnknown *)h), S_OK, "handler: OleRun while running");
    CHECK(g_srv.advised == 1, "handler: a second Run does not advise again");

    fmt.cfFormat = CF_ENHMETAFILE; fmt.tymed = TYMED_ENHMF;
    CHECK_HR(IDataObject_DAdvise(h, &fmt, ADVF_PRIMEFIRST, (IAdviseSink *)&sink, &c2), S_OK, "handler: DAdvise while the server runs");
    CHECK(c2 != 0 && c2 != c1 && g_srv.advised == 2 && g_srv.cf == CF_ENHMETAFILE && g_srv.advf == ADVF_PRIMEFIRST, "handler: forwarded at once, format and flags as given");
    remote2 = g_srv.next;
    CHECK(sink.advises == 0, "handler: the first notification is the running server's to send");
    memset(&med, 0, sizeof med);
    if (g_srv.sink) IAdviseSink_OnDataChange(g_srv.sink, &fmt, &med);
    CHECK(sink.advises == 1, "handler: the server's notification reaches the caller's sink");

    g_srv.hr = DV_E_FORMATETC;
    CHECK_HR(IDataObject_DAdvise(h, &fmt, 0, (IAdviseSink *)&sink, &c3), DV_E_FORMATETC, "handler: a running server's refusal is the answer");
    CHECK(c3 == 0, "handler: no connection from a refused advise");
    g_srv.hr = S_OK;
    if (IDataObject_EnumDAdvise(h, &e) == S_OK && e) {
        while (IEnumSTATDATA_Next(e, 1, &sd, NULL) == S_OK) { held++; if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink); }
        IEnumSTATDATA_Release(e);
    }
    CHECK(held == 2, "handler: the refused advise is not held either");

    CHECK_HR(IDataObject_DUnadvise(h, c1), S_OK, "handler: DUnadvise while running");
    CHECK(g_srv.unadvised == 1 && g_srv.gone == remote1, "handler: the server's connection goes with it");
    CHECK_HR(IDataObject_DUnadvise(h, c1), OLE_E_NOCONNECTION, "handler: DUnadvise twice");
    CHECK(g_srv.unadvised == 1, "handler: an unknown connection does not reach the server");

    if (oo) {
        CHECK_HR(IOleObject_Close(oo, OLECLOSE_NOSAVE), S_OK, "handler: Close");
        CHECK(g_srv.unadvised == 2 && g_srv.gone == remote2, "handler: Close takes the remaining advise off the server");
        CHECK_HR(OleRun((IUnknown *)h), S_OK, "handler: OleRun after Close");
        CHECK(g_srv.advised == 4 && g_srv.cf == CF_ENHMETAFILE, "handler: the advise it still holds goes to the new server");
        IOleObject_Release(oo);
    }
    IDataObject_Release(h);
    CHECK(g_srv.unadvised == 3, "handler: its release disconnects the server");
    CHECK(sink.refs == 1, "handler: no reference on the sink is left");
    CHECK(g_srv.refs == 1, "handler: no reference on the server is left");
    if (reg) CoRevokeClassObject(reg);
}

/* ================================================================== OleConvertOLESTREAMToIStorageEx */

typedef struct { OLESTREAMVTBL *vtbl; const BYTE *data; DWORD size, pos; } MemOleStream;
static DWORD CALLBACK mos_get(OLESTREAM *s, void *p, DWORD n)
{
    MemOleStream *m = (MemOleStream *)s;
    if (n > m->size - m->pos) return 0;
    memcpy(p, m->data + m->pos, n);
    m->pos += n;
    return n;
}
static DWORD CALLBACK mos_put(OLESTREAM *s, const void *p, DWORD n) { return 0; }
static OLESTREAMVTBL mos_vtbl = { mos_get, mos_put };

static DWORD put32(BYTE *b, DWORD at, DWORD v) { memcpy(b + at, &v, 4); return at + 4; }
static DWORD put_str(BYTE *b, DWORD at, const char *s)
{
    DWORD n = (DWORD)strlen(s) + 1;
    at = put32(b, at, n);
    memcpy(b + at, s, n);
    return at + n;
}
/* embedded object header + 4 native bytes; returns the offset where the presentation object starts */
static DWORD ole1_object(BYTE *b)
{
    DWORD at = put32(b, 0, 0x501);
    at = put32(b, at, 2);
    at = put_str(b, at, "Pkg");
    at = put32(b, at, 0);
    at = put32(b, at, 0);
    at = put32(b, at, 4);
    memcpy(b + at, "NATV", 4);
    return at + 4;
}
static DWORD ole1_presentation(BYTE *b, DWORD at, const char *cls, DWORD w, DWORD h, DWORD size)
{
    at = put32(b, at, 0x501);
    at = put32(b, at, 5);
    at = put_str(b, at, cls);
    at = put32(b, at, w);
    at = put32(b, at, h);
    at = put32(b, at, size);
    for (DWORD i = 0; i < 16; i++) b[at + i] = (BYTE)(0xA0 + i);
    return at + 16;
}

static void test_olestream_ex(void)
{
    BYTE b[512];
    MemOleStream os = { &mos_vtbl, b, 0, 0 };
    CLIPFORMAT cf = 99;
    LONG w = 99, h = 99;
    DWORD size = 99;
    STGMEDIUM med;
    IStorage *stg = mem_storage(NULL);
    if (!stg) { CHECK(0, "OLESTREAM setup"); return; }

    /* a metafile presentation, into a new HGLOBAL */
    DWORD pres = ole1_object(b);
    os.size = ole1_presentation(b, pres, "METAFILEPICT", 100, 200, 16);
    memset(&med, 0, sizeof med);
    ESP_BEGIN();
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), S_OK, "OleConvertOLESTREAMToIStorageEx: metafile presentation");
    ESP_CHECK("OleConvertOLESTREAMToIStorageEx");
    CHECK(cf == CF_METAFILEPICT && w == 100 && h == -200 /* Windows 11, ole_wave1_573:595 */ && size == 16, "OleConvertOLESTREAMToIStorageEx: format, extent and size");
    CHECK(med.tymed == TYMED_HGLOBAL && med.hGlobal && med.pUnkForRelease == NULL, "OleConvertOLESTREAMToIStorageEx: TYMED_NULL becomes an HGLOBAL");
    if (med.tymed == TYMED_HGLOBAL && med.hGlobal) {
        BYTE *p = GlobalLock(med.hGlobal);
        CHECK(GlobalSize(med.hGlobal) >= 16 && p && p[0] == 0xA0 && p[15] == 0xAF, "OleConvertOLESTREAMToIStorageEx: the presentation bytes");
        GlobalUnlock(med.hGlobal);
        ReleaseStgMedium(&med);
    }
    CHECK(os.pos == os.size, "OleConvertOLESTREAMToIStorageEx: consumed exactly the object");
    IStream *nat = NULL;
    static const WCHAR native_name[] = { 1, 'O', 'l', 'e', '1', '0', 'N', 'a', 't', 'i', 'v', 'e', 0 };
    CHECK_HR(IStorage_OpenStream(stg, native_name, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &nat), S_OK, "OleConvertOLESTREAMToIStorageEx: the native data reached the storage");
    if (nat) IStream_Release(nat);

    /* a DIB presentation, into the caller's stream */
    IStream *stm = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    os.pos = 0;
    os.size = ole1_presentation(b, pres, "DIB", 7, 9, 16);
    memset(&med, 0, sizeof med);
    med.tymed = TYMED_ISTREAM;
    med.pstm = stm;
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), S_OK, "OleConvertOLESTREAMToIStorageEx: DIB into a stream");
    CHECK(cf == CF_DIB && w == 7 && h == -9 /* Windows 11, ole_wave1_573:618 */ && size == 16 && med.tymed == TYMED_ISTREAM && med.pstm == stm, "OleConvertOLESTREAMToIStorageEx: stream medium kept");
    STATSTG st;
    memset(&st, 0, sizeof st);
    IStream_Stat(stm, &st, STATFLAG_NONAME);
    CHECK(st.cbSize.QuadPart == 16, "OleConvertOLESTREAMToIStorageEx: 16 bytes written to the stream");

    /* the Ex2 form hands the presentation out too */
    os.pos = 0;
    memset(&med, 0, sizeof med);
    cf = 99; w = h = 99; size = 99;
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx2((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med, 0, NULL, NULL), S_OK, "OleConvertOLESTREAMToIStorageEx2: DIB");
    CHECK(cf == CF_DIB && w == 7 && h == -9 && size == 16 && med.tymed == TYMED_HGLOBAL && med.hGlobal, "OleConvertOLESTREAMToIStorageEx2: the presentation");
    if (med.tymed == TYMED_HGLOBAL) ReleaseStgMedium(&med);
    /* every output is needed; nothing is read or changed (Windows 11, sweep166 OleConvertOLESTREAMToIStorageEx2.*.no_medium, all_outputs_NULL) */
    os.pos = 0;
    cf = 99; w = h = 99; size = 99;
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx2((OLESTREAM *)&os, stg, &cf, &w, &h, &size, NULL, 0, NULL, NULL), E_INVALIDARG, "OleConvertOLESTREAMToIStorageEx2: NULL medium");
    CHECK(cf == 99 && w == 99 && h == 99 && size == 99 && os.pos == 0, "OleConvertOLESTREAMToIStorageEx2: NULL medium, the rest untouched");
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx2((OLESTREAM *)&os, stg, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL), E_INVALIDARG, "OleConvertOLESTREAMToIStorageEx2: no outputs");
    CHECK(os.pos == 0, "OleConvertOLESTREAMToIStorageEx2: no outputs, nothing read");

    /* a generic presentation: clipboard format number instead of an extent */
    os.pos = 0;
    DWORD at = put32(b, pres, 0x501);
    at = put32(b, at, 5);
    at = put_str(b, at, "MyClass");
    at = put32(b, at, 0x1234);
    at = put32(b, at, 3);
    memcpy(b + at, "xyz", 3);
    os.size = at + 3;
    memset(&med, 0, sizeof med);
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), S_OK, "OleConvertOLESTREAMToIStorageEx: generic presentation");
    CHECK(cf == 0x1234 && w == 0 && h == 0 && size == 3 && med.tymed == TYMED_HGLOBAL, "OleConvertOLESTREAMToIStorageEx: generic format and size");
    if (med.tymed == TYMED_HGLOBAL) ReleaseStgMedium(&med);

    /* a generic presentation whose format is a registered name (format number 0; Windows 11, ole_wave1_573:650/651) */
    os.pos = 0;
    at = put32(b, pres, 0x501);
    at = put32(b, at, 5);
    at = put_str(b, at, "MyClass");
    at = put32(b, at, 0);
    at = put_str(b, at, "Wave573Format");
    at = put32(b, at, 3);
    memcpy(b + at, "xyz", 3);
    os.size = at + 3;
    memset(&med, 0, sizeof med);
    cf = 99; size = 99;
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), S_OK, "OleConvertOLESTREAMToIStorageEx: registered-format presentation");
    CHECK(cf == RegisterClipboardFormatA("Wave573Format") && size == 3 && med.tymed == TYMED_HGLOBAL, "OleConvertOLESTREAMToIStorageEx: the registered format");
    if (med.tymed == TYMED_HGLOBAL) ReleaseStgMedium(&med);

    /* no presentation: outputs zeroed, medium untouched */
    os.pos = 0;
    at = put32(b, pres, 0x501);
    os.size = put32(b, at, 0);
    memset(&med, 0, sizeof med);
    cf = 99; w = h = 99; size = 99;
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), S_OK, "OleConvertOLESTREAMToIStorageEx: no presentation");
    CHECK(cf == 0 && w == 0 && h == 0 && size == 0 && med.tymed == TYMED_NULL && med.hGlobal == NULL, "OleConvertOLESTREAMToIStorageEx: nothing handed back");

    /* the stream ends inside the presentation data: one byte short, then the exact end */
    os.pos = 0;
    os.size = ole1_presentation(b, pres, "BITMAP", 1, 1, 16) - 1;
    memset(&med, 0, sizeof med);
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), CONVERT10_E_OLESTREAM_GET, "OleConvertOLESTREAMToIStorageEx: data one byte short");
    CHECK(med.tymed == TYMED_NULL && med.hGlobal == NULL && size == 0, "OleConvertOLESTREAMToIStorageEx: no medium on failure");
    os.pos = 0;
    os.size = pres + 4;   /* ends inside the presentation header */
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), CONVERT10_E_OLESTREAM_GET, "OleConvertOLESTREAMToIStorageEx: header cut short");
    os.pos = 0;
    os.size = 6;          /* ends inside the embedded object */
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), CONVERT10_E_OLESTREAM_GET, "OleConvertOLESTREAMToIStorageEx: object cut short");

    /* hostile lengths: a huge data size, a class name longer than any class */
    os.pos = 0;
    os.size = ole1_presentation(b, pres, "DIB", 1, 1, 0x7FFFFFFF);
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), E_OUTOFMEMORY, "OleConvertOLESTREAMToIStorageEx: absurd data size");   /* Windows 11, ole_wave1_573:678 */
    os.pos = 0;
    at = put32(b, pres, 0x501);
    at = put32(b, at, 5);
    at = put32(b, at, 0xFFFFFFFF);
    os.size = sizeof b;
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), E_OUTOFMEMORY, "OleConvertOLESTREAMToIStorageEx: absurd class name length");   /* Windows 11, ole_wave1_573:684 */

    /* arguments */
    os.pos = 0;
    os.size = ole1_presentation(b, pres, "DIB", 1, 1, 16);
    med.tymed = TYMED_FILE;
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), DV_E_TYMED, "OleConvertOLESTREAMToIStorageEx: a medium type it cannot fill");
    CHECK(os.pos == 0, "OleConvertOLESTREAMToIStorageEx: nothing read before the arguments are checked");
    memset(&med, 0, sizeof med);
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx(NULL, stg, &cf, &w, &h, &size, &med), E_INVALIDARG, "OleConvertOLESTREAMToIStorageEx: NULL stream");
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, NULL, &cf, &w, &h, &size, &med), E_INVALIDARG, "OleConvertOLESTREAMToIStorageEx: NULL storage");
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, NULL, &w, &h, &size, &med), E_INVALIDARG, "OleConvertOLESTREAMToIStorageEx: NULL format");
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, NULL), E_INVALIDARG, "OleConvertOLESTREAMToIStorageEx: NULL medium");
    med.tymed = TYMED_ISTREAM;
    med.pstm = NULL;
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), DV_E_STGMEDIUM, "OleConvertOLESTREAMToIStorageEx: stream medium without a stream");
    med.tymed = TYMED_HGLOBAL;
    CHECK_HR(pOleConvertOLESTREAMToIStorageEx((OLESTREAM *)&os, stg, &cf, &w, &h, &size, &med), DV_E_TYMED, "OleConvertOLESTREAMToIStorageEx: a medium that is neither empty nor a stream");

    /* the base conversion reports a short stream with the GET code (it had the PUT one) */
    os.pos = 0;
    os.size = 6;
    CHECK_HR(OleConvertOLESTREAMToIStorage((OLESTREAM *)&os, stg, NULL), CONVERT10_E_OLESTREAM_GET, "OleConvertOLESTREAMToIStorage: short stream is CONVERT10_E_OLESTREAM_GET");
    /* and the other direction reports a stream that takes nothing with the PUT code (it had the GET one) */
    CHECK_HR(OleConvertIStorageToOLESTREAM(stg, (OLESTREAM *)&os), CONVERT10_E_OLESTREAM_PUT, "OleConvertIStorageToOLESTREAM: failing Put is CONVERT10_E_OLESTREAM_PUT");
    CHECK_HR(OleConvertIStorageToOLESTREAM(NULL, (OLESTREAM *)&os), E_INVALIDARG, "OleConvertIStorageToOLESTREAM: NULL storage");

    if (stm) IStream_Release(stm);
    IStorage_Release(stg);
}

/* ================================================================== "\1Ole" and OpenOrCreateStream */

static void test_ole_stream(void)
{
    IStorage *stg = mem_storage(NULL);
    IStream *s = (IStream *)1;
    char buf[8] = { 0 };
    ULONG n = 0;
    LARGE_INTEGER zero = { 0 };
    if (!stg) { CHECK(0, "storage setup"); return; }

    ESP_BEGIN();
    CHECK_HR(pOpenOrCreateStream(NULL, L"s", &s), E_INVALIDARG, "OpenOrCreateStream: NULL storage");
    ESP_CHECK("OpenOrCreateStream");
    CHECK(s == NULL, "OpenOrCreateStream: out cleared");
    CHECK_HR(pOpenOrCreateStream(stg, NULL, &s), E_INVALIDARG, "OpenOrCreateStream: NULL name");
    CHECK_HR(pOpenOrCreateStream(stg, L"s", NULL), E_INVALIDARG, "OpenOrCreateStream: NULL out");
    CHECK_HR(pOpenOrCreateStream(stg, L"s", &s), S_OK, "OpenOrCreateStream: creates");
    if (s) { IStream_Write(s, "abc", 3, &n); IStream_Release(s); s = NULL; }
    CHECK_HR(pOpenOrCreateStream(stg, L"s", &s), S_OK, "OpenOrCreateStream: opens what is there");
    if (s) {
        CHECK(IStream_Read(s, buf, 8, &n) == S_OK && n == 3 && !memcmp(buf, "abc", 3), "OpenOrCreateStream: the old contents are kept");
        IStream_Release(s);
    }

    /* the document bit */
    ESP_BEGIN();
    CHECK_HR(pGetDocumentBitStg(NULL), E_INVALIDARG, "GetDocumentBitStg(NULL)");
    ESP_CHECK("GetDocumentBitStg");
    ESP_BEGIN();
    CHECK_HR(pSetDocumentBitStg(NULL, TRUE), E_INVALIDARG, "SetDocumentBitStg(NULL)");
    ESP_CHECK("SetDocumentBitStg");
    CHECK_HR(pGetDocumentBitStg(stg), STG_E_FILENOTFOUND, "GetDocumentBitStg: no \\1Ole stream");
    CHECK_HR(pSetDocumentBitStg(stg, TRUE), S_OK, "SetDocumentBitStg(TRUE) creates the stream");
    CHECK_HR(pGetDocumentBitStg(stg), S_OK, "GetDocumentBitStg: set");
    CHECK_HR(GetConvertStg(stg), S_FALSE, "the convert bit is a different bit");
    CHECK_HR(SetConvertStg(stg, TRUE), S_OK, "SetConvertStg on the same stream");
    CHECK_HR(pGetDocumentBitStg(stg), S_OK, "GetDocumentBitStg: survives SetConvertStg");
    CHECK_HR(pSetDocumentBitStg(stg, FALSE), S_OK, "SetDocumentBitStg(FALSE)");
    CHECK_HR(pGetDocumentBitStg(stg), S_FALSE, "GetDocumentBitStg: clear");
    CHECK_HR(GetConvertStg(stg), S_OK, "the convert bit survives SetDocumentBitStg");
    CHECK_HR(pSetDocumentBitStg(stg, FALSE), S_OK, "SetDocumentBitStg(FALSE) twice");
    s = NULL;
    if (SUCCEEDED(IStorage_OpenStream(stg, ole_stream, NULL, STGM_RWX, 0, &s)) && s) {
        DWORD head[5] = { 0 };
        CHECK(IStream_Read(s, head, 20, &n) == S_OK && n == 20 && head[0] == 0x02000001 && head[1] == 4 && head[4] == 0, "\\1Ole: version, flags and an empty moniker");
        IStream_Release(s);
    } else CHECK(0, "\\1Ole stream opens");

    /* ReadOleStg / WriteOleStg */
    DWORD flags = 99, opt = 99, res = 99;
    IMoniker *mk = (IMoniker *)1;
    s = (IStream *)1;
    ESP_BEGIN();
    CHECK_HR(pReadOleStg(NULL, &flags, &opt, &res, &mk, &s), E_INVALIDARG, "ReadOleStg(NULL)");
    ESP_CHECK("ReadOleStg");
    CHECK(flags == 0 && opt == 0 && res == 0 && mk == NULL && s == NULL, "ReadOleStg: outputs cleared on failure");
    ESP_BEGIN();
    CHECK_HR(pWriteOleStg(NULL, NULL, 0, &s), E_INVALIDARG, "WriteOleStg(NULL)");
    ESP_CHECK("WriteOleStg");

    CHECK_HR(pWriteOleStg(stg, NULL, 0x55, &s), S_OK, "WriteOleStg: no object");
    CHECK(s != NULL, "WriteOleStg hands out the stream");
    if (s) { IStream_Release(s); s = NULL; }
    CHECK_HR(pReadOleStg(stg, &flags, &opt, &res, &mk, &s), S_OK, "ReadOleStg after WriteOleStg");
    CHECK(flags == 4 && opt == 0 && res == 0x55 && mk == NULL, "ReadOleStg: the convert bit survived, reserved value, no moniker");
    CHECK(s != NULL, "ReadOleStg hands out the stream");
    if (s) {
        ULARGE_INTEGER pos = { 0 };
        IStream_Seek(s, zero, STREAM_SEEK_CUR, &pos);
        CHECK(pos.QuadPart == 20, "ReadOleStg: the stream stands after the header and moniker size");
        IStream_Release(s);
    }
    CHECK_HR(pReadOleStg(stg, NULL, NULL, NULL, NULL, NULL), S_OK, "ReadOleStg: every output optional");
    CHECK_HR(pWriteOleStg(stg, NULL, 0, NULL), S_OK, "WriteOleStg: stream output optional");
    /* the document bit is the container's and survives a rewrite as the convert bit does */
    CHECK_HR(pSetDocumentBitStg(stg, TRUE), S_OK, "SetDocumentBitStg(TRUE) before a rewrite");
    CHECK_HR(pWriteOleStg(stg, NULL, 0, NULL), S_OK, "WriteOleStg over a header with both bits");
    CHECK_HR(pReadOleStg(stg, &flags, NULL, NULL, NULL, NULL), S_OK, "ReadOleStg after the rewrite");
    CHECK(flags == 6, "WriteOleStg: the document bit and the convert bit both survive");
    CHECK_HR(pGetDocumentBitStg(stg), S_OK, "GetDocumentBitStg: still set after WriteOleStg");
    CHECK_HR(pSetDocumentBitStg(stg, FALSE), S_OK, "SetDocumentBitStg(FALSE) after the rewrite");

    /* an object with a relative moniker */
    Obj oo = { oleobj_vtbl, 1, &IID_IOleObject, NULL, 0 };
    IMoniker *item = NULL;
    CreateItemMoniker(L"!", L"part", &item);
    oo.mk = item;
    CHECK_HR(SetConvertStg(stg, FALSE), S_OK, "SetConvertStg(FALSE)");
    CHECK_HR(pWriteOleStg(stg, (IOleObject *)&oo, 7, NULL), S_OK, "WriteOleStg: object with a moniker");
    mk = NULL; s = NULL;
    CHECK_HR(pReadOleStg(stg, &flags, &opt, &res, &mk, &s), S_OK, "ReadOleStg: moniker");
    CHECK(flags == 0 && res == 7, "ReadOleStg: flags and reserved");
    CHECK(mk && item && IMoniker_IsEqual(mk, item) == S_OK, "ReadOleStg: the moniker WriteOleStg saved");
    if (s) {
        DWORD mk_size = 0;
        STATSTG st;
        LARGE_INTEGER at16 = { 0 };
        at16.QuadPart = 16;
        memset(&st, 0, sizeof st);
        IStream_Stat(s, &st, STATFLAG_NONAME);
        IStream_Seek(s, at16, STREAM_SEEK_SET, NULL);
        IStream_Read(s, &mk_size, 4, &n);
        CHECK(mk_size != 0 && mk_size == st.cbSize.QuadPart - 20, "\\1Ole: the moniker size counts the bytes after it");
        IStream_Release(s);
    }
    if (mk) IMoniker_Release(mk);
    if (item) IMoniker_Release(item);

    /* a short stream: every length below the 20 byte header + size fails, without outputs */
    for (ULONG len = 0; len < 20; len += 19) {
        s = NULL;
        IStorage_CreateStream(stg, ole_stream, STGM_NEW, 0, 0, &s);
        if (s) { DWORD junk[5] = { 0x02000001, 2, 0, 0, 0 }; IStream_Write(s, junk, len, &n); IStream_Release(s); }
        flags = 99; mk = (IMoniker *)1; s = (IStream *)1;
        CHECK_HR(pReadOleStg(stg, &flags, &opt, &res, &mk, &s), STG_E_READFAULT, len ? "ReadOleStg: 19 byte stream" : "ReadOleStg: empty stream");
        CHECK(flags == 0 && mk == NULL && s == NULL, "ReadOleStg: no outputs from a short stream");
        if (len < 8) CHECK_HR(pGetDocumentBitStg(stg), STG_E_READFAULT, "GetDocumentBitStg: empty stream");
        else CHECK_HR(pGetDocumentBitStg(stg), S_OK, "GetDocumentBitStg: flags readable in a 19 byte stream");
    }
    /* 12 bytes (document and convert bits set) are not a whole header: SetDocumentBitStg fails and leaves them alone */
    s = NULL;
    IStorage_CreateStream(stg, ole_stream, STGM_NEW, 0, 0, &s);
    if (s) { DWORD junk[3] = { 0x02000001, 6, 0 }; IStream_Write(s, junk, 12, &n); IStream_Release(s); }
    CHECK_HR(pSetDocumentBitStg(stg, FALSE), STG_E_READFAULT, "SetDocumentBitStg: a short stream is not reset");
    CHECK_HR(pSetDocumentBitStg(stg, TRUE), STG_E_READFAULT, "SetDocumentBitStg(TRUE): a short stream is not reset either");
    CHECK_HR(pGetDocumentBitStg(stg), S_OK, "SetDocumentBitStg: the short stream's document bit is untouched");
    CHECK_HR(GetConvertStg(stg), S_OK, "SetDocumentBitStg: the short stream's convert bit is untouched");
    s = NULL;
    if (SUCCEEDED(IStorage_OpenStream(stg, ole_stream, NULL, STGM_RWX, 0, &s)) && s) {
        STATSTG st;
        memset(&st, 0, sizeof st);
        CHECK(IStream_Stat(s, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 12, "SetDocumentBitStg: the short stream keeps its length");
        IStream_Release(s);
    } else CHECK(0, "short \\1Ole stream opens");
    /* an empty one holds nothing to lose: it gets the fresh header */
    s = NULL;
    IStorage_CreateStream(stg, ole_stream, STGM_NEW, 0, 0, &s);
    if (s) IStream_Release(s);
    CHECK_HR(pSetDocumentBitStg(stg, TRUE), S_OK, "SetDocumentBitStg: an empty stream gets a header");
    CHECK_HR(pReadOleStg(stg, &flags, NULL, NULL, NULL, NULL), S_OK, "ReadOleStg: the header SetDocumentBitStg wrote into the empty stream");
    CHECK(flags == 2, "SetDocumentBitStg: only the document bit in the fresh header");
    IStorage_DestroyElement(stg, ole_stream);
    CHECK_HR(pReadOleStg(stg, &flags, &opt, &res, &mk, &s), STG_E_FILENOTFOUND, "ReadOleStg: no stream");

    IStorage_Release(stg);
}

/* ================================================================== IFillLockBytes */

/* a small docfile with a stream "s" = "hello": its bytes */
static BYTE *docfile_bytes(SIZE_T *size)
{
    ILockBytes *lb = NULL;
    IStorage *stg = mem_storage(&lb);
    IStream *s = NULL;
    HGLOBAL h = NULL;
    BYTE *copy = NULL;
    ULONG n;
    if (!stg) return NULL;
    if (SUCCEEDED(IStorage_CreateStream(stg, L"s", STGM_NEW, 0, 0, &s))) { IStream_Write(s, "hello", 5, &n); IStream_Release(s); }
    IStorage_Commit(stg, STGC_DEFAULT);
    IStorage_Release(stg);
    STATSTG st;
    memset(&st, 0, sizeof st);
    ILockBytes_Stat(lb, &st, STATFLAG_NONAME);
    if (SUCCEEDED(GetHGlobalFromILockBytes(lb, &h)) && h && st.cbSize.QuadPart) {
        *size = (SIZE_T)st.cbSize.QuadPart;
        copy = malloc(*size);
        memcpy(copy, GlobalLock(h), *size);
        GlobalUnlock(h);
    }
    ILockBytes_Release(lb);
    return copy;
}
static void check_hello(IStorage *stg, const char *what)
{
    IStream *s = NULL;
    char buf[8] = { 0 };
    ULONG n = 0;
    CHECK(SUCCEEDED(IStorage_OpenStream(stg, L"s", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s)) && s &&
          IStream_Read(s, buf, 8, &n) == S_OK && n == 5 && !memcmp(buf, "hello", 5), what);
    if (s) IStream_Release(s);
}

static void test_fill_lockbytes(void)
{
    SIZE_T size = 0;
    BYTE *doc = docfile_bytes(&size), buf[16];
    ILockBytes *lb = NULL, *rd = NULL;
    IFillLockBytes *flb = (IFillLockBytes *)1;
    IStorage *stg = (IStorage *)1;
    ULONG n = 99;
    ULARGE_INTEGER off;
    if (!doc || size < 1024) { CHECK(0, "docfile bytes"); return; }
    CreateILockBytesOnHGlobal(NULL, TRUE, &lb);

    ESP_BEGIN();
    /* not implemented on Windows 11 (STG_E_UNIMPLEMENTEDFUNCTION, ole_wave1:913-917): only a file can be filled */
    CHECK_HR(pStgGetIFillLockBytesOnILockBytes(NULL, &flb), STG_E_UNIMPLEMENTEDFUNCTION, "StgGetIFillLockBytesOnILockBytes: NULL array");
    ESP_CHECK("StgGetIFillLockBytesOnILockBytes");
    CHECK(flb == (IFillLockBytes *)1, "StgGetIFillLockBytesOnILockBytes: out untouched");
    CHECK_HR(pStgGetIFillLockBytesOnILockBytes(lb, NULL), STG_E_UNIMPLEMENTEDFUNCTION, "StgGetIFillLockBytesOnILockBytes: NULL out");
    CHECK_HR(pStgGetIFillLockBytesOnILockBytes(lb, &flb), STG_E_UNIMPLEMENTEDFUNCTION, "StgGetIFillLockBytesOnILockBytes");
    CHECK(flb == (IFillLockBytes *)1, "StgGetIFillLockBytesOnILockBytes: out untouched (2)");
    WCHAR fill[MAX_PATH];
    GetTempPathW(MAX_PATH - 40, fill);
    lstrcatW(fill, L"ole_wave1_573_fill0.bin");
    DeleteFileW(fill);
    flb = NULL;
    CHECK_HR(pStgGetIFillLockBytesOnFile(fill, &flb), S_OK, "StgGetIFillLockBytesOnFile: the array to fill");
    if (!flb) return;
    IUnknown *unk = NULL;
    CHECK_HR(IFillLockBytes_QueryInterface(flb, &IID_IUnknown, (void **)&unk), S_OK, "IFillLockBytes: IUnknown");
    if (unk) IUnknown_Release(unk);
    CHECK_HR(IFillLockBytes_QueryInterface(flb, &IID_IOleObject, (void **)&unk), E_NOINTERFACE, "IFillLockBytes: no other interface");
    CHECK_HR(IFillLockBytes_QueryInterface(flb, &IID_ILockBytes, (void **)&rd), S_OK, "IFillLockBytes: the reading side");
    if (!rd) return;

    ESP_BEGIN();
    CHECK_HR(pStgOpenAsyncDocfileOnIFillLockBytes(NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg), STG_E_INVALIDPOINTER, "StgOpenAsyncDocfileOnIFillLockBytes: NULL fill");
    ESP_CHECK("StgOpenAsyncDocfileOnIFillLockBytes");
    CHECK(stg == NULL, "StgOpenAsyncDocfileOnIFillLockBytes: out cleared");
    CHECK_HR(pStgOpenAsyncDocfileOnIFillLockBytes(flb, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, NULL), STG_E_INVALIDPOINTER, "StgOpenAsyncDocfileOnIFillLockBytes: NULL out");
    Obj plain = { &plain_vtbl, 1, NULL, NULL, 0 };
    CHECK_HR(pStgOpenAsyncDocfileOnIFillLockBytes((IFillLockBytes *)&plain, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg), E_NOINTERFACE, "StgOpenAsyncDocfileOnIFillLockBytes: not a byte array");

    /* nothing filled: every read is pending, and so is the open */
    off.QuadPart = 0;
    CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), E_PENDING, "ReadAt before any fill");
    CHECK(n == 0, "ReadAt: a pending read reads nothing");
    CHECK_HR(pStgOpenAsyncDocfileOnIFillLockBytes(flb, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg), E_PENDING, "StgOpenAsyncDocfileOnIFillLockBytes: header not there yet");
    CHECK(stg == NULL, "StgOpenAsyncDocfileOnIFillLockBytes: no storage while pending");

    /* the first 100 bytes: the edge of the filled part */
    n = 0;
    CHECK_HR(IFillLockBytes_FillAppend(flb, doc, 100, &n), S_OK, "FillAppend");
    CHECK(n == 100, "FillAppend: bytes written");
    CHECK_HR(IFillLockBytes_FillAppend(flb, NULL, 4, &n), STG_E_INVALIDPOINTER, "FillAppend: NULL data");
    CHECK_HR(IFillLockBytes_FillAppend(flb, doc, 0, NULL), S_OK, "FillAppend: nothing, no count");
    off.QuadPart = 92;
    CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), S_OK, "ReadAt: up to the last filled byte");
    CHECK(n == 8 && !memcmp(buf, doc + 92, 8), "ReadAt: the filled bytes");
    off.QuadPart = 93;
    CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), E_PENDING, "ReadAt: one byte past the filled part");
    off.QuadPart = 0xFFFFFFFFFFFFFFFFull;
    CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), E_PENDING, "ReadAt: offset + size wraps");

    /* FillAt is not implemented (on Windows neither): nothing is written, the filled part does not move */
    off.QuadPart = 100;
    n = 99;
    CHECK_HR(IFillLockBytes_FillAt(flb, off, doc + 100, 28, &n), E_NOTIMPL, "FillAt");
    CHECK(n == 0, "FillAt: no bytes written");
    CHECK_HR(IFillLockBytes_FillAt(flb, off, doc + 100, 28, NULL), E_NOTIMPL, "FillAt: no count");
    off.QuadPart = 93;
    CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), E_PENDING, "ReadAt: FillAt did not extend the filled part");
    CHECK_HR(IFillLockBytes_FillAppend(flb, doc + 100, 28, &n), S_OK, "FillAppend: the next 28 bytes");
    off.QuadPart = 120;
    CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), S_OK, "ReadAt: FillAppend extended the filled part");
    off.QuadPart = size;
    CHECK_HR(IFillLockBytes_SetFillSize(flb, off), S_OK, "SetFillSize");
    STATSTG st;
    memset(&st, 0, sizeof st);
    CHECK(ILockBytes_Stat(rd, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == size, "SetFillSize sizes the array");
    off.QuadPart = 200;
    CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), E_PENDING, "ReadAt: sized but not filled is still pending");
    CHECK_HR(IFillLockBytes_FillAppend(flb, doc + 128, (ULONG)size - 128, &n), S_OK, "FillAppend: the rest");
    off.QuadPart = size - 8;
    CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), S_OK, "ReadAt: the last bytes, still filling");

    /* complete: opens while still unterminated, and after a normal end */
    stg = NULL;
    CHECK_HR(pStgOpenAsyncDocfileOnIFillLockBytes(flb, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg), S_OK, "StgOpenAsyncDocfileOnIFillLockBytes: all bytes there");
    if (stg) { check_hello(stg, "async docfile: the stream reads"); IStorage_Release(stg); }
    CHECK_HR(IFillLockBytes_Terminate(flb, FALSE), S_OK, "Terminate(FALSE)");
    off.QuadPart = size;
    n = 99;
    CHECK(ILockBytes_ReadAt(rd, off, buf, 8, &n) == S_OK && n == 0, "ReadAt at the end after a normal end: the array's own answer");
    CHECK_HR(IFillLockBytes_FillAppend(flb, doc, 4, &n), STG_E_TERMINATED, "FillAppend after Terminate");
    off.QuadPart = 0;
    CHECK_HR(IFillLockBytes_FillAt(flb, off, doc, 4, &n), E_NOTIMPL, "FillAt after Terminate");
    ILockBytes_Release(rd);
    CHECK(IFillLockBytes_Release(flb) == 0, "IFillLockBytes: last reference");
    ILockBytes_Release(lb);

    /* a cancelled download */
    flb = NULL; rd = NULL;
    DeleteFileW(fill);
    CHECK_HR(pStgGetIFillLockBytesOnFile(fill, &flb), S_OK, "StgGetIFillLockBytesOnFile: a download to cancel");
    if (flb) {
        IFillLockBytes_QueryInterface(flb, &IID_ILockBytes, (void **)&rd);
        IFillLockBytes_FillAppend(flb, doc, 512, &n);
        CHECK_HR(IFillLockBytes_Terminate(flb, TRUE), S_OK, "Terminate(TRUE)");
        off.QuadPart = 0;
        if (rd) CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), STG_E_INCOMPLETE, "ReadAt after a cancelled fill");
        stg = (IStorage *)1;
        CHECK_HR(pStgOpenAsyncDocfileOnIFillLockBytes(flb, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg), STG_E_INCOMPLETE, "StgOpenAsyncDocfileOnIFillLockBytes after a cancelled fill");
        CHECK(stg == NULL, "no storage from a cancelled fill");
        if (rd) ILockBytes_Release(rd);
        IFillLockBytes_Release(flb);
    }
    DeleteFileW(fill);

    /* a caller's array that already holds bytes: refused like the empty one, and left alone */
    lb = NULL; flb = NULL; rd = NULL;
    CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    off.QuadPart = 0;
    ILockBytes_WriteAt(lb, off, "0123456789abcdef", 16, &n);
    CHECK_HR(pStgGetIFillLockBytesOnILockBytes(lb, &flb), STG_E_UNIMPLEMENTEDFUNCTION, "pre-sized array");
    CHECK(flb == NULL, "pre-sized array: no object");
    CHECK(ILockBytes_ReadAt(lb, off, buf, 16, &n) == S_OK && n == 16 && !memcmp(buf, "0123456789abcdef", 16), "pre-sized array: its bytes stay");
    ILockBytes_Release(lb);

    /* on a file */
    WCHAR path[MAX_PATH], bad[MAX_PATH];
    GetTempPathW(MAX_PATH - 40, path);
    lstrcpyW(bad, path);
    lstrcatW(bad, L"no-such-dir-573\\x.bin");
    lstrcatW(path, L"ole_wave1_573_fill.bin");
    DeleteFileW(path);
    flb = (IFillLockBytes *)1;
    ESP_BEGIN();
    CHECK_HR(pStgGetIFillLockBytesOnFile(NULL, &flb), STG_E_INVALIDPOINTER, "StgGetIFillLockBytesOnFile: NULL name");
    ESP_CHECK("StgGetIFillLockBytesOnFile");
    CHECK(flb == NULL, "StgGetIFillLockBytesOnFile: out cleared");
    CHECK_HR(pStgGetIFillLockBytesOnFile(path, NULL), STG_E_INVALIDPOINTER, "StgGetIFillLockBytesOnFile: NULL out");
    CHECK_HR(pStgGetIFillLockBytesOnFile(L"", &flb), STG_E_INVALIDNAME, "StgGetIFillLockBytesOnFile: empty name");
    CHECK_HR(pStgGetIFillLockBytesOnFile(bad, &flb), STG_E_PATHNOTFOUND, "StgGetIFillLockBytesOnFile: no such directory");
    CHECK(flb == NULL, "StgGetIFillLockBytesOnFile: no object on failure");
    CHECK_HR(pStgGetIFillLockBytesOnFile(path, &flb), S_OK, "StgGetIFillLockBytesOnFile");
    if (flb) {
        CHECK_HR(IFillLockBytes_FillAppend(flb, doc, 256, &n), S_OK, "file: FillAppend half a header");
        stg = NULL;
        CHECK_HR(pStgOpenAsyncDocfileOnIFillLockBytes(flb, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg), E_PENDING, "file: half a header is pending");
        if (stg) IStorage_Release(stg);
        stg = (IStorage *)1;
        HRESULT flag_hr = pStgOpenAsyncDocfileOnIFillLockBytes(flb, 0xFFFF0000u, 0, &stg);
        CHECK(FAILED(flag_hr) && flag_hr != E_PENDING && stg == NULL, "file: a bad mode while filling is its own error, not pending");
        CHECK_HR(IFillLockBytes_FillAppend(flb, doc + 256, (ULONG)(size - 256), &n), S_OK, "file: FillAppend the rest");
        CHECK_HR(IFillLockBytes_Terminate(flb, FALSE), S_OK, "file: Terminate");
        stg = NULL;
        CHECK_HR(pStgOpenAsyncDocfileOnIFillLockBytes(flb, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg), S_OK, "file: the docfile opens");
        if (stg) { check_hello(stg, "file: the stream reads"); IStorage_Release(stg); }
        IFillLockBytes_Release(flb);
        WIN32_FILE_ATTRIBUTE_DATA fa;
        CHECK(GetFileAttributesExW(path, GetFileExInfoStandard, &fa) && fa.nFileSizeLow == size, "file: holds exactly the filled bytes");

        /* a file that is already there: never truncated, its bytes are the filled part, FillAppend goes behind them */
        flb = NULL; rd = NULL;
        CHECK_HR(pStgGetIFillLockBytesOnFile(path, &flb), S_OK, "StgGetIFillLockBytesOnFile: existing file");
        if (flb) {
            CHECK(GetFileAttributesExW(path, GetFileExInfoStandard, &fa) && fa.nFileSizeLow == size, "existing file: not truncated by the open");
            IFillLockBytes_QueryInterface(flb, &IID_ILockBytes, (void **)&rd);
            off.QuadPart = size - 8;
            if (rd) {
                CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), S_OK, "existing file: its last bytes read while filling");
                CHECK(n == 8 && !memcmp(buf, doc + size - 8, 8), "existing file: the old bytes");
                off.QuadPart = size - 7;
                CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), E_PENDING, "existing file: one byte past it is pending");
            }
            CHECK_HR(IFillLockBytes_FillAppend(flb, "tail", 4, &n), S_OK, "existing file: FillAppend");
            if (rd) {
                off.QuadPart = size - 4;
                CHECK_HR(ILockBytes_ReadAt(rd, off, buf, 8, &n), S_OK, "existing file: old end and new bytes in one read");
                CHECK(n == 8 && !memcmp(buf, doc + size - 4, 4) && !memcmp(buf + 4, "tail", 4), "existing file: the append went behind the old bytes");
                off.QuadPart = 0;
                CHECK(ILockBytes_ReadAt(rd, off, buf, 8, &n) == S_OK && !memcmp(buf, doc, 8), "existing file: the start was not overwritten");
                ILockBytes_Release(rd);
            }
            IFillLockBytes_Release(flb);
            CHECK(GetFileAttributesExW(path, GetFileExInfoStandard, &fa) && fa.nFileSizeLow == size + 4, "existing file: old size plus the appended bytes");
        }
        CHECK(DeleteFileW(path), "file: closed with the last reference");
    }
    free(doc);
}

/* ================================================================== oleaut32 */

static ULONG g_umflags = MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION);

static int contains(const BYTE *hay, size_t n, const void *needle, size_t m)
{
    for (size_t i = 0; i + m <= n; i++) if (!memcmp(hay + i, needle, m)) return 1;
    return 0;
}

static void test_safearray(void)
{
    BYTE wire[1024], wire2[1024];
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 3), *back = NULL;
    LONG *v;
    if (!sa) { CHECK(0, "SafeArrayCreateVector"); return; }
    SafeArrayAccessData(sa, (void **)&v);
    v[0] = 11; v[1] = 22; v[2] = 33;
    SafeArrayUnaccessData(sa);

    /* no IID: the User* routines */
    ESP_BEGIN();
    ULONG size = pLPSAFEARRAY_Size(&g_umflags, 0, &sa, NULL);
    ESP_CHECK("LPSAFEARRAY_Size");
    CHECK(size && size == pLPSAFEARRAY_UserSize(&g_umflags, 0, &sa), "LPSAFEARRAY_Size: as LPSAFEARRAY_UserSize");
    CHECK(pLPSAFEARRAY_Size(&g_umflags, 5, &sa, NULL) == pLPSAFEARRAY_UserSize(&g_umflags, 5, &sa), "LPSAFEARRAY_Size: unaligned start offset");
    memset(wire, 0xCC, sizeof wire);
    memset(wire2, 0xCC, sizeof wire2);
    ESP_BEGIN();
    BYTE *end = pLPSAFEARRAY_Marshal(&g_umflags, wire, &sa, NULL);
    ESP_CHECK("LPSAFEARRAY_Marshal");
    BYTE *end2 = pLPSAFEARRAY_UserMarshal(&g_umflags, wire2, &sa);
    CHECK(end == wire + size && end2 == wire2 + size, "LPSAFEARRAY_Marshal: writes exactly Size bytes");
    CHECK(!memcmp(wire, wire2, size) && wire[size] == 0xCC, "LPSAFEARRAY_Marshal: the User* wire image, nothing past it");
    ESP_BEGIN();
    end = pLPSAFEARRAY_Unmarshal(&g_umflags, wire, &back, NULL);
    ESP_CHECK("LPSAFEARRAY_Unmarshal");
    CHECK(end == wire + size && back, "LPSAFEARRAY_Unmarshal: reads exactly the image");
    if (back) {
        VARTYPE vt = 0;
        SafeArrayGetVartype(back, &vt);
        SafeArrayAccessData(back, (void **)&v);
        CHECK(vt == VT_I4 && back->rgsabound[0].cElements == 3 && v[0] == 11 && v[2] == 33, "LPSAFEARRAY_Unmarshal: the elements");
        SafeArrayUnaccessData(back);
        SafeArrayDestroy(back);
    }
    /* a NULL array is a zero referent */
    SAFEARRAY *none = NULL;
    CHECK(pLPSAFEARRAY_Size(&g_umflags, 0, &none, &IID_IDispatch) == 4, "LPSAFEARRAY_Size: NULL array");
    end = pLPSAFEARRAY_Marshal(&g_umflags, wire, &none, &IID_IDispatch);
    CHECK(end == wire + 4 && !memcmp(wire, "\0\0\0\0", 4), "LPSAFEARRAY_Marshal: NULL array");
    back = sa;   /* an existing array is freed by a NULL on the wire */
    end = pLPSAFEARRAY_Unmarshal(&g_umflags, wire, &back, &IID_IDispatch);
    CHECK(end == wire + 4 && back == NULL, "LPSAFEARRAY_Unmarshal: NULL array");

    /* an interface array: the elements travel as the named interface */
    Obj obj = { &plain_vtbl, 1, &IID_IClassFactory, NULL, 0 };
    SAFEARRAY *ia = SafeArrayCreateVector(VT_UNKNOWN, 0, 2);
    if (ia) {
        IUnknown **pp;
        SafeArrayAccessData(ia, (void **)&pp);
        pp[0] = (IUnknown *)&obj; obj.refs++;
        pp[1] = NULL;
        SafeArrayUnaccessData(ia);
        ULONG isz = pLPSAFEARRAY_Size(&g_umflags, 0, &ia, &IID_IClassFactory);
        CHECK(isz > 0 && isz <= sizeof wire, "LPSAFEARRAY_Size: interface array");
        if (isz && isz <= sizeof wire) {
            memset(wire, 0, sizeof wire);
            end = pLPSAFEARRAY_Marshal(&g_umflags, wire, &ia, &IID_IClassFactory);
            CHECK(end > wire && end <= wire + isz, "LPSAFEARRAY_Marshal: interface array within Size");
            CHECK(contains(wire, (size_t)(end - wire), &IID_IClassFactory, sizeof(IID)), "LPSAFEARRAY_Marshal: the element is marshalled as the named interface");
            back = NULL;
            BYTE *uend = pLPSAFEARRAY_Unmarshal(&g_umflags, wire, &back, &IID_IClassFactory);
            CHECK(uend == end && back, "LPSAFEARRAY_Unmarshal: interface array");
            if (back) {
                SafeArrayAccessData(back, (void **)&pp);
                CHECK(pp[0] != NULL && pp[1] == NULL, "LPSAFEARRAY_Unmarshal: one object, one NULL");
                SafeArrayUnaccessData(back);
                SafeArrayDestroy(back);
            }
            /* the User* routine marshals the same array as IUnknown */
            memset(wire2, 0, sizeof wire2);
            end2 = pLPSAFEARRAY_UserMarshal(&g_umflags, wire2, &ia);
            CHECK(!contains(wire2, (size_t)(end2 - wire2), &IID_IClassFactory, sizeof(IID)), "LPSAFEARRAY_UserMarshal: no named interface");
            back = NULL;
            pLPSAFEARRAY_Unmarshal(&g_umflags, wire2, &back, NULL);
            if (back) SafeArrayDestroy(back);
        }
        SafeArrayDestroy(ia);
    }
}

static void test_oleaut(void)
{
    ICreateTypeLib2 *lib = (ICreateTypeLib2 *)1;
    ESP_BEGIN();
    CHECK_HR(pOACreateTypeLib2(SYS_WIN32, NULL, &lib), E_INVALIDARG, "OACreateTypeLib2: NULL file");
    ESP_CHECK("OACreateTypeLib2");
    CHECK_HR(pOACreateTypeLib2(SYS_WIN32, L"x573.tlb", NULL), E_INVALIDARG, "OACreateTypeLib2: NULL out");
    /* Win11 26100: CreateTypeLib2 / OACreateTypeLib2 accepts non-standard SYSKIND and returns S_OK. */
    lib = NULL;
    CHECK_HR(pOACreateTypeLib2((SYSKIND)99, L"x573.tlb", &lib), S_OK, "OACreateTypeLib2: non-standard SYSKIND");
    CHECK(lib != NULL, "OACreateTypeLib2: non-standard SYSKIND returns lib");
    if (lib) ICreateTypeLib2_Release(lib);
    CHECK_HR(pOACreateTypeLib2(SYS_WIN32, L"x573.tlb", &lib), S_OK, "OACreateTypeLib2");
    if (lib) {
        ICreateTypeLib2 *same = NULL;
        CHECK_HR(ICreateTypeLib2_SetName(lib, (LPOLESTR)L"Wave573"), S_OK, "OACreateTypeLib2: a working ICreateTypeLib2");
        CHECK_HR(ICreateTypeLib2_SetVersion(lib, 5, 73), S_OK, "OACreateTypeLib2: SetVersion");
        CHECK_HR(ICreateTypeLib2_QueryInterface(lib, &IID_ICreateTypeLib, (void **)&same), S_OK, "OACreateTypeLib2: ICreateTypeLib");
        if (same) ICreateTypeLib2_Release(same);
        ICreateTypeLib2_Release(lib);
    }

    /* OleLoadPictureFileEx: a 1x1 24-bit BMP */
    static const BYTE bmp[58] = {
        'B', 'M', 58, 0, 0, 0, 0, 0, 0, 0, 54, 0, 0, 0,
        40, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 24, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x10, 0x20, 0x30, 0 };
    WCHAR path[MAX_PATH];
    GetTempPathW(MAX_PATH - 40, path);
    lstrcatW(path, L"ole_wave1_573.bmp");
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD put = 0;
    if (f != INVALID_HANDLE_VALUE) { WriteFile(f, bmp, sizeof bmp, &put, NULL); CloseHandle(f); }
    VARIANT name;
    IDispatch *disp = NULL;
    VariantInit(&name);
    V_VT(&name) = VT_BSTR;
    V_BSTR(&name) = SysAllocString(path);
    ESP_BEGIN();
    CHECK_HR(pOleLoadPictureFileEx(name, 0, 0, LP_DEFAULT, &disp), S_OK, "OleLoadPictureFileEx");
    ESP_CHECK("OleLoadPictureFileEx");
    if (disp) {
        IPicture *pic = NULL;
        SHORT type = 0;
        CHECK_HR(IDispatch_QueryInterface(disp, &IID_IPicture, (void **)&pic), S_OK, "OleLoadPictureFileEx: IPicture");
        if (pic) { CHECK(IPicture_get_Type(pic, &type) == S_OK && type == PICTYPE_BITMAP, "OleLoadPictureFileEx: a bitmap picture"); IPicture_Release(pic); }
        IDispatch_Release(disp);
    }
    disp = NULL;
    CHECK_HR(pOleLoadPictureFileEx(name, 32, 32, LP_COLOR, &disp), S_OK, "OleLoadPictureFileEx: size and colour hints on a bitmap");
    if (disp) IDispatch_Release(disp);
    CHECK_HR(pOleLoadPictureFileEx(name, 0, 0, LP_DEFAULT, NULL), E_POINTER, "OleLoadPictureFileEx: NULL out");   /* Windows 11, ole_wave1:1235 */
    DeleteFileW(path);
    disp = (IDispatch *)1;
    CHECK(FAILED(pOleLoadPictureFileEx(name, 0, 0, LP_DEFAULT, &disp)) && disp == NULL, "OleLoadPictureFileEx: missing file fails, out cleared");
    VariantClear(&name);
    VARIANT bad;
    VariantInit(&bad);
    V_VT(&bad) = VT_UNKNOWN;
    V_UNKNOWN(&bad) = NULL;
    disp = (IDispatch *)1;
    CHECK(FAILED(pOleLoadPictureFileEx(bad, 0, 0, LP_DEFAULT, &disp)) && disp == NULL, "OleLoadPictureFileEx: not a file name");
}

int main(void)
{
    int missing = 0;
    HMODULE ole32 = LoadLibraryA("ole32.dll"), oleaut32 = LoadLibraryA("oleaut32.dll");
    GET(ole32, IsValidPtrIn); GET(ole32, IsValidPtrOut); GET(ole32, IsValidIid); GET(ole32, CoQueryReleaseObject);
    GET(ole32, MonikerRelativePathTo);
    GET(ole32, OleCreateEx); GET(ole32, OleCreateLinkEx); GET(ole32, OleCreateLinkFromDataEx); GET(ole32, OleCreateLinkToFileEx);
    GET(ole32, OleConvertOLESTREAMToIStorageEx);
    GET(ole32, OleConvertOLESTREAMToIStorageEx2);
    GET(ole32, OpenOrCreateStream); GET(ole32, GetDocumentBitStg); GET(ole32, SetDocumentBitStg); GET(ole32, ReadOleStg); GET(ole32, WriteOleStg);
    GET(ole32, StgGetIFillLockBytesOnFile); GET(ole32, StgGetIFillLockBytesOnILockBytes); GET(ole32, StgOpenAsyncDocfileOnIFillLockBytes);
    GET(oleaut32, LPSAFEARRAY_Size); GET(oleaut32, LPSAFEARRAY_Marshal); GET(oleaut32, LPSAFEARRAY_Unmarshal);
    GET(oleaut32, LPSAFEARRAY_UserSize); GET(oleaut32, LPSAFEARRAY_UserMarshal);
    GET(oleaut32, OACreateTypeLib2); GET(oleaut32, OleLoadPictureFileEx);
    if (missing) { printf("ole_wave1_573: exports missing, %d failed\n", g_fail); return 1; }

    g_guard = VirtualAlloc(NULL, 2 * PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_ro = VirtualAlloc(NULL, PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    DWORD old;
    if (!g_guard || !g_ro || !VirtualProtect(g_guard + PAGE, PAGE, PAGE_NOACCESS, &old)) { printf("ole_wave1_573: no test pages\n"); return 1; }
    init_oleobj_vtbl();
    init_sink_vtbl();
    CHECK_HR(OleInitialize(NULL), S_OK, "OleInitialize");

    test_valid();
    test_query_release();
    test_relative_path();
    test_create_ex();
    test_handler_advise();
    test_olestream_ex();
    test_ole_stream();
    test_fill_lockbytes();
    test_safearray();
    test_oleaut();

    OleUninitialize();
    printf("ole_wave1_573: %d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) { printf("OLE_WAVE1_573 OK\n"); return 0; }
    return 1;
}
