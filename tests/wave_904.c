/*
 * tests/wave_904.c: Wave 904 Win11 10.0.26100 ole32 conformance + Matrix OK->EXC zero-kill regressions (x64 & x86).
 *   1. Matrix OK->EXC zero-kill: CoRegisterClassObject bad ctx/flags, CoCreateInstanceEx uninit & bad flags,
 *      CreateBindCtx bad reserved + unmapped out, GetRunningObjectTable uninit + unmapped out
 *   2. BindCtx Win11 parity: EnumObjectParam -> E_NOTIMPL + NULL, RegisterObjectBound(NULL) -> S_OK
 *   3. CLSCTX_APPCONTAINER: CoGetClassObject rejects with E_INVALIDARG; CoCreateInstanceFromApp enforces allowlist
 *   4. CoGetInstanceFromFile: rejects non-NULL pItf upfront (E_INVALIDARG), propagates errors into results[i].hr
 *   5. CoTreatAsClass(x, x) with no existing TreatAs -> REGDB_E_WRITEREGDB
 *   6. Storage: IPropertySetStorage shared refcount with IStorage, STGC_OVERWRITE no growth, LockBytes without locking
 *   7. Monikers: ItemMoniker NULL vs L"" & GetSizeMax & RelativePathTo, PointerMoniker Enum/GetTimeOfLastChange/RelativePathTo,
 *      CompositeMoniker Enum::Next(0)/Clone(E_NOTIMPL)/marshal roundtrip, ROT flags=0 vs ALLOWANYCLIENT
 *   8. DataCache / DefaultHandler / OleCreateStaticFromData: DVASPECT_ICON validation, InitNew already-init,
 *      UpdateCache ADVF_NODATA/UPDFCACHE_IFBLANK, DefaultHandler not-running HRESULTs, static picture CLSID
 *   9. OLE clipboard: OleSetClipboard uninit -> CO_E_NOTINITIALIZED, OleSetClipboard(NULL) empties (OLE window owns),
 *      OleFlushClipboard uninit -> E_FAIL, cross-thread STA clipboard reuse (no deadlock/timeout)
 *  10. User marshal: SNB_UserSize/Marshal/Unmarshal/Free (NULL & non-NULL)
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *fn_CoRegisterClassObject)(REFCLSID, LPUNKNOWN, DWORD, DWORD, LPDWORD);
typedef HRESULT (WINAPI *fn_CoCreateInstanceEx)(REFCLSID, LPUNKNOWN, DWORD, COSERVERINFO *, DWORD, MULTI_QI *);
typedef HRESULT (WINAPI *fn_CoCreateInstanceFromApp)(REFCLSID, LPUNKNOWN, DWORD, PVOID, DWORD, MULTI_QI *);
typedef HRESULT (WINAPI *fn_CoGetClassObject)(REFCLSID, DWORD, LPVOID, REFIID, LPVOID *);
typedef HRESULT (WINAPI *fn_CoGetInstanceFromFile)(COSERVERINFO *, CLSID *, IUnknown *, DWORD, DWORD, OLECHAR *, DWORD, MULTI_QI *);
typedef HRESULT (WINAPI *fn_CoTreatAsClass)(REFCLSID, REFCLSID);
typedef HRESULT (WINAPI *fn_CreateBindCtx)(DWORD, LPBC *);
typedef HRESULT (WINAPI *fn_GetRunningObjectTable)(DWORD, LPRUNNINGOBJECTTABLE *);
typedef HRESULT (WINAPI *fn_CreateItemMoniker)(LPCOLESTR, LPCOLESTR, LPMONIKER *);
typedef HRESULT (WINAPI *fn_CreatePointerMoniker)(LPUNKNOWN, LPMONIKER *);
typedef HRESULT (WINAPI *fn_CreateGenericComposite)(LPMONIKER, LPMONIKER, LPMONIKER *);
typedef HRESULT (WINAPI *fn_CreateDataCache)(LPUNKNOWN, REFCLSID, REFIID, LPVOID *);
typedef HRESULT (WINAPI *fn_OleCreateDefaultHandler)(REFCLSID, LPUNKNOWN, REFIID, LPVOID *);
typedef HRESULT (WINAPI *fn_OleCreateStaticFromData)(LPDATAOBJECT, REFIID, DWORD, LPFORMATETC, LPOLECLIENTSITE, LPSTORAGE, LPVOID *);
typedef HRESULT (WINAPI *fn_OleInitialize)(LPVOID);
typedef void    (WINAPI *fn_OleUninitialize)(void);
typedef HRESULT (WINAPI *fn_OleSetClipboard)(LPDATAOBJECT);
typedef HRESULT (WINAPI *fn_OleGetClipboard)(LPDATAOBJECT *);
typedef HRESULT (WINAPI *fn_OleFlushClipboard)(void);
typedef HRESULT (WINAPI *fn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
typedef HRESULT (WINAPI *fn_CreateILockBytesOnHGlobal)(HGLOBAL, BOOL, LPLOCKBYTES *);
typedef HRESULT (WINAPI *fn_StgCreateDocfileOnILockBytes)(ILockBytes *, DWORD, DWORD, IStorage **);
typedef HRESULT (WINAPI *fn_CoMarshalInterface)(LPSTREAM, REFIID, LPUNKNOWN, DWORD, LPVOID, DWORD);
typedef HRESULT (WINAPI *fn_CoUnmarshalInterface)(LPSTREAM, REFIID, LPVOID *);
typedef ULONG   (WINAPI *fn_SNB_UserSize)(ULONG *, ULONG, SNB *);
typedef unsigned char *(WINAPI *fn_SNB_UserMarshal)(ULONG *, unsigned char *, SNB *);
typedef unsigned char *(WINAPI *fn_SNB_UserUnmarshal)(ULONG *, unsigned char *, SNB *);
typedef void    (WINAPI *fn_SNB_UserFree)(ULONG *, SNB *);

static const GUID k_clsid_fake = { 0x90412345, 0x1111, 0x2222, { 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01 } };
static const GUID k_clsid_pic_dib = { 0x00000316, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID k_clsid_global_opts = { 0x0000034B, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID k_iid_propsetstg = { 0x0000013A, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* Minimal IDataObject offering CF_TEXT for STA clipboard reuse test */
typedef struct {
    IEnumFORMATETC iface;
    LONG refs;
    int pos;
    FORMATETC fmt;
} MinEnumFmt;

static HRESULT WINAPI mef_qi(IEnumFORMATETC *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumFORMATETC)) {
        IEnumFORMATETC_AddRef(iface); *out = iface; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mef_addref(IEnumFORMATETC *iface) { return (ULONG)InterlockedIncrement(&((MinEnumFmt *)iface)->refs); }
static ULONG WINAPI mef_release(IEnumFORMATETC *iface)
{
    MinEnumFmt *e = (MinEnumFmt *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&e->refs);
    if (!r) HeapFree(GetProcessHeap(), 0, e);
    return r;
}
static HRESULT WINAPI mef_next(IEnumFORMATETC *iface, ULONG n, FORMATETC *out, ULONG *got)
{
    MinEnumFmt *e = (MinEnumFmt *)iface;
    ULONG k = 0;
    if (n && e->pos == 0) { out[0] = e->fmt; e->pos = 1; k = 1; }
    if (got) *got = k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI mef_skip(IEnumFORMATETC *iface, ULONG n) { ((MinEnumFmt *)iface)->pos += (int)n; return S_OK; }
static HRESULT WINAPI mef_reset(IEnumFORMATETC *iface) { ((MinEnumFmt *)iface)->pos = 0; return S_OK; }
static HRESULT WINAPI mef_clone(IEnumFORMATETC *iface, IEnumFORMATETC **out) { (void)iface; if (out) *out = NULL; return E_NOTIMPL; }
static IEnumFORMATETCVtbl g_mef_vtbl = { mef_qi, mef_addref, mef_release, mef_next, mef_skip, mef_reset, mef_clone };

typedef struct {
    IDataObject iface;
    LONG refs;
    const char *text;
} MinDataObj;

static HRESULT WINAPI mdo_qi(IDataObject *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        IDataObject_AddRef(iface); *out = iface; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mdo_addref(IDataObject *iface) { return (ULONG)InterlockedIncrement(&((MinDataObj *)iface)->refs); }
static ULONG WINAPI mdo_release(IDataObject *iface)
{
    MinDataObj *d = (MinDataObj *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&d->refs);
    if (!r) HeapFree(GetProcessHeap(), 0, d);
    return r;
}
static HRESULT WINAPI mdo_getdata(IDataObject *iface, FORMATETC *f, STGMEDIUM *m)
{
    MinDataObj *d = (MinDataObj *)iface;
    if (!f || !m) return E_INVALIDARG;
    memset(m, 0, sizeof *m);
    if (f->cfFormat != CF_TEXT || !(f->tymed & TYMED_HGLOBAL)) return DV_E_FORMATETC;
    size_t n = strlen(d->text) + 1;
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, n);
    if (!h) return E_OUTOFMEMORY;
    void *p = GlobalLock(h);
    memcpy(p, d->text, n);
    GlobalUnlock(h);
    m->tymed = TYMED_HGLOBAL;
    m->hGlobal = h;
    return S_OK;
}
static HRESULT WINAPI mdo_getdatahere(IDataObject *iface, FORMATETC *f, STGMEDIUM *m) { (void)iface; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdo_query(IDataObject *iface, FORMATETC *f)
{
    (void)iface;
    return (f && f->cfFormat == CF_TEXT && (f->tymed & TYMED_HGLOBAL)) ? S_OK : DV_E_FORMATETC;
}
static HRESULT WINAPI mdo_canon(IDataObject *iface, FORMATETC *a, FORMATETC *b) { (void)iface; *b = *a; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI mdo_setdata(IDataObject *iface, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)iface; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enum(IDataObject *iface, DWORD dir, IEnumFORMATETC **out)
{
    (void)iface;
    if (!out) return E_INVALIDARG;
    if (dir != DATADIR_GET) { *out = NULL; return E_NOTIMPL; }
    MinEnumFmt *e = (MinEnumFmt *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *e);
    e->iface.lpVtbl = &g_mef_vtbl;
    e->refs = 1;
    e->fmt.cfFormat = CF_TEXT;
    e->fmt.dwAspect = DVASPECT_CONTENT;
    e->fmt.lindex = -1;
    e->fmt.tymed = TYMED_HGLOBAL;
    *out = &e->iface;
    return S_OK;
}
static HRESULT WINAPI mdo_dadvise(IDataObject *iface, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)iface; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mdo_dunadvise(IDataObject *iface, DWORD c) { (void)iface; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mdo_enumadv(IDataObject *iface, IEnumSTATDATA **o) { (void)iface; if (o) *o = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_mdo_vtbl = {
    mdo_qi, mdo_addref, mdo_release, mdo_getdata, mdo_getdatahere, mdo_query,
    mdo_canon, mdo_setdata, mdo_enum, mdo_dadvise, mdo_dunadvise, mdo_enumadv
};

static IDataObject *make_text_do(const char *txt)
{
    MinDataObj *d = (MinDataObj *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *d);
    d->iface.lpVtbl = &g_mdo_vtbl;
    d->refs = 1;
    d->text = txt;
    return &d->iface;
}

typedef struct {
    fn_OleInitialize pOleInit;
    fn_OleUninitialize pOleUninit;
    fn_OleSetClipboard pOleSet;
    fn_OleFlushClipboard pOleFlush;
    const char *text;
    HRESULT hr_set;
} ClipThrArg;

static DWORD WINAPI sta_clip_thread(void *arg)
{
    ClipThrArg *a = (ClipThrArg *)arg;
    a->pOleInit(NULL);
    IDataObject *d = make_text_do(a->text);
    a->hr_set = a->pOleSet(d);
    IDataObject_Release(d);
    if (SUCCEEDED(a->hr_set)) a->pOleFlush();
    a->pOleUninit();
    return 0;
}

int main(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHK(ole != NULL, "LoadLibraryA(ole32.dll) failed");
    if (!ole) return 1;

    fn_CoRegisterClassObject pCoRegisterClassObject = (fn_CoRegisterClassObject)GetProcAddress(ole, "CoRegisterClassObject");
    fn_CoCreateInstanceEx pCoCreateInstanceEx = (fn_CoCreateInstanceEx)GetProcAddress(ole, "CoCreateInstanceEx");
    fn_CoCreateInstanceFromApp pCoCreateInstanceFromApp = (fn_CoCreateInstanceFromApp)GetProcAddress(ole, "CoCreateInstanceFromApp");
    fn_CoGetClassObject pCoGetClassObject = (fn_CoGetClassObject)GetProcAddress(ole, "CoGetClassObject");
    fn_CoGetInstanceFromFile pCoGetInstanceFromFile = (fn_CoGetInstanceFromFile)GetProcAddress(ole, "CoGetInstanceFromFile");
    fn_CoTreatAsClass pCoTreatAsClass = (fn_CoTreatAsClass)GetProcAddress(ole, "CoTreatAsClass");
    fn_CreateBindCtx pCreateBindCtx = (fn_CreateBindCtx)GetProcAddress(ole, "CreateBindCtx");
    fn_GetRunningObjectTable pGetROT = (fn_GetRunningObjectTable)GetProcAddress(ole, "GetRunningObjectTable");
    fn_CreateItemMoniker pCreateItemMoniker = (fn_CreateItemMoniker)GetProcAddress(ole, "CreateItemMoniker");
    fn_CreatePointerMoniker pCreatePointerMoniker = (fn_CreatePointerMoniker)GetProcAddress(ole, "CreatePointerMoniker");
    fn_CreateGenericComposite pCreateGenericComposite = (fn_CreateGenericComposite)GetProcAddress(ole, "CreateGenericComposite");
    fn_CreateDataCache pCreateDataCache = (fn_CreateDataCache)GetProcAddress(ole, "CreateDataCache");
    fn_OleCreateDefaultHandler pOleCreateDefaultHandler = (fn_OleCreateDefaultHandler)GetProcAddress(ole, "OleCreateDefaultHandler");
    fn_OleCreateStaticFromData pOleCreateStaticFromData = (fn_OleCreateStaticFromData)GetProcAddress(ole, "OleCreateStaticFromData");
    fn_OleInitialize pOleInitialize = (fn_OleInitialize)GetProcAddress(ole, "OleInitialize");
    fn_OleUninitialize pOleUninitialize = (fn_OleUninitialize)GetProcAddress(ole, "OleUninitialize");
    fn_OleSetClipboard pOleSetClipboard = (fn_OleSetClipboard)GetProcAddress(ole, "OleSetClipboard");
    fn_OleGetClipboard pOleGetClipboard = (fn_OleGetClipboard)GetProcAddress(ole, "OleGetClipboard");
    fn_OleFlushClipboard pOleFlushClipboard = (fn_OleFlushClipboard)GetProcAddress(ole, "OleFlushClipboard");
    fn_CreateStreamOnHGlobal pCreateStreamOnHGlobal = (fn_CreateStreamOnHGlobal)GetProcAddress(ole, "CreateStreamOnHGlobal");
    fn_CreateILockBytesOnHGlobal pCreateILockBytesOnHGlobal = (fn_CreateILockBytesOnHGlobal)GetProcAddress(ole, "CreateILockBytesOnHGlobal");
    fn_StgCreateDocfileOnILockBytes pStgCreateDocfileOnILockBytes = (fn_StgCreateDocfileOnILockBytes)GetProcAddress(ole, "StgCreateDocfileOnILockBytes");
    fn_CoMarshalInterface pCoMarshalInterface = (fn_CoMarshalInterface)GetProcAddress(ole, "CoMarshalInterface");
    fn_CoUnmarshalInterface pCoUnmarshalInterface = (fn_CoUnmarshalInterface)GetProcAddress(ole, "CoUnmarshalInterface");
    fn_SNB_UserSize pSNB_UserSize = (fn_SNB_UserSize)GetProcAddress(ole, "SNB_UserSize");
    fn_SNB_UserMarshal pSNB_UserMarshal = (fn_SNB_UserMarshal)GetProcAddress(ole, "SNB_UserMarshal");
    fn_SNB_UserUnmarshal pSNB_UserUnmarshal = (fn_SNB_UserUnmarshal)GetProcAddress(ole, "SNB_UserUnmarshal");
    fn_SNB_UserFree pSNB_UserFree = (fn_SNB_UserFree)GetProcAddress(ole, "SNB_UserFree");

    /* 1. Matrix OK->EXC zero-kill (BEFORE CoInitialize/OleInitialize) */
    {
        void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHK(unmapped != NULL, "VirtualAlloc PAGE_NOACCESS");
        if (unmapped) {
            DWORD cookie = 0;
            /* the apartment comes first (Windows 11, wave_904:246/248/250) */
            HRESULT hr = pCoRegisterClassObject(&k_clsid_fake, (IUnknown *)unmapped, 0xFFFF0000u, 0, &cookie);
            CHK(hr == CO_E_NOTINITIALIZED, "CoRegisterClassObject bad ctx -> 0x%08lx", (unsigned long)hr);
            hr = pCoRegisterClassObject(&k_clsid_fake, (IUnknown *)unmapped, CLSCTX_INPROC_SERVER, 0xFFFF0000u, &cookie);
            CHK(hr == CO_E_NOTINITIALIZED, "CoRegisterClassObject bad flags -> 0x%08lx", (unsigned long)hr);
            hr = pCoRegisterClassObject(&k_clsid_fake, (IUnknown *)unmapped, CLSCTX_INPROC_SERVER, 3u, &cookie);
            CHK(hr == CO_E_NOTINITIALIZED, "CoRegisterClassObject flags==3 -> 0x%08lx", (unsigned long)hr);

            hr = pCoCreateInstanceEx(&k_clsid_fake, NULL, 0xFFFF0000u, NULL, 1, (MULTI_QI *)unmapped);
            CHK(hr == CO_E_NOTINITIALIZED, "CoCreateInstanceEx uninit -> 0x%08lx", (unsigned long)hr);

            hr = pCreateBindCtx(0xDEAD, (IBindCtx **)unmapped);
            CHK(hr == E_INVALIDARG, "CreateBindCtx bad reserved + unmapped out -> 0x%08lx", (unsigned long)hr);

            hr = pGetROT(0, (IRunningObjectTable **)unmapped);
            CHK(hr == CO_E_NOTINITIALIZED, "GetRunningObjectTable uninit + unmapped out -> 0x%08lx", (unsigned long)hr);
            VirtualFree(unmapped, 0, MEM_RELEASE);
        }

        /* Uninitialized OLE clipboard checks */
        HRESULT hr = pOleSetClipboard(NULL);
        CHK(hr == CO_E_NOTINITIALIZED, "OleSetClipboard(NULL) uninit -> 0x%08lx", (unsigned long)hr);
        hr = pOleFlushClipboard();
        CHK(hr == E_FAIL, "OleFlushClipboard uninit -> 0x%08lx", (unsigned long)hr);
    }

    CHK(pOleInitialize(NULL) == S_OK, "OleInitialize failed");

    /* 2. BindCtx Win11 parity */
    {
        IBindCtx *bc = NULL;
        HRESULT hr = pCreateBindCtx(0, &bc);
        CHK(hr == S_OK && bc != NULL, "CreateBindCtx -> 0x%08lx", (unsigned long)hr);
        if (bc) {
            IEnumString *es = (IEnumString *)(uintptr_t)0xdeadbeef;
            hr = IBindCtx_EnumObjectParam(bc, &es);
            CHK(hr == E_NOTIMPL && es == NULL, "BindCtx::EnumObjectParam -> 0x%08lx es=%p", (unsigned long)hr, (void *)es);
            hr = IBindCtx_RegisterObjectBound(bc, NULL);
            CHK(hr == S_OK, "BindCtx::RegisterObjectBound(NULL) -> 0x%08lx", (unsigned long)hr);
            IBindCtx_Release(bc);
        }
    }

    /* 3. CLSCTX_APPCONTAINER */
    {
        void *out = NULL;
        HRESULT hr = pCoGetClassObject(&k_clsid_global_opts, CLSCTX_INPROC_SERVER | 0x400000u, NULL, &IID_IClassFactory, &out);
        CHK(hr == E_INVALIDARG, "CoGetClassObject(APPCONTAINER) -> 0x%08lx", (unsigned long)hr);

        MULTI_QI mqi = { &IID_IUnknown, NULL, S_OK };
        hr = pCoCreateInstanceFromApp(&k_clsid_global_opts, NULL, CLSCTX_INPROC_SERVER, NULL, 1, &mqi);
        CHK(hr == S_OK && mqi.pItf != NULL, "CoCreateInstanceFromApp(GlobalOptions) -> 0x%08lx", (unsigned long)hr);
        if (mqi.pItf) IUnknown_Release(mqi.pItf);

        MULTI_QI mqi2 = { &IID_IUnknown, NULL, S_OK };
        hr = pCoCreateInstanceFromApp(&k_clsid_fake, NULL, CLSCTX_INPROC_SERVER, NULL, 1, &mqi2);
        CHK(hr == REGDB_E_CLASSNOTREG, "CoCreateInstanceFromApp(fake) -> 0x%08lx", (unsigned long)hr);
    }

    /* 4. CoGetInstanceFromFile pre-check */
    {
        MULTI_QI mqi = { &IID_IUnknown, (IUnknown *)(uintptr_t)0x1, S_OK };
        HRESULT hr = pCoGetInstanceFromFile(NULL, NULL, NULL, CLSCTX_INPROC_SERVER, STGM_READ, (OLECHAR *)L"C:\\nonexistent_904.bin", 1, &mqi);
        CHK(hr == E_INVALIDARG, "CoGetInstanceFromFile non-NULL pItf -> 0x%08lx", (unsigned long)hr);
    }

    /* 5. CoTreatAsClass(x, x) with no existing TreatAs */
    {
        HRESULT hr = pCoTreatAsClass(&k_clsid_fake, &k_clsid_fake);
        CHK(hr == REGDB_E_WRITEREGDB, "CoTreatAsClass(x,x) -> 0x%08lx", (unsigned long)hr);
    }

    /* 6. Storage: IPropertySetStorage shared refcount & STGC_OVERWRITE */
    {
        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        CHK(pCreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb != NULL, "CreateILockBytesOnHGlobal failed");
        CHK(pStgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg != NULL, "StgCreateDocfileOnILockBytes failed");
        if (stg) {
            IUnknown *pss = NULL;
            HRESULT hr = IStorage_QueryInterface(stg, &k_iid_propsetstg, (void **)&pss);
            CHK(hr == S_OK && pss != NULL, "QI(IPropertySetStorage) -> 0x%08lx", (unsigned long)hr);
            if (pss) {
                ULONG r = IUnknown_AddRef(pss);
                CHK(r == 3, "PropSetStg shared refcount expected 3 got %lu", (unsigned long)r);
                IUnknown_Release(pss);
                IUnknown_Release(pss);
            }
            CHK(IStorage_Commit(stg, STGC_OVERWRITE) == S_OK, "Commit(STGC_OVERWRITE) failed");
            IStorage_Release(stg);
        }
        if (lb) ILockBytes_Release(lb);
    }

    /* 7. Monikers: ItemMoniker, PointerMoniker, CompositeMoniker, ROT */
    {
        IMoniker *m1 = NULL, *m2 = NULL, *comp = NULL, *rel = (IMoniker *)(uintptr_t)0xdeadbeef;
        CHK(pCreateItemMoniker(L"!", L"A", &m1) == S_OK && m1, "CreateItemMoniker A failed");
        CHK(pCreateItemMoniker(L"!", L"B", &m2) == S_OK && m2, "CreateItemMoniker B failed");
        if (m1 && m2) {
            HRESULT hr = IMoniker_RelativePathTo(m1, m2, &rel);
            CHK(hr == MK_E_NOTBINDABLE && rel == NULL, "ItemMoniker::RelativePathTo -> 0x%08lx rel=%p", (unsigned long)hr, (void *)rel);
            CHK(pCreateGenericComposite(m1, m2, &comp) == S_OK && comp, "CreateGenericComposite failed");
            if (comp) {
                IEnumMoniker *em = NULL, *cl = (IEnumMoniker *)(uintptr_t)0xdeadbeef;
                CHK(IMoniker_Enum(comp, TRUE, &em) == S_OK && em, "Composite::Enum failed");
                if (em) {
                    IMoniker *z = (IMoniker *)(uintptr_t)0xdeadbeef;
                    ULONG got = 9;
                    CHK(IEnumMoniker_Next(em, 0, &z, &got) == S_OK && z == NULL && got == 0, "Enum::Next(0) failed");
                    CHK(IEnumMoniker_Clone(em, &cl) == E_NOTIMPL && cl == NULL, "Enum::Clone expected E_NOTIMPL");
                    IEnumMoniker_Release(em);
                }
                IStream *stm = NULL;
                CHK(pCreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal failed");
                if (stm) {
                    LARGE_INTEGER zero = {0};
                    IMoniker *unm = NULL;
                    CHK(pCoMarshalInterface(stm, &IID_IMoniker, (IUnknown *)comp, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK, "Composite marshal failed");
                    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                    CHK(pCoUnmarshalInterface(stm, &IID_IMoniker, (void **)&unm) == S_OK && unm, "Composite unmarshal failed");
                    if (unm) {
                        CHK(IMoniker_IsEqual(comp, unm) == S_OK, "Unmarshaled composite mismatch");
                        IMoniker_Release(unm);
                    }
                    IStream_Release(stm);
                }
                IMoniker_Release(comp);
            }
        }
        if (m1) IMoniker_Release(m1);
        if (m2) IMoniker_Release(m2);

        IMoniker *pm = NULL;
        CHK(pCreatePointerMoniker(NULL, &pm) == S_OK && pm, "CreatePointerMoniker(NULL) failed");
        if (pm) {
            IEnumMoniker *em = (IEnumMoniker *)(uintptr_t)0xdeadbeef;
            FILETIME ft = {0};
            IBindCtx *bc = NULL;
            pCreateBindCtx(0, &bc);
            CHK(IMoniker_Enum(pm, TRUE, &em) == E_NOTIMPL && em == NULL, "PointerMoniker::Enum -> E_NOTIMPL");
            CHK(IMoniker_GetTimeOfLastChange(pm, bc, NULL, &ft) == E_NOTIMPL, "PointerMoniker::GetTimeOfLastChange -> E_NOTIMPL");
            CHK(IMoniker_RelativePathTo(pm, NULL, NULL) == E_INVALIDARG, "PointerMoniker::RelativePathTo(NULL,NULL) -> E_INVALIDARG");
            IRunningObjectTable *rot = NULL;
            DWORD ck = 0;
            if (pGetROT(0, &rot) == S_OK && rot) {
                /* the moniker is looked at before the flag (Windows 11, wave_904:388/390) */
                CHK(IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE | ROTFLAGS_ALLOWANYCLIENT, (IUnknown *)pm, pm, &ck) == E_INVALIDARG,
                    "ROT::Register(PointerMoniker(NULL), ALLOWANYCLIENT) expected E_INVALIDARG");
                CHK(IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, (IUnknown *)pm, pm, &ck) == E_INVALIDARG,
                    "ROT::Register(PointerMoniker(NULL)) expected E_INVALIDARG");
                IMoniker *item = NULL;
                CHK(pCreateItemMoniker(L"!", L"wave904", &item) == S_OK && item, "CreateItemMoniker failed");
                if (item) {
                    CHK(IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE | ROTFLAGS_ALLOWANYCLIENT, (IUnknown *)pm, item, &ck) == CO_E_WRONG_SERVER_IDENTITY,
                        "ROT::Register(ALLOWANYCLIENT) expected CO_E_WRONG_SERVER_IDENTITY");
                    IMoniker_Release(item);
                }
                IRunningObjectTable_Release(rot);
            }
            if (bc) IBindCtx_Release(bc);
            IMoniker_Release(pm);
        }
    }

    /* 8. DataCache / DefaultHandler / OleCreateStaticFromData */
    {
        IOleCache2 *cache = NULL;
        CHK(pCreateDataCache(NULL, &k_clsid_fake, &IID_IOleCache2, (void **)&cache) == S_OK && cache, "CreateDataCache failed");
        if (cache) {
            FORMATETC bad_icon = { CF_DIB, NULL, DVASPECT_ICON, -1, TYMED_HGLOBAL };
            DWORD conn = 0;
            CHK(IOleCache2_Cache(cache, &bad_icon, 0, &conn) == DV_E_FORMATETC, "DataCache ICON+DIB should fail DV_E_FORMATETC");
            IPersistStorage *ps = NULL;
            ILockBytes *lb = NULL;
            IStorage *stg = NULL;
            pCreateILockBytesOnHGlobal(NULL, TRUE, &lb);
            pStgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
            if (IOleCache2_QueryInterface(cache, &IID_IPersistStorage, (void **)&ps) == S_OK && ps && stg) {
                CHK(IPersistStorage_InitNew(ps, stg) == S_OK, "DataCache InitNew first failed");
                CHK(IPersistStorage_InitNew(ps, stg) == CO_E_ALREADYINITIALIZED, "DataCache InitNew second expected CO_E_ALREADYINITIALIZED");
                IPersistStorage_Release(ps);
            }
            if (stg) IStorage_Release(stg);
            if (lb) ILockBytes_Release(lb);
            IOleCache2_Release(cache);
        }

        IOleObject *oo = NULL;
        CHK(pOleCreateDefaultHandler(&k_clsid_fake, NULL, &IID_IOleObject, (void **)&oo) == S_OK && oo, "OleCreateDefaultHandler failed");
        if (oo) {
            IDataObject *cdo = NULL;
            SIZEL sz = {0};
            CHK(IOleObject_GetClipboardData(oo, 0, &cdo) == OLE_E_NOTRUNNING, "DefaultHandler GetClipboardData expected OLE_E_NOTRUNNING");
            CHK(IOleObject_GetExtent(oo, DVASPECT_CONTENT, &sz) == OLE_E_BLANK, "DefaultHandler GetExtent expected OLE_E_BLANK");
            CHK(IOleObject_IsUpToDate(oo) == OLE_E_NOTRUNNING, "DefaultHandler IsUpToDate expected OLE_E_NOTRUNNING");
            CHK(IOleObject_SetExtent(oo, DVASPECT_CONTENT, &sz) == OLE_E_NOTRUNNING, "DefaultHandler SetExtent expected OLE_E_NOTRUNNING");
            CHK(IOleObject_Update(oo) == REGDB_E_CLASSNOTREG, "DefaultHandler Update expected REGDB_E_CLASSNOTREG");
            IOleObject_Release(oo);
        }

        /* OleCreateStaticFromData rejects CF_TEXT with DV_E_CLIPFORMAT */
        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        pCreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        pStgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        IDataObject *tdo = make_text_do("hello");
        FORMATETC tf = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        IOleObject *so = NULL;
        HRESULT hr = pOleCreateStaticFromData(tdo, &IID_IOleObject, OLERENDER_FORMAT, &tf, NULL, stg, (void **)&so);
        CHK(hr == DV_E_CLIPFORMAT && so == NULL, "OleCreateStaticFromData(CF_TEXT) -> 0x%08lx", (unsigned long)hr);
        IDataObject_Release(tdo);
        if (stg) IStorage_Release(stg);
        if (lb) ILockBytes_Release(lb);
    }

    /* 9. OLE clipboard: NULL clears owner + two consecutive STA threads reuse clipboard without deadlock */
    {
        IDataObject *d0 = make_text_do("main");
        CHK(pOleSetClipboard(d0) == S_OK, "OleSetClipboard(main) failed");
        IDataObject_Release(d0);
        CHK(pOleSetClipboard(NULL) == S_OK, "OleSetClipboard(NULL) failed");
        /* Win11 26100: the emptied clipboard stays owned by OLE's clipboard window; let go of it so the
         * STA threads' EmptyClipboard never waits on WM_DESTROYCLIPBOARD to this non-pumping thread */
        CHK(GetClipboardOwner() != NULL, "GetClipboardOwner after OleSetClipboard(NULL) should be OLE's window");
        CHK(OpenClipboard(NULL) && EmptyClipboard() && CloseClipboard(), "empty clipboard with NULL owner failed");

        ClipThrArg a1 = { pOleInitialize, pOleUninitialize, pOleSetClipboard, pOleFlushClipboard, "first", E_FAIL };
        HANDLE t1 = CreateThread(NULL, 0, sta_clip_thread, &a1, 0, NULL);
        CHK(t1 && WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "first STA clipboard thread timed out");
        if (t1) CloseHandle(t1);
        CHK(a1.hr_set == S_OK, "first STA OleSetClipboard -> 0x%08lx", (unsigned long)a1.hr_set);

        ClipThrArg a2 = { pOleInitialize, pOleUninitialize, pOleSetClipboard, pOleFlushClipboard, "second", E_FAIL };
        HANDLE t2 = CreateThread(NULL, 0, sta_clip_thread, &a2, 0, NULL);
        CHK(t2 && WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "second STA clipboard thread timed out");
        if (t2) CloseHandle(t2);
        CHK(a2.hr_set == S_OK, "second STA OleSetClipboard -> 0x%08lx", (unsigned long)a2.hr_set);

        IDataObject *got = NULL;
        CHK(pOleGetClipboard(&got) == S_OK && got != NULL, "OleGetClipboard after STA flush failed");
        if (got) {
            FORMATETC tf = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM med = {0};
            CHK(IDataObject_GetData(got, &tf, &med) == S_OK && med.tymed == TYMED_HGLOBAL, "GetData CF_TEXT failed");
            if (med.tymed == TYMED_HGLOBAL && med.hGlobal) {
                const char *s = (const char *)GlobalLock(med.hGlobal);
                CHK(s && strcmp(s, "second") == 0, "expected \"second\", got \"%s\"", s ? s : "(null)");
                GlobalUnlock(med.hGlobal);
                ReleaseStgMedium(&med);
            }
            IDataObject_Release(got);
        }
        pOleSetClipboard(NULL);
    }

    /* 10. SNB_User* NULL wire format (12-byte header, no leading ref id) */
    {
        ULONG flags = MAKELONG(MSHCTX_INPROC, 0x0010);
        SNB null_snb = NULL;
        ULONG sz = pSNB_UserSize(&flags, 0, &null_snb);
        CHK(sz == 12, "SNB_UserSize(NULL) expected 12 got %lu", (unsigned long)sz);
        unsigned char buf[32];
        memset(buf, 0xAA, sizeof buf);
        unsigned char *end = pSNB_UserMarshal(&flags, buf, &null_snb);
        CHK(end == buf + 12, "SNB_UserMarshal(NULL) advanced %ld bytes", (long)(end - buf));
        SNB out_snb = (SNB)(uintptr_t)0xdeadbeef;
        unsigned char *uend = pSNB_UserUnmarshal(&flags, buf, &out_snb);
        CHK(uend == buf + 12 && out_snb == NULL, "SNB_UserUnmarshal(NULL) failed");
        pSNB_UserFree(&flags, &out_snb);
    }

    pOleUninitialize();
    FreeLibrary(ole);
    if (g_fails) {
        printf("WAVE_904 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_904 OK\n");
    return 0;
}
