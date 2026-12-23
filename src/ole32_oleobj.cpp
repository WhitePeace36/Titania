/*
 * ole32 embedding helpers on IStorage (MFC's COleClientItem / COleDocument use them):
 *
 *  - OleSave: WriteClassStg, then IPersistStorage::Save.
 *  - OleLoad: the class the storage names (ReadClassStg), created and loaded through
 *    IPersistStorage::Load, with the client site set first when the class asks for it
 *    (OLEMISC_SETCLIENTSITEFIRST) and after the load otherwise.
 *  - OleCreate: a new object of the class, IPersistStorage::InitNew on the container's storage,
 *    the client site, and the cache for the requested rendering (IOleCache, when the object has one).
 *  - OleCreateFromFile: a compound file with a class is copied into the storage and loaded
 *    (OleLoad); any other file's class (GetClassFile, by extension) is created, initialised on the
 *    storage and loaded from the file (IPersistFile::Load).
 * Objects come from CoCreateInstance (registered class objects, builtin classes, servers).
 */
#include "ole32_storage.h"
#include <string.h>

using namespace tt_stg;

template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

namespace ttole {
struct IPersistStorage : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI InitNew(IStorage *) = 0;
    virtual HRESULT WINAPI Load(IStorage *) = 0;
    virtual HRESULT WINAPI Save(IStorage *, BOOL same) = 0;
    virtual HRESULT WINAPI SaveCompleted(IStorage *) = 0;
    virtual HRESULT WINAPI HandsOffStorage() = 0;
};
struct IPersistFile : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *name, DWORD mode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *name, BOOL remember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **name) = 0;
};
struct IOleObject : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(tt::IUnknown *site) = 0;
    virtual HRESULT WINAPI GetClientSite(tt::IUnknown **site) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) = 0;
    virtual HRESULT WINAPI Close(DWORD) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI InitFromData(void *, BOOL, DWORD) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD, void **) = 0;
    virtual HRESULT WINAPI DoVerb(LONG, void *, void *, LONG, HWND, const void *) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD, WCHAR **) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI Advise(void *, DWORD *) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD aspect, DWORD *status) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *) = 0;
};
struct FORMATETC_ { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; };
struct IOleCache : tt::IUnknown {
    virtual HRESULT WINAPI Cache(FORMATETC_ *fmt, DWORD advf, DWORD *conn) = 0;
};
}
using namespace ttole;

namespace {
TT_GUID(IID_IPersistStorage, 0x0000010a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile, 0x0000010b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleObject, 0x00000112, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleCache, 0x0000011e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_NULL_, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
constexpr DWORD OLEMISC_SETCLIENTSITEFIRST = 0x20000;
enum { OLERENDER_NONE = 0, OLERENDER_DRAW = 1, OLERENDER_FORMAT = 2, OLERENDER_ASIS = 3 };
constexpr DWORD CLSCTX_INPROC_SERVER_ = 1, CLSCTX_INPROC_HANDLER_ = 2;

HRESULT create(const GUID &clsid, const GUID &iid, void **out)
{
    typedef HRESULT (WINAPI *cci_t)(const GUID *, void *, DWORD, const GUID *, void **);
    static const cci_t cci = api<cci_t>("ole32", "CoCreateInstance");
    /* in-process only, as Windows: a local server starts when the object runs (OleRun, DoVerb), not
     * because a document names its class */
    return cci(&clsid, nullptr, CLSCTX_INPROC_SERVER_ | CLSCTX_INPROC_HANDLER_, &iid, out);
}
DWORD misc_status(tt::IUnknown *obj, IOleObject **ole)
{
    *ole = nullptr;
    DWORD st = 0;
    HRESULT hr;
    { tt::AppCall app; hr = obj->QueryInterface(IID_IOleObject, (void **)ole); }
    if (hr >= 0 && *ole) { tt::AppCall app; (*ole)->GetMiscStatus(1 /* DVASPECT_CONTENT */, &st); }
    return st;
}
/* OleCreate's rendering option: the object runs and its picture is cached */
HRESULT setup_cache(tt::IUnknown *obj, DWORD render, FORMATETC_ *fmt)
{
    if (render == OLERENDER_NONE || render == OLERENDER_ASIS) return S_OK;
    if (render != OLERENDER_DRAW && render != OLERENDER_FORMAT) return E_INVALIDARG;
    if (render == OLERENDER_FORMAT && !fmt) return E_INVALIDARG;
    HRESULT hr = api<HRESULT (WINAPI *)(tt::IUnknown *)>("ole32", "OleRun")(obj);
    if (hr < 0) return hr;
    IOleCache *c = nullptr;
    HRESULT qhr;
    { tt::AppCall app; qhr = obj->QueryInterface(IID_IOleCache, (void **)&c); }
    if (qhr < 0 || !c) return S_OK;   /* an object without a cache draws itself */
    FORMATETC_ f = { 0, nullptr, 1, -1, 0 };
    DWORD conn = 0;
    { tt::AppCall app; hr = c->Cache(fmt ? fmt : &f, 2 /* ADVF_PRIMEFIRST */, &conn); c->Release(); }
    return hr;
}

/* a new object initialised on `stg` (InitNew) or loaded from it (Load), with the site set in the right order */
HRESULT make_object(const GUID &clsid, bool load, IStorage *stg, tt::IUnknown *site, tt::IUnknown **obj_out)
{
    *obj_out = nullptr;
    tt::IUnknown *obj = nullptr;
    HRESULT hr = create(clsid, IID_IUnknown, (void **)&obj);
    /* a stored object whose class is not here: the default handler shows its cached picture; without any class: an error */
    if (hr < 0 && load && !(clsid == GUID{})) hr = api<HRESULT (WINAPI *)(const GUID *, void *, const GUID *, void **)>("ole32", "OleCreateDefaultHandler")(&clsid, nullptr, &IID_IUnknown, (void **)&obj);
    if (hr < 0) return hr;
    if (!load) { tt::AppCall app; stg->SetClass(clsid); }   /* what OleLoad goes by */
    IOleObject *ole = nullptr;
    DWORD misc = site ? misc_status(obj, &ole) : 0;
    bool site_first = ole && (misc & OLEMISC_SETCLIENTSITEFIRST);
    if (site_first) { tt::AppCall app; ole->SetClientSite(site); }
    IPersistStorage *ps = nullptr;
    { tt::AppCall app; hr = obj->QueryInterface(IID_IPersistStorage, (void **)&ps); }
    if (hr >= 0) {
        { tt::AppCall app; hr = load ? ps->Load(stg) : ps->InitNew(stg); ps->Release(); }
    }
    if (hr >= 0 && site && ole && !site_first) { tt::AppCall app; ole->SetClientSite(site); }
    if (ole) { tt::AppCall app; ole->Release(); }
    if (hr < 0) { { tt::AppCall app; obj->Release(); } return hr; }
    *obj_out = obj;
    return S_OK;
}
}

static WINAPI HRESULT tt_OleSave(IPersistStorage *ps, IStorage *stg, BOOL same)
{
    if (!ps || !stg) return E_INVALIDARG;
    GUID clsid;
    HRESULT hr;
    { tt::AppCall app; hr = ps->GetClassID(&clsid); }
    if (hr < 0) return hr;
    { tt::AppCall app; hr = stg->SetClass(clsid); }
    if (hr < 0) return hr;
    { tt::AppCall app; return ps->Save(stg, same); }
}

static WINAPI HRESULT tt_OleLoad(IStorage *stg, const GUID *iid, tt::IUnknown *site, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!stg || !iid) return E_INVALIDARG;
    STATSTG st = {};
    HRESULT hr;
    { tt::AppCall app; hr = stg->Stat(&st, STATFLAG_NONAME); }
    if (hr < 0) return hr;
    tt::IUnknown *obj;
    if ((hr = make_object(st.clsid, true, stg, site, &obj)) < 0) return hr;
    { tt::AppCall app; hr = obj->QueryInterface(*iid, out); obj->Release(); }
    return hr;
}

static WINAPI HRESULT tt_OleCreate(const GUID *clsid, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!clsid || !iid || !stg) return E_INVALIDARG;
    if (render > OLERENDER_ASIS) return E_INVALIDARG;
    tt::IUnknown *obj;
    HRESULT hr = make_object(*clsid, false, stg, site, &obj);
    if (hr < 0) return hr;
    if ((hr = setup_cache(obj, render, fmt)) >= 0) { tt::AppCall app; hr = obj->QueryInterface(*iid, out); }
    { tt::AppCall app; obj->Release(); }
    return hr;
}

static WINAPI HRESULT tt_OleCreateFromFile(const GUID *clsid, const WCHAR *file, const GUID *iid, DWORD render, FORMATETC_ *fmt,
                                           tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!file || !iid || !stg) return E_INVALIDARG;
    if (clsid && !(*clsid == CLSID_NULL_)) return E_INVALIDARG;   /* reserved: CLSID_NULL */
    if (render > OLERENDER_ASIS) return E_INVALIDARG;
    typedef HRESULT (WINAPI *gcf_t)(const WCHAR *, GUID *);
    GUID c;
    HRESULT hr = api<gcf_t>("ole32", "GetClassFile")(file, &c);
    if (hr < 0) return hr;
    typedef HRESULT (WINAPI *isf_t)(const WCHAR *);
    if (api<isf_t>("ole32", "StgIsStorageFile")(file) == S_OK) {
        /* a compound document: its contents become the embedding */
        IStorage *src = nullptr;
        typedef HRESULT (WINAPI *oss_t)(const WCHAR *, void *, DWORD, void *, DWORD, IStorage **);
        if ((hr = api<oss_t>("ole32", "StgOpenStorage")(file, nullptr, 0x10000 | 0x40 /* TRANSACTED | SHARE_DENY_NONE */, nullptr, 0, &src)) < 0) return hr;
        { tt::AppCall app; hr = src->CopyTo(0, nullptr, nullptr, stg); src->Release(); }
        if (hr < 0) return hr;
        tt::IUnknown *obj;
        if ((hr = make_object(c, true, stg, site, &obj)) < 0) return hr;
        if ((hr = setup_cache(obj, render, fmt)) >= 0) { tt::AppCall app; hr = obj->QueryInterface(*iid, out); }
        { tt::AppCall app; obj->Release(); }
        return hr;
    }
    tt::IUnknown *obj;
    if ((hr = make_object(c, false, stg, site, &obj)) < 0) return hr;
    IPersistFile *pf = nullptr;
    { tt::AppCall app; hr = obj->QueryInterface(IID_IPersistFile, (void **)&pf); }
    if (hr >= 0) {
        { tt::AppCall app; hr = pf->Load(file, 0 /* STGM_READ */); pf->Release(); }
    }
    if (hr >= 0) hr = setup_cache(obj, render, fmt);
    if (hr >= 0) { tt::AppCall app; hr = obj->QueryInterface(*iid, out); }
    { tt::AppCall app; obj->Release(); }
    return hr;
}

TT_EXPORTS("ole32", ole32_oleobj, TT_X(OleSave), TT_X(OleLoad), TT_X(OleCreate), TT_X(OleCreateFromFile))
